# ZeroIO

[English](README.md) · **Français**

## En bref

ZeroIO est une bibliothèque Rust de transport réseau bas niveau conçue d’abord pour Linux. Elle donne à l’application le contrôle sur la propriété des buffers, la capacité des files et l’ordonnancement des entrées-sorties. Le crate `zero-io`, importé sous le nom `zero_io`, fournit des pools de buffers, un moteur par shard, un backend UDP sur `io_uring` et des composants serveur de bas niveau pour QUIC et WebTransport.

L’objectif est de réduire les allocations, les contentions et les copies sur les chemins critiques. Cette approche s’adresse aux applications qui veulent maîtriser les sources de latence et leur budget mémoire, par exemple les relais réseau et les systèmes de diffusion ou de traitement de messages en temps réel.

## Architecture

```mermaid
flowchart LR
    udp["Socket UDP"] <--> uring["io_uring sous Linux"]
    uring <--> slots["Slots de paquets"]
    slots <--> application["Boucle d’E/S de l’application"]
    application <--> shard["Shard et état du protocole"]
    shard <--> queues["Files bornées de commandes et d’événements"]
```

1. **Pools de buffers.** Le transport réutilise des buffers préalloués. Le type Rust d’un slot représente son état, comme réservé, validé, en vol, terminé ou emprunté. Les transitions encadrent les accès au buffer et le moment où il peut retourner au pool.
2. **Moteur par shard.** Chaque shard possède son état et traite ses entrées, ses sorties et ses temporisations sur un thread. Les files bornées permettent à l’intégration de réagir à la saturation. Les files SPSC et MPSC assurent certains échanges entre threads au moyen d’opérations atomiques.
3. **Backend Linux.** Le backend UDP soumet des opérations et traite leurs complétions par lots. Les buffers enregistrés, les anneaux de buffers fournis et le mode SQPOLL font partie des mécanismes utilisables selon les capacités du noyau et la configuration.
4. **Protocoles.** Les composants QUIC et WebTransport s’appuient sur `quiche`, fourni avec le dépôt. Le moteur expose des interfaces de bas niveau pour associer la logique du protocole aux ressources du shard et au backend.

L’intégrateur compose le cycle de vie du shard, appelle le moteur synchrone et choisit comment transmettre le travail à ses propres threads ou à un exécuteur asynchrone comme Tokio. La façade `Io`, les événements empruntés jusqu’au prochain `poll()` et la passerelle `zero-io-async` sont en conception. [Architecture](docs/book/concepts/05-architecture.md) · [Intégration asynchrone](docs/book/runtime/12-async-zeroruntime.md)

## Périmètre réseau

| Domaine | Disponible aujourd’hui | En conception |
| --- | --- | --- |
| UDP | Backend Linux `io_uring`, réception et émission par lots, suivi des complétions. | API UDP haut niveau et multicast avec sélection de source. |
| QUIC | Composants serveur pour les connexions, flux et datagrammes. Le mode QUIC direct négocie l’ALPN `c1` et utilise un format de messages propre au transport. | API serveur et client généraliste, orchestration et API de routage multi-shard. |
| WebTransport | Composants serveur sur QUIC et HTTP/3 (`h3`). L’ouverture utilise `Extended CONNECT` et le chemin actuel gère une session WebTransport par connexion QUIC. | Façade serveur et API client. |
| Autres protocoles | Les composants HTTP/3 servent le chemin WebTransport. | TCP, HTTP client et serveur, WebSocket, résolution DNS et intégration TLS de plus haut niveau. |
| Backends | Linux `io_uring`. | AF_XDP sur Linux, kqueue sur macOS et RIO avec IOCP sur Windows. |

Le livre présente aussi des conceptions pour REST, gRPC, MQTT, Redis, SMTP, FTP, FIX/SBE, NTP, mDNS et SOCKS5. [Feuille de route](docs/book/reference/20-roadmap.md) · [Recettes de conception](docs/book/SUMMARY.md)

## API disponible

| Point d’entrée | Rôle |
| --- | --- |
| `zero_io::Slot` et `zero_io::PacketBackend` | Gérer les états des buffers et interfacer le moteur avec un backend de paquets. |
| `zero_io::{PoolRegionHandle, PayloadPool}` | Accéder aux régions de buffers et aux pools de données réutilisables. |
| `zero_io::io::linux_uring::udp::{UringUdpInit, UringUdpBound}` | Préparer puis exploiter le backend UDP Linux. |
| `zero_io::shard::{ShardResources, run_tick}` | Assembler les ressources d’un shard et exécuter un cycle du moteur. |
| `zero_io::protocols::quic::{QuicShardConfig, QuicShardState}` | Configurer le traitement QUIC et porter l’état de ses connexions dans le shard. |
| `zero_io::protocols::quic::{route_rx_packet, route_rx_gro}` | Acheminer un paquet reçu ou traiter un lot de datagrammes regroupés par GRO. |
| `zero_io::io::stats::IoStatsSnapshot` | Consulter un relevé des compteurs d’entrées-sorties d’un shard. |

La documentation Rust générée depuis le crate décrit les interfaces disponibles. Le [projet de façade `Io`](docs/design/PLAN-STEP173-ZERO-IO-RENAME-API.md) détaille l’API applicative envisagée.

La boucle de réception de l’application appelle les fonctions de routage QUIC directement. Le point d’entrée générique de réception de `QuicHandler` valide et restitue actuellement le slot au pool. Le routage reste à raccorder à ce point d’entrée.

## Performances

ZeroIO vise zéro allocation sur le tas, zéro verrou et zéro copie évitable sur des chemins ciblés après l’initialisation. La réutilisation des buffers réduit les allocations. La propriété de l’état par un seul thread réduit le besoin de verrous dans le shard. La transmission de vues ou de la propriété des buffers réduit les copies applicatives. Les copies côté noyau, la prise en charge des options `io_uring` et le comportement sous charge dépendent du chemin d’E/S et de la machine.

Le dépôt fournit des microbenchmarks Criterion reproductibles sur plusieurs primitives.

| Microbenchmark | Mesure |
| --- | --- |
| `bench_udp_rx` et `bench_udp_tx` | Transitions de slots, soumissions et drainage de complétions simulées, ainsi que le transit de descripteurs RX. Les scénarios utilisent `MockBackend` ou des descripteurs synthétiques et mesurent du travail en espace utilisateur. |
| `pool_bulk_vs_single` et `ring_throughput` | Acquisition de slots par lot ou à l’unité, opérations de file et contention entre producteurs. |
| `h3_send_response` | Coût de l’écriture des en-têtes HTTP/3 avec un buffer réutilisé ou alloué par appel. La préparation des flux et la négociation QUIC se trouvent hors de la région chronométrée. |

```sh
cargo +stable bench --locked --features test-mock --bench bench_udp_rx --bench bench_udp_tx
cargo +stable bench --locked --bench pool_bulk_vs_single --bench ring_throughput --bench h3_send_response
cargo +stable test --locked --test zero_alloc_proof
```

Le test `zero_alloc_proof` compte les allocations après échauffement dans les scénarios de mise à jour et de lecture des compteurs d’E/S. Les microbenchmarks caractérisent des opérations isolées. Le débit réseau, la latence de bout en bout et la consommation de ressources sous charge demandent des mesures distinctes qui précisent le matériel, le noyau, les paramètres et le scénario. [Méthodologie des mesures](docs/book/reference/23-benchmarks.md)

## Démarrage

Utilisez Linux, Rust stable et Cargo. La compilation requiert une chaîne C/C++, Clang, CMake, `pkg-config` et les en-têtes de développement de libelf et zlib. Sous Ubuntu, la CI installe `build-essential`, `clang`, `cmake`, `libelf-dev`, `pkg-config` et `zlib1g-dev`. Les tests du backend Linux requièrent un environnement qui autorise `io_uring`.

Depuis la racine du dépôt, compilez le crate, exécutez les tests de la bibliothèque et ouvrez sa documentation Rust.

```sh
git clone https://github.com/charlesbr1/zeroIO.git
cd zeroIO
cargo +stable build --locked
cargo +stable test --locked --lib -- --test-threads=1
cargo +stable doc --locked --no-deps --open
```

L’exemple `tx_zc_diag` permet de suivre les transitions d’un buffer TX avec le backend simulé.

```sh
cargo +stable run --locked --features test-mock --example tx_zc_diag
```

## Documentation

- [Livre de ZeroIO](docs/book/SUMMARY.md) pour l’architecture, les pools, le moteur et les recettes de conception.
- [Documents de conception](docs/design/README.md) pour les propositions d’API et de configuration.
- [Feuille de route](docs/book/reference/20-roadmap.md) pour l’état des backends et des protocoles.
- [Plateformes](docs/book/platform/13-tiers.md) et [capacités du noyau Linux](docs/book/platform/15-kernel-versions.md).
- [Référence des exports](src/lib.rs), [module QUIC](src/protocols/quic/mod.rs) et [module WebTransport](src/protocols/webtransport/mod.rs).
- [Vérifications Linux sur GitHub Actions](https://github.com/charlesbr1/zeroIO/actions/workflows/ci.yml).
- [Site de ZeroIO](https://0io.xmit.dev/) pour une présentation et une référence de l’API en conception.

## Licence

ZeroIO est distribué sous [licence MIT](LICENSE). Les dépendances fournies avec le dépôt conservent leurs licences et notices respectives.
