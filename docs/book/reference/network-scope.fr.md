# Périmètre réseau

[English](network-scope.md) · **Français**

ZeroIO est conçu autour d’un moteur de transport Rust commun et de backends d’E/S natifs pour Linux, macOS et Windows. Les tableaux décrivent le crate actuel et les protocoles prévus. Les recettes présentent les interfaces et les modes d’intégration en conception. [Architecture](../concepts/05-architecture.md) · [Conception de l’API](../../design/README.md)

## Disponible dans le crate

| Domaine | Ce qui est disponible | Référence |
| --- | --- | --- |
| Moteur de transport | Buffers de paquets et de données réutilisables, emplacements à états typés, files bornées, cycles de shard, temporisations et interface commune pour les backends de paquets. L’application pilote la boucle d’E/S et la raccorde au traitement des protocoles. | [Exports de la bibliothèque](../../../src/lib.rs) · [Moteur par shard](../../../src/shard/mod.rs) · [Interface des backends](../../../src/base/backend.rs) |
| UDP sous Linux | Backend bas niveau sur `io_uring` pour les datagrammes IPv4 et IPv6, avec soumission et traitement des complétions par lots. Le regroupement en réception GRO, la segmentation en émission GSO et les autres options dépendent du noyau et de la configuration. | [Backend](../../../src/io/linux_uring/udp.rs) · [Prérequis du noyau](../platform/15-kernel-versions.md) |
| QUIC | Composants serveur de bas niveau pour le routage des paquets, l’état de connexion, les temporisations, les flux et les datagrammes via `quiche`. Les sessions QUIC directes utilisent l’ALPN `c1` et le cadrage applicatif du crate. | [Module QUIC](../../../src/protocols/quic/mod.rs) |
| WebTransport | Composants serveur de bas niveau pour Extended CONNECT en HTTP/3, le cadrage de session, les flux et les datagrammes. Le modèle actuel prévoit une session WebTransport par connexion QUIC. | [Module WebTransport](../../../src/protocols/webtransport/mod.rs) |

## Backends natifs

| Plateforme | Backend | Statut | Conception |
| --- | --- | --- | --- |
| Linux | `io_uring` | Disponible pour UDP | [Moteur io_uring](../runtime/12-io-uring.md) |
| Linux | AF_XDP et chemin TCP optionnel en espace utilisateur via F-Stack | Prévus | [AF_XDP](../runtime/12b-af-xdp-runtime.md) · [TCP en espace utilisateur](../runtime/12c-userspace-tcp.md) |
| macOS | `kqueue` et sockets BSD | Prévu | [Backend macOS](../runtime/12e-kqueue.md) |
| Windows | Registered I/O (RIO) et ports de complétion d’E/S (IOCP) | Prévu | [Backend Windows](../runtime/12f-rio-iocp.md) |

Les capacités de chaque backend déterminent les fonctionnalités du noyau et les options de socket auxquelles l’application peut accéder. [Prise en charge des plateformes](../platform/13-tiers.md)

## Transport, sécurité et web

| Domaine | Périmètre documenté | Conception ou recette |
| --- | --- | --- |
| UDP et multicast | Points de terminaison de datagrammes, buffers d’émission explicites et adhésion à des groupes multicast toutes sources ou à source spécifique. | [Écho UDP](../recipes/30-udp-echo.md) · [Multicast SSM](../recipes/38-multicast-ssm.md) |
| TCP et sockets Unix (UDS) | Écoute et connexion, lectures par événements et chemin d’émission pour les flux. Les sockets de domaine Unix appliquent le même modèle à la communication locale. | [Conception du transport par flux](../../design/stream-and-tls.fr.md) · [Écho TCP](../recipes/36b-tcp-echo.md) · [Proxy TCP](../recipes/36-tcp-proxy.md) |
| QUIC | API serveur et client pour les applications, avec connexions, flux, datagrammes et options de connexion. | [Serveur QUIC](../recipes/31-quic-server.md) · [Client QUIC](../recipes/32-quic-client.md) · [Routage entre shards](../runtime/11-multi-shard-routing.md) |
| TLS | TLS pour les protocoles à flux, STARTTLS côté client et serveur, rechargement des certificats et déport optionnel dans le noyau Linux via kTLS, avec un chemin TLS en espace utilisateur. | [Conception du transport par flux et de TLS](../../design/stream-and-tls.fr.md) · [Rotation des certificats](../recipes/43-tls-hot-reload.md) |
| HTTP/1.1, HTTP/2 et HTTP/3 | Interfaces serveur et client HTTP/1.1 et HTTP/2 avec corps transmis en continu et réutilisation des connexions. Le client HTTP prévoit la découverte de HTTP/3 via `Alt-Svc`. Le crate actuel expose des composants HTTP/3 pour l’établissement des sessions WebTransport. | [Serveur HTTP](../recipes/33-http-server.md) · [Client HTTP](../recipes/34-http-client.md) · [Composants HTTP/3 actuels](../../../src/protocols/webtransport/h3.rs) |
| WebTransport | Interface serveur pour les applications, client Rust et API de session pour flux fiables et datagrammes sur HTTP/3. | [Recette WebTransport](../recipes/39-webtransport.md) |
| WebSocket | Client et serveur pour les trames texte et binaires, ping et pong, gestion de la fermeture et compression optionnelle par message. La conception couvre Upgrade en HTTP/1.1 et Extended CONNECT en HTTP/2. | [Recette WebSocket](../recipes/35-websocket.md) |

## Protocoles applicatifs

Les crates complémentaires en conception s’appuient sur le transport. Leurs noms désignent les modules prévus.

| Domaine | Périmètre prévu | Conception ou recette |
| --- | --- | --- |
| REST | `zero-rest` décrit le routage, les extracteurs typés, JSON et les intergiciels sur HTTP. | [Recette REST](../recipes/44-rest.md) |
| gRPC | `zero-grpc` couvre la génération de services Protobuf sur HTTP/2, avec appels unaires et flux client, serveur et bidirectionnels. | [Recette gRPC](../recipes/45-grpc.md) |
| MQTT | `zero-mqtt` propose un client et un courtier MQTT 3.1.1 et 5 sur TCP, avec sélection par sujet, QoS et gestion des sessions. | [Recette MQTT](../recipes/46-mqtt.md) |
| Redis | `zero-redis` propose un client RESP2 et RESP3 sur TCP avec exécution en pipeline et publication-abonnement. | [Recette Redis](../recipes/47-redis.md) |
| SMTP | `zero-smtp` couvre la soumission et la réception de courrier sur TCP, l’authentification, STARTTLS, MIME, DKIM et l’exécution en pipeline. | [Recette SMTP](../recipes/50-smtp.md) |
| FTP et FTPS | `zero-ftp` couvre les transferts client et serveur sur TCP avec des connexions distinctes pour le contrôle et les données, TLS explicite, le mode passif et EPSV. | [Recette FTP](../recipes/51-ftp.md) |
| FIX et SBE | `zero-fix` couvre les sessions FIX texte, leur séquencement, les retransmissions et la persistance. `zero-sbe` couvre le décodage binaire et la reprise de flux de marché en UDP multicast, avec des profils tels que CME MDP 3.0 et Eurex T7. | [Recette FIX et SBE](../recipes/52-fix.md) |

## Protocoles d’infrastructure

| Domaine | Périmètre prévu | Conception ou recette |
| --- | --- | --- |
| DNS | Résolution asynchrone par UDP, repli sur TCP, cache, IPv4 et IPv6, ainsi que DNS sur TLS ou HTTPS dans la conception étendue. | [Recette du résolveur DNS](../recipes/48-dns-resolver.md) |
| mDNS et DNS-SD | Enregistrement, découverte et résolution de services locaux par DNS multicast. | [Recette mDNS](../recipes/54-mdns.md) |
| NTP et SNTP | Requêtes d’horloge sur UDP depuis l’application, estimation du décalage et synchronisation périodique. | [Recette NTP](../recipes/53-ntp.md) |
| SOCKS5 | Connexions client authentifiées et conception d’un relais. Le chemin QUIC prévu utilise `UDP ASSOCIATE` lorsque le proxy le permet. | [Recette SOCKS5](../recipes/55-socks5.md) |

## Intégration commune aux protocoles

La façade `Io` en conception expose l’interrogation des E/S, des événements empruntés et des buffers d’émission explicites. La conception du cluster répartit le travail entre shards. Le pont asynchrone prévoit l’exécution avec Tokio et l’intégration à Tower et Axum. La configuration, la contre-pression et l’observabilité s’appliquent aux couches de transport et de protocoles. [Conception de l’API et de la configuration](../../design/README.md) · [Cluster multishard](../recipes/37-multi-shard-cluster.md) · [Intégration asynchrone](../runtime/12-async-zeroruntime.md) · [Contre-pression](../runtime/16-backpressure-cascade.md) · [Observabilité](../observability/01-observability.md)

Consultez tous les chapitres, les priorités de développement ou la conception de l’API présentée sur le site. [Livre de ZeroIO](../SUMMARY.md) · [Feuille de route](20-roadmap.md) · [Site de ZeroIO](https://0io.xmit.dev/#/api)
