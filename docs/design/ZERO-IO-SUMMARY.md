# ZeroIO — Vue d’ensemble de la conception

> Ce document présente l’architecture visée, l’API `Io` proposée et les protocoles envisagés. Le [README du projet](../../README.md) décrit les capacités actuelles.

ZeroIO vise à réduire les allocations, les copies et les verrous sur le chemin critique en contrôlant la durée de vie des tampons du noyau jusqu’à l’application.

---

## Le principe

Les bibliotheques reseau classiques (tokio, hyper, Go net/http) fonctionnent ainsi :

```
kernel recv → buffer kernel → copie → BytesMut (heap) → parse → copie → struct app
                                  ↑ allocation              ↑ allocation
```

Le chemin de réception visé est le suivant.

```
kernel recv → pool slot (pre-alloue au boot) → parse in-place → &[u8] vers l'app
              ↑ zero allocation                  ↑ zero copie
```

Un pool fixe de buffers est alloue une seule fois au demarrage. Le kernel ecrit
directement dedans (io_uring sur Linux). L'application lit des references dans
ces buffers. Quand le cycle de poll suivant commence, les buffers sont recycles.
Le compilateur Rust empeche de garder une reference trop longtemps grace au
lifetime `Event<'poll>`.

---

## Architecture

```
┌──────────────────────────────────────────────┐
│  Tier 3 : zero-rest, zero-grpc, zero-smtp…   │  ← Crates separes, high-level
├──────────────────────────────────────────────┤
│  Tier 2 : zero-io-async (Tower bridge)        │  ← async/await, compatible Tower
├──────────────────────────────────────────────┤
│  Tier 1 : zero-io (crate core)               │  ← poll() + next_event(), sync
│  ┌─────────────────────────────────────────┐ │
│  │ Protocols : UDP, TCP, QUIC, WT, HTTP,   │ │
│  │ WS, DNS — impl ProtocolHandler          │ │
│  ├─────────────────────────────────────────┤ │
│  │ Shard engine : run_tick(), TxSink,      │ │
│  │ DirtyQueue, TimerWheel                  │ │
│  ├─────────────────────────────────────────┤ │
│  │ I/O backends :                          │ │
│  │ Linux: io_uring  macOS: kqueue  Win: RIO│ │
│  └─────────────────────────────────────────┘ │
└──────────────────────────────────────────────┘
```

---

## Le modele "shard"

Un thread OS dedie execute une boucle synchrone :

```
loop {
    drainer les commandes entrantes (SPSC ring, wait-free)
    process_dirty() — avancer les machines d'etat QUIC/TCP/HTTP
    flush_tx() — conn.send() ecrit dans un pool slot → io_uring envoie
    fire_timers() — timeouts, keepalive
    poll() — attendre les CQEs io_uring (recv + futex wakeup)
    router les paquets recus vers le bon handler
}
```

Pas d'async, pas de locks, pas de callbacks. Un seul thread possede toutes les
connexions de son shard. Les communications avec le reste de l'application
passent par des SPSC rings lock-free.

---

## Les trois zeros

| Zero | Objectif | Vérification prévue |
|------|----------|---------------------|
| **Zero allocation** | 0 `malloc` par tick sur le chemin chaud | Test CI avec counting allocator |
| **Zero copie** | 0 `memcpy` applicatif sur le TX path | Benchmark `memcpy/pkt = 0` |
| **Zero verrou** | 0 mutex/rwlock/spinlock dans le shard | Single-threaded + atomics cross-thread uniquement |

---

## Trois niveaux d’API proposés

### Niveau 1 — Simple (async, 5 lignes)

```rust
let mut io = Io::new(Config::default())?;
io.http_listen("0.0.0.0:8080".parse()?)?;
ZeroRuntime::new(io).run_async(|req: HttpOwnedRequest| async move {
    ZeroResponse::ok().body(b"Hello")
})?.wait()
```

### Niveau 2 — REST framework

```rust
router.get("/users/:id", |ctx, req, res| {
    let id = req.params().get("id")?;
    res.json(&ctx.db.get_user(id)?)
});
```

### Niveau 3 — Controle total (poll loop)

```rust
loop {
    io.poll(Duration::from_millis(1))?;
    while let Some(event) = io.next_event() {
        match event {
            Event::UdpRecv { data, from, .. } => { /* data: &[u8] zero-copy */ }
            Event::HttpRequest { path, headers, body, .. } => { /* tout zero-copy */ }
            _ => {}
        }
    }
}
```

---

## Protocoles envisagés

UDP, TCP, QUIC (via quiche), WebTransport, HTTP/1.1, HTTP/2, HTTP/3, WebSocket,
REST, gRPC, SMTP, FTP, MQTT, Redis, DNS — tous sur la meme fondation pool/shard.

---

## Plateformes et backends envisagés

| | Linux | macOS | Windows |
|---|---|---|---|
| Backend I/O | io_uring | kqueue + sendmsg_x/recvmsg_x | RIO (Registered I/O) |
| TLS kernel | kTLS (0 copie) | rustls userspace | rustls userspace |
| Wakeup | futex dans le ring io_uring | EVFILT_USER | WaitOnAddress |
| Kernel minimum | **6.7** | 14 (Sonoma) | 10 1809 |

La proposition conserve les mêmes types et méthodes `Io` pour les trois plateformes. Les capacités et les performances restent à vérifier pour chaque backend.

---

## Vérifications prévues

| Outil | Scope |
|-------|-------|
| **Kani** (model checking) | 18 preuves formelles sur les structures de donnees |
| **Loom** | Modeles de concurrence (atomics, SPSC ring, futex) |
| **Miri** | Detection UB (unsafe, pointeurs, aliasing) |
| **Fuzz** | Chaque parseur de protocole (5M iterations) |
| **trybuild** | 10 tests compile-fail pour les lifetimes `Event<'poll>` |

---

## Hypothèses de comparaison

Les valeurs ci-dessous sont des hypothèses de conception à tester sur des charges comparables.

| | tokio + hyper | Objectif ZeroIO |
|---|---|---|
| Allocations/requete | 5-7 | **0** |
| Copies recv→app | 1-2 | **0** |
| Syscalls pour N paquets | 3N (epoll+recv+send) | **~1** (io_uring batch) |
| Modele de threading | Work-stealing (imprevisible) | Shard dedie (deterministe) |
| Ecosysteme middleware | Tower natif | Tower via bridge (`zero-io-async`) |
| Facilite HTTP basique | ★★★★ | ★★★★ (via async bridge) |
| Controle bas niveau | ★★ | ★★★★★ |

---

## Limites

- **Kernel Linux >= 6.7 obligatoire** — pas de fallback epoll (choix architectural)
- Le crate embarque une version de `quiche` adaptée aux chemins sans copie.
- **Pas pour le bare-metal** — necessite Linux + std (pas de `no_std`, pas de
  microcontroleurs STM32/ESP32)

## Empreinte memoire

La proposition expose la préallocation via `Config`. Ces profils donnent des ordres de grandeur pour des tailles de pools différentes.

| Profil | pool_slot_count × size | max_connections | Total |
|--------|------------------------|-----------------|-------|
| Embarque minimal (IoT gateway, 10-20 conn) | 32 × 1200B | 16 | **~100 KB** |
| Petit serveur (100 conn) | 128 × 2048B | 128 | **~350 KB** |
| Defaut (`Config::default()`) | 256 × 2048B | 1024 | **~730 KB** |
| Haute capacité | `4096 × 2 KiB` et `64 × 256 KiB` | 10 000+ | ~25 Mo pour les pools |

Les petits pools visent les déploiements Linux embarqués où la mémoire préallouée doit rester faible.
