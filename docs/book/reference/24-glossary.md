## Glossary

These definitions cover the current transport foundations and proposed APIs. See the [roadmap](20-roadmap.md) for implementation status.

Vocabulary that recurs across the docs. Definitions are short and link to
the section that goes deeper.

**AF_XDP** — Linux kernel mechanism that bypasses the network stack and
delivers packets directly to userspace via shared memory rings (UMEM).
Required for the `linux-af-xdp` Cargo feature. See
[AF_XDP runtime](../runtime/12b-af-xdp-runtime.md).

**Brand (`'b` lifetime)** — phantom lifetime parameter on `Slot<'p, 'b, S>`
that tags a slot to a specific pool. Mixing slots from different pools is a
compile error. See [why typestate](../philosophy/17-why-typestate.md).

**`BUF_RING`** — io_uring feature where the kernel writes incoming packets
directly into pre-registered userspace buffers (our pool slots). No memcpy,
no syscall to provide a buffer per recv. Linux 5.19+. See
[zero-copy](../concepts/07-zero-copy.md).

**Cap (shard cap)** — maximum number of shards a routing strategy supports.
16384 for QUIC ReusePortCbpf, 65536 for UDP/TCP kernel, 1024 for AF_XDP.
See [single shard vs cluster](../runtime/10-single-vs-cluster.md).

**Cascade (backpressure cascade)** — four-level overload-handling
escalation : pool → connection → listener → cluster ingress. Each level
has a default policy and a hook to override. The signal propagates up
when a level can't absorb the pressure locally. See
[backpressure cascade](../runtime/16-backpressure-cascade.md).

**ConnId** — typed identifier for a connection. Replaces an opaque `usize`
or generic `Token`. Returned by `quic_listen` / `tcp_connect` etc.

**DcidDispatch** — multi-shard routing strategy where one dispatcher thread
reads all packets from a single socket and transfers ownership of pool
slots to per-shard SPSC rings. Used when central admission control matters.
See [multi-shard routing](../runtime/11-multi-shard-routing.md).

**Endpoint / EndpointId** — a bound network address (typically a UDP
socket) opened via `udp_bind`. Multiple endpoints per shard supported.

**Event<'poll>** — borrowed event delivered by `next_event()`. The `'poll`
lifetime ties it to `&mut Io` ; events die at the next `poll()`. See
[event lifetimes](../concepts/08-event-lifetimes.md).

**Userspace TCP** — FreeBSD's TCP/IP network code, ported to userspace
and running on AF_XDP. Bypasses Linux kernel TCP entirely. Opt-in via
`linux-userspace-tcp` Cargo feature. See
[userspace TCP stack](../runtime/12c-userspace-tcp.md).

**Hot path** — the per-tick code that runs millions of times per second :
RX, route, handler, TX. Where the three zeros are gated.

**`Io`** — single-shard handle. `!Send`. Owns sockets, io_uring, pool,
connection table. See [mental model](../concepts/02-mental-model.md).

**`IoCluster`** — multi-shard launcher. Spawns N shards, distributes
incoming connections via SO_REUSEPORT or BPF. See
[single shard vs cluster](../runtime/10-single-vs-cluster.md).

**`IoHandle`** — `Send + Sync + Clone` cross-thread reference back into a
shard. Used to ship TX work from async tasks. See
[async integration](../runtime/12-async-zeroruntime.md).

**kTLS** — kernel-side TLS encryption (Linux 5.10+). Userspace negotiates
the handshake, kernel encrypts the data path. Enables `splice` for
zero-copy HTTPS file serving in the proposed TLS integration. See [platform support](../platform/13-tiers.md).

**MessageKind** — variant on `StreamFrame` distinguishing Text / Binary /
Ping / Pong / Close (WebSocket) or End-of-stream (QUIC).

**OwnedSlot** — `Send + Sync` refcounted handle to a pool slot, returned by
`detach_event_data()`. Survives across `poll()` cycles. The cross-thread
zero-copy primitive. See [zero-copy](../concepts/07-zero-copy.md).

**PathMigration** — `Event` variant fired when a QUIC connection's peer
address changes (Wi-Fi → cellular, NAT rebinding). The DCID stays the same
so the shard mapping is unchanged.

**Pool** — pre-allocated array of fixed-size slots for packet buffers.
Sized at boot, never grows. The reason zero-alloc holds. See
[pool system](../concepts/06-pool-system.md).

**poll() cycle** — one tick of the shard. Six phases : release guards →
io_uring submit/wait → drain CQEs → process dirty handlers → flush TX →
fire timers. See [the poll cycle](../concepts/09-poll-cycle.md).

**ReusePortCbpf** — multi-shard routing strategy using `SO_REUSEPORT` + a
kernel BPF program that picks the destination shard from packet contents.
The default. See [multi-shard routing](../runtime/11-multi-shard-routing.md).

**SendBuffer** — typed wrapper around a `Reserved` pool slot. Returned by
`io.send_buffer(min_size)`. Use `buf.write(&[u8])` or `buf.as_mut_slice()`
to fill, then `udp_send` / `stream_write` to ship.

**Shard** — one OS thread + one `Io` instance + one io_uring + one pool +
one connection table. Single-threaded by design. See [mental model](../concepts/02-mental-model.md).

**`share_into<N>`** — pool slot primitive for GRO fan-out. Splits one
`Borrowed` slot into N refcounted `SharedRead` siblings, all reading the
same buffer. Zero alloc, N atomic refcount bumps. See [pool system](../concepts/06-pool-system.md).

**Slot / `Slot<S>`** — single buffer in the pool, parameterized by typestate
`S`. 6 states : `Reserved`, `Committed`, `InFlight`, `Completed`,
`Borrowed`, `SharedRead`. See [why typestate](../philosophy/17-why-typestate.md).

**SPSC ring / MPSC ring** — lock-free queue primitives in
`base/ring.rs` (`SpscRingRepr<T,N>`, `MpscRingRepr<T,N>`). SPSC is
wait-free (Lamport pattern, two AtomicU32 cache-line-isolated heads,
no CAS). MPSC is lock-free but not wait-free (CAS-reservation +
2-phase publish gate, ~10-50 ns / op typical). Used internally by
`IoHandle` (MPSC : many async tasks → one shard, CAS reservation +
`ShardWakeupHandle` futex bump) and the `DcidDispatch` cross-shard
relay (SPSC : one dispatcher thread → one shard). Re-exported as
`pub` in `zero_io::base` for layer-3 users ; most
applications use `IoHandle` instead. See
[cross-thread channels](../runtime/12d-channels.md).

**SQPOLL** — io_uring mode where a kernel thread polls our SQ ring.
Userspace produces SQEs by writing to memory ; no `enter()` syscall on the
TX hot path. Linux 5.5+. See [why Linux first](../platform/14-why-linux.md).

**StreamFrame** — `Event` variant for stream data (QUIC, TCP, WebSocket
text/binary). Carries `conn`, `stream`, `kind: MessageKind`, `data: &[u8]`.

**Tier 1 / 2 / 3** — design targets for Linux, macOS, and Windows. Linux is the
current implementation target. See [platform support](../platform/13-tiers.md).

**Typestate** — encoding state machine state as a generic type parameter,
making illegal transitions uncompilable. The `Slot<S>` design. See [why
typestate](../philosophy/17-why-typestate.md).

**XdpDcid** — multi-shard routing strategy using AF_XDP + an XDP-attached
BPF program. Highest-pps option, capped at 1024 shards by xsk_map BPF
verifier. See [AF_XDP runtime](../runtime/12b-af-xdp-runtime.md).

**Zero IO** — the project's pitch : zero allocations, zero locks, zero
copies on the hot path. Each measurable, each gated by CI. See
[The Three Zeros](../concepts/04-three-zeros-deep.md).

**ZeroRuntime** — async bridge wrapper that runs `Io` alongside a tokio
runtime. Four modes (Single-thread, Pool, Dedicated, Hybrid). See
[async integration](../runtime/12-async-zeroruntime.md).
