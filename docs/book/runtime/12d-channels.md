## Cross-thread channels

> **Design preview.** The low-level ring primitives are available. Application-level cross-shard and async examples use proposed interfaces.

Your async task wants to talk to the shard. Or another shard. Or a worker
thread. How? `zero-io` has SPSC and MPSC ring primitives at the bottom,
but they're not what you reach for directly — you reach for the wrappers
above them. This section is the explicit map.

### The primitives (`base/ring.rs`)

Two ring representations, both lock-free :

| Primitive | Producers | Consumers | Mechanism (per `base/ring.rs`) |
|---|---|---|---|
| `SpscRingRepr<T, N>` | 1 | 1 | Lamport pattern, two `AtomicU32` heads (one per side, each on its own cache line via `Padded64`), no CAS, **wait-free** |
| `MpscRingRepr<T, N>` | many | 1 | CAS-reservation on `write_head` + 2-phase publish gate. Lock-free but **not** wait-free (sequential publish order — preempted producer can stall the gate). Typical 10-50 ns / op without preemption. |

`N` is a const generic, must be a power of 2. `T` is `Copy + 'static`,
typically a small struct (a slot ID, a command tag, a 16-byte token).
Bytes-payload travels via `OwnedSlot`, not through these rings.

Both are re-exported as `pub` in `zero_io::base` for
layer-3 users (custom protocol handlers, custom dispatchers). **You
almost never reach for them directly.** Instead, you use one of the
three wrappers below.

### Pattern 1 — `IoHandle` for I/O work

The shard exposes a `Send + Sync + Clone` handle :

```rust
let handle: IoHandle = io.handle();    // cheap clone, ~16 B struct
```

Async tasks call methods on it :

```rust
// from any tokio task
let mut buf = handle.send_buffer(payload.len()).await?;
buf.write(&payload);
handle.stream_write(conn, stream, buf).await?;

// or one-shot
handle.close_graceful(conn, Duration::from_secs(3)).await?;
```

Under the hood (per plan 173 / step 7.1b) : `IoHandle` is `Clone +
Send + Sync` and wraps an MPSC command ring (`MpscRingRepr` with
CAS-based reservation, formalized in §172a.3). The async method
serializes a small command onto the ring, then bumps a
`ShardWakeupHandle` to wake the shard if it's sleeping in `poll()`.
The shard drains the ring at the start of each `poll()` cycle and
executes commands inline.

The wakeup mechanism :
- **Linux 6.7+** : `IORING_OP_FUTEX_WAIT` — the shard sleeps inside
  `io_uring_enter`, kernel wakes it on futex bump, no syscall on the
  wakee side.
- **macOS 14+** : `__ulock_wait2` (Apple's futex equivalent).
- **Windows 10 1809+** : Named Events via `WaitOnAddress`.

**Cost** : on the order of `tokio::sync::oneshot` (low hundreds of ns
for the round trip — bench-gate measures the exact figure). The
ring-overflow case returns `Err(IoError::CommandRingFull)` rather than
silently dropping (Amendment DX 2026-04-15) ; the caller decides
whether to retry, slow down, or shed.

**Use when** : your async code wants to queue I/O — `send_datagram`,
`stream_write`, `close`, `close_graceful`, plus the zero-copy `_buffer`
variants. Methods that return data (`conn_stats`, `pool_stats`, etc.)
are NOT on `IoHandle` — they require `&self` on `Io` directly, same
thread as the shard.

### Pattern 2 — `OwnedSlot` for zero-copy data transfer

Detach RX data from the shard's `Event<'poll>` and ship it to async :

```rust
io.poll(timeout)?;
while let Some(ev) = io.next_event() {
    if let Event::StreamFrame { conn, .. } = ev {
        if let Some(slot) = io.detach_event_data() {
            // OwnedSlot is Send + Sync, refcount-bumped into the pool
            tx.send((conn, slot)).await?;
        }
    }
}
```

`OwnedSlot` carries the bytes WITHOUT copying — it holds a
refcount-bumped reference to the same pool slot the kernel filled. The
slot lives until the last `OwnedSlot` clone is dropped.

The cross-thread channel itself (`tx`/`rx` above) is just a
`tokio::sync::mpsc` (or `crossbeam-channel`, or whatever shape fits).
`zero-io` doesn't ship its own application-level channel — the
ecosystem already has good ones, and the bytes-payload concern is
handled by `OwnedSlot`.

**Use when** : RX data leaves the shard for async processing.

### Pattern 3 — Application messages back to the shard

Your app has a non-I/O message ("the DB returned a row, please send
this to connection 7"). The work is :

1. Async task does the DB query, gets a result.
2. Wants the shard to send the result to a specific connection.

This decomposes entirely into Pattern 1. There is no separate "send a
custom message to the shard" surface ; the shard's input from async is
exactly the set of `IoHandle` methods.

```rust
// in your async task
let mut buf = handle.send_buffer(row.encoded_len()).await?;
buf.write(&row.encode());
handle.stream_write(conn, stream, buf).await?;
```

The MPSC enqueue + `ShardWakeupHandle` bump cover everything. Even a
sleeping `poll(Duration::MAX)` wakes immediately on the futex / ulock /
WaitOnAddress signal.

**If you need shard-side logic on a custom message type** that doesn't
map to `IoHandle` (a state-machine event that's neither I/O nor a
tokio task), write a layer-2 `ProtocolHandler` that the shard owns,
fed by a custom dispatcher you integrate into the shard's `poll()`
cycle. That's layer-3 territory and not the recommended path — most
apps never need it. The shard does **not** generically poll arbitrary
user-provided message queues ; the channel discipline is `IoHandle`
(async → shard) plus `OwnedSlot` over your channel of choice (shard →
async).

### What zero-io intentionally does NOT ship

- **A typed application-level channel** like `tokio::sync::mpsc<T>`.
  The Rust ecosystem has those ; reinventing wouldn't add value. We
  give you the *bytes-zero-copy* primitive (`OwnedSlot`) which is the
  thing async channels can't provide.
- **Cross-machine messaging primitives**. That's transport
  (TCP/QUIC/WebSocket) — at that point you're back in the I/O surface,
  not in cross-thread channels.

### Summary

| Goal | Tool |
|---|---|
| Async → shard, queue I/O | `IoHandle` methods (Pattern 1) |
| Shard → async, ship RX bytes zero-copy | `OwnedSlot` over `tokio::sync::mpsc` (Pattern 2) |
| Async ↔ async, application messages | `tokio::sync::mpsc<T>` (we don't reinvent) |
| Custom shard-side logic on app messages | layer-2 `ProtocolHandler` + custom dispatcher (Pattern 3, advanced — most apps don't need it) |
| Internal cross-shard relay (DcidDispatch) | `SpscRingRepr` directly — but this is library-internal |

The SPSC/MPSC primitives exist and are `pub`. You usually don't see
them because `IoHandle` already wraps them ; reach for the raw rings
only when you're writing layer-3 code that lives inside the shard's
event loop.

**See also** : [async integration](12-async-zeroruntime.md) for the
ZeroRuntime 4 modes, [pool system](../concepts/06-pool-system.md) for the slot
refcount mechanics behind `OwnedSlot`, [the API reference](../../design/PLAN-STEP173-ZERO-IO-RENAME-API.md) for
`IoHandle` method signatures.
