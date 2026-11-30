## Mental model

> **Design preview.** This chapter explains the application model of the proposed `Io` facade.

`zero-io` is **not** an async runtime. There is no executor, no `Future`, no
`.await`. There is a `poll()` loop. You drive it ; it never drives you.

```
loop {
    io.poll(timeout)?;            // one tick : drain CQEs, run handlers, flush TX
    while let Some(ev) = io.next_event() {
        match ev { /* … */ }      // events are valid until the next poll()
    }
}
```

Three rules govern everything that follows.

### 1. One shard, one thread

`Io` is `!Send`. The shard owns its sockets, its io_uring, its pool, its
connection table. It runs on a single OS thread, period. If you want more cores,
spawn `IoCluster::new(N)` — N independent shards, no shared mutable state, the
kernel routes packets to them via `SO_REUSEPORT` or BPF.

Why : a single thread eliminates locks on the hot path. Every concurrency win
that a multi-threaded design would buy is paid back in cache misses, false
sharing, and atomic fences. Fan out at the kernel layer instead.

### 2. Events borrow from the current `poll()`

`next_event()` returns `Event<'poll>`. The `'poll` lifetime is tied to
`&mut Io`, which means the event's data is a slice into a pool slot owned by
the shard. The borrow is released when you call `poll()` again. The compiler
will refuse to let you store an event past that boundary.

If you need the data longer :
- **Same thread, simplest** : `data.to_vec()` — one alloc, one memcpy, problem
  solved.
- **Cross thread or longer-lived, zero-copy** :
  `io.detach_event_data()` returns an `OwnedSlot`, which is `Send + Sync`, holds
  a reference-counted handle into the pool, and survives across `poll()` cycles.
  Drop it to release the slot.

### 3. Buffers come from pools, not the heap

`Vec::new()` is fine in cold paths — config parsing, logging, storage. On
the I/O hot path, every buffer comes from a pre-allocated pool. You call
`io.send_buffer(n)` to check out a slot, you write into it, the kernel
reads from it, the slot returns home on completion. No allocator
involvement.

```rust
let mut buf = io.send_buffer(payload.len())?;   // O(1) checkout, no alloc
buf.write(payload);                              // copy_from_slice into the slot
io.udp_send(endpoint, peer, buf)?;               // kernel takes the slot
```

The pool is sized once at boot from `Config` and never grown. The third
zero — zero-alloc on the hot path — is a direct consequence : if you
don't reach for the heap, the heap can't slow you down.

If you internalize these three rules — one shard one thread, events
borrow from this poll(), buffers come from pools — the rest of the API
tells itself.

**See also** : [the poll cycle](09-poll-cycle.md) goes phase-by-phase
through what `poll()` actually does. [Event lifetimes](08-event-lifetimes.md)
covers the borrow-checker patterns and the `to_vec()` vs `OwnedSlot`
decision tree. [Pool system](06-pool-system.md) explains where slots come
from and what states they go through.
