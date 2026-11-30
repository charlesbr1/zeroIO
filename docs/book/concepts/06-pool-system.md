## Pool system

> **Design preview.** The crate includes pool and slot primitives. Examples using the `Io` facade show proposed APIs.

The pool is the load-bearing wall. It's how zero-alloc and zero-copy actually
hold up. Spend five minutes here.

### Why a pool

Every packet you send or receive needs a buffer. The naive answer is `Vec::new`
— allocate per packet, free when done. That works fine until you're doing
1M packets/sec, at which point the allocator becomes the bottleneck (cache
contention, fragmentation, LIFO pressure on tcmalloc/jemalloc).

The pool answer : pre-allocate a fixed array of slots at boot, hand them out
on demand, return them when free. O(1) checkout, O(1) release, no allocator
involvement. Zero alloc on the hot path is a direct consequence of the pool's
existence.

### What's in a slot

A slot is a fixed-size aligned buffer (default 1500 bytes for QUIC, configurable
via `Config.pool_slot_size`). The pool stores them in a contiguous arena. Each
slot has metadata (current state, generation counter, refcount when shared) in
a parallel array — kept separate so the buffers themselves stay tightly packed
for DMA.

### Slot typestate (6 states)

A `Slot<'p, 'b, S>` is parameterised by its state `S`. The compiler enforces
state transitions ; you cannot read from a slot you haven't filled, or release
one that's still in flight.

![Packet slot states and transitions for transmit and receive](../../assets/slot-typestate.svg)

What each state means :

| State | Meaning | Who has it |
|---|---|---|
| `Reserved` | Just allocated from the free stack, not yet written | TX user with `SendBuffer` |
| `Committed` | Filled, ready to be submitted to io_uring | between `buf.write()` and `udp_send()` |
| `InFlight` | SQE submitted, kernel owns it | until CQE arrives |
| `Completed` | CQE came back, ready to be released | brief, before drop |
| `Borrowed` | RX path : kernel filled it, user reads via `Event<'poll>` | until next `poll()` |
| `SharedRead` | Same buffer fan-out to N consumers (GRO) | until refcount hits 0 |

The state is encoded in the type. `Slot<_,_,Reserved>` doesn't have `read()`.
`Slot<_,_,Completed>` doesn't have `submit()`. The compiler refuses misuse —
no runtime check, no panic, no UB.

### `share_into<N>` for GRO fanout

The kernel can deliver one big UDP "super-packet" containing N segments via
GRO (Generic Receive Offload). Instead of N memcpys to N consumers, you call
`slot.share_into::<N>()` once and get N `Slot<_,_,SharedRead>` siblings — same
buffer, refcounted N times, each consumer drops its handle independently. Last
drop releases the slot.

This is single-producer-multiple-consumer fan-out at zero alloc — the cost
is N atomic refcount bumps (sub-ns each), no buffer copies. Pub/sub at the
shard level uses it.

### Brand-generic pool — what `'b` is for

The lifetime parameter `'b` on `Slot<'p, 'b, S>` is a **brand**. Two pools
with different brands cannot mix slots — the compiler refuses. Brands are
created via the HRTB closure pattern `pool.with_brand(|brand_pool| { … })` :

```rust
pool.with_brand(|p| {
    let s = p.checkout()?;          // s : Slot<'p, 'b, Reserved>, brand 'b sealed
    // ... use s exclusively inside this closure ...
});
```

Why : with multiple pools (small slots vs large slots, or per-shard pools in
multi-shard), it would be a logic bug to release a small slot back to the
large pool's free stack. The brand makes that bug uncompilable.

### Sizing

Rule of thumb :

```
slot_count = ceil(peak_pps × max_tick_us / 1_000_000) × 2
```

Doubling for safety, since some slots are RX-borrowed by handlers between
`poll()` boundaries and the kernel must always have spare slots to fill.

For a server pushing 200 kpps with a 100 µs tick budget : `200_000 × 100 /
1_000_000 × 2 = 40` slots, plus accept some headroom — `Config::default()`
gives 1024 to start with, which is fine for most things below 10 Mpps.

If you exhaust the pool, you get `IoError::PoolExhausted` and an
`Event::PoolPressure` to signal the cascade. See
[backpressure cascade](../runtime/16-backpressure-cascade.md) for the recovery
mechanics.

**See also** : [zero-copy](07-zero-copy.md) for the RX / TX paths through
the slot, [why typestate](../philosophy/17-why-typestate.md) for why the 6 states live
in the type system, [event lifetimes](08-event-lifetimes.md) for what a
slot looks like from the user side.
