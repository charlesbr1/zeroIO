## Zero-copy

> **Design preview.** This chapter covers the buffer design. `Io` and cross-poll handles appear as proposed APIs.

This page is the detailed accounting. If you only remember the diagram from
[The Three Zeros](04-three-zeros-deep.md), this expands the where-and-why.

### RX path

```
       NIC          kernel           CQE         pool slot         Event
        |               |               |               |               |
        |---DMA write-->|               |               |               |
        |               |--with buf_id->|               |               |
        |               |               |---lookup----->|               |   pool slot now [Borrowed]
        |               |               |               |----&[u8]----->|   user reads (0 copy)
        |               |               |               |               |
        |               |               |               |               |   next poll() releases the slot
```

End-to-end : NIC → DMA → pool slot → `&[u8]`. Zero userspace memcpy.
The DMA is hardware ; we don't count it.

Steps :

1. **`pool.register_buffers(&io_uring)`** at boot. We hand the ring an array of
   our pool slots ; the kernel keeps pointers to them.
2. **`recvmsg` SQE with `BUF_RING` flag**. The kernel waits for a packet, picks
   any free slot, writes the packet into it.
3. **CQE has `buf_id`** — the index of the slot that got filled. We look it up
   in our pool, the slot transitions `Reserved → Borrowed`.
4. **`Event<'poll>::UdpRecv { data, .. }`** carries `&[u8]` pointing into the
   slot.

User code reads `data` directly. There is no userspace memcpy. The slot is
released back to free state on next `poll()` when the borrow expires.

### TX path

```
     handler       SendBuffer       pool slot        kernel            NIC
        |               |               |               |               |
        |-send_buffer-->|               |               |               |
        |               |--checkout---->|               |               |   pool slot becomes [Reserved]
        |               |--write(data)->|               |               |   pool slot becomes [Committed]   (THE one userspace memcpy)
        |--udp_send---->|               |               |               |
        |               |---sendmsg---->|---SQE entry-->|               |   pool slot becomes [InFlight]
        |               |               |               |---DMA read--->|
        |               |               |               |               |
        |               |               |<--CQE---------|               |   pool slot becomes [Completed]
        |               |               |   [free]      |               |
```

End-to-end : user → pool slot (1 memcpy : `copy_from_slice`) → kernel
DMA → NIC. **One userspace memcpy** on TX. If the source bytes are
already in a pool slot (e.g., echo from RX), use `body_buffer` /
`SendBuffer::as_mut_slice()` to skip even that copy.

Steps :

1. **`io.send_buffer(min_size)`** checks out a slot from the free stack. The
   slot is now `Reserved`, the user owns a `SendBuffer` (typed wrapper).
2. **`buf.write(&[u8])`** is one `copy_from_slice` from your source bytes into
   the slot. **This is the one TX memcpy.** If your source is already in a pool
   slot (e.g., echo from RX), there's still this copy ; if it's in a `Vec` you
   were building, same.
3. **`io.udp_send(endpoint, peer, buf)`** queues a `sendmsg` SQE pointing at
   the slot. The slot transitions `Committed → InFlight`. The kernel reads
   from it (DMA to NIC) ; we don't touch it until completion.
4. **CQE arrives** on the next `poll()`. Slot transitions `InFlight →
   Completed → free`. Available for the next checkout.

### Where the copies actually are

| Stage | Memcpy ? | Userspace cost (1500 B target) |
|---|---|---|
| NIC → kernel buffer | No (DMA) | 0 ns |
| Kernel buffer → pool slot | **No** (BUF_RING is direct DMA into our slot) | 0 ns |
| Pool slot → user code | **No** (`&[u8]` slice, no copy) | 0 ns |
| User write → pool slot (TX) | **Yes** (`copy_from_slice`) | tens of ns (bench-gated) |
| Pool slot → kernel | **No** (DMA, kernel reads our slot directly) | 0 ns |

Total userspace memcpy per round-trip : **1**, on the TX side, and only because
your source bytes have to make it into a slot somehow. If your handler can
write *directly* into the `SendBuffer` (e.g., serializing a struct), even that
disappears — `SendBuffer` exposes `as_mut_slice()`.

### What `Event<'poll>` actually borrows

`Event<'poll> { data: &'poll [u8], … }`. The `'poll` lifetime is `&mut Io`. Any
struct that holds `Event<'poll>` borrows `Io` mutably until it's dropped.
Practically : you can't store events in a `Vec` and drain later — that would
require `'static`, which the lifetime denies. You either consume them inside
the `while let Some(ev) = io.next_event()` loop, or you call
`io.detach_event_data()` to promote the data to `OwnedSlot` (zero-copy
detachment, refcount bump on the slot).

`OwnedSlot` is `Send + Sync`. It's the piece you ship to a tokio task or
another shard via a channel. When it's dropped (or all clones are), the slot
returns to the pool. No additional copy.

### "Zero copy" vs reality

We don't claim zero copies including DMA — that would be a hardware lie. We
claim zero memcpys in userspace on the data path, plus the one TX-side write
that's structurally required (your bytes have to enter the kernel-shared
buffer somehow). The CI gate (`zero_alloc_proof`) measures both : zero allocs
*and* zero `__memcpy` calls on a 10k-message echo workload.

If you're seeing different numbers in your own profile, profile in `release`
mode, link with `-C target-cpu=native`, and check that you're not doing a
`Vec<u8>::clone()` somewhere in your handler. The library doesn't memcpy ;
your code might.

**See also** : [pool system](06-pool-system.md) for the slot mechanics
behind these paths ; [event lifetimes](08-event-lifetimes.md) for the
`Event<'poll>` borrow rules and the `OwnedSlot` detach pattern ;
[The Three Zeros](04-three-zeros-deep.md) for the synthesis with the CI
gate accounting.
