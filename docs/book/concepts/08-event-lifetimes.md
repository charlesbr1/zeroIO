## Event lifetimes

> **Design preview.** The `Event` and cross-poll interfaces shown here belong to the proposed `Io` facade.

`Event<'poll>` is the most "Rust" thing in the API. It's also the thing
beginners trip over. This page is the explicit decision tree.

### The rule, restated

```rust
fn next_event(&mut self) -> Option<Event<'_>>;
```

`'_` is `&mut Io`'s lifetime. The borrow checker sees : "Event holds a
reference to `Io`. As long as that Event exists, `Io` is borrowed mutably."
Calling `io.poll(...)` again requires `&mut Io`, which is already borrowed,
which is a compile error if any Event from the previous tick is still alive.

In plain words : **events die at the next `poll()`**. Always, for everything
they carry.

### Pattern : process inline (default, recommended)

```rust
io.poll(timeout)?;
while let Some(ev) = io.next_event() {
    match ev {
        Event::UdpRecv { data, from, .. } => handle_udp(data, from),
        Event::StreamFrame { data, conn, .. } => handle_stream(data, conn),
        _ => {}
    }
}                                // ev dropped here, borrow released
io.poll(timeout)?;                // works, no borrow conflict
```

This is the shape 80% of code takes. Inside the `while let`, you have full
read access to `data: &[u8]`. You parse, you deserialize, you act, you move on.
No copy.

### Anti-pattern : store events for later

```rust
let mut events = Vec::new();
while let Some(ev) = io.next_event() {
    events.push(ev);             // ❌ won't compile
}
io.poll(timeout)?;                // would invalidate events
for ev in events { /* ... */ }
```

Doesn't compile. The `Vec<Event<'_>>` would need `'static` to outlive the next
`poll()`, and `Event<'poll>` is by definition not `'static`.

The compiler error looks like :

```
error[E0502]: cannot borrow `io` as mutable because it is also borrowed as immutable
   --> src/main.rs:N:5
    |
M   |     events.push(ev);
    |     ----------- immutable borrow occurs here
N   |     io.poll(timeout)?;
    |     ^^ mutable borrow occurs here
```

If you got this error, you wanted one of the patterns below.

### Pattern : detach for cross-thread

```rust
io.poll(timeout)?;
while let Some(ev) = io.next_event() {
    if matches!(ev, Event::StreamFrame { .. }) {
        let owned = io.detach_event_data();         // OwnedSlot, Send + Sync
        worker_tx.send(owned);                       // ship to async worker
    }
}
```

`detach_event_data()` returns `Option<OwnedSlot>`. It bumps the slot's
refcount, decouples it from the poll lifetime, and gives you a handle that is
`Send + Sync` and survives across `poll()` cycles. When all clones are
dropped, the slot returns to the pool. Zero-copy, refcount-bumped.

This is the path for : tokio bridge, cross-shard relay, async DB lookups,
anything where the work outlasts the tick.

### Pattern : same-thread, simpler, one copy

```rust
let snapshot: Vec<u8>;
while let Some(ev) = io.next_event() {
    if let Event::StreamFrame { data, .. } = ev {
        snapshot = data.to_vec();                    // 1 alloc + 1 memcpy
        break;
    }
}
io.poll(timeout)?;                                    // fine, snapshot is owned
process(&snapshot);
```

`data.to_vec()` is one `Vec` allocation and one memcpy of the bytes. If you
need the data once, on the same thread, and you're not in a hot path, this is
the simplest answer. Don't reach for `OwnedSlot` if `to_vec()` does the job.

### Pattern : send Event to another thread

```rust
let ev = io.next_event().unwrap();
worker.send(ev);                  // ❌ won't compile : Event<'poll> isn't Send
```

`Event<'poll>` is intentionally `!Send`. The slot reference is single-threaded
by design. The fix : `detach_event_data()` first, which gives you `OwnedSlot`
(`Send + Sync`), then send that.

### Decision tree

```
Need data after poll() returns ?
  └── No  → use Event<'poll> inline. Done. (0 copy)
  └── Yes → Same thread ?
       └── Yes → small data, hot path → io.detach_event_data() → OwnedSlot. (0 copy)
       │       small data, cold path → data.to_vec(). (1 copy, simpler)
       └── No  → io.detach_event_data() → OwnedSlot. (0 copy, Send + Sync)
```

The compile-fail test suite (plan 173.4b) covers the four anti-patterns and
asserts the rustc error stays helpful. If the type system ever lets one of
these slip, that's the regression.

**See also** : [the poll cycle](09-poll-cycle.md) — the `'poll`
lifetime corresponds to phases 1-3 of one tick, and the release of a
borrow is what phase 1 of the next tick frees ; [why typestate](../philosophy/17-why-typestate.md)
for why these constraints live in the type system rather than as runtime
assertions ; [pool system](06-pool-system.md) for what `OwnedSlot` is a
handle to.
