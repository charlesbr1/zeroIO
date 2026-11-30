## Why typestate

`Slot<'p, 'b, S>` carries a state parameter `S`. The 6 states (Reserved,
Committed, InFlight, Completed, Borrowed, SharedRead) live in the type
system, not in a runtime enum. This is unusual ; this page is why we did it.

### The runtime alternative

```rust
// the version we didn't write
struct Slot {
    buf: *mut u8,
    state: AtomicU8,    // Reserved=0, Committed=1, InFlight=2, ...
}

impl Slot {
    fn write(&mut self, data: &[u8]) {
        match self.state.load(Acquire) {
            STATE_RESERVED => { /* ok */ }
            other => panic!("write on slot in state {other}"),
        }
        // ...
    }
    fn submit(&mut self) {
        match self.state.load(Acquire) {
            STATE_COMMITTED => { /* ok */ }
            other => panic!("submit on slot in state {other}"),
        }
        // ...
    }
}
```

This is what you'd write in C, Go, or 90% of Rust libraries. It works. It's
also a runtime panic waiting to happen — the moment somebody calls `submit`
on a `Reserved` slot, the program dies, and the bug only shows up at the
exact code path that triggers it.

The fundamental problem : "this slot is in state X" is a fact at compile
time in 99% of cases (the function signature dictates which state it's in),
but the runtime check forces the compiler to assume nothing.

### The typestate alternative

```rust
struct Slot<'p, 'b, S> { /* ... */ _state: PhantomData<S> }

pub struct Reserved;
pub struct Committed;
pub struct InFlight;
pub struct Completed;
pub struct Borrowed;
pub struct SharedRead;

impl<'p, 'b> Slot<'p, 'b, Reserved> {
    pub fn write(self, data: &[u8]) -> Slot<'p, 'b, Committed> { /* ... */ }
}

impl<'p, 'b> Slot<'p, 'b, Committed> {
    pub fn submit(self, ring: &mut Uring) -> Slot<'p, 'b, InFlight> { /* ... */ }
}

impl<'p, 'b> Slot<'p, 'b, InFlight> {
    fn complete(self) -> Slot<'p, 'b, Completed> { /* ... */ }
}
```

`Slot<_, _, Reserved>` doesn't have a `submit` method. The compiler refuses
to call it. There is no runtime check, no panic, no UB. The illegal state
transition is *uncompilable*.

### What we get for the trouble

- **Zero runtime cost** — no `state` field, no atomic load, no match. The
  state lives in `PhantomData<S>` which is `()` at runtime.
- **Self-documenting API** — the function signature tells you what state
  the slot is in coming in, what state it's in going out. You don't have
  to read the body or the docs.
- **Refactor-safe** — change the state machine, the compiler walks every
  call site that's now wrong. With runtime states, you have to remember to
  audit every match arm.
- **No "what if" defensive code** — handlers don't have to write
  `if state == Reserved { ... } else { unreachable!() }`. The
  unreachability is structural.

### What it costs

- **Verbose to write** — six state structs × ~10 methods on each = ~60
  `impl` blocks. Worse, because some methods exist in multiple states
  (e.g., `release()` works from both `Completed` and `Borrowed`), they
  duplicate.
- **Generic explosion in error messages** — when something doesn't compile,
  the error mentions `Slot<'static, 'b: 'p, Borrowed>` and similar.
  Readable once you're used to it ; intimidating on first encounter.
- **Library-internal complexity** — the generic parameters propagate up to
  any helper that takes a slot. We have type aliases (`type ReservedSlot<'p,
  'b> = Slot<'p, 'b, Reserved>`) to keep call-site signatures readable.

### When typestate doesn't pay

If the state lives at runtime anyway (e.g., in a database, in a config
file), reflecting it into types is theater. Use a runtime check.

If the call sites are < 5 and the state machine has < 3 states, the cost of
typestate exceeds the gain. Use a runtime check.

If multiple threads can change the state concurrently and the API has to
serialize them, the typestate has to encode the lock, which gets weird fast.
Use a runtime check (often with a different abstraction altogether, like an
actor model).

### When it pays — the slot case

`Slot` is hot-path, single-threaded (within a shard), used in dozens of
call sites, with a state machine that has six well-defined states and clear
transition rules. Every illegal transition we'd otherwise have to defend
against in runtime code is now a compile error. Refactoring the state
machine (e.g., adding `SharedRead` for GRO fanout in §172a.5.5) was a
mechanical exercise — the compiler told us every place that needed to
change.

The trade-off is right for our case. It would be wrong for most APIs.
That's why most APIs don't do this.

**See also** : [pool system](../concepts/06-pool-system.md) walks the 6 states with
diagrams ; [if it's complicated, it's wrong](19-if-complicated-wrong.md)
covers when typestate is the right complexity to add and when it isn't.

### The brand lifetime — a related trick

The `'b` parameter is a brand. Two slots from two different pools have
different `'b` (introduced by an HRTB closure : `with_brand(|brand_pool|
{...})`). Mixing slots between pools is a compile error. Same idea as
typestate (encoding a runtime invariant in the type system), different
purpose (preventing pool confusion vs. preventing state confusion).

If you've used `ghost_cell` or read about "brand lifetimes" in Rust : that's
the pattern. We use it because pool confusion would be a real bug class
without it (small slot pool vs. large slot pool, per-shard pools), and the
HRTB closure pattern adds zero runtime cost.

### Bottom line

Typestate is not a default. It's a tool for cases where the cost of a
runtime panic is high, the call sites are many, and the state machine is
small enough to encode without exploding the type surface. Pool slots are
exactly that case.
