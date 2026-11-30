## If it's complicated, it's wrong

ZeroIO uses complexity where it enforces an invariant or serves a specific
runtime requirement. The examples below explain those decisions.

### Not "simple is good"

The principle is not "prefer simple solutions" — that's a tautology. The
principle is : when a design accumulates complexity and you can't articulate
*why each piece is load-bearing*, the design is wrong, not just verbose. You
revert and restart.

The trigger isn't "I don't like reading this." The trigger is :
- I added feature X to handle threat Y, but Y is hypothetical.
- This module has 6 traits and only one impl of each.
- The state machine has 11 states and 3 of them are reached only by tests.
- I can't explain to a teammate in 5 minutes why the type signature is
  what it is.
- The PR title is "small refactor for clarity" and the diff is 800 lines.

When you see one of those, the answer isn't "add comments" or "add tests."
The answer is "revert, take the simple version, ship it, see if the missing
part actually hurts."

### Examples from this codebase

#### Slot typestate — kept, justified

The 6-state typestate is complex by any reasonable measure. Why we kept it :
the runtime alternative panics at the wrong time, the compile-time version
catches every misuse at the call site, refactoring is mechanical. The
complexity is paid for by an outsized correctness gain. See [why
typestate](17-why-typestate.md).

#### QUIC-LB routing

The routing design keeps the shard identifier and connection randomness in
the connection ID. That avoids managing a key store, rotation and control
channels as part of routing. See [why QUIC-LB minimal](18-why-quic-lb-minimal.md).

#### `mode: Embedded | Daemon` — never added

Early design proposed an `IoCluster::mode` field to differentiate "embedded
in another process" from "standalone daemon." Both modes worked the same
way operationally ; the difference was cosmetic. The field would have
proliferated through every layer (config TOML, CLI, ops API). Never added.
The two modes are actually one thing : you compile the binary, you run it.

#### Vendor patches vs forks

`quiche`, `slint`, `io-uring` are patched in `vendor/`. We could have
forked them — full source control, freedom to redesign. We didn't. Each
patch is < 500 lines, scriptable to reapply on upstream bumps, and the
patch boundaries are obvious in `git diff`. A fork would have been "easier
to work in" and impossible to keep current.

#### BPF program — single-file in R3.7

R3 had a multi-file BPF module (`base/bpf/{quic_shard,udp_shard,tcp_shard,
common}.bpf.c`). Plausible for a complex routing matrix. R3.7 collapsed
to a single `qlb_route.bpf.c` because the actual logic that ships in v1
fits in 50 lines of BPF. Multi-file would have been right for the design
that didn't ship.

### Validate the invariant

Before simplifying a component, identify the constraints its design enforces.
A small prototype can test whether a new design preserves those constraints.

### The cost

This principle costs us features. Real ones, that real users have asked for.
The trade is : we ship less, faster, with fewer regressions, and we keep the
code small enough that one person can read the whole I/O hot path in an
afternoon.

If you read the [proposed API](../../design/PLAN-STEP173-ZERO-IO-RENAME-API.md) and think "this is a lot," consider
that the alternative — a feature-complete-from-day-one async runtime with
every protocol, every mode, every optional thing turned on — is the version
that exists in 50 other libraries already. We're trying to be the one where
the design is auditable.

### When to apply it to your own code

You're using `zero-io` to build something. The same principle applies one
level up :

- **One protocol per concern** — don't fan out into "supports HTTP/1.1,
  HTTP/2, HTTP/3, gRPC, WebSocket, SSE, plus a custom framing" for a
  service that only ever speaks HTTP/1.1.
- **One config, not three** — if your TOML has both `enable_x` and
  `disable_x_legacy_compat`, pick one.
- **Per-shard partitioning before per-shard caches** — if you can route
  state to the shard that owns it, you don't need a per-shard cache with
  invalidation. Caches add complexity orders of magnitude faster than
  partitioning does.
- **Delete after you ship** — every time you finish a feature, look for
  three things you wrote on the way that are no longer needed. Delete
  them. The compiler will tell you what was actually load-bearing.

The discipline is annoying at first. It's the difference between a codebase
that gets faster to work in over time and one that gets slower.
