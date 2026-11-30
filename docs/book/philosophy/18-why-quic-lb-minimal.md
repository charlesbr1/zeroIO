## Why QUIC-LB minimal

> **Design preview.** This chapter describes the proposed multi-shard QUIC-LB routing scheme.

The proposed QUIC Connection ID format encodes the information needed to
route packets to their owning shard. Earlier proposals explored additional
controls for rotation and routing integrity.

### The goal

Multi-shard QUIC servers need a way to route packets from the same connection
to the same shard. QUIC's Connection ID (CID), chosen by the server, can
encode the shard index. As long as the routing layer (BPF in the kernel, or a
proxy upstream) can extract the shard from the CID, packets land on the right
shard regardless of NAT rebinding or path migration.

That's the whole functional requirement. Everything else is "what else could
we encode in the CID?".

### The R0 design — naive

```
byte 0          bytes 1-15
[shard_id]     [random]
```

Cap : 256 shards. CBPF program reads byte 0, returns `byte 0 % shard_count`.

Worked. But : QUIC-LB draft-20 specifies the standard "Plaintext" CID format
that external load balancers (F5, HAProxy, nginx-quic) understand. R0 was
incompatible. Anyone wanting to put zero-io behind one of those LBs would
have had to write custom config.

### The R3 design — "everything"

After research into QUIC-LB and threat modeling : six features were added,
all "obviously good ideas" :

- **QUIC-LB Plaintext format** — `[CR(2b) | rsvd(2b)] [ServerID(14b)] [Counter(40b)] [SipHash(64b)]`. Cap 16384 shards, draft-20 compliant.
- **Config Rotation** (CR field) — hot-swap routing config without dropping
  connections. Needed for ops scale-out without downtime.
- **SipHash integrity tag** (last 64b) — detect forged CIDs. Without it, an
  attacker could forge a CID with our ServerID and probe the server.
- **Key rotation + grace period** — SipHash key rotates every 24h, old key
  accepted during a grace period.
- **DDoS filter BPF** — per-IP rate limit + tag verify in the kernel.
- **3-tuple SipHash** for non-QUIC fallback hashing.
- **Control channels** for runtime reconfig.

The proposal required multiple BPF maps and a two-slot key store with
ABA-safe atomic updates. The routing requirement can be met with less
shared state.

### The R3.7 design — radical simplification

The simplified design keeps the shard identifier and uses the remaining
bytes for randomness.

What stayed :

```
byte 0          bytes 1-2          bytes 3-15
[reserved=0]   [ServerID BE 14b]  [13 random bytes (2^104 forgery)]
```

What was deleted (and why deletion was the right call) :

| Feature | Why deleted |
|---|---|
| **Config Rotation** | Operational nicety. Real cost of "scale via restart with GOAWAY" : seconds of in-flight connection drain. Real cost of CR : ~300 lines of code, dual-key state, multi-pass review. We pay restart-time, we save complexity. |
| **SipHash integrity tag** | Anti-forgery, but : 13 random bytes = 2^104 forgery space. An attacker has to guess 104 bits of randomness to land on an existing CID. That's already infeasible. Statistical anti-forgery without crypto. ~200 lines saved. |
| **Key rotation + grace** | Depended on SipHash. Gone with it. |
| **DDoS filter BPF** | Userspace per-IP rate limit (already in §172.11) covers the same threat model with simpler ops. BPF DDoS would need its own BPF map maintenance. ~150 lines saved. |
| **3-tuple SipHash** | Kernel built-in 4-tuple hash on `bpf_sk_select_reuseport` is good enough for non-QUIC fallback (TCP, raw UDP). ~100 lines saved. |
| **Control channels** | "Runtime reconfig" needs Config Rotation underneath ; without CR, no need. |

Net : ~900 lines deleted, ~9 structural bugs eliminated by construction, BPF
verifier risk near zero, the design fits on one page.

### The criterion

The routing requirement justifies a shard identifier, randomness, and a
small lookup table. Extra controls can be evaluated with real workloads.

### What we kept future-compatible

`byte 0` is reserved (set to 0). It can carry a Config Rotation tag (3 bits)
+ reserved (5 bits) when needed. v1 CIDs have CR=0 implicit, so they remain
valid in v2. No migration window required. The simple v1 design is forward-
compatible by deliberate design — we removed features, not their hooks.

### When the deferred features come back

Each is gated on a real signal :

- **Config Rotation** : when an operator needs hot-reconfig in production
  (multi-tenant, SaaS where downtime is contractually expensive). Not
  before.
- **SipHash integrity** : when a customer reports active CID-forgery
  attacks. 2^104 statistical resistance covers everyone we currently know
  of.
- **DDoS filter BPF** : when userspace rate limit is genuinely the
  bottleneck. We have telemetry to detect that.

A future step (number TBD) will add them, in order of demand. v1 ships
without them.

### The lesson we keep referring back to

Complex designs don't fail because they're wrong. They fail because the
sum of their parts is unmaintainable. The fastest way to ship correctness
is to ship less. Add features when you can prove you need them, not when
you imagine you might.
