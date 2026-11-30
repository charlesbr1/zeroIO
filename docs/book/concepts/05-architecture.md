## 4-layer architecture

> **Design preview.** The transport foundations are available on Linux. The facade, several protocol handlers, and additional backends describe the intended architecture.

Four layers, top to bottom. You usually only see Layer 1. You can drop to
Layer 3 when you need a custom protocol handler. Layer 4 is the OS-specific
I/O backend ; you don't touch it.

<div class="docs-svg-wrap">
<svg class="docs-svg" viewBox="0 0 800 565" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Four-layer architecture">
  <defs>
    <marker id="docs-arrow-down" markerWidth="10" markerHeight="10" refX="9" refY="5" orient="auto">
      <path d="M 0 0 L 9 5 L 0 10" stroke="rgba(255,255,255,0.32)" stroke-width="1.5" fill="none" stroke-linecap="round"/>
    </marker>
  </defs>
  <rect x="40" y="20" width="720" height="105" rx="12" fill="rgba(0,212,255,0.06)" stroke="rgba(0,212,255,0.32)"/>
  <text x="62" y="48" fill="#00d4ff" font-size="11" font-family="ui-monospace,monospace" letter-spacing="2.5">LAYER 1 · PUBLIC API</text>
  <text x="62" y="80" fill="rgba(255,255,255,0.96)" font-size="14" font-family="ui-monospace,monospace">Io · Event&lt;'poll&gt; · SendBuffer · Config</text>
  <text x="62" y="105" fill="rgba(255,255,255,0.62)" font-size="13" font-family="ui-monospace,monospace">udp_bind · quic_listen · tcp_listen · http_listen · ws_listen ...</text>
  <line x1="400" y1="125" x2="400" y2="150" stroke="rgba(255,255,255,0.32)" stroke-width="1.5" marker-end="url(#docs-arrow-down)"/>
  <rect x="40" y="160" width="720" height="105" rx="12" fill="rgba(177,78,255,0.06)" stroke="rgba(177,78,255,0.32)"/>
  <text x="62" y="188" fill="#b14eff" font-size="11" font-family="ui-monospace,monospace" letter-spacing="2.5">LAYER 2 · PROTOCOL HANDLERS</text>
  <text x="62" y="220" fill="rgba(255,255,255,0.96)" font-size="14" font-family="ui-monospace,monospace">UdpHandler · QuicHandler · TcpHandler · HttpHandler · WsHandler · WtHandler</text>
  <text x="62" y="245" fill="rgba(255,255,255,0.62)" font-size="13" font-family="ui-monospace,monospace">impl ProtocolHandler — translate kernel events ↔ Event variants</text>
  <line x1="400" y1="265" x2="400" y2="290" stroke="rgba(255,255,255,0.32)" stroke-width="1.5" marker-end="url(#docs-arrow-down)"/>
  <rect x="40" y="300" width="720" height="105" rx="12" fill="rgba(255,214,10,0.06)" stroke="rgba(255,214,10,0.32)"/>
  <text x="62" y="328" fill="#ffd60a" font-size="11" font-family="ui-monospace,monospace" letter-spacing="2.5">LAYER 3 · SHARD ENGINE</text>
  <text x="62" y="360" fill="rgba(255,255,255,0.96)" font-size="14" font-family="ui-monospace,monospace">ShardResources · run_tick() · TxSink · StreamSink</text>
  <text x="62" y="385" fill="rgba(255,255,255,0.62)" font-size="13" font-family="ui-monospace,monospace">TimerWheel · DirtyQueue · IoEvent</text>
  <line x1="400" y1="405" x2="400" y2="430" stroke="rgba(255,255,255,0.32)" stroke-width="1.5" marker-end="url(#docs-arrow-down)"/>
  <rect x="40" y="440" width="720" height="105" rx="12" fill="rgba(48,209,88,0.06)" stroke="rgba(48,209,88,0.32)"/>
  <text x="62" y="468" fill="#30d158" font-size="11" font-family="ui-monospace,monospace" letter-spacing="2.5">LAYER 4 · I/O BACKENDS</text>
  <text x="62" y="498" fill="rgba(255,255,255,0.96)" font-size="14" font-family="ui-monospace,monospace">Linux: io_uring + AF_XDP &#160; · &#160; macOS: kqueue &#160; · &#160; Windows: RIO + IOCP</text>
  <text x="62" y="525" fill="rgba(255,255,255,0.62)" font-size="13" font-family="ui-monospace,monospace">PacketBackend + ShardBacking traits — single seam, multiple impls</text>
</svg>
</div>

### Layer 1 — Public API

What user code sees. `Io`, `Event<'poll>`, `SendBuffer`, `Config` ; the
constructors and verbs : `udp_bind`, `quic_listen`, `quic_connect`,
`tcp_listen`, `tcp_connect`, `wt_connect`, etc. The surface is small on
purpose — most protocols have a `*_listen` and a `*_connect`, the rest of the
work happens on `Event` variants. See the [proposed API](../../design/PLAN-STEP173-ZERO-IO-RENAME-API.md) for the full
type signatures.

### Layer 2 — Protocol handlers

`UdpHandler`, `QuicHandler`, `TcpHandler`, `HttpHandler`, `WsHandler`,
`WtHandler`. Each implements the `ProtocolHandler` trait. They translate raw
kernel events into `Event` variants and produce TX writes. The QUIC handler
embeds `quiche` (vendored, with our zero-alloc dgram patches and zero-alloc
HPACK encode patches — see [vendor patches](../../design/PLAN-STEP173-ZERO-IO-RENAME-API.md) for detail). The HTTP
handler embeds `httparse` for HTTP/1.1 and a vendored `h2` for HTTP/2.

You write a Layer 2 handler if you have a wire protocol we don't ship and you
want to live inside the same shard, sharing the pool and the event loop. The
[proposed API](../../design/PLAN-STEP173-ZERO-IO-RENAME-API.md) has the trait signature.

### Layer 3 — Shard engine

`ShardResources` — the bag of "everything one shard owns". `run_tick()` runs
one cycle. `TxSink`, `StreamSink` — backpressure-aware output. `TimerWheel` —
hashed wheel, O(1) insert / fire. `DirtyQueue` — handlers register dirty work
to be processed at the end of the tick. `IoEvent` — the queue from which
`next_event()` drains.

You drop to Layer 3 if you want fine-grained control : custom poll order,
hand-rolled tick scheduler, or you're embedding zero-io as a component inside a
larger system that drives the loop itself. `ShardResources` is `pub` ; it's not
the recommended path but it's not hidden.

### Layer 4 — I/O backends

`PacketBackend` and `ShardBacking` define the backend boundary. See
[platform support](../platform/13-tiers.md) for implementation status.

| Platform | Backend | Status |
|---|---|---|
| Linux | `io_uring` and `UringUdp` | UDP backend available. TCP integration is planned. |
| Linux | `XdpCore` and `XdpUdp` (AF_XDP) | Planned. |
| macOS | `KqueueCore`, `KqueueUdp`, and `KqueueTcp` | Planned. |
| Windows | `RioCore`, `RioUdp`, and `RioTcp` (RIO and IOCP) | Planned. |

The trait is the seam. Layer 3 calls `backend.submit(sqe)` / `backend.drain()`
without knowing what's underneath. Layer 4 differences (registered buffers,
SQPOLL, busy-poll, zero-copy TX) bubble up via capability flags read at boot.

A backend is **not** a fallback for another. They are different implementations
of the same contract. The `compile_error!` guard ensures you don't try to
build, say, AF_XDP on macOS — there's no platform-shim, just a clean refusal.

### Why four layers, not three or five

Three would conflate "the API surface" with "the engine internals" — anyone
extending the library would have to reach into private fields. Five would split
the engine into "scheduler" + "I/O dispatcher" + "buffer manager", which sounds
clean on paper but doubles the trait surface for nothing — those concerns are
already isolated inside Layer 3 by struct boundaries (`TimerWheel`, `TxSink`,
etc.) without needing a public seam.

The point of the layering : if you stay at Layer 1, you write 30 lines of code
and never see the rest. If you need to push lower, the seams are exactly where
you'd expect them.

**See also** : [pool system](06-pool-system.md) lives between Layer 3 and
Layer 4 ; [the poll cycle](09-poll-cycle.md) is Layer 3's `run_tick()`
unrolled.
