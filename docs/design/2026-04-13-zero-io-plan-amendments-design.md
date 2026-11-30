# ZeroIO API design amendments

> These proposals refine the event model, buffer ownership, and protocol requirements for the planned `Io` API. They describe design choices and validation targets.

## Amendment 1 — TCP Push-Only Model (step 176)

### Problem

Step 176 defines a pull/push duality for TCP recv. When the kernel supports
`IORING_REGISTER_PBUF_RING` (>= 5.19), TCP uses push model (`StreamFrame`).
Without it, TCP falls back to pull model (`StreamReadable` + per-connection
`RingBuffer` + `stream_read()`). This forces consumers to handle two event types
for the same TCP data.

The fallback is unnecessary: the minimum kernel is already Linux >= 6.7 (required
by `IORING_OP_FUTEX_WAIT` from step 7.1b). On macOS (kqueue) and Windows (RIO),
recv into a pool slot works natively — no provided buffer ring required.

### Solution

Remove the pull model entirely. All platforms recv into a pool slot and emit
`StreamFrame { data: &'poll [u8] }`.

**Removed from IoEvent (step 173):**
- `StreamReadable` variant
- `StreamWritable` variant

**Removed from step 176:**
- `RingBuffer` struct (per-connection read buffer)
- `BufferSlabPool` (warm/cold tiering, raw pointer slots)
- `TcpConn.read_buf` field
- `Io::stream_read()` TCP branch (QUIC branch via quiche::stream_recv stays)
- Sub-step 176.3 (RingBuffer) — eliminated
- Sub-step 176.7 (BufferSlabPool) — eliminated
- Sub-step 176.8 (mode dual detection) — eliminated

**Kept:**
- `TcpConn.write_buf` — TCP write needs buffering (partial sends, EAGAIN)
- `StreamBackend` trait, `StreamSink` trait
- Sub-step 176.9 (AF_XDP future note)

**TCP recv on each platform:**

| Platform | Mechanism | Result |
|---|---|---|
| Linux io_uring (pbuf ring) | Kernel picks slot from ring | StreamFrame |
| macOS kqueue | kevent readable → recv(fd, pool_slot) | StreamFrame |
| Windows RIO | RIOReceive into registered buffer | StreamFrame |

Pool exhaustion → don't recv → data stays in kernel SO_RCVBUF → natural backpressure.

**HttpHandler accumulation:** HTTP header parsing needs byte aggregation across events.
`HttpHandler` manages its own per-connection `ArrayVec<u8, 16384>` for header assembly
(cold path, cleared after headers parsed). Body streaming uses `HttpBodyChunk` from
pool slots directly (hot path, zero-copy).

`TcpConn` shrinks from ~128B to ~48B.

---

## Amendment 2 — Zero-Copy Async Bridge (step 173)

### Problem

The current async bridge pattern requires `data.to_vec()` to cross thread boundaries,
because `Event<'poll>` references are scoped to the poll cycle.

### Solution

Three new public types. Zero copies in all three async tiers.

#### OwnedSlot — zero-copy cross-thread recv

```rust
/// Owned pool slot. Send + Sync. Deref<Target = [u8]>.
/// Drop returns the slot to the pool atomically.
pub struct OwnedSlot {
    guard: PayloadGuard,
    offset: usize,
    len: usize,
}
```

`Io::detach_event_data(&mut self) -> Option<OwnedSlot>` — removes the last-pushed
guard from `held_guards`, wrapping it in an OwnedSlot that survives past the next
`poll()`. Returns None if the current event has no pool-backed data.

PayloadGuard already uses atomic refcount for generation tracking — Drop is thread-safe.

Backpressure: many outstanding OwnedSlots → pool pressure → recv arming reduced.

#### IoHandle zero-copy send

```rust
impl IoHandle {
    pub fn send_buffer(&self, min_capacity: usize) -> io::Result<SendBuffer>;
    pub fn send_datagram_buffer(&self, conn: ConnId, buf: SendBuffer) -> io::Result<()>;
    pub fn stream_write_buffer(&self, conn: ConnId, stream: StreamId, buf: SendBuffer) -> io::Result<()>;
}
```

Atomic checkout from shared PacketBufPool. The SendBuffer handle is pushed into the
command ring. The shard thread reads it and sends zero-copy.

Existing `IoHandle::send_datagram(&[u8])` stays as 1-memcpy convenience.

#### Io::as_fd() — runtime-agnostic async

```rust
impl Io {
    pub fn as_fd(&self) -> BorrowedFd<'_>;
}
```

Returns the fd that becomes readable when I/O completions are available.
Linux: io_uring ring fd. macOS: kqueue fd. Windows: RIO completion port.

No async runtime dependency. The user wraps with AsyncFd (tokio), Async (smol),
or any readiness API.

#### Three tiers

| Tier | Pattern | Copies | Runtime dep |
|---|---|---|---|
| Synchronous | Dedicated thread, Io poll loop | 0 | None |
| Same-thread async | as_fd() + AsyncFd, poll(Duration::ZERO) | 0 | Any |
| Cross-thread async | OwnedSlot + IoHandle | 0 | Any |

---

## Amendment 3 — IoEvent Size Guarantee (step 173)

### Problem

The plan asserts ≤ 32B per individual variant but doesn't verify the enum size with
discriminant + alignment + all features enabled.

### Solution

Add unconditional compile-time assertion in step 173.3a:

```rust
const _: () = assert!(std::mem::size_of::<IoEvent>() <= 32);
```

Not behind `#[cfg(test)]`. Fires for every feature combination. Verified in CI with
`cargo check -p zero-io --all-features`.

With StreamReadable/StreamWritable removed (amendment 1), the largest variant is
HttpBodyChunk at 26B. If padding pushes the enum past 32B, shrink `request_id` from
u32 to u16 (65535 concurrent requests per connection is ample).

---

## Amendment 4 — HTTP/2 Conformance & Security (step 179)

### Problem

The custom HTTP/2 state machine is the highest-risk component. The plan lacks
conformance testing and rapid reset protection.

### Solution

#### 4a. h2spec conformance (new sub-step 179.7b)

After 179.7 (HTTP/2 server), run h2spec (~146 test cases covering RFC 7540/9113).
Gate: all MUST-level tests pass. MAY/SHOULD failures documented and triaged.
Runs as shell command in CI (external tool).

#### 4b. Rapid reset protection (addition to 179.7)

```rust
// In Http2State
rst_stream_count: u32,         // reset each 1s timer tick
rst_stream_threshold: u32,     // default: 100/sec, configurable
```

Exceeding threshold → GOAWAY + Disconnected. One counter + one comparison per
RST_STREAM. Zero overhead on normal path.

#### 4c. max_concurrent_streams default

128 → 256. `ArrayVec<Http2Stream, 128>` → `ArrayVec<Http2Stream, 256>`.
Memory: +3KB per HTTP/2 connection (128 × 24B Http2Stream). Acceptable cold path.
Configurable via `HttpListenConfig.max_concurrent_streams`.

---

## Amendment 5 — WebSocket Handshake Crypto (step 179b)

### Problem

Inline SHA-1 (~200 lines) and base64 (~100 lines) for WebSocket accept key
computation. Inline crypto is error-prone.

### Solution

Replace with crate dependencies:
- `sha1` (RustCrypto, 0 deps, well-tested)
- `base64ct` (RustCrypto, 0 deps, constant-time)

```toml
[features]
websocket = ["tcp", "dep:sha1", "dep:base64ct"]
```

Eliminates 300 lines of inline crypto. Feature-gated — excluded from non-WS builds.

---

## Amendment 6 — ProtocolHandler Error Signaling (step 171)

### Problem

`route_packet()` and `process_dirty()` return `()`. Fatal handler errors have no
propagation path through the trait.

### Solution

Add error field to ShardResources (not return types — avoids rippling every impl):

```rust
pub struct ShardResources {
    pub handler_error: Option<HandlerError>,
}

#[derive(Debug, Clone, Copy)]
pub enum HandlerError {
    Fatal,
    PoolExhausted,
}
```

In `run_tick()`, after each phase: check `handler_error.take()`. Fatal → return
`Err(ShardError::HandlerFatal)`. PoolExhausted → log, increment counter, continue.

~15 lines total. Zero changes to existing handler implementations.

---

## Amendment 7 — UdpSendCmd Memory (step 174)

### Problem

`UdpSendCmd::Bytes { data: ArrayVec<u8, 2048> }` × 256 slots = ~520KB in
`UdpTickBuffers`. Most high-throughput users use the SendBuffer zero-copy path.

### Solution

Split the send queue and reduce inline size:

```rust
struct UdpTickBuffers {
    recv_events: ArrayVec<IoEvent, 256>,
    send_queue_zc: ArrayVec<UdpSendCmdBuffer, 256>,    // tiny per-entry (~24B)
    send_queue_bytes: ArrayVec<UdpSendCmdBytes, 32>,    // 1500B inline (MTU)
    addr_table: ArrayVec<SocketAddr, 256>,
}
```

32 convenience slots × 1532B = ~48KB. Total tick buffers ~520KB → ~60KB.

`udp_send_bytes()` returns `Err(WouldBlock)` when convenience queue full.

---

## Amendment 8 — Minimum Kernel Floor (steps 173, 178)

### Problem

The de facto minimum kernel (Linux >= 6.7) is not stated explicitly.

### Solution

Document in step 173 (performance table) and step 178 (README, platform-notes.md):

| Platform | Minimum | Rationale |
|---|---|---|
| Linux | >= 6.7 | IORING_OP_FUTEX_WAIT + provided buffer ring |
| macOS | >= 14 (Sonoma) | kqueue improvements for high-perf I/O |
| Windows | >= 10 1809 | RIO availability |

---

## Amendments #9–#15 — Performance Audit (2026-04-14)

The performance proposals address latency, throughput, memory, buffer ownership, socket options, usability, protocol coverage, and platform support.

| # | Amendment | Plan | Rationale |
|---|-----------|------|-----------|
| 9 | Compile-fail test suite (trybuild, 10 files) | 173.4b | `Event<'poll>` lifetime is the main API footgun. Tests document every invalid pattern with compiler errors, serve as executable documentation. |
| 10 | UDP multi-shard CBPF (4-tuple hash) | 173 §3b | DCID routing only works for QUIC. Raw UDP multi-shard needs a 4-tuple hash CBPF program for uniform distribution. Per-socket CBPF (separate groups) is the clean solution. |
| 11 | GRO splitting userspace (promoted from "step 11") | 174.8 | GRO can coalesce 64 UDP segments per recvmsg — 64x fewer CQEs. Deferring to "step 11" forfeits 3-5x throughput gain at high packet rates. The implementation requires pool slot refcounting (multiple events per slot). |
| 12 | Event<'poll> lifetime patterns guide | 178.6b | The compile-fail tests (173.4b) provide enforcement. This guide transforms them into user documentation with compiler error messages, decision trees, and fix recommendations. |
| 13 | Public benchmark methodology + CI link | 178.12b | Performance claims ("2-4x faster than Quinn") must be public, reproducible facts. Links to CI regression gate (172.9b) and documents the comparison methodology. |
| 14 | Benchmark CI regression gate | 172.9b | criterion baselines + critcmp in CI. 15% threshold. Detects performance regressions at merge time, not months later. Non-blocking initially, mandatory once baselines are stable. |
| 15 | Connection migration integration tests (5 E2E scenarios) | 175.7b | SCID-based migration is correct by design but migration is QUIC's most subtle mechanism. 5 end-to-end scenarios (NAT rebinding, IP change, mid-stream, failure, multi-shard) validate the full stack including quiche, kernel, and CBPF routing. |
