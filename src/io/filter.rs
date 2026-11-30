//! Ingress filter applied after the io_uring CQE drain, before protocol
//! routing. Runs on the shard thread inline with the recv path. O(1) per
//! packet, zero allocation on the hot path.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::base::container::FixedMap;

// ── Configuration ──────────────────────────────────────────────────────

/// Ingress filter configuration.
///
/// Fields are ordered by decreasing size (`Duration` 16 B, `usize` 8 B, `u32`
/// 4 B, `bool` 1 B) per project guidelines §0.3.
#[derive(Debug, Clone)]
pub struct IngressFilterConfig {
    /// Block duration applied when a rate limit is exceeded (default: 5 min).
    pub block_duration: Duration,
    /// Sliding window for the per-IP packet-per-second counter (default:
    /// 1 second).
    pub rate_window: Duration,
    /// Minimum accepted packet size in bytes (default: 21 — RFC 9000 §17.2
    /// minimum QUIC Initial payload).
    pub min_packet_size: usize,
    /// Maximum accepted packet size in bytes (default: 65535).
    pub max_packet_size: usize,
    /// Maximum capacity of the blocklist (default: 100 000 IPs).
    pub blocklist_capacity: usize,
    /// Maximum capacity of the rate-counter map (default: 100 000 IPs).
    pub rate_counter_capacity: usize,
    /// Maximum capacity of the new-connection counter map (default:
    /// 100 000 IPs).
    pub new_conn_counter_capacity: usize,
    /// Per-IP packet-per-second cap before blocking (default: 10 000).
    pub per_ip_pps_limit: u32,
    /// Per-IP QUIC Long-Header packet-per-second cap before blocking
    /// (default: 100). Targets QUIC connection attempts (Initial / Handshake /
    /// 0-RTT). Detected via the Header Form bit (RFC 8999 invariant): byte 0
    /// & 0x80.
    pub per_ip_new_conn_limit: u32,
    /// Filter active flag (default: true).
    pub enabled: bool,
}

impl Default for IngressFilterConfig {
    fn default() -> Self {
        Self {
            block_duration: Duration::from_secs(300),
            rate_window: Duration::from_secs(1),
            min_packet_size: 21,
            max_packet_size: 65535,
            blocklist_capacity: 100_000,
            rate_counter_capacity: 100_000,
            new_conn_counter_capacity: 100_000,
            per_ip_pps_limit: 10_000,
            per_ip_new_conn_limit: 100,
            enabled: true,
        }
    }
}

// ── Types ──────────────────────────────────────────────────────────────

/// Cumulative statistics tracked by the filter.
#[derive(Debug, Clone, Copy, Default)]
pub struct FilterStats {
    pub dropped: u64,
    pub blocked: u64,
    pub rate_limited: u64,
    pub new_conn_rate_limited: u64,
    pub blocklist_size: u32,
}

/// Sliding-window per-IP packet counter.
///
/// Fields ordered by decreasing size (`Instant` 16 B, `u32` 4 B). Total
/// 24 bytes (4 B trailing pad, alignment 8) on the 64-bit Linux ABI
/// (`Instant` is 8 B native via `clock_gettime`-backed monotonic timestamps).
/// The §172 plan targets Linux exclusively (project guidelines §0.2.1); this layout
/// assumption is therefore stable for our deployment platform.
#[derive(Debug, Clone, Copy)]
struct RateCounter {
    window_start: Instant,
    count: u32,
}

/// Verdict produced by the filter for a single packet.
#[derive(Debug, Clone, Copy)]
pub enum Verdict {
    Accept,
    Drop,
    DropAndBlock(Duration),
}

/// Metadata describing a packet submitted to the filter.
///
/// Fields ordered by decreasing size: `SocketAddr` (32 B IPv6 worst case),
/// `Instant` (16 B), `usize` (8 B), `u8` (1 B). Avoids interior padding per
/// project guidelines §0.3.
#[derive(Debug)]
pub struct PacketMeta {
    pub from: SocketAddr,
    pub timestamp: Instant,
    pub len: usize,
    /// First byte of the UDP payload (0 if the payload is empty).
    /// Used to detect QUIC Long-Header packets (bit 7 = 1, RFC 8999).
    pub first_byte: u8,
}

// ── IngressFilter ──────────────────────────────────────────────────────

/// Ingress filter — blocklist + per-IP rate limiting + size validation.
///
/// Single-owner, single-thread: lives on `UringUdp` on the shard thread.
/// All methods take `&mut self`; no concurrent access is permitted.
///
/// # Design — split FixedMaps
///
/// The implementation splits the per-IP state into three independent
/// `FixedMap` tables (blocklist, pps counters, new-connection counters)
/// rather than the canonical 64 B `IngressEntry` aligned to a cache line
/// described in plan §172.4 L5606-L5621. The split provides equivalent
/// guarantees with a simpler invalidation story:
///
/// - `blocklist` holds expiry timestamps only; entries evicted on `tick`.
/// - `rate_counters` and `new_conn_counters` reset independently per
///   sliding window without touching blocked IPs.
/// - Splitting the maps avoids the cache-line padding cost (60 B padding
///   per `IngressEntry`) for IPs that are tracked in only one dimension
///   (typical case: short-header data packets bump only `rate_counters`).
///
/// Cross-shard false-sharing is prevented because each shard owns a
/// dedicated `IngressFilter` instance — there is no shared cache line.
pub struct IngressFilter {
    config: IngressFilterConfig,
    /// Blocked IPs mapped to their block expiry timestamp.
    blocklist: FixedMap<IpAddr, Instant>,
    /// Per-IP packet-per-second counters, bounded by `rate_counter_capacity`.
    rate_counters: FixedMap<IpAddr, RateCounter>,
    /// Per-IP Long-Header (new connection) counters, bounded by
    /// `new_conn_counter_capacity`.
    new_conn_counters: FixedMap<IpAddr, RateCounter>,
    stats: FilterStats,
}

// Static guard: `UringUdp` carries `unsafe impl Send`, which covers all of its
// fields without compiler verification. This assertion guarantees that
// `IngressFilter` stays `Send` even if a future change introduced a non-`Send`
// field (e.g. `Rc`).
const _: () = {
    const fn assert_send<T: Send>() {}
    let _ = assert_send::<IngressFilter>;
};

/// Returns `true` when the per-IP rate counter has exceeded `limit` over the
/// sliding window.
///
/// This is a free function so that `filter()` can disjointly borrow
/// `self.rate_counters` / `self.new_conn_counters` and `self.stats`.
#[inline(always)]
fn rate_exceeded(
    counters: &mut FixedMap<IpAddr, RateCounter>,
    ip: IpAddr,
    timestamp: Instant,
    window: Duration,
    limit: u32,
) -> bool {
    match counters.entry(ip) {
        crate::base::container::FixedMapEntry::Occupied(mut o) => {
            let counter = o.get_mut();
            if timestamp.duration_since(counter.window_start) > window {
                counter.count = 1;
                counter.window_start = timestamp;
            } else {
                counter.count = counter.count.saturating_add(1);
            }
            counter.count > limit
        }
        crate::base::container::FixedMapEntry::Vacant(v) => {
            // Map full → caller treats this as a rate-exceeded verdict
            // (defense-in-depth; project guidelines §6 robustness table — full ingress
            // tables → reject). `insert_checked` returns `None` when full, so
            // we surface that as `true` (exceeded), causing the caller to
            // drop the packet rather than silently letting it through.
            v.insert_checked(RateCounter {
                window_start: timestamp,
                count: 1,
            })
            .is_none_or(|c| c.count > limit)
        }
    }
}

impl IngressFilter {
    /// Creates a filter with the supplied configuration. Pre-allocates the
    /// internal `FixedMap`s.
    pub fn new(config: IngressFilterConfig) -> Self {
        let blocklist = FixedMap::with_capacity(config.blocklist_capacity);
        let rate_counters = FixedMap::with_capacity(config.rate_counter_capacity);
        let new_conn_counters = FixedMap::with_capacity(config.new_conn_counter_capacity);
        Self {
            config,
            blocklist,
            rate_counters,
            new_conn_counters,
            stats: FilterStats::default(),
        }
    }

    /// Inspects a packet. O(1) — blocklist lookup + counter bump.
    ///
    /// Hot path: `#[inline(always)]` per project guidelines §6 — `O(1) inline before
    /// route_rx_packet`. The branch ladder is ordered by decreasing
    /// likelihood of cache-friendly early return: disabled (rare),
    /// size check (rare drop), blocklist hit (sticky cache), rate counter
    /// (typical hot path).
    #[inline(always)]
    pub fn filter(&mut self, meta: &PacketMeta) -> Verdict {
        if !self.config.enabled {
            return Verdict::Accept;
        }

        // 1. Size
        if meta.len < self.config.min_packet_size || meta.len > self.config.max_packet_size {
            self.stats.dropped += 1;
            return Verdict::Drop;
        }

        let ip = meta.from.ip();

        // 2. Blocklist
        if let Some(&expiry) = self.blocklist.get(&ip) {
            if meta.timestamp < expiry {
                self.stats.blocked += 1;
                return Verdict::Drop;
            }
            // Block expired — remove eagerly.
            self.blocklist.remove(&ip);
            self.stats.blocklist_size = self.blocklist.len() as u32;
        }

        // 3. Per-IP pps rate limiting — single hash + probe via entry().
        let window = self.config.rate_window;
        let block_dur = self.config.block_duration;

        if rate_exceeded(
            &mut self.rate_counters,
            ip,
            meta.timestamp,
            window,
            self.config.per_ip_pps_limit,
        ) {
            self.stats.rate_limited += 1;
            return Verdict::DropAndBlock(block_dur);
        }

        // 4. Per-IP new-connection rate limiting (Long Header only — bit 7,
        //    RFC 8999). Short Header (post-handshake data) → skip.
        if meta.first_byte & 0x80 != 0
            && rate_exceeded(
                &mut self.new_conn_counters,
                ip,
                meta.timestamp,
                window,
                self.config.per_ip_new_conn_limit,
            )
        {
            self.stats.new_conn_rate_limited += 1;
            return Verdict::DropAndBlock(block_dur);
        }

        Verdict::Accept
    }

    /// Adds an IP to the blocklist manually.
    ///
    /// If the IP is already blocked, the expiry is updated (even when the
    /// map is full). If the IP is new and the map is full, the insertion is
    /// silently dropped.
    pub fn block(&mut self, ip: IpAddr, duration: Duration) {
        let expiry = Instant::now() + duration;
        // `FixedMap::insert` replaces an existing key without a capacity
        // check, and rejects a new key when the map is full.
        let _ = self.blocklist.insert(ip, expiry);
        self.stats.blocklist_size = self.blocklist.len() as u32;
    }

    /// Periodic tick — evict expired entries from all maps.
    pub fn tick(&mut self, now: Instant) {
        self.blocklist.retain(|_, expiry| now < *expiry);
        self.stats.blocklist_size = self.blocklist.len() as u32;

        // Rate counters whose sliding window has elapsed.
        let window = self.config.rate_window;
        self.rate_counters
            .retain(|_, counter| now.duration_since(counter.window_start) <= window);
        self.new_conn_counters
            .retain(|_, counter| now.duration_since(counter.window_start) <= window);
    }

    /// Cumulative statistics (`dropped`, `blocked`, `rate_limited`,
    /// `new_conn_rate_limited`, `blocklist_size`).
    pub fn stats(&self) -> &FilterStats {
        &self.stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn addr(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::from(ip), port))
    }

    fn default_filter() -> IngressFilter {
        IngressFilter::new(IngressFilterConfig::default())
    }

    fn meta(from: SocketAddr, len: usize, ts: Instant) -> PacketMeta {
        PacketMeta {
            from,
            len,
            timestamp: ts,
            first_byte: 0, // Short Header par défaut — pas de new-conn check.
        }
    }

    /// PacketMeta avec Long Header (bit 7 = 1) — simule un paquet QUIC Initial/Handshake.
    fn meta_long_header(from: SocketAddr, len: usize, ts: Instant) -> PacketMeta {
        PacketMeta {
            from,
            len,
            timestamp: ts,
            first_byte: 0xC0, // Long Header, QUIC v1 Initial.
        }
    }

    // ── Compact layout ──────────────────────────────────────────────────

    #[test]
    fn types_stay_compact() {
        assert_eq!(std::mem::size_of::<RateCounter>(), 24);
        assert!(std::mem::size_of::<FilterStats>() <= 40);
        assert!(std::mem::size_of::<Verdict>() <= 24);
        assert!(std::mem::size_of::<PacketMeta>() <= 64);
    }

    // ── Disabled filter ────────────────────────────────────────────────

    #[test]
    fn disabled_filter_accepts_all() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            enabled: false,
            ..Default::default()
        });
        let now = Instant::now();
        // Paquet trop petit — accepté quand même (filtre désactivé).
        let m = meta(addr([1, 2, 3, 4], 1000), 1, now);
        assert!(matches!(f.filter(&m), Verdict::Accept));
    }

    // ── Taille min/max ─────────────────────────────────────────────────

    #[test]
    fn rejects_too_small_packet() {
        let mut f = default_filter();
        let now = Instant::now();
        let m = meta(addr([10, 0, 0, 1], 5000), 10, now);
        assert!(matches!(f.filter(&m), Verdict::Drop));
        assert_eq!(f.stats().dropped, 1);
    }

    #[test]
    fn rejects_too_large_packet() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            max_packet_size: 1400,
            ..Default::default()
        });
        let now = Instant::now();
        let m = meta(addr([10, 0, 0, 1], 5000), 1401, now);
        assert!(matches!(f.filter(&m), Verdict::Drop));
        assert_eq!(f.stats().dropped, 1);
    }

    #[test]
    fn accepts_boundary_sizes() {
        let mut f = default_filter();
        let now = Instant::now();
        // Exactement min_packet_size (21).
        let m = meta(addr([10, 0, 0, 1], 5000), 21, now);
        assert!(matches!(f.filter(&m), Verdict::Accept));
        // Exactement max_packet_size (65535).
        let m = meta(addr([10, 0, 0, 2], 5000), 65535, now);
        assert!(matches!(f.filter(&m), Verdict::Accept));
    }

    // ── Blocklist ──────────────────────────────────────────────────────

    #[test]
    fn blocklist_insert_lookup_expiry() {
        let mut f = default_filter();
        let now = Instant::now();
        let ip: IpAddr = Ipv4Addr::new(192, 168, 1, 1).into();
        let from = SocketAddr::new(ip, 4433);

        // Bloquer pour 100ms.
        f.block(ip, Duration::from_millis(100));
        assert_eq!(f.stats().blocklist_size, 1);

        // Paquet pendant le blocage → Drop.
        let m = meta(from, 100, now);
        assert!(matches!(f.filter(&m), Verdict::Drop));
        assert_eq!(f.stats().blocked, 1);

        // Paquet après expiration → Accept (entry retirée au passage).
        let later = now + Duration::from_millis(200);
        let m = meta(from, 100, later);
        assert!(matches!(f.filter(&m), Verdict::Accept));
        assert_eq!(f.stats().blocklist_size, 0);
    }

    #[test]
    fn blocklist_capacity_respected() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            blocklist_capacity: 2,
            ..Default::default()
        });
        f.block(Ipv4Addr::new(1, 1, 1, 1).into(), Duration::from_secs(60));
        f.block(Ipv4Addr::new(2, 2, 2, 2).into(), Duration::from_secs(60));
        // Pleine — troisième IP ignorée.
        f.block(Ipv4Addr::new(3, 3, 3, 3).into(), Duration::from_secs(60));
        assert_eq!(f.stats().blocklist_size, 2);
    }

    #[test]
    fn reblock_existing_ip_at_full_capacity() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            blocklist_capacity: 1,
            ..Default::default()
        });
        let ip: IpAddr = Ipv4Addr::new(10, 0, 0, 1).into();
        f.block(ip, Duration::from_millis(50));
        assert_eq!(f.stats().blocklist_size, 1);

        // Re-bloquer la même IP (prolonger) quand la map est pleine → doit fonctionner.
        f.block(ip, Duration::from_secs(60));
        assert_eq!(f.stats().blocklist_size, 1);

        // Vérifier que le nouveau bloc est actif (pas expiré après 50ms).
        let later = Instant::now() + Duration::from_millis(100);
        let from = SocketAddr::new(ip, 4433);
        let m = meta(from, 100, later);
        assert!(matches!(f.filter(&m), Verdict::Drop));
    }

    // ── Rate counter ───────────────────────────────────────────────────

    #[test]
    fn rate_counter_increment_and_block() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            per_ip_pps_limit: 3,
            block_duration: Duration::from_secs(10),
            ..Default::default()
        });
        let now = Instant::now();
        let from = addr([10, 0, 0, 1], 5000);

        // 3 paquets = ok.
        for _ in 0..3 {
            let m = meta(from, 100, now);
            assert!(matches!(f.filter(&m), Verdict::Accept));
        }
        // 4ème → DropAndBlock.
        let m = meta(from, 100, now);
        assert!(matches!(f.filter(&m), Verdict::DropAndBlock(_)));
        assert_eq!(f.stats().rate_limited, 1);
    }

    #[test]
    fn rate_counter_resets_after_window() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            per_ip_pps_limit: 2,
            rate_window: Duration::from_millis(100),
            ..Default::default()
        });
        let now = Instant::now();
        let from = addr([10, 0, 0, 1], 5000);

        // Remplir la fenêtre.
        for _ in 0..2 {
            let m = meta(from, 100, now);
            assert!(matches!(f.filter(&m), Verdict::Accept));
        }
        // Nouvelle fenêtre → compteur réinitialisé.
        let later = now + Duration::from_millis(200);
        let m = meta(from, 100, later);
        assert!(matches!(f.filter(&m), Verdict::Accept));
    }

    // ── Map pleine → Reject defense-in-depth ───────────────────────────

    /// project guidelines §6 robustness table mandates `Reject` (drop) when the
    /// ingress tables are saturated rather than silently accepting unknown
    /// IPs. Plan §172.4 L26235 echoes the same default. This test pins the
    /// contract: a new IP arriving on a full rate-counter map is dropped
    /// AND blocked (rate-exceeded path), increments `rate_limited`.
    #[test]
    fn rate_map_full_rejects_unknown_ip() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            rate_counter_capacity: 1,
            per_ip_pps_limit: 100,
            ..Default::default()
        });
        let now = Instant::now();

        // Remplir avec une IP — accepté.
        let m = meta(addr([10, 0, 0, 1], 5000), 100, now);
        assert!(matches!(f.filter(&m), Verdict::Accept));
        assert_eq!(f.rate_counters.len(), 1);

        // Nouvelle IP quand la map est pleine → DropAndBlock (pas d'Accept
        // silencieux — defense-in-depth contre le DoS par enumeration d'IPs).
        let m = meta(addr([10, 0, 0, 2], 5000), 100, now);
        assert!(matches!(f.filter(&m), Verdict::DropAndBlock(_)));
        assert_eq!(f.stats().rate_limited, 1);
        // La map reste à sa capacité — l'insertion saturée a été rejetée.
        assert_eq!(f.rate_counters.len(), 1);
    }

    // ── tick() nettoyage ───────────────────────────────────────────────

    #[test]
    fn tick_cleans_expired_blocklist() {
        let mut f = default_filter();
        let ip: IpAddr = Ipv4Addr::new(5, 5, 5, 5).into();
        f.block(ip, Duration::from_millis(50));
        assert_eq!(f.stats().blocklist_size, 1);

        // Après expiration, tick nettoie.
        let later = Instant::now() + Duration::from_millis(100);
        f.tick(later);
        assert_eq!(f.stats().blocklist_size, 0);
    }

    #[test]
    fn tick_cleans_expired_rate_counters() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            rate_window: Duration::from_millis(50),
            ..Default::default()
        });
        let now = Instant::now();
        let m = meta(addr([10, 0, 0, 1], 5000), 100, now);
        assert!(matches!(f.filter(&m), Verdict::Accept));
        assert_eq!(f.rate_counters.len(), 1);

        // Après expiration de la fenêtre, tick nettoie.
        let later = now + Duration::from_millis(100);
        f.tick(later);
        assert_eq!(f.rate_counters.len(), 0);
    }

    // ── Trafic normal ──────────────────────────────────────────────────

    #[test]
    fn normal_traffic_passes() {
        let mut f = default_filter();
        let now = Instant::now();
        // 100 paquets de 5 IPs distinctes — tous sous le seuil (10K pps).
        for i in 0..5u8 {
            for _ in 0..20 {
                let m = meta(addr([10, 0, 0, i + 1], 5000), 500, now);
                assert!(matches!(f.filter(&m), Verdict::Accept));
            }
        }
        assert_eq!(f.stats().dropped, 0);
        assert_eq!(f.stats().blocked, 0);
        assert_eq!(f.stats().rate_limited, 0);
        assert_eq!(f.stats().new_conn_rate_limited, 0);
    }

    // ── Configs extrêmes ─────────────────────────────────────────────

    #[test]
    fn pps_limit_zero_blocks_first_packet() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            per_ip_pps_limit: 0,
            ..Default::default()
        });
        let now = Instant::now();
        // Tout premier paquet d'une IP inconnue : count=1 > limit=0 → DropAndBlock.
        let m = meta(addr([10, 0, 0, 1], 5000), 100, now);
        assert!(matches!(f.filter(&m), Verdict::DropAndBlock(_)));
        assert_eq!(f.stats().rate_limited, 1);
    }

    #[test]
    fn zero_blocklist_capacity_block_is_noop() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            blocklist_capacity: 0,
            per_ip_pps_limit: 2,
            ..Default::default()
        });
        let now = Instant::now();
        let ip: IpAddr = Ipv4Addr::new(10, 0, 0, 1).into();
        let from = SocketAddr::new(ip, 5000);

        // block() silencieusement ignoré (capacité 0).
        f.block(ip, Duration::from_secs(60));
        assert_eq!(f.stats().blocklist_size, 0);

        // L'IP n'est pas dans la blocklist → rate limiting normal.
        let m = meta(from, 100, now);
        assert!(matches!(f.filter(&m), Verdict::Accept));
    }

    #[test]
    fn zero_rate_capacity_rejects_all() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            rate_counter_capacity: 0,
            ..Default::default()
        });
        let now = Instant::now();
        // Aucun compteur ne peut être inséré — la map est saturée par
        // construction → defense-in-depth Reject sur chaque paquet.
        for _ in 0..5 {
            let m = meta(addr([10, 0, 0, 1], 5000), 100, now);
            assert!(matches!(f.filter(&m), Verdict::DropAndBlock(_)));
        }
        assert_eq!(f.rate_counters.len(), 0);
        assert_eq!(f.stats().rate_limited, 5);
    }

    #[test]
    fn counter_saturates_instead_of_wrapping() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            per_ip_pps_limit: u32::MAX,
            rate_window: Duration::from_secs(3600),
            ..Default::default()
        });
        let now = Instant::now();
        let from = addr([10, 0, 0, 1], 5000);

        // Injecter un compteur artificiellement proche du max u32.
        let m = meta(from, 100, now);
        assert!(matches!(f.filter(&m), Verdict::Accept));
        // Forcer le compteur à u32::MAX - 1 via accès direct.
        if let Some(counter) = f.rate_counters.get_mut(&from.ip()) {
            counter.count = u32::MAX - 1;
        }
        // Prochain paquet : count = MAX-1 → saturating_add(1) = MAX. MAX > MAX = false → Accept.
        let m = meta(from, 100, now);
        assert!(matches!(f.filter(&m), Verdict::Accept));
        // Encore un : count = MAX → saturating_add(1) = MAX. Reste à MAX, pas de wrap.
        let m = meta(from, 100, now);
        assert!(matches!(f.filter(&m), Verdict::Accept));
    }

    // ── IPv6 ───────────────────────────────────────────────────────────

    #[test]
    fn ipv6_rate_limiting_works() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            per_ip_pps_limit: 2,
            ..Default::default()
        });
        let now = Instant::now();
        let from = SocketAddr::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(), 4433);

        for _ in 0..2 {
            let m = meta(from, 100, now);
            assert!(matches!(f.filter(&m), Verdict::Accept));
        }
        let m = meta(from, 100, now);
        assert!(matches!(f.filter(&m), Verdict::DropAndBlock(_)));
    }

    // ── New-conn (Long Header) rate limiting ───────────────────────────

    #[test]
    fn long_header_burst_blocked() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            per_ip_new_conn_limit: 3,
            per_ip_pps_limit: 10_000, // pps large — ne doit pas interférer.
            ..Default::default()
        });
        let now = Instant::now();
        let from = addr([10, 0, 0, 1], 5000);

        // 3 Long Header = ok.
        for _ in 0..3 {
            let m = meta_long_header(from, 1200, now);
            assert!(matches!(f.filter(&m), Verdict::Accept));
        }
        // 4ème → DropAndBlock.
        let m = meta_long_header(from, 1200, now);
        assert!(matches!(f.filter(&m), Verdict::DropAndBlock(_)));
        assert_eq!(f.stats().new_conn_rate_limited, 1);
    }

    #[test]
    fn short_header_not_affected_by_new_conn_limit() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            per_ip_new_conn_limit: 2,
            per_ip_pps_limit: 10_000,
            ..Default::default()
        });
        let now = Instant::now();
        let from = addr([10, 0, 0, 1], 5000);

        // 100 Short Header packets (données post-handshake) — pas de check new-conn.
        for _ in 0..100 {
            let m = meta(from, 100, now); // first_byte = 0 → Short Header
            assert!(matches!(f.filter(&m), Verdict::Accept));
        }
        assert_eq!(f.stats().new_conn_rate_limited, 0);
        assert_eq!(f.new_conn_counters.len(), 0);
    }

    #[test]
    fn pps_and_new_conn_independent() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            per_ip_pps_limit: 5,
            per_ip_new_conn_limit: 2,
            ..Default::default()
        });
        let now = Instant::now();
        let from = addr([10, 0, 0, 1], 5000);

        // 2 Long Header → new-conn ok, pps ok.
        for _ in 0..2 {
            let m = meta_long_header(from, 1200, now);
            assert!(matches!(f.filter(&m), Verdict::Accept));
        }
        // 3ème Long Header → new-conn limit atteint (3 > 2), pps toujours ok (3 < 5).
        let m = meta_long_header(from, 1200, now);
        assert!(matches!(f.filter(&m), Verdict::DropAndBlock(_)));
        assert_eq!(f.stats().new_conn_rate_limited, 1);
        assert_eq!(f.stats().rate_limited, 0); // pps n'a pas déclenché.
    }

    #[test]
    fn new_conn_zero_capacity_rejects_all_long_headers() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            new_conn_counter_capacity: 0,
            per_ip_new_conn_limit: 1,
            per_ip_pps_limit: 10_000,
            ..Default::default()
        });
        let now = Instant::now();
        let from = addr([10, 0, 0, 1], 5000);

        // Aucun compteur new-conn ne peut être inséré → defense-in-depth
        // Reject pour chaque Long Header (project guidelines §6).
        for _ in 0..5 {
            let m = meta_long_header(from, 1200, now);
            assert!(matches!(f.filter(&m), Verdict::DropAndBlock(_)));
        }
        assert_eq!(f.new_conn_counters.len(), 0);
        assert_eq!(f.stats().new_conn_rate_limited, 5);
    }

    #[test]
    fn tick_cleans_expired_new_conn_counters() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            rate_window: Duration::from_millis(50),
            per_ip_new_conn_limit: 100,
            per_ip_pps_limit: 10_000,
            ..Default::default()
        });
        let now = Instant::now();
        let m = meta_long_header(addr([10, 0, 0, 1], 5000), 1200, now);
        assert!(matches!(f.filter(&m), Verdict::Accept));
        assert_eq!(f.new_conn_counters.len(), 1);

        let later = now + Duration::from_millis(100);
        f.tick(later);
        assert_eq!(f.new_conn_counters.len(), 0);
    }

    #[test]
    fn new_conn_limit_zero_blocks_first_long_header() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            per_ip_new_conn_limit: 0,
            per_ip_pps_limit: 10_000,
            ..Default::default()
        });
        let now = Instant::now();
        let m = meta_long_header(addr([10, 0, 0, 1], 5000), 1200, now);
        assert!(matches!(f.filter(&m), Verdict::DropAndBlock(_)));
        assert_eq!(f.stats().new_conn_rate_limited, 1);
    }

    // ── §172.4.4 — Plan canonical acceptance tests ────────────────────

    /// §172.4.4 plan : QUIC Long Header minimum payload = 21 B (RFC 9000
    /// §17.2). `min_packet_size` doit être 21 par défaut.
    #[test]
    fn quic_long_hdr_min_21_default() {
        let cfg = IngressFilterConfig::default();
        assert_eq!(cfg.min_packet_size, 21);
    }

    /// §172.4.4 plan : `IngressEntry` 64 B aligned 64. Notre design split
    /// FixedMaps uses RateCounter 24 B aligned 8 (différence intentionnelle
    /// — voir filter.rs:68). Le test de taille du RateCounter conserve la
    /// garantie no-bloat.
    #[test]
    fn rate_counter_size_24() {
        // Mirror plan §172.4.4 layout intent (64 B canonical) — current
        // impl split blocklist + rate maps, RateCounter 24 B compact.
        assert_eq!(std::mem::size_of::<RateCounter>(), 24);
    }

    /// §172.4.4 plan : default config 100K entries (FixedMap capacity).
    #[test]
    fn fixedmap_capacity_default_100k() {
        let cfg = IngressFilterConfig::default();
        assert_eq!(cfg.blocklist_capacity, 100_000);
        assert_eq!(cfg.rate_counter_capacity, 100_000);
        assert_eq!(cfg.new_conn_counter_capacity, 100_000);
    }

    /// §172.4.4 plan : default per-IP pps limit 10K, new-conn 100,
    /// block_duration 5 min.
    #[test]
    fn ingress_filter_defaults_match_plan() {
        let cfg = IngressFilterConfig::default();
        assert_eq!(cfg.per_ip_pps_limit, 10_000);
        assert_eq!(cfg.per_ip_new_conn_limit, 100);
        assert_eq!(cfg.block_duration, Duration::from_secs(300));
    }

    /// §172.4.4 plan : `enabled = true` par défaut (Auto mode du toggle
    /// canonical).
    #[test]
    fn ingress_filter_enabled_by_default() {
        let cfg = IngressFilterConfig::default();
        assert!(cfg.enabled);
    }

    /// §172.4.4 plan + project guidelines §6 : full policy default = Reject
    /// (defense-in-depth). Saturation d'une `FixedMap` retourne
    /// `Verdict::DropAndBlock` plutôt qu'un Accept silencieux qui laisserait
    /// passer les attaquants par enumeration d'IPs distinctes.
    #[test]
    fn full_map_rejects_unknown_ip_defense_in_depth() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            rate_counter_capacity: 1,
            per_ip_pps_limit: 100,
            ..Default::default()
        });
        let now = Instant::now();
        // Première IP : insert OK.
        let m = meta(addr([1, 1, 1, 1], 5000), 100, now);
        assert!(matches!(f.filter(&m), Verdict::Accept));
        // 2e IP map pleine : Reject defense-in-depth (DropAndBlock).
        let m = meta(addr([2, 2, 2, 2], 5000), 100, now);
        assert!(matches!(f.filter(&m), Verdict::DropAndBlock(_)));
        assert_eq!(f.stats().rate_limited, 1);
    }

    #[test]
    fn new_conn_window_resets() {
        let mut f = IngressFilter::new(IngressFilterConfig {
            per_ip_new_conn_limit: 2,
            rate_window: Duration::from_millis(100),
            per_ip_pps_limit: 10_000,
            ..Default::default()
        });
        let now = Instant::now();
        let from = addr([10, 0, 0, 1], 5000);

        // Remplir la fenêtre.
        for _ in 0..2 {
            let m = meta_long_header(from, 1200, now);
            assert!(matches!(f.filter(&m), Verdict::Accept));
        }
        // Nouvelle fenêtre → compteur réinitialisé.
        let later = now + Duration::from_millis(200);
        let m = meta_long_header(from, 1200, later);
        assert!(matches!(f.filter(&m), Verdict::Accept));
    }
}
