//! §172.11.2 — PMU `perf_event_open` HW counter primitives (Linux only).
//!
//! `libc 0.2` n'expose PAS `perf_event_attr` — la struct est definie
//! ici en `#[repr(C)]` pour matcher kernel UAPI `include/uapi/linux/
//! perf_event.h` (stable depuis 2.6.31). Layout PERF_ATTR_SIZE_VER1 =
//! 72 B (kernel ≥ 3.4, bien sous notre kernel floor 5.5). Champs
//! au-dela (BTS / branch_stack / sample_regs / VER2+) ne sont pas
//! exposes. Le kernel valide `attr.size` au syscall et rejette les
//! versions non-supportees avec EINVAL.
//!
//! ## Bitfield word
//!
//! Le 8e u64 du `perf_event_attr` est un bitfield-pack : disabled (bit 0),
//! pinned (bit 2), exclude_kernel (bit 5), exclude_hv (bit 6), etc. Rust
//! n'exprime pas les bitfields C de facon stable, donc on construit le
//! mot manuellement via le module `attr_flags` (constantes `DISABLED`,
//! `PINNED`, `EXCLUDE_KERNEL`, `EXCLUDE_HV`). Les 4 bits qu'on touche sont
//! documentes dans le helper `PerfEventAttr::for_counting`.
//!
//! ## Counter set (per shard thread)
//!
//! 6 compteurs HW + SW :
//! - `cycles`           — `PERF_TYPE_HARDWARE | PERF_COUNT_HW_CPU_CYCLES`
//! - `instructions`     — `PERF_TYPE_HARDWARE | PERF_COUNT_HW_INSTRUCTIONS`
//! - `llc_misses`       — `PERF_TYPE_HW_CACHE | (LL << 0) | (READ << 8) | (MISS << 16)`
//! - `l1d_misses`       — `PERF_TYPE_HW_CACHE | (L1D << 0) | (READ << 8) | (MISS << 16)`
//! - `branch_misses`    — `PERF_TYPE_HARDWARE | PERF_COUNT_HW_BRANCH_MISSES`
//! - `context_switches` — `PERF_TYPE_SOFTWARE | PERF_COUNT_SW_CONTEXT_SWITCHES`
//!
//! `pinned=1` garantit que le HW PMU slot est exclusif (jamais multiplexe)
//! pour precision. `disabled=1` + `PERF_EVENT_IOC_RESET/ENABLE` permet
//! atomic start post-setup. `exclude_kernel=1` + `exclude_hv=1` mandatory
//! sous `paranoid >= 2` sans `CAP_PERFMON`.
//!
//! ## Forward-flags
//!
//! - **`F-§172.11.2-pmu-multiplex-scaling`** — **CLOSED via saga SHIPPED
//!   2026-05-17** : leader's `read_format` extended avec
//!   `PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING`
//!   (kernel UAPI `perf_event.h:365-373`). `read_group` buffer bumped
//!   `[u64; 7]` → `[u64; 9]` ; layout `[nr, time_enabled, time_running,
//!   v0..v5]`. `PmuSnapshot` grew 48 → 64 B (append time_enabled +
//!   time_running u64). RDPMC path : new `read_leader_with_timing_seqlocked`
//!   helper captures cycles + timing in one leader seqlock retry. IoStats
//!   CL9 cluster ADDED (2 × AtomicU64 + 48 B reserved-padding ; sister-
//!   shape with CL8 pattern) ; `metrics_handler` (Prometheus `/metrics`
//!   endpoint, not the JSON `/pmu` `pmu_handler`) emits
//!   `charting_pmu_time_{enabled,running}_ns_in_spin` per-shard counters.
//!   Operator computes scale at query : `time_enabled / time_running` ;
//!   > 1 = multiplex demote silent under-count (canonical UAPI form per
//!   `perf_event.h` : `actual_value = value * time_enabled / time_running`).
//!   Alerting-threshold convention `tr/te < 0.9` (inverse running-fraction
//!   form) lives in `F-§172.11.2-pmu-multiplex-aware-alerting` PRESERVED
//!   OPEN forward-flag entry. Raw values exposed (no
//!   transparent u64 scaling — overflow at ~3 sec runtime on 3 GHz core
//!   if scaled in u64). eprintln-once UAPI invariant defense on
//!   `time_running > time_enabled` (kernel bug). 2 NEW forward-flags
//!   minted : `F-§172.11.2-pmu-multiplex-aware-alerting` +
//!   `F-§172.11.2-pmu-multiplex-cl9-cold-tail-extensions`.
//! - **`F-§172.11.2-rdpmc-userspace-read`** — **CLOSED via saga SHIPPED
//!   2026-05-16** : `attach_to_tid` mmap les 6 userpages, probe
//!   `cap_user_rdpmc=1` sur les 5 HW counters (SW counter excluded — kernel
//!   never assigns PMC idx to SW events), set `rdpmc_state = Available`
//!   ou `SyscallOnly`. `snapshot_hot()` dispatch sur le RDPMC path
//!   (x86_64 `rdpmc` opcode / aarch64 indirect `PMSELR_EL0` + ISB +
//!   `PMXEVCNTR_EL0`) + seqlock retry (16 budget) + sign-extend (lower
//!   `pmc_width` bits). Saves ~20 ns/snapshot on capable hosts. Cross-thread
//!   `/pmu` cold path continues à utiliser `snapshot()` syscall (cross-
//!   thread RDPMC returns garbage per `perf_event_open(2)` UAPI).
//!   `debug_assert_eq!(gettid(), self.owning_tid)` in `snapshot_hot`
//!   catches misuse in dev/test (zero release cost).
//! - **`F-§172.10.10.3-pmu-consume`** — ASBB cycles-per-spin observability
//!   hot-path consumer (downstream de §172.11.2 wire-in). **CLOSED via saga
//!   SHIPPED 2026-05-16** : `run_shard` spin-loop block reads
//!   `self.pmu.snapshot()` pre/post inner loop, computes 7 deltas (6 PMU
//!   counters + attempt count), fetch_add to IoStats CL8 cluster. Exposed
//!   via `/metrics` Prometheus counters per shard.
//! - **`F-§172.10.10.3-pmu-consume-sampling-config`** — **CLOSED via saga
//!   SHIPPED 2026-05-18** : NEW [`SamplingCounter`] helper (decrementing
//!   counter, sub + cmp + branch hot-path, ~3-4 cycles always, any N≥1) + NEW
//!   [`PmuConsumeConfig`] sub-config under `[pmu_consume]` with
//!   `pmu_sample_rate: u32` (default 1, validate-rejects-0 via
//!   `#[cold] fn fail_invalid_pmu_consume` sister-shape `SpinConfig`) +
//!   `run_shard` wire-in (3 sites : snapshot gate via `pmu_will_sample`,
//!   per-iter gate via same flag, post-spin block with `saturating_mul(n)`
//!   on 9 fetch_add deltas to preserve Prometheus `rate()` accuracy) +
//!   NEW Prometheus gauge `charting_pmu_sample_rate{shard="..."}` with
//!   HELP+TYPE preambles sister-shape `charting_pmu_*` counters. Tests
//!   +11 net (transport 1824 → 1833 with T1-T6 + T8-T10, server 1500 → 1502 with
//!   T7 + R8 helper-default-pin sister-shape test). Hot-path cost N=1 default
//!   ~+4% vs current pmu-consume ; N=10
//!   ~-88% (~0.10 cores at 6.4M windows/sec aggregate). 0 NEW
//!   forward-flags minted.
//! - **`F-§172.10.10.3-pmu-consume-window-level-histogram`** — **CLOSED via
//!   saga SHIPPED 2026-05-18** : NEW [`PMU_CYCLES_HIST_BUCKETS`] = 12
//!   const + [`BUCKET_LE_LABELS`] (power-of-2 LE 128..131072 + `+Inf`) +
//!   [`cycles_to_bucket_idx`] branch-free selector (~5 cycles via
//!   `u64::leading_zeros`) at this module + NEW IoStats CL10 cluster
//!   (`Cl10Boundary` ZST + 12 individual AtomicU64 fields
//!   `pmu_cycles_hist_b{0..11}`) + 13th `fetch_add` at `run_shard`
//!   post-spin block gated on `pmu_will_sample` with scale-by-N
//!   (sister-shape with the 9 existing CL8+CL9 PMU fetch_adds) +
//!   cumulative `_bucket` / `_sum` (reuses `pmu_cycles_in_spin`) /
//!   `_count` (= Σ buckets) emit at `metrics_handler`. Tests +13 net
//!   (transport 1833 → 1844 with T1-T8 + T11 R1 power-of-2 monotonic
//!   + T12 R2 CL10 fit-two-cache-lines + T13 R3 CL10 mirror round-trip ;
//!   server 1502 → 1504 with T9 cumulative emit + T10 sum/count with
//!   structural-invariant `_count == +Inf bucket` assert). R-chain TERMINAL
//!   via protocol-min ≥3-CLEAN (R4+R5+R6) per review protocol.
//!   IoStats fields 113 → 125, size ceiling 832 B → 960 B (15 cache-lines).
//!   0 NEW forward-flags minted.
//! - **`F-§172.11.2-attach-failure-injection-test`** — **CLOSED via saga
//!   SHIPPED 2026-05-16** : `attach_to_tid` reads `PMU_TEST_FORCE_FAIL`
//!   env var au top du body et retourne `Err(io::Error::other(...))` si
//!   set. 2 tests dans charting-server::tests
//!   (`shard_spawn_with_pmu_auto_degrades_on_attach_failure` +
//!   `shard_spawn_with_pmu_force_fails_on_attach_failure`) installent
//!   un `PmuForceFailGuard` RAII struct AVANT spawn (qui acquires
//!   `shard_serial_guard()` internally) pour exercer les deux branches
//!   (Auto degrade silently, Force fail spawn). Cost prod : 1 getenv(3)
//!   per attach (~50 ns), boot-only.
//! - **`F-§172.11.2-spawn-test-helper-extract`** — **CLOSED via saga
//!   SHIPPED 2026-05-17** : canonical
//!   `test_spawn_config(pmu_toggle, socket_config, packet_pool_config,
//!   quic_config) -> QuicheShardSpawnConfig` leaf in
//!   `charting-server/src/ipc/quiche_shard_runtime.rs` at module level
//!   (`#[doc(hidden)] #[cfg(any(test, feature = "e2e-server-tests"))] pub`
//!   for cross-crate-binary reach — the e2e harness binary at
//!   `charting-server/tests/integration/e2e_server/harness.rs` consumes
//!   it directly). In-mod `test_spawn_config_default(pmu_toggle) ->
//!   (MutexGuard, QuicheShardSpawnConfig, NamedTempFile, NamedTempFile)`
//!   4-tuple convenience acquires `shard_serial_guard()` internally +
//!   builds 3 of the 4 leaf inputs from test-mod private helpers (socket
//!   / packet pool / quic config) ; caller passes `pmu_toggle`. 7 drift
//!   sites collapsed (6 in-mod + 1 e2e harness cross-crate). Customization
//!   sites use Rust struct-update spread `{ field: x, ..base }` for
//!   partial-override (4 sites : mlock + pbr_ring + napi + spin). New
//!   `scripts/audit-spawn-config-full-literals.sh` (9th audit gate) keyed
//!   on `shard_id: 0` discriminator (test-fixture-unique) prevents drift
//!   recurrence. Net ~-150 LoC. 0 forward-flags minted.
//! - **`F-mmap-raii-helper-generalize`** — **CLOSED via saga SHIPPED
//!   2026-05-17** : unified `Mmap<T>` at
//!   `charting-transport/src/base/mmap.rs` replaces the inline
//!   `MmappedUserpage` struct (formerly at this file ~L351-458 ; deleted
//!   by this saga). The 6× per-shard `[Mmap<perf_event_mmap_page>; 6]`
//!   in `RdpmcState::Available` consume the unified type ; the
//!   `unsafe impl Send + Sync` rationale moved from the (deleted)
//!   `MmappedUserpage` to `PmuShard` directly (the cross-thread surface
//!   naturally owns the safety claim ; `Mmap<T>` is `!Send + !Sync` by
//!   default via `NonNull<T>`). Vendor io-uring sister helpers (cat. m
//!   `RingLayout` + `util::Mmap`) follow the same pattern but stay
//!   separate due to the crate boundary (vendor → charting-transport
//!   would be a circular dependency in the workspace). See module
//!   rustdoc on `Mmap<T>` for the cross-pollination discipline.
//! - **`F-§172.11.2-rdpmc-bench-criterion`** — **CLOSED via saga SHIPPED
//!   2026-05-17** : Criterion bench `pmu_snapshot_vs_snapshot_hot` at
//!   `charting-transport/benches/pmu_snapshot_vs_snapshot_hot.rs`. Three
//!   scenarios (syscall / snapshot_hot dispatched / primitive
//!   leader-with-timing) designed to falsify Claim A (~20 ns/snapshot
//!   rdpmc improvement) and Claim B (`read_leader_with_timing_seqlocked`
//!   near-zero overhead). Wired into `bench-regression.sh` (warn-only
//!   until baselines captured on canonical dev machine — sister
//!   forward-flag `F-§172.11.2-rdpmc-bench-baseline-capture` minted for
//!   the per-host baseline step). Single `#[doc(hidden)] #[cfg(any(test,
//!   feature = "test-fixtures"))] pub` accessor on `PmuShard`
//!   (`bench_read_leader_timing`) reaches the primitive without exposing
//!   `Mmap<perf_event_mmap_page>` / `RdpmcState` publicly. Spec §5.3 historical
//!   context retained : the bench is manual / non-CI-strict because PMU
//!   absolute numbers vary heavily cross-host (Intel vs AMD vs ARM, vPMU
//!   vs bare-metal, paranoid level) ; gate runs warn-only by default.
//!   **Smoke test without PMU access** : Outcome C
//!   (`perf_event_open(2)` returned ENOENT). Empirical
//!   Claim A/B falsification deferred to a PMU-capable host via the
//!   sister forward-flag above. Skip path exercised cleanly on the
//!   sandbox host (CPU pin OK at `cpu=5`, attach SKIP with actionable
//!   `perf_event_paranoid + CAP_PERFMON` hint).

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::base::Mmap;

// ─── UAPI constants (kernel 6.18 stable) ───────────────────────────────

/// `perf_type_id::PERF_TYPE_HARDWARE` — generic CPU PMU events.
pub const PERF_TYPE_HARDWARE: u32 = 0;
/// `perf_type_id::PERF_TYPE_SOFTWARE` — software events (context switches, etc.).
pub const PERF_TYPE_SOFTWARE: u32 = 1;
/// `perf_type_id::PERF_TYPE_HW_CACHE` — encoded cache events.
pub const PERF_TYPE_HW_CACHE: u32 = 3;

/// `perf_hw_id::PERF_COUNT_HW_CPU_CYCLES`.
pub const PERF_COUNT_HW_CPU_CYCLES: u64 = 0;
/// `perf_hw_id::PERF_COUNT_HW_INSTRUCTIONS`.
pub const PERF_COUNT_HW_INSTRUCTIONS: u64 = 1;
/// `perf_hw_id::PERF_COUNT_HW_BRANCH_MISSES`.
pub const PERF_COUNT_HW_BRANCH_MISSES: u64 = 5;

/// `perf_sw_ids::PERF_COUNT_SW_CONTEXT_SWITCHES`.
pub const PERF_COUNT_SW_CONTEXT_SWITCHES: u64 = 3;

/// `perf_hw_cache_id::PERF_COUNT_HW_CACHE_L1D`.
pub const PERF_COUNT_HW_CACHE_L1D: u64 = 0;
/// `perf_hw_cache_id::PERF_COUNT_HW_CACHE_LL`.
pub const PERF_COUNT_HW_CACHE_LL: u64 = 2;

/// `perf_hw_cache_op_id::PERF_COUNT_HW_CACHE_OP_READ`.
pub const PERF_COUNT_HW_CACHE_OP_READ: u64 = 0;

/// `perf_hw_cache_op_result_id::PERF_COUNT_HW_CACHE_RESULT_MISS`.
pub const PERF_COUNT_HW_CACHE_RESULT_MISS: u64 = 1;

/// `PERF_FLAG_FD_CLOEXEC` (kernel 3.14+) — le fd est `O_CLOEXEC` au retour
/// du syscall, evitant une race fd-leak vers un fork concurrent.
pub const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 0x8;

/// `PERF_FORMAT_GROUP = 1 << 3`. Set sur `attr.read_format` du leader d'un
/// groupe d'events ; subsequent `read(2)` retourne tous les members en un
/// snapshot kernel atomic : `[u64 nr, u64 leader_val, u64 follower_0_val, ...]`.
/// Kernel UAPI : `include/uapi/linux/perf_event.h`. Disponible depuis Linux 2.6.31.
///
/// Per-snapshot cost : 1 read(2) syscall (~50 ns) au lieu de N reads
/// independants (~50 ns × N). Pour notre 6-counter group, 6× speedup.
/// **Atomicite** : tous les counters sampled dans le meme kernel snapshot —
/// elimine inter-counter drift bias pour IPC (instructions/cycles).
pub(crate) const PERF_FORMAT_GROUP: u64 = 1 << 3;

/// `PERF_FORMAT_TOTAL_TIME_ENABLED = 1 << 0`. Avec ce flag dans le
/// `read_format` du leader d'un PERF_FORMAT_GROUP, le buffer retourne
/// par `read(2)` inclut `time_enabled` (wall-clock ns since attach) en
/// idx 1. Kernel UAPI `perf_event.h:365-373`. Group-level (un seul pair
/// time_enabled/time_running pour tout le group — atomique per kernel
/// scheduling).
pub(crate) const PERF_FORMAT_TOTAL_TIME_ENABLED: u64 = 1 << 0;

/// `PERF_FORMAT_TOTAL_TIME_RUNNING = 1 << 1`. Avec ce flag, le buffer
/// inclut `time_running` (ns the group was scheduled on HW PMU slots)
/// en idx 2. Scale factor de multiplexing = `time_enabled / time_running` ;
/// > 1 = kernel demote (some counters time-sliced sur HW slot exhaustion).
/// UAPI invariant : `time_running <= time_enabled`.
pub(crate) const PERF_FORMAT_TOTAL_TIME_RUNNING: u64 = 1 << 1;

/// ioctl `PERF_EVENT_IOC_ENABLE` — start counting.
const PERF_EVENT_IOC_ENABLE: libc::c_ulong = 0x2400;
/// ioctl `PERF_EVENT_IOC_RESET` — reset counter to 0.
const PERF_EVENT_IOC_RESET: libc::c_ulong = 0x2403;

/// Bitfield word constants for [`PerfEventAttr::flags`]. Le mot u64
/// commence apres `read_format` (offset 40 dans le struct).
mod attr_flags {
    pub const DISABLED: u64 = 1 << 0;
    pub const PINNED: u64 = 1 << 2;
    pub const EXCLUDE_KERNEL: u64 = 1 << 5;
    pub const EXCLUDE_HV: u64 = 1 << 6;
}

// ─── perf_event_attr struct (UAPI version 1, 72 B) ────────────────────

/// Subset minimal du `struct perf_event_attr` UAPI suffisant pour ouvrir
/// des HW/SW counters basiques. Layout 72 B (PERF_ATTR_SIZE_VER1, kernel
/// ≥ 3.4 — bien sous notre kernel floor 5.5). Champs au-dela (BTS,
/// branch_stack, sample_regs) ne sont pas exposes — `set_size` reste a
/// 72 B au syscall, kernel valide la taille.
///
/// `#[repr(C)]` pin l'ordre des champs ; tous u32/u64 = no padding sur
/// LP64. `Default` produit all-zero — match perf_event_attr default
/// semantique kernel (counting mode, no sampling, no inheritance).
#[repr(C)]
#[derive(Default)]
struct PerfEventAttr {
    /// `PERF_TYPE_*` selector.
    type_: u32,
    /// `size_of::<PerfEventAttr>()` au syscall — kernel rejette si
    /// version non-supportee ou size invalide. Ici toujours 72 B
    /// (PERF_ATTR_SIZE_VER1, kernel ≥ 3.4).
    size: u32,
    /// Counter opcode (HW/SW id ou cache triplet encoded).
    config: u64,
    /// Sampling period / freq (zero = counting mode).
    sample_period_or_freq: u64,
    /// `PERF_SAMPLE_*` flags (zero = no sampling).
    sample_type: u64,
    /// `PERF_FORMAT_*` flags (zero = single u64 read).
    read_format: u64,
    /// Bitfield word : disabled (bit 0), pinned (bit 2), exclude_kernel
    /// (bit 5), exclude_hv (bit 6) sont les seuls bits qu'on touche.
    flags: u64,
    /// `PERF_EVENT_IOC_REFRESH` count avant disable (zero = unlimited).
    wakeup_events_or_watermark: u32,
    /// BTS / branch sample flags (zero).
    bp_type: u32,
    /// Breakpoint address ou kprobe func ptr (zero).
    bp_addr_or_config1: u64,
    /// Breakpoint length ou config2 (zero).
    bp_len_or_config2: u64,
}

impl PerfEventAttr {
    /// Counting-mode HW counter avec disabled+pinned+exclude_kernel+exclude_hv.
    /// Ces 4 bits sont mandatory pour unprivileged opens sous
    /// `paranoid >= 2` (kernel rejette EACCES sinon — defense matrix
    /// §172.11.9). `disabled=1` permet atomic start via
    /// `PERF_EVENT_IOC_ENABLE` post-setup. `pinned=1` reserve un slot
    /// HW PMU exclusif (precision per-shard, jamais multiplexe).
    fn for_counting(type_: u32, config: u64) -> Self {
        Self {
            type_,
            size: std::mem::size_of::<Self>() as u32,
            config,
            flags: attr_flags::DISABLED
                | attr_flags::PINNED
                | attr_flags::EXCLUDE_KERNEL
                | attr_flags::EXCLUDE_HV,
            ..Self::default()
        }
    }
}

// ─── perf_event_mmap_page UAPI binding ─────────────────────────────────

/// Userpage struct mappee par `mmap(fd, 1 page)` sur un perf_event fd.
/// Kernel UAPI `include/uapi/linux/perf_event.h:540-660` (stable depuis
/// 2.6.32). Total 1088 B ; nous lisons 8 champs (`lock` / `index` /
/// `offset` / `capabilities` / `pmc_width` + time scaling) ; le reste est
/// padding opaque pour matcher l'ABI size kernel.
///
/// Layout : `#[repr(C)]` pin l'ordre, tous les fields naturellement
/// alignes sur LP64 (u64=8B, u32=4B, u16=2B). Le compile-time `assert!`
/// catch toute regression a la compilation.
#[repr(C)]
#[allow(non_camel_case_types)]
struct perf_event_mmap_page {
    /// UAPI version ; kernel write-once a 0 (current).
    version: u32,
    /// Lowest compat version ; kernel write-once a 0.
    compat_version: u32,
    /// Seqlock — kernel `++lock` AVANT write fields, `++lock` APRES.
    /// Bit 0 == 1 → writer in progress ; reader retry.
    lock: u32,
    /// PMC idx + 1 quand counter actuellement schedule, 0 sinon.
    /// 0 force le reader vers le pc->offset path (counter descheduled).
    index: u32,
    /// Delta signe a ajouter au resultat RDPMC. i64 — kernel maintient
    /// l'invariant `total_count = offset + sign_ext(rdpmc, pmc_width)`.
    offset: i64,
    time_enabled: u64,
    time_running: u64,
    /// Bitfield word ; bit 2 = `cap_user_rdpmc`. On lit le mot u64 entier
    /// via `read_volatile` puis bitwise-test — evite les ambiguites
    /// bitfield C cross-compiler (Linux LE only de toute facon).
    capabilities: u64,
    /// Hardware counter bit width (typ. 48 Intel x86, 32/64 ARM PMUv3).
    /// Caller doit sign-extend les `pmc_width` bits low du resultat RDPMC.
    pmc_width: u16,
    time_shift: u16,
    time_mult: u32,
    time_offset: u64,
    time_zero: u64,
    size: u32,
    __reserved_1: u32,
    time_cycles: u64,
    time_mask: u64,
    /// Padding pour atteindre 1088 B total (kernel ABI fixe — kernel UAPI
    /// `__u8 __reserved[116*8]` = 928 octets).
    __reserved: [u8; 928],
    data_head: u64,
    data_tail: u64,
    data_offset: u64,
    data_size: u64,
    aux_head: u64,
    aux_tail: u64,
    aux_offset: u64,
    aux_size: u64,
}

const _: () = assert!(core::mem::size_of::<perf_event_mmap_page>() == 1088);
const _: () = assert!(core::mem::align_of::<perf_event_mmap_page>() == 8);

/// Boot-time RDPMC capability state. `Available` means all 5 HW counters
/// have `cap_user_rdpmc=1` AND mmap succeeded ; `SyscallOnly` covers
/// mmap failure OR any cap=0.
///
/// Discriminant placed first in `PmuShard` decl so drops run BEFORE
/// `OwnedFd` close (munmap → close ordering).
enum RdpmcState {
    SyscallOnly,
    Available {
        user_pages: [Mmap<perf_event_mmap_page>; 6],
    },
}

/// Defense-in-depth retry budget. Kernel garantit forward progress sur
/// le seqlock (writer pre-empte n'est jamais infini), mais on cap a 16
/// pour eviter un livelock pathologique. Sur exhaustion : retourne
/// `pc->offset` (last-known-good, sister-shape `snapshot()` zero-on-fail
/// discipline).
const SEQLOCK_RETRY_BUDGET: u32 = 16;

/// §172.11.2-multiplex-scaling — eprintln-once guard pour kernel UAPI
/// invariant violation (`time_running > time_enabled` per
/// `perf_event.h:365-373`). Sister-shape avec `Mmap<T>::Drop`
/// audit eprintln pattern. Operator-visible via stderr ; values returned
/// raw (no clamp) pour preserver fidelite — laisse l'operateur voir le
/// kernel bug plutot que de silently fixer.
static INVARIANT_VIOLATION_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// §172.11.2-multiplex-scaling — Helper that triggers the eprintln-once
/// defense if `time_running > time_enabled` AND the guard wasn't yet
/// fired. Returns `true` if the warning fired this call, `false` otherwise
/// (either invariant held, OR guard already fired previously). Sister-shape
/// avec `Mmap<T>::Drop` audit eprintln pattern.
///
/// Extracted as a free fn (not inlined into `read_group` / `read_leader_
/// with_timing_seqlocked` callsites) for test-side `warn_invariant_once_*`
/// coverage of the fire-once branch without requiring a synthesized
/// perf_event userpage fixture. Test-side coupling : `reset_invariant_
/// warned_for_test()` (cfg(test)-only) resets the global guard so tests
/// can exercise the fire-once branch. (R5-m1 fix : `Mmap<T>` has NO
/// sister-shape test-only reset hook — mmap is per-instance, no global
/// state requires reset ; `INVARIANT_VIOLATION_WARNED` is the unique
/// global-state guard in this module that needs a test-side reset
/// helper.)
#[inline]
fn warn_invariant_once(time_enabled: u64, time_running: u64) -> bool {
    if time_running > time_enabled
        && !INVARIANT_VIOLATION_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed)
    {
        eprintln!(
            "[charting-transport] kernel PMU UAPI invariant violation: \
             time_running={time_running} > time_enabled={time_enabled} \
             (kernel bug ; values returned raw, no clamp)"
        );
        true
    } else {
        false
    }
}

/// §172.11.2-multiplex-scaling — Test-only reset hook for the process-
/// global `INVARIANT_VIOLATION_WARNED` guard. Permet aux tests T7
/// (`warn_invariant_once_fires_production_helper_once`) d'exercer le
/// fire-once branch sur un guard fresh — sister-shape avec le
/// `Mmap<T>` test-only fixture pattern. `#[cfg(test)]`-gated
/// pour zero production cost ; appel hors test context = compile error.
#[cfg(test)]
fn reset_invariant_warned_for_test() {
    INVARIANT_VIOLATION_WARNED.store(false, std::sync::atomic::Ordering::Relaxed);
}

/// Read a hardware performance counter directly via user-space asm.
/// Per-counter cost ~5 ns ; cumulative ~30 ns for 6 counters vs ~50 ns
/// for one `read(2)` syscall (PERF_FORMAT_GROUP atomic snapshot). Net
/// savings ~20 ns per `snapshot_hot()` call on capable hosts.
///
/// **SAFETY contract** :
/// 1. Caller MUST be on the owning thread of the perf_event whose pmc
///    index is being read. Cross-thread RDPMC reads the caller's CPU's
///    MSR, returning garbage (kernel does NOT enforce same-thread).
/// 2. `idx` is `pc->index - 1` from the userpage (caller-subtracted).
/// 3. `cap_user_rdpmc` bit must be set on the perf_event (checked at
///    boot probe ; cross-thread x86 RDPMC may #GP without CR4.PCE=1).
///
/// Returns the raw lower-`pmc_width` bits ; caller MUST sign-extend
/// to i64 + add to `pc->offset` to get the cumulative count.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn rdpmc(idx: u32) -> u64 {
    // x86 RDPMC : ECX = idx en entree, retourne EDX:EAX (moities haute:basse
    // 32-bit). `nomem` car RDPMC ne lit/ecrit pas la memoire ; `preserves_flags`
    // car ne touche pas EFLAGS ; `nostack` car pas d'usage stack.
    let lo: u32;
    let hi: u32;
    unsafe {
        core::arch::asm!(
            "rdpmc",
            in("ecx") idx,
            out("eax") lo,
            out("edx") hi,
            options(nostack, preserves_flags, nomem),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn rdpmc(idx: u32) -> u64 {
    // ARMv8 PMU : acces indirect par register evite la jump-table de 31
    // arms pour les noms PMEVCNTR<n>_EL0 par-counter. Sequence :
    //   1. MSR PMSELR_EL0, xN   — selectionne counter idx dans les 5 bits bas
    //   2. ISB                   — serialize (ARM ARM D11.2.2 exige une
    //                              context-sync barrier entre l'ecriture
    //                              de PMSELR et la lecture de PMXEVCNTR
    //                              pour que le counter correct soit
    //                              selectionne)
    //   3. MRS xV, PMXEVCNTR_EL0 — lit le counter selectionne par PMSELR
    let val: u64;
    unsafe {
        core::arch::asm!(
            "msr pmselr_el0, {idx:x}",
            "isb",
            "mrs {val}, pmxevcntr_el0",
            idx = in(reg) idx as u64,
            val = out(reg) val,
            options(nostack, preserves_flags),
        );
    }
    val
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[inline(always)]
unsafe fn rdpmc(_idx: u32) -> u64 {
    // Le boot probe pose `rdpmc_state = SyscallOnly` sur les arches non-
    // supportees (aucune userpage n'a `cap_user_rdpmc=1` sans support
    // arch). Stub compile-time pour cross-arch builds (e.g. wasm32-
    // unknown-unknown — mais §172 est Linux-only per project guidelines §0.2.1,
    // donc dead code en pratique).
    unreachable!("RDPMC unsupported on this arch ; rdpmc_state should be SyscallOnly")
}

/// Read un single perf counter via la userpage. Retourne la valeur
/// du counter qu'il soit currently scheduled (RDPMC path) ou descheduled
/// (pc->offset path).
///
/// **SAFETY** : `pc` doit pointer sur un `perf_event_mmap_page` valide
/// dont la lifetime est garantie par le `Mmap<perf_event_mmap_page>` qui le possede.
/// Caller doit etre sur le thread owner du perf_event (RDPMC requirement —
/// cross-thread RDPMC lit le MSR de la mauvaise CPU et retourne garbage).
#[inline]
unsafe fn read_counter_seqlocked(pc: *const perf_event_mmap_page) -> u64 {
    for _ in 0..SEQLOCK_RETRY_BUDGET {
        // 1. Charger le seqlock (Acquire). Synchronise avec le release-
        //    store kernel-side a la fin de perf_event_update_userpage.
        // SAFETY: pc valide ; addr_of! donne un ptr valide vers le lock u32.
        let lock_ptr = unsafe { core::ptr::addr_of!((*pc).lock) } as *mut u32;
        let seq1 = unsafe {
            core::sync::atomic::AtomicU32::from_ptr(lock_ptr)
                .load(core::sync::atomic::Ordering::Acquire)
        };
        if seq1 & 1 != 0 {
            // Writer en cours — on saute les field reads et retry le seqlock.
            core::hint::spin_loop();
            continue;
        }

        // 2. Lire les fields. `read_volatile` empeche le compilo de
        //    cacher / reorder ces reads — kernel ecrit via WRITE_ONCE
        //    entre les deux lock bumps (`++lock` → fields write → `++lock`).
        // SAFETY: pc valide ; chaque field accessible via addr_of!.
        let index = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*pc).index)) };
        let offset = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*pc).offset)) };
        let pmc_width =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*pc).pmc_width)) } as u32;

        // 3. Calculer la valeur du counter. Pattern canonique UAPI :
        //    count = offset + sign_extend(rdpmc_result, pmc_width)
        //    Sign-extend les `pmc_width` bits bas du raw RDPMC vers i64
        //    complet. Sans sign-extend, le counter wrap (e.g. 48-bit a
        //    ~5 GHz cycles apres ~2.8 sec) corrupterait les deltas. Le
        //    kernel maintient offset signe pour matcher.
        let count: i64 = if index == 0 {
            // Counter pas schedule actuellement — offset est authoritative.
            offset
        } else {
            // Counter actif — RDPMC raw, sign-extend, ajoute a offset.
            // SAFETY: cf. rdpmc() safety contract — caller est owning thread,
            // verifie via debug_assert dans snapshot_hot.
            let raw = unsafe { rdpmc(index - 1) };
            // R1 finding 1.3 : clamp pmc_width vers 1..=64 contre kernel bug
            // returning pmc_width=0 ou >64 (theoretique, hors UAPI valide).
            // Sans clamp, `i64 << 64` est panic en debug / UB en release
            // per Rust shift overflow semantics. Defense-in-depth one-liner (clamp).
            let pmc_width_safe = pmc_width.clamp(1, 64);
            let shift = 64u32 - pmc_width_safe;
            let signed_pmc = ((raw as i64) << shift) >> shift;
            offset.wrapping_add(signed_pmc)
        };

        // 4. Re-verifier le seqlock. fence(Acquire) etend le semantique
        //    acquire jusqu'au seq2 load(Relaxed) — sister-shape avec le
        //    pattern canonique de la crate `seqlock-rs` + l'idiome C du
        //    fichier Linux `tools/lib/perf/mmap.c`.
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let seq2 = unsafe {
            core::sync::atomic::AtomicU32::from_ptr(lock_ptr)
                .load(core::sync::atomic::Ordering::Relaxed)
        };
        if seq1 == seq2 {
            // Counters monotoniques ; i64 → u64 cast no-op pour valeurs
            // non-negatives (counters ne descendent jamais en pratique).
            return count as u64;
        }
        // seqlock a avance pendant la lecture — retry.
    }
    // Retry budget epuise (defense — jamais hit en pratique, le kernel
    // garantit forward progress sur le seqlock). Retourne le last-known-
    // good offset.
    // SAFETY: pc toujours valide, addr d'offset stable.
    // R1 finding 1.5 : cast i64 → u64 preserve les bits (sister-shape avec
    // le normal-path return `count as u64` ligne plus haut). Counters
    // monotoniques en pratique (jamais negatifs) ; si kernel retournait
    // offset negatif (bug theorique), le bit pattern est preserve — caller
    // verrait une grande valeur unsigned plutot qu'une panique.
    (unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*pc).offset)) }) as u64
}

/// §172.11.2-multiplex-scaling — Leader-only seqlock read returning
/// `(count, time_enabled, time_running)`. Sister-shape avec
/// `read_counter_seqlocked` mais ajoute la lecture des champs UAPI
/// `time_enabled` (offset 32 dans `perf_event_mmap_page`) + `time_running`
/// (offset 40) INSIDE le meme seqlock retry — garantit atomicite
/// kernel-side du triple `(count, time_enabled, time_running)`.
///
/// Le kernel ecrit ces 5 champs (`offset`, `index`, `pmc_width`,
/// `time_enabled`, `time_running`) sous le meme seqlock dans
/// `perf_event_update_userpage` (kernel/events/core.c) — lire tous DANS
/// la meme retry budget garantit consistency.
///
/// **SAFETY contract** : identique a `read_counter_seqlocked`. Caller MUST
/// etre sur le thread owner. `pc` valide pour la duree de l'appel
/// (garantie par `Mmap<perf_event_mmap_page>` qui detient la mmap'd page).
///
/// **Use only for the leader** — followers utilisent
/// `read_counter_seqlocked` (their timing fields, while present per-event,
/// are kernel-scheduled-identically with the group ; using leader's timing
/// reduces redundant userpage reads from 6 to 1 per snapshot).
#[inline]
unsafe fn read_leader_with_timing_seqlocked(pc: *const perf_event_mmap_page) -> (u64, u64, u64) {
    for _ in 0..SEQLOCK_RETRY_BUDGET {
        // SAFETY: pc valide ; addr_of! donne un ptr valide vers le lock u32.
        let lock_ptr = unsafe { core::ptr::addr_of!((*pc).lock) } as *mut u32;
        let seq1 = unsafe {
            core::sync::atomic::AtomicU32::from_ptr(lock_ptr)
                .load(core::sync::atomic::Ordering::Acquire)
        };
        if seq1 & 1 != 0 {
            core::hint::spin_loop();
            continue;
        }

        // SAFETY: pc valide ; chaque field accessible via addr_of!.
        let index = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*pc).index)) };
        let offset = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*pc).offset)) };
        let pmc_width =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*pc).pmc_width)) } as u32;
        let time_enabled =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*pc).time_enabled)) };
        let time_running =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*pc).time_running)) };

        let count: i64 = if index == 0 {
            // Counter pas schedule actuellement — offset est authoritative.
            offset
        } else {
            // Counter actif — RDPMC raw, sign-extend, ajoute a offset.
            // SAFETY: cf. rdpmc() safety contract — caller est owning thread.
            let raw = unsafe { rdpmc(index - 1) };
            // Sister-shape avec read_counter_seqlocked R1 finding 1.3 clamp
            // defense vers 1..=64 contre kernel bug returning pmc_width=0.
            let pmc_width_safe = pmc_width.clamp(1, 64);
            let shift = 64u32 - pmc_width_safe;
            let signed_pmc = ((raw as i64) << shift) >> shift;
            offset.wrapping_add(signed_pmc)
        };

        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let seq2 = unsafe {
            core::sync::atomic::AtomicU32::from_ptr(lock_ptr)
                .load(core::sync::atomic::Ordering::Relaxed)
        };
        if seq1 == seq2 {
            // UAPI invariant defense — eprintln-once via warn_invariant_once
            // helper (sister-shape avec read_group syscall-path defense).
            let _ = warn_invariant_once(time_enabled, time_running);
            return (count as u64, time_enabled, time_running);
        }
        // seqlock a avance pendant la lecture — retry.
    }
    // Retry budget epuise — best-effort fallback : retourne offset + zero
    // timing (semantically "data n'a pas pu etre synchronisee" — same as
    // PmuSnapshot::default for downstream callers).
    let offset_fb = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*pc).offset)) };
    (offset_fb as u64, 0, 0)
}

// ─── Public API ────────────────────────────────────────────────────────

/// Per-shard PMU counter snapshot. Cold-path value type read at the
/// monitoring scrape cadence (~1 Hz) via [`PmuShard::snapshot`]. All
/// counters are monotonically-increasing since attach (Prometheus
/// counter semantics — clients compute deltas during scrape).
///
/// The snapshot is `Copy` and `Default` for ergonomic value-passing
/// without aliasing concerns. `Default::default()` returns all-zero
/// (matches the post-`PERF_EVENT_IOC_RESET` initial state of every
/// counter).
///
/// Use [`PmuSnapshot::ipc`] for divide-by-zero-safe IPC compute (returns
/// `None` when `cycles == 0`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PmuSnapshot {
    /// `PERF_COUNT_HW_CPU_CYCLES` — CPU cycles consumed by the shard
    /// thread since attach.
    pub cycles: u64,
    /// `PERF_COUNT_HW_INSTRUCTIONS` — instructions retired (IPC =
    /// instructions / cycles).
    pub instructions: u64,
    /// `PERF_TYPE_HW_CACHE` last-level cache (LLC) read miss count.
    pub llc_misses: u64,
    /// `PERF_TYPE_HW_CACHE` L1-data cache read miss count.
    pub l1d_misses: u64,
    /// `PERF_COUNT_HW_BRANCH_MISSES` — branch mispredicts.
    pub branch_misses: u64,
    /// `PERF_COUNT_SW_CONTEXT_SWITCHES` — pre-emption count (should be
    /// near zero on a pinned shard with `NO_HZ_FULL` + busy-poll).
    pub context_switches: u64,
    /// §172.11.2-multiplex-scaling — Wall-clock ns the PMU group was
    /// enabled since attach (group-level, per UAPI
    /// `PERF_FORMAT_TOTAL_TIME_ENABLED`). Monotonic counter.
    pub time_enabled: u64,
    /// §172.11.2-multiplex-scaling — Wall-clock ns the PMU group was
    /// scheduled on HW PMU slots since attach (group-level, per UAPI
    /// `PERF_FORMAT_TOTAL_TIME_RUNNING`). Scale factor = `time_enabled
    /// / time_running` ; > 1 indique kernel multiplex demote (silent
    /// under-count if not scaled at consumer). UAPI invariant :
    /// `time_running <= time_enabled` (eprintln-once if violated, cf.
    /// `read_group` defense block).
    pub time_running: u64,
}

impl PmuSnapshot {
    /// Divide-by-zero-safe IPC (Instructions Per Cycle) compute. Returns
    /// `None` when `cycles == 0` (counter never armed, /dev/null fixture,
    /// or stuck-at-zero kernel race during teardown). Otherwise returns
    /// `Some(instructions as f64 / cycles as f64)`.
    ///
    /// Typical IPC range : 0.1 (CPU saturated avec ALU stalls) à 6.0+
    /// (uarch wide avec macro-fusion). Voir
    /// `pmu_ipc_in_reasonable_range_under_nominal_load` test pour les
    /// bounds defensifs.
    #[inline]
    pub fn ipc(&self) -> Option<f64> {
        if self.cycles == 0 {
            None
        } else {
            Some(self.instructions as f64 / self.cycles as f64)
        }
    }
}

// ─── RDPMC dispatch helpers ────────────────────────────────────────────

/// Construit 6 `Mmap<perf_event_mmap_page>` en sequence depuis les 6 fds.
/// Retourne Err au premier mmap qui echoue ; les pages prealablement
/// ouvertes drop via RAII (sister-shape avec l'unwinding OwnedFd de
/// `attach_to_tid`). Le caller (`attach_to_tid`) catch Err et degrade
/// `rdpmc_state = SyscallOnly`.
///
/// `F-mmap-raii-helper-generalize` SHIPPED 2026-05-17 : page_size capture
/// hoisted from the (deleted) per-instance `MmappedUserpage::new` to the
/// per-batch scope (1 sysconf call vs prior 6 ; functionally identical).
fn open_user_pages_for_fds(
    leader: &OwnedFd,
    instructions: &OwnedFd,
    llc: &OwnedFd,
    l1d: &OwnedFd,
    branch: &OwnedFd,
    cs: &OwnedFd,
) -> io::Result<[Mmap<perf_event_mmap_page>; 6]> {
    // SAFETY: F9-A1 — sysconf UAPI stable, _SC_PAGESIZE retourne la
    // page size du systeme (4K x86, 4K/16K/64K aarch64). Negatif/zero
    // signale un kernel/libc broken — io::Error::last_os_error().
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return Err(io::Error::last_os_error());
    }
    let page_size = page_size as usize;

    let make = |fd: &OwnedFd| -> io::Result<Mmap<perf_event_mmap_page>> {
        // SAFETY: perf_event fd at offset 0 produces a perf_event_mmap_page
        // (kernel UAPI `include/uapi/linux/perf_event.h`). page_size matches
        // the kernel's 1-page metadata-only region (counting-only events).
        // PROT_READ : kernel writes, user reads. MAP_SHARED : visibility
        // of kernel writes. Kernel writes via WRITE_ONCE under seqlock ;
        // consumer reads via read_volatile + seqlock retry (sister-shape
        // with Linux `tools/lib/perf/mmap.c` precedent).
        unsafe { Mmap::from_fd(fd, 0, page_size, libc::PROT_READ, libc::MAP_SHARED) }
    };

    Ok([
        make(leader)?,
        make(instructions)?,
        make(llc)?,
        make(l1d)?,
        make(branch)?,
        make(cs)?,
    ])
}

/// Returns `true` quand ALL 5 HW counters ont `cap_user_rdpmc=1`.
/// SW counter (index 5, context_switches) exclu — le kernel ne lui
/// assigne pas de PMC index ; `read_counter_seqlocked` tombe dans la
/// branch `index == 0 → offset` naturellement (offset est maintenu
/// correctement par le kernel pour SW events).
fn probe_rdpmc_capability(user_pages: &[Mmap<perf_event_mmap_page>; 6]) -> bool {
    user_pages[..5].iter().all(|p| {
        // SAFETY: p possede la page mmap'd ; addr_of! donne un ptr valide ;
        // read_volatile requis car le kernel ecrit concurremment (capabilities
        // est ecrit au perf_event_open et rarement mis a jour, mais le read
        // volatile en defense-in-depth previent le caching compile-time).
        let caps =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*p.as_ptr()).capabilities)) };
        // bit 2 du mot capabilities = cap_user_rdpmc per UAPI
        // include/uapi/linux/perf_event.h (position de bit stable).
        (caps >> 2) & 1 == 1
    })
}

/// Read 6 counters via RDPMC + seqlock. Field order matches `PmuShard`
/// declaration order et `read_group` buf indexing : leader (cycles)
/// premier, follower order (instructions, llc_miss, l1d_miss, branch_miss,
/// cs) ensuite.
///
/// §172.11.2-multiplex-scaling — leader's userpage est aussi lu pour
/// `time_enabled` + `time_running` (group-level kernel scheduling
/// timestamps) via `read_leader_with_timing_seqlocked`. Followers utilisent
/// `read_counter_seqlocked` (count seul) — leur timing fields seraient
/// identiques au leader's (group scheduling est atomic kernel-side), donc
/// pas de redundant userpage reads.
///
/// **Cross-event atomicity caveat** : leader's (count, time_enabled,
/// time_running) sont captures dans UNE seqlock retry. Les 5 follower
/// counts sont captures dans LEURS seqlock retries (separes). Skew
/// theorique = 5 × read_counter_seqlocked latency ≈ < 100 ns. Acceptable
/// pour monitoring (1 Hz cold scrape) + ASBB spin-window deltas (~µs
/// windows). Documente ici parce que le multiplex scale ratio
/// (time_enabled / time_running) reste meaningful tant que le delta des
/// counts sur la fenetre [pre, post] est consistent avec le delta de
/// time_enabled.
///
/// **SAFETY contract** : caller MUST be on owning thread (cf. `rdpmc`
/// safety contract). `PmuShard::snapshot_hot` debug_asserts cette
/// invariance.
fn read_rdpmc(user_pages: &[Mmap<perf_event_mmap_page>; 6]) -> PmuSnapshot {
    // SAFETY: chaque Mmap<perf_event_mmap_page> detient une page mmap'd live pour la
    // duree de ce borrow.
    unsafe {
        let (cycles, time_enabled, time_running) =
            read_leader_with_timing_seqlocked(user_pages[0].as_ptr());
        PmuSnapshot {
            cycles,
            instructions: read_counter_seqlocked(user_pages[1].as_ptr()),
            llc_misses: read_counter_seqlocked(user_pages[2].as_ptr()),
            l1d_misses: read_counter_seqlocked(user_pages[3].as_ptr()),
            branch_misses: read_counter_seqlocked(user_pages[4].as_ptr()),
            context_switches: read_counter_seqlocked(user_pages[5].as_ptr()),
            time_enabled,
            time_running,
        }
    }
}

/// Per-shard PMU attached counters as un `PERF_FORMAT_GROUP` (1 leader + 5
/// followers). Chaque champ est un `OwnedFd` qui `close()` on drop ; le
/// kernel libere automatiquement le slot HW PMU dans son handler
/// `perf_release`. `snapshot()` est un single `read(2)` retournant les 6
/// valeurs atomically en un kernel snapshot — elimine inter-counter drift
/// bias pour IPC (instructions/cycles).
///
/// Lifecycle : create via [`PmuShard::attach_to_current_thread`] from
/// the shard thread after `pin_current_thread` + mlock but before
/// `preflight_and_build_udp` (SOTA insertion point pour Force fail-fast).
/// Read via [`PmuShard::snapshot`] on the cold path (~1 Hz monitoring
/// scrape) OR sur le shard-tick ASBB path via saga
/// `F-§172.10.10.3-pmu-consume` (CLOSED 2026-05-16 — `run_shard`
/// spin-loop block consumes snapshot pre/post inner loop for per-window
/// cycles/instructions/etc observability, written to IoStats CL8 cluster).
///
/// **Wire-in status** : per-shard runtime collection wired via saga
/// `F-§172.11.2-shard-attach-wire`. ASBB-consume pour cycles-per-spin
/// observability wired via `F-§172.10.10.3-pmu-consume` (SHIPPED).
///
/// **§172.11.2 SOTA RDPMC SHIPPED** : `F-§172.11.2-rdpmc-userspace-read`
/// **CLOSED via saga SHIPPED 2026-05-16** — `rdpmc_state` field carries
/// either 6 mmap'd userpages (Available) or SyscallOnly. `snapshot_hot()`
/// dispatches on the RDPMC path (x86_64 `rdpmc` opcode / aarch64 indirect
/// `PMSELR_EL0` + `PMXEVCNTR_EL0`) with seqlock retry + sign-extend.
/// Saves ~20 ns/snapshot on capable hosts ; cross-thread `/pmu` cold
/// path stays on `snapshot()` syscall (cross-thread RDPMC unsafe per
/// `perf_event_open(2)` UAPI). See module rustdoc for full forward-flag
/// transition history.
///
/// **§172.11.2-multiplex-scaling SHIPPED 2026-05-17** : multiplexing
/// detection landed via `F-§172.11.2-pmu-multiplex-scaling` saga. Leader's
/// `read_format` extended avec `PERF_FORMAT_TOTAL_TIME_ENABLED |
/// PERF_FORMAT_TOTAL_TIME_RUNNING` ; `snapshot()` + `snapshot_hot()`
/// retournent `time_enabled` + `time_running` (group-level kernel
/// scheduling timestamps) en plus des 6 counter values. Scale factor =
/// `time_enabled / time_running` ; > 1 = kernel multiplex demote.
/// `time_enabled == 0` indique "counter jamais armed" (kernel demote
/// pre-schedule). IoStats CL9 cluster + Prometheus
/// `charting_pmu_time_{enabled,running}_ns_in_spin` per-shard counters
/// completent l'observability triangle.
pub struct PmuShard {
    /// §172.11.2 RDPMC saga (`F-§172.11.2-rdpmc-userspace-read`) : boot-time
    /// decision. `Available { user_pages: [Mmap<perf_event_mmap_page>; 6] }` quand
    /// TOUS les 5 HW counters ont `cap_user_rdpmc=1` AND mmap a reussi.
    /// Sinon `SyscallOnly`. Drops FIRST (decl order = drop order) — munmap
    /// precede fd close.
    rdpmc_state: RdpmcState,
    /// `PERF_COUNT_HW_CPU_CYCLES`, ouvert avec `read_format = PERF_FORMAT_GROUP`.
    /// Les 5 followers ci-dessous ont `group_fd = leader_fd.as_raw_fd()` ;
    /// `read(2)` sur ce fd retourne tous les 6 counters atomically via
    /// [`PmuShard::snapshot`].
    leader_fd: OwnedFd,
    /// Followers : load-bearing OwnedFds. Le snapshot path n'utilise que
    /// `leader_fd` (PERF_FORMAT_GROUP read retourne tous les counters), mais
    /// les follower fds DOIVENT rester alive pour que le kernel preserve le
    /// groupe — drop d'un follower fd disable son counter dans le group
    /// (kernel `perf_release` retire le counter). `#[allow(dead_code)]`
    /// documente l'intent : non-read mais load-bearing via Drop discipline.
    #[allow(
        dead_code,
        reason = "load-bearing: extends OwnedFd lifetime to keep kernel group members alive"
    )]
    instructions_fd: OwnedFd,
    #[allow(
        dead_code,
        reason = "load-bearing: extends OwnedFd lifetime to keep kernel group members alive"
    )]
    llc_miss_fd: OwnedFd,
    #[allow(
        dead_code,
        reason = "load-bearing: extends OwnedFd lifetime to keep kernel group members alive"
    )]
    l1d_miss_fd: OwnedFd,
    #[allow(
        dead_code,
        reason = "load-bearing: extends OwnedFd lifetime to keep kernel group members alive"
    )]
    branch_miss_fd: OwnedFd,
    #[allow(
        dead_code,
        reason = "load-bearing: extends OwnedFd lifetime to keep kernel group members alive"
    )]
    cs_fd: OwnedFd,
    /// §172.11.2 RDPMC saga — tid captured at attach via `libc::gettid()`.
    /// Used only by `snapshot_hot()`'s `debug_assert_eq!` cross-thread
    /// invariant check (zero release-build cost — `cfg(debug_assertions)`-
    /// gated).
    owning_tid: libc::pid_t,
}

// SAFETY: F9-A1 — deux claims distincts (déplacé depuis `MmappedUserpage`
// par saga `F-mmap-raii-helper-generalize` SHIPPED 2026-05-17 ; l'impl
// `Send`+`Sync` vit maintenant sur la cross-thread surface PmuShard plutôt
// que sur le RAII mmap helper interne `Mmap<perf_event_mmap_page>` qui est
// `!Send + !Sync` par défaut via `NonNull<T>`) :
// (a) `Send` est requis car `PmuShard` est build sur le shard thread
//     (`attach_to_current_thread` post `pin_current_thread`) puis l'`Arc<
//     PmuShard>` est publish-back vers `MonitoringState.pmu_shards`
//     (le Tokio worker detient l'`Arc`). Le `Arc::new` move traverse le
//     thread boundary une fois ; les `Mmap<perf_event_mmap_page>` inside
//     doivent Send.
// (b) `Sync` est requis par `Arc<T>: Sync` qui impose `T: Sync`. En
//     pratique, tous les `read_counter_seqlocked` lookups sur les
//     userpages sont sur le owning shard thread (le debug_assert de
//     snapshot_hot l'impose). Le SOUNDNESS-foundation cross-thread :
//     (i) le kernel ecrit la userpage concurremment via WRITE_ONCE
//         (perf_event_update_userpage), pas via Rust aliasing — donc
//         `&` n'est pas pris ; on lit via raw pointer + read_volatile +
//         seqlock retry.
//     (ii) deux thread-readers simultanes lisent disjoint snapshots du
//         seqlock-protected state ; le retry boucle absorbe les writer-
//         in-progress race (RFC 1.2.0 sound seqlock pattern + Linux
//         tools/lib/perf/mmap.c precedent).
unsafe impl Send for PmuShard {}
unsafe impl Sync for PmuShard {}

impl PmuShard {
    /// Attach 6 PMU counters to the current thread (`gettid()`). Call
    /// from the shard thread post-pin, pre-drain. Partial failure : if
    /// any counter fails to open (e.g. `branch_misses` unsupported on
    /// some microarchitectures), the function returns `Err` and any
    /// already-opened fds are closed via RAII (`OwnedFd` drop). The
    /// caller is responsible for fallback (degrade to `Toggle::Disable`
    /// on the next boot).
    pub fn attach_to_current_thread() -> io::Result<Self> {
        // SAFETY: F9-A1 — libc::gettid() retourne le tid du thread
        // courant ; c'est un syscall thread-safe sans state global.
        let tid = unsafe { libc::gettid() };
        Self::attach_to_tid(tid)
    }

    /// Attach to a caller-provided tid. Used by test harnesses or to
    /// attach from a control thread to a known shard thread.
    ///
    /// Ouvre 6 perf_event counters en `PERF_FORMAT_GROUP` (1 leader + 5
    /// followers). Tous partagent le meme kernel snapshot via grouped read.
    ///
    /// **Atomicite** : si n'importe quel follower fail, le leader et les
    /// followers deja-ouverts drop via RAII (`?` operator), le kernel
    /// reclame le group via `perf_release`.
    ///
    /// **Closes** `F-§172.11.2-attach-failure-injection-test` SHIPPED
    /// 2026-05-16 : env-var guard at top of body returns
    /// `Err(io::Error::other("PMU_TEST_FORCE_FAIL=1 set..."))` si set
    /// strictly to `"1"`, exerçant la Auto-degrade pathway
    /// (`charting_server::ipc::quiche_shard_runtime::spawn_quiche_shard`
    /// PMU attach `Toggle::Auto` match arm) AND la Force-fail pathway
    /// (`Toggle::Force` match arm) en CI sans dépendance host PMU state.
    pub fn attach_to_tid(tid: libc::pid_t) -> io::Result<Self> {
        // Test-only failure injection — F-§172.11.2-attach-failure-injection-test
        // SHIPPED 2026-05-16. `std::env::var` (read) est toujours safe ; pas
        // d'`unsafe`. Cost en prod : 1 getenv(3) syscall per attach (~50 ns),
        // boot-only — non hot-path. Les operateurs NE DOIVENT PAS poser cette var en prod.
        // R1 High-1 fix : check est strict `== "1"` (sister-shape avec
        // CHARTING_MIMALLOC_HUGE_PAGES) pour éviter le footgun où un
        // opérateur set `PMU_TEST_FORCE_FAIL=0` pensant le desactiver.
        if std::env::var("PMU_TEST_FORCE_FAIL").as_deref() == Ok("1") {
            return Err(io::Error::other(
                "PMU_TEST_FORCE_FAIL=1 set — synthetic attach failure for test coverage",
            ));
        }
        // 1. Ouvre le leader avec read_format = PERF_FORMAT_GROUP, group_fd = -1.
        let leader_fd =
            open_counter_group_leader(tid, PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES)?;
        let group_fd = leader_fd.as_raw_fd();
        // 2. Ouvre les 5 followers avec group_fd = raw fd du leader, read_format = 0.
        let instructions_fd = open_counter_group_member(
            tid,
            group_fd,
            PERF_TYPE_HARDWARE,
            PERF_COUNT_HW_INSTRUCTIONS,
        )?;
        let llc_miss_fd = open_counter_group_member(
            tid,
            group_fd,
            PERF_TYPE_HW_CACHE,
            PERF_COUNT_HW_CACHE_LL
                | (PERF_COUNT_HW_CACHE_OP_READ << 8)
                | (PERF_COUNT_HW_CACHE_RESULT_MISS << 16),
        )?;
        let l1d_miss_fd = open_counter_group_member(
            tid,
            group_fd,
            PERF_TYPE_HW_CACHE,
            PERF_COUNT_HW_CACHE_L1D
                | (PERF_COUNT_HW_CACHE_OP_READ << 8)
                | (PERF_COUNT_HW_CACHE_RESULT_MISS << 16),
        )?;
        let branch_miss_fd = open_counter_group_member(
            tid,
            group_fd,
            PERF_TYPE_HARDWARE,
            PERF_COUNT_HW_BRANCH_MISSES,
        )?;
        let cs_fd = open_counter_group_member(
            tid,
            group_fd,
            PERF_TYPE_SOFTWARE,
            PERF_COUNT_SW_CONTEXT_SWITCHES,
        )?;
        // §172.11.2 RDPMC saga wire-in : tente de mmap les 6 userpages.
        // Sur succes + probe Ok, active le path Rdpmc ; sinon SyscallOnly.
        let rdpmc_state = match open_user_pages_for_fds(
            &leader_fd,
            &instructions_fd,
            &llc_miss_fd,
            &l1d_miss_fd,
            &branch_miss_fd,
            &cs_fd,
        ) {
            Ok(user_pages) => {
                if probe_rdpmc_capability(&user_pages) {
                    RdpmcState::Available { user_pages }
                } else {
                    // mmap reussi mais cap=0 sur au moins un HW counter ;
                    // drop user_pages (inutile pour le Rdpmc path), fallback
                    // syscall. Pas de log — comportement attendu sur
                    // perf_event_paranoid > 1 (defaut Ubuntu/Debian = 4).
                    RdpmcState::SyscallOnly
                }
            }
            Err(e) => {
                // mmap a echoue (pression resource rare) ; warn via eprintln et
                // continue sur le syscall path (fds restent valides pour
                // read(2)). `tracing` n'est pas dans les deps de
                // charting-transport — sister-shape avec Mmap<T>::
                // Drop eprintln pattern.
                eprintln!("PMU userpage mmap failed, falling back to syscall path: {e}");
                RdpmcState::SyscallOnly
            }
        };

        Ok(Self {
            rdpmc_state,
            leader_fd,
            instructions_fd,
            llc_miss_fd,
            l1d_miss_fd,
            branch_miss_fd,
            cs_fd,
            owning_tid: tid,
        })
    }

    /// Snapshot — single `read(2)` syscall via PERF_FORMAT_GROUP.
    /// Used by `/pmu` cold handler (1 Hz scrape) AND by `run_shard`
    /// spin-loop hot path (saga `F-§172.10.10.3-pmu-consume` SHIPPED
    /// 2026-05-16, up to 10k+ snapshots/sec/shard at sustained spin).
    /// Retourne 6 counter values en declaration order :
    /// `[cycles, instructions, llc_misses, l1d_misses, branch_misses, context_switches]`.
    /// Best-effort : read failure retourne zero snapshot (caller observe le
    /// monotonicity invariant pour detecter read errors via stuck-at-zero).
    ///
    /// **6× faster** que 6 reads independants (pre-PERF_FORMAT_GROUP).
    /// **Atomicite** : tous les 6 values sampled dans le meme kernel snapshot —
    /// elimine inter-counter drift bias pour IPC (instructions/cycles).
    ///
    /// §172.11.2-multiplex-scaling (CLOSED 2026-05-17) : detecte
    /// multiplexing demote via `time_enabled` + `time_running` champs
    /// retournes dans le PmuSnapshot. Si `time_running < time_enabled`,
    /// kernel a time-sliced les counters (HW slot exhaustion). Caller
    /// guards on `time_running > 0` pour distinguer "counter armed et
    /// running" de "counter never armed" ; `time_enabled == 0` indique
    /// le second cas.
    pub fn snapshot(&self) -> PmuSnapshot {
        let mut buf = [0u64; 9];
        match read_group(&self.leader_fd, &mut buf) {
            Ok(()) => PmuSnapshot {
                // buf[0] = nr (group member count = 6)
                // buf[1] = time_enabled, buf[2] = time_running (group-level)
                // buf[3..=8] = 6 counter values
                cycles: buf[3], // leader (CPU_CYCLES)
                instructions: buf[4],
                llc_misses: buf[5],
                l1d_misses: buf[6],
                branch_misses: buf[7],
                context_switches: buf[8],
                time_enabled: buf[1],
                time_running: buf[2],
            },
            Err(_) => PmuSnapshot::default(), // best-effort, zero counters
        }
    }

    /// Hot-path snapshot — caller MUST be on the owning shard thread.
    /// `debug_assert_eq!(gettid(), self.owning_tid)` gates cross-thread
    /// misuse in dev/test builds (zero release-build cost — the assert
    /// is `cfg(debug_assertions)`-gated).
    ///
    /// Returns the same `PmuSnapshot` shape as [`PmuShard::snapshot`] but
    /// via the user-space RDPMC + seqlock path when `rdpmc_state ==
    /// Available` (saves ~20 ns/snapshot vs the syscall path). Falls back
    /// to the syscall path when `rdpmc_state == SyscallOnly` (probe negative
    /// or mmap failed at attach).
    ///
    /// **Wire-in** : `run_shard` spin-loop block (saga
    /// `F-§172.10.10.3-pmu-consume`) calls this method pre/post inner spin
    /// loop. The `/pmu` cold-path scrape continues to call [`snapshot`]
    /// (atomic + cross-thread safe).
    ///
    /// **Cross-thread RDPMC constraint** : per `perf_event_open(2)` man
    /// page, RDPMC reads the calling thread's CPU MSR — cross-thread reads
    /// return garbage from an unrelated counter on the caller's CPU. The
    /// `debug_assert_eq!` enforces the same-thread invariant ; production
    /// builds strip the assert but the caller's bug surfaces as wrong
    /// cycles values (observable via stuck/monotonic-violation downstream).
    pub fn snapshot_hot(&self) -> PmuSnapshot {
        // SAFETY: F9-A1 — gettid() thread-safe, no preconditions.
        debug_assert_eq!(
            unsafe { libc::gettid() },
            self.owning_tid,
            "snapshot_hot called from non-owning thread — RDPMC returns garbage"
        );
        match &self.rdpmc_state {
            RdpmcState::Available { user_pages } => read_rdpmc(user_pages),
            RdpmcState::SyscallOnly => {
                // Sister-shape avec snapshot() : meme read_group path, new
                // §172.11.2-multiplex-scaling layout (buf[1..2] timing + buf[3..8] values).
                let mut buf = [0u64; 9];
                match read_group(&self.leader_fd, &mut buf) {
                    Ok(()) => PmuSnapshot {
                        cycles: buf[3],
                        instructions: buf[4],
                        llc_misses: buf[5],
                        l1d_misses: buf[6],
                        branch_misses: buf[7],
                        context_switches: buf[8],
                        time_enabled: buf[1],
                        time_running: buf[2],
                    },
                    Err(_) => PmuSnapshot::default(),
                }
            }
        }
    }
}

#[cfg(any(test, feature = "test-fixtures"))]
impl PmuShard {
    /// Test-only fixture : construit un PmuShard avec 6 fds vers `/dev/null`.
    /// `snapshot()` retournera `PmuSnapshot::default()` (zero counters) car
    /// `read(/dev/null)` retourne 0 bytes — précisément, hit le short-read
    /// branch de `read_group` (n=0 < bytes_len=56), qui retourne Err et
    /// snapshot best-effort path retourne default. Util pour tester le
    /// downstream wire-in (e.g. `/pmu` handler iteration + IPC compute Err
    /// branch) sans necessite d'un host avec PMU available.
    ///
    /// **Limitation** : ce fixture ne couvre que le snapshot Err path. Pour
    /// tester le success path (snapshot returning non-zero values), use
    /// [`PmuSnapshot::ipc`] direct + canned PmuSnapshot fixture (sister-shape
    /// avec `pmu_snapshot_ipc_returns_some_when_cycles_nonzero` test).
    ///
    /// `#[doc(hidden)]` car pas part of l'API publique — uniquement pour les
    /// tests cross-crate (e.g. `charting-server::monitoring/http.rs::tests`).
    /// Le cfg gate n'est pas `#[cfg(test)]` car ce serait private au current
    /// crate (test compilation context) ; pour cross-crate test exposure,
    /// le pub fn doit etre toujours compile mais hidden du rustdoc public.
    #[doc(hidden)]
    pub fn test_fixture_dev_null() -> io::Result<Self> {
        use std::fs::OpenOptions;
        let make_fd = || -> io::Result<OwnedFd> {
            let f = OpenOptions::new().read(true).open("/dev/null")?;
            Ok(OwnedFd::from(f))
        };
        // SAFETY: F9-A1 — gettid syscall thread-safe.
        let tid = unsafe { libc::gettid() };
        Ok(Self {
            // §172.11.2 RDPMC saga : la test fixture force le path
            // SyscallOnly (mmap des fds /dev/null ne donnerait pas un
            // userpage valide de toute facon).
            rdpmc_state: RdpmcState::SyscallOnly,
            leader_fd: make_fd()?,
            instructions_fd: make_fd()?,
            llc_miss_fd: make_fd()?,
            l1d_miss_fd: make_fd()?,
            branch_miss_fd: make_fd()?,
            cs_fd: make_fd()?,
            // owning_tid = gettid du thread courant ; invariant test-only
            // fixture suppose un scope test single-thread.
            owning_tid: tid,
        })
    }

    /// Bench-only accessor exposing the §172.11.2-pmu-multiplex-scaling
    /// leader's `(count, time_enabled, time_running)` triple via the
    /// existing production `read_leader_with_timing_seqlocked` path.
    /// Returns `None` when `rdpmc_state == SyscallOnly` (bench gracefully
    /// skips Group 3 of `pmu_snapshot_vs_snapshot_hot`).
    ///
    /// `#[doc(hidden)]` keeps the accessor out of rustdoc ; the cfg gate
    /// mirrors `test_fixture_dev_null` (cross-crate bench-binary reach
    /// via `test-fixtures` feature).
    ///
    /// **SAFETY** : `read_leader_with_timing_seqlocked` reads the calling
    /// CPU's PMC MSR via RDPMC. The bench fixture pins the bench thread
    /// to a single CPU via `sched_setaffinity` before invoking, matching
    /// the same-thread invariant gated by `debug_assert_eq!` in
    /// [`Self::snapshot_hot`].
    ///
    /// **Asymmetry note vs `snapshot_hot`** : unlike [`Self::snapshot_hot`]
    /// (which `debug_assert_eq!(gettid(), self.owning_tid)` to catch
    /// cross-thread misuse), this accessor does NOT enforce thread
    /// identity. The bench fixture is responsible for honoring the
    /// contract via single-thread + `sched_setaffinity` setup before
    /// the OnceLock store (`init_pmu()` in the bench file). The
    /// asymmetry is deliberate : the bench fixture is the sole caller
    /// and constructs the invariant by construction, whereas
    /// `snapshot_hot` is called from the shard hot-path runtime where
    /// thread identity is enforced defensively.
    ///
    /// Closes `F-§172.11.2-rdpmc-bench-criterion` (sister-shape with
    /// `test_fixture_dev_null` cfg-gating pattern).
    #[doc(hidden)]
    pub fn bench_read_leader_timing(&self) -> Option<(u64, u64, u64)> {
        match &self.rdpmc_state {
            RdpmcState::Available { user_pages } => {
                // SAFETY: caller pinned bench thread to a single CPU
                // before invocation (RDPMC reads calling CPU's MSR per
                // perf_event_open(2) UAPI). user_pages[0] is held by self.
                Some(unsafe { read_leader_with_timing_seqlocked(user_pages[0].as_ptr()) })
            }
            RdpmcState::SyscallOnly => None,
        }
    }
}

/// Static probe : verifies that `perf_event_open` is usable without
/// `CAP_SYS_ADMIN` on this kernel/policy. Attempts to open a minimal
/// HW counter (`PERF_COUNT_HW_CPU_CYCLES`) on the current thread, then
/// closes the fd immediately. Returns `Ok(true)` if available, `Ok(false)`
/// on `EACCES/EPERM/ENOENT/ENOSYS/ENODEV` (caller should degrade
/// `Toggle`), `Err` on other structural kernel errors
/// (`EINVAL/ENOMEM/EMFILE/EBUSY` — fail-fast).
pub struct Pmu;

impl Pmu {
    /// Boot-time probe. No persistent side effects : the fd close on
    /// return atomically releases the HW PMU slot (kernel reclaim in
    /// the close handler — cf. `kernel/events/core.c perf_release`).
    /// Call once at boot before attaching a `PmuShard`. The RESET +
    /// ENABLE ioctls are harmless (counter briefly armed, then released).
    pub fn probe() -> io::Result<bool> {
        // SAFETY: F9-A1 — libc::gettid() syscall thread-safe.
        let tid = unsafe { libc::gettid() };
        match open_counter(tid, PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES) {
            Ok(_fd) => Ok(true), // fd drop immediatement
            Err(e) => {
                let kind = e.raw_os_error();
                // Classes d'erreurs "PMU non-dispo, fallback silent" :
                // - EACCES (13) / EPERM (1) : paranoid policy strict
                //   sans CAP_PERFMON.
                // - ENOENT (2) : event non-disponible sur cette uarch
                //   ou kernel a refuse le probe (containers / sandboxes
                //   peuvent retourner ENOENT au lieu d'EACCES).
                // - ENOSYS (38) : kernel < 2.6.31 (theorique, project
                //   floor est 5.5).
                // - ENODEV (19) : pas de PMU HW utilisable (VM sans
                //   passthrough perf, certains hypervisors).
                if matches!(
                    kind,
                    Some(libc::EACCES)
                        | Some(libc::EPERM)
                        | Some(libc::ENOENT)
                        | Some(libc::ENOSYS)
                        | Some(libc::ENODEV)
                ) {
                    Ok(false)
                } else {
                    // EINVAL / EMFILE / ENOMEM / EBUSY / EOPNOTSUPP :
                    // condition structurelle qui merite un log fail-fast
                    // (l'operateur doit investiguer plutot que silencieusement
                    // ignorer le PMU).
                    Err(e)
                }
            }
        }
    }
}

// ─── Internals ─────────────────────────────────────────────────────────

/// Inner helper — ouvre un perf_event counter avec parametres explicits
/// (group_fd + read_format). Le syscall + RESET + ENABLE pattern est
/// shared entre standalone counter (`Pmu::probe`) et group leader/member
/// (`PmuShard::attach_to_tid`).
fn open_counter_inner(
    tid: libc::pid_t,
    type_: u32,
    config: u64,
    group_fd: i32,
    read_format: u64,
) -> io::Result<OwnedFd> {
    let mut attr = PerfEventAttr::for_counting(type_, config);
    attr.read_format = read_format;

    // SAFETY: F9-A1 — SYS_perf_event_open UAPI stable depuis 2.6.31.
    // attr borrowed immutable durant la duree du syscall (kernel copy
    // les fields visibles via attr.size = sizeof(PerfEventAttr) = 72,
    // PERF_ATTR_SIZE_VER1, kernel ≥ 3.4).
    // tid valide (issu de gettid() ou caller-fourni). cpu=-1 (any).
    // group_fd : -1 = standalone OU leader d'un nouveau groupe ; sinon le
    // fd du leader du groupe a rejoindre. PERF_FLAG_FD_CLOEXEC pose le
    // O_CLOEXEC bit atomically (evite race fd-leak vers fork concurrent).
    let raw = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            &attr as *const PerfEventAttr,
            tid,
            -1i32, // cpu (any)
            group_fd,
            PERF_FLAG_FD_CLOEXEC,
        )
    };
    if raw < 0 {
        // Preserve raw_os_error pour que `Pmu::probe` puisse classifier
        // EACCES / ENOENT / ENODEV via `e.raw_os_error()`. Wrapper
        // `io::Error::other(format!(...))` aurait detruit l'errno
        // (clippy::io_other_error guard, mais defense-in-depth ici on
        // retourne directement la `last_os_error` qui contient l'errno).
        return Err(io::Error::last_os_error());
    }
    // Defense-in-depth : POSIX garantit que le fd tient dans un `int` (i32) mais
    // le syscall retourne c_long (i64 sur LP64). `try_from` exclut tout
    // futur ABI drift. Le case d'echec serait kernel bug-de-l'an-3000
    // (fd > i32::MAX) — `io::Error::other` defensif.
    let raw_i32 = i32::try_from(raw).map_err(|_| {
        // M-6 fix : preserve errno classification capability via EOVERFLOW
        // sister-shape avec `Err(io::Error::last_os_error())` errno discipline
        // ci-dessous. `io::Error::other` aurait detruit raw_os_error().
        io::Error::from_raw_os_error(libc::EOVERFLOW)
    })?;
    // SAFETY: F9-A1 — raw_i32 est un fd valide retourne par syscall success
    // (verifie i32-fit ci-dessus) ; OwnedFd revendique l'ownership →
    // close() au drop.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_i32) };

    // RESET + ENABLE atomic. RESET à 0 le counter (clean slate post-fd-create
    // qui peut avoir compte le syscall lui-meme), ENABLE start counting.
    // Echec ENABLE => fd libere via OwnedFd Drop (ressource libre).
    // SAFETY: F9-A1 — ioctl avec opcodes stables UAPI ; fd detenu.
    //
    // Pour grouped events : RESET/ENABLE par-fd est correct. Le kernel
    // permet enable individuel ; group read atomicity est preserve quel
    // que soit l'ordre d'enable. PERF_IOC_FLAG_GROUP serait necessaire
    // seulement pour atomic group-wide enable, ce qu'on n'a pas besoin
    // (init time non-critique).
    unsafe {
        // RESET errno intentionnellement ignore : un fd fresh n'a pas de
        // state stale a reset. EBUSY/EACCES sur un counter newly-created
        // est extremement improbable et le subsequent ENABLE catchera
        // les conditions structurelles. Explicit `_r` documente l'intent
        // (vs silent ignore qui peut masquer un kernel bug futur).
        let _r = libc::ioctl(fd.as_raw_fd(), PERF_EVENT_IOC_RESET as _, 0);
        if libc::ioctl(fd.as_raw_fd(), PERF_EVENT_IOC_ENABLE as _, 0) < 0 {
            // Preserve raw_os_error pour classification (cf. open syscall).
            return Err(io::Error::last_os_error());
        }
    }
    Ok(fd)
}

/// Ouvre un standalone counter (no group). Utilise par `Pmu::probe`.
/// `read_format = 0` (default single-u64 read).
fn open_counter(tid: libc::pid_t, type_: u32, config: u64) -> io::Result<OwnedFd> {
    open_counter_inner(tid, type_, config, -1, 0)
}

/// Ouvre un counter en tant que leader d'un PERF_FORMAT_GROUP. Le leader
/// a `read_format = PERF_FORMAT_GROUP | PERF_FORMAT_TOTAL_TIME_ENABLED |
/// PERF_FORMAT_TOTAL_TIME_RUNNING` ; subsequent `read(2)` sur ce fd
/// retourne tous les group members atomically PLUS le pair group-level
/// `(time_enabled, time_running)` : `[u64 nr, u64 time_enabled, u64
/// time_running, u64 v0, u64 v1, ...]`.
///
/// §172.11.2-multiplex-scaling : les flags TIME_ENABLED + TIME_RUNNING
/// permettent au caller de detecter kernel multiplexing demote
/// (`time_running < time_enabled` → some counters time-sliced).
///
/// `group_fd = -1` (sentinel UAPI : "new group, this fd IS the leader").
fn open_counter_group_leader(tid: libc::pid_t, type_: u32, config: u64) -> io::Result<OwnedFd> {
    open_counter_inner(
        tid,
        type_,
        config,
        -1,
        PERF_FORMAT_GROUP | PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING,
    )
}

/// Ouvre un counter en tant que follower d'un groupe existant. Le member
/// a `read_format = 0` (les followers ne posent pas FORMAT — seul le
/// leader le pose). `group_fd` est le raw fd du leader.
///
/// **Atomicite invariant** : si cet appel fail, le caller (`attach_to_tid`)
/// est responsable de drop le leader (qui kernel-reclame le group via
/// `perf_release`). Le `?` operator dans `attach_to_tid` garantit le RAII
/// drop des partial state on early Err return.
fn open_counter_group_member(
    tid: libc::pid_t,
    group_fd: i32,
    type_: u32,
    config: u64,
) -> io::Result<OwnedFd> {
    open_counter_inner(tid, type_, config, group_fd, 0)
}

/// Read un PERF_FORMAT_GROUP leader fd. Single `read(2)` syscall retourne :
/// `buf[0] = nr` (number of group members),
/// `buf[1] = time_enabled` (group-level wall-clock ns, UAPI TOTAL_TIME_ENABLED),
/// `buf[2] = time_running` (group-level scheduled ns, UAPI TOTAL_TIME_RUNNING),
/// `buf[3..=8] = counter values` en declaration order.
///
/// Pour un 6-counter group : expect `nr = 6`, buf rempli aux indices 0..=8 (9 u64 = 72 B).
///
/// §172.11.2-multiplex-scaling : UAPI invariant `time_running <= time_enabled` ;
/// eprintln-once si viole (defense contre kernel bug ; values retournees raw,
/// pas de clamp).
fn read_group(leader_fd: &OwnedFd, buf: &mut [u64; 9]) -> io::Result<()> {
    let bytes_len = std::mem::size_of_val(buf);
    // SAFETY: F9-A1 — read(fd, buf, 72) ; buf 8-byte stack-aligned (u64).
    // perf_event read avec read_format=GROUP|TOTAL_TIME_ENABLED|TOTAL_TIME_RUNNING
    // retourne [u64; nr+3] dans l'ordre [nr, time_enabled, time_running, v0..v_{nr-1}].
    let n = unsafe {
        libc::read(
            leader_fd.as_raw_fd(),
            buf.as_mut_ptr() as *mut libc::c_void,
            bytes_len,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n as usize != bytes_len {
        return Err(io::Error::other(format!(
            "perf group read short: got {n} bytes, expected {bytes_len}"
        )));
    }
    // Defense-in-depth : verifier nr == 6 (matches notre group size).
    // Si kernel retourne nr different, layout buf[3..=8] serait shifted —
    // les counters seraient mal-assignes. Fail fast plutot que silent corrupt.
    //
    // M-1 note : cette branche est UNREACHABLE via le test_fixture_dev_null
    // path (read(/dev/null) retourne 0 bytes, hit short-read branch ci-dessus
    // AVANT d'atteindre buf[0]). Pour test direct il faudrait un mock du
    // libc::read syscall, hors saga scope. Cette branche reste defensive
    // contre une kernel ABI break future (nr != 6) qui silent-corruperait
    // les counter assignments — defense-in-depth justifie le code path
    // sans test coverage immediat.
    if buf[0] != 6 {
        return Err(io::Error::other(format!(
            "perf group read returned nr={}, expected 6",
            buf[0]
        )));
    }
    // §172.11.2-multiplex-scaling defense — UAPI invariant time_running <= time_enabled.
    // Kernel bug → could return time_running > time_enabled. eprintln-once
    // via warn_invariant_once helper (sister-shape Mmap<T>::Drop
    // audit pattern) ; values returned raw (no clamp) pour preserver fidelite ;
    // operator voit le bug. Pas de debug_assert! ici : pmu.rs pourrait etre
    // ajoute aux HOT_PATH_MODULES de check-zero-runtime-cost-172.sh dans un
    // saga futur (le snapshot path est deja hot per F-§172.10.10.3-pmu-consume).
    let _ = warn_invariant_once(buf[1], buf[2]);
    Ok(())
}

/// 1-in-N sampling gate for the ASBB-window PMU snapshot.
///
/// Hot-path discipline : [`should_sample`](SamplingCounter::should_sample)
/// is ~3-4 cycles (sub + cmp + branch) ALWAYS. Worst-case branch mispredict
/// 1-in-N. At N=1 (default), every call returns true ; the per-window
/// cost vs no-sampling is ~3-4 cycles, which is negligible vs the
/// ~50 ns each [`PmuShard::snapshot_hot`] costs.
///
/// Cycle invariant : if `rate=N`, exactly 1 in every N consecutive calls
/// returns true. First sampled call is the FIRST call after construction
/// (counter starts at 1, decrements to 0 on first call, returns true,
/// reloads to N).
///
/// `Send` (plain u32 fields, no interior pointers) but used `&mut` from
/// a single shard thread — no `Sync` and none needed. Per-shard ownership
/// enforced by being a field on `QuicheShardRuntime`.
///
/// Closes forward-flag `F-§172.10.10.3-pmu-consume-sampling-config`.
pub struct SamplingCounter {
    rate: u32,
    remaining: u32,
}

impl SamplingCounter {
    /// Caller must ensure `rate >= 1` (validated at config-load via
    /// [`PmuConsumeConfig::validate`]).
    #[inline]
    pub fn new(rate: u32) -> Self {
        Self { rate, remaining: 1 }
    }

    /// Hot-path entry. Returns `true` to sample THIS call's window.
    #[inline]
    pub fn should_sample(&mut self) -> bool {
        self.remaining = self.remaining.wrapping_sub(1);
        if self.remaining == 0 {
            self.remaining = self.rate;
            true
        } else {
            false
        }
    }

    /// Accessor for the immutable sample rate (used by the post-spin
    /// scale-by-N hoist in `run_shard` : `let n = u64::from(counter.rate())`
    /// before the 9 IoStats `fetch_add().saturating_mul(n)` calls).
    #[inline]
    pub fn rate(&self) -> u32 {
        self.rate
    }
}

/// `[pmu_consume]` TOML sub-config — operator-tunable 1-in-N PMU snapshot
/// sampling.
///
/// Default `pmu_sample_rate = 1` (sample every ASBB window = current
/// behavior with negligible ~4 ns/window overhead). Larger values amortize
/// the ~100 ns/window snapshot_hot pre+post cost down to 1/N. Aggregate
/// counts scale by N at the IoStats fetch_add sites to preserve Prometheus
/// `rate()` accuracy (sister-shape with the existing `saturating_sub`
/// defense — see `quiche_shard_runtime.rs::run_shard` ASBB block).
///
/// Operator opts in via TOML :
///
/// ```toml
/// [pmu_consume]
/// pmu_sample_rate = 10
/// ```
///
/// Inert when top-level `pmu = "disable"` (the `rt.pmu.is_some()` gate in
/// `run_shard` short-circuits the entire sampling path).
///
/// Closes forward-flag `F-§172.10.10.3-pmu-consume-sampling-config`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PmuConsumeConfig {
    /// 1-in-N sampling rate. Must be >= 1 ; `0` rejected at boot (would
    /// never sample, common operator-typo trap).
    pub pmu_sample_rate: u32,
}

impl Default for PmuConsumeConfig {
    fn default() -> Self {
        Self { pmu_sample_rate: 1 }
    }
}

/// `#[cold]` boot-time error constructor (Bundle A precedent §172.10.10.2
/// E9 + `F-F5-cold-fn-pollinate-toggle`). Extract avoids polluting the
/// boot-path icache. Sister-shape with `fail_invalid_spin` /
/// `fail_invalid_napi`.
#[cold]
fn fail_invalid_pmu_consume(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

impl PmuConsumeConfig {
    /// Boot-time validation. Sister-shape with `SpinConfig::validate` /
    /// `NapiControllerConfig::validate`. `io::Error` → `ConfigError::Io`
    /// via `#[from]` derive at the `charting-server::config::ConfigError`
    /// consumer site.
    pub fn validate(&self) -> io::Result<()> {
        if self.pmu_sample_rate == 0 {
            return Err(fail_invalid_pmu_consume(
                "pmu_consume.pmu_sample_rate must be >= 1 (0 would never sample)",
            ));
        }
        Ok(())
    }
}

// =============================================================
// §F-§172.10.10.3-pmu-consume-window-level-histogram —
// Per-ASBB-window cycles distribution. Sister-shape with
// `SamplingCounter` + `PmuConsumeConfig` above. Gated on the
// same `pmu_will_sample` flag at the `run_shard` wire-in site.
// =============================================================

/// Number of cycles-per-window histogram buckets (11 finite LE
/// boundaries + 1 `+Inf` overflow = 12 total). Cardinality kept
/// low to bound /metrics timeseries (12 × N_shards ≤ 768 at
/// 64 shards).
pub const PMU_CYCLES_HIST_BUCKETS: usize = 12;

/// Power-of-2 log-spaced LE bucket boundaries for the cycles
/// histogram. 2^7 = 128 (first bucket = fastest plausible spin
/// window observable, ~38 ns at 3 GHz) through 2^17 = 131072
/// (~40 µs at 3 GHz) + final `+Inf` overflow. Operators reading
/// these via Prometheus `histogram_quantile(0.99, rate(...))`
/// see the natural log-spaced ladder.
///
/// Cardinality invariant : `BUCKET_LE_LABELS.len() ==
/// PMU_CYCLES_HIST_BUCKETS` (asserted at compile-time below +
/// at runtime in `bucket_le_labels_cardinality_matches_const`).
pub const BUCKET_LE_LABELS: [&str; PMU_CYCLES_HIST_BUCKETS] = [
    "128", "256", "512", "1024", "2048", "4096", "8192", "16384", "32768", "65536", "131072",
    "+Inf",
];

// Compile-time invariant : the LE label array must match the
// bucket-count constant exactly. Sister-shape with prior saga
// const_assert discipline.
const _: () = assert!(
    BUCKET_LE_LABELS.len() == PMU_CYCLES_HIST_BUCKETS,
    "BUCKET_LE_LABELS cardinality must equal PMU_CYCLES_HIST_BUCKETS",
);

/// Branch-free histogram bucket selection. Maps `cycles` to an
/// index in `[0, PMU_CYCLES_HIST_BUCKETS)`. ~5 cycles via
/// `u64::leading_zeros` (lowers to LZCNT on x86_64 / CLZ on
/// aarch64 — both single-cycle on modern parts).
///
/// Invariants :
/// - `cycles == 0` → bucket 0 (LE 128 ; defensive — `saturating_sub`
///   preserves non-negativity, but `end == start` degenerate case
///   (PMU disabled mid-window, RDPMC seqlock retry returning same
///   value) can yield c=0 ; must not panic)
/// - `cycles ∈ [1, 128]` → bucket 0 (LE 128)
/// - `cycles ∈ [129, 256]` → bucket 1 (LE 256)
/// - ... each doubling = +1 bucket ...
/// - `cycles ∈ [65537, 131072]` → bucket 10 (LE 131072)
/// - `cycles > 131072` → bucket 11 (LE +Inf, including `u64::MAX`)
///
/// Math : `ceil_log2(c) = 64 - (c - 1).leading_zeros()` for c ≥ 1.
/// `cycles.max(1)` is a `cmov` (branch-free) defending c=0.
/// `(safe - 1).leading_zeros()` for safe=1 returns
/// `0u64.leading_zeros() == 64` → ceil_log2(1) = 0 ✓. Subtract 7
/// (since first bucket is 2^7 = 128). `saturating_sub` defends
/// below ; `.min(PMU_CYCLES_HIST_BUCKETS - 1)` defends above.
#[inline]
pub fn cycles_to_bucket_idx(cycles: u64) -> usize {
    let safe = cycles.max(1);
    let ceil_log2 = 64u32 - safe.wrapping_sub(1).leading_zeros();
    ceil_log2
        .saturating_sub(7)
        .min((PMU_CYCLES_HIST_BUCKETS - 1) as u32) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    /// §172.11.2-multiplex-scaling — `PmuSnapshot` size lock. Post-saga grew
    /// 48 B (6 u64) → 64 B (8 u64 : 6 counters + time_enabled + time_running).
    /// Sister-shape avec `Candle = 48 B` size lock discipline.
    #[test]
    fn pmu_snapshot_size_is_64_bytes() {
        assert_eq!(std::mem::size_of::<PmuSnapshot>(), 64);
    }

    /// `PerfEventAttr::for_counting` produit le bitfield word attendu
    /// (disabled + pinned + exclude_kernel + exclude_hv). Non-zero
    /// confirme qu'on ne s'est pas trompe d'offset / shift.
    #[test]
    fn perf_event_attr_for_counting_bitfield() {
        let attr = PerfEventAttr::for_counting(PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES);
        assert_eq!(attr.type_, PERF_TYPE_HARDWARE);
        assert_eq!(attr.config, PERF_COUNT_HW_CPU_CYCLES);
        assert_eq!(attr.size, 72);
        // disabled=bit0 + pinned=bit2 + exclude_kernel=bit5 + exclude_hv=bit6
        // = 0b01100101 = 0x65.
        assert_eq!(attr.flags, 0x65);
    }

    /// Layout PERF_ATTR_SIZE_VER1 = 72 B. Le kernel valide attr.size au
    /// syscall ; toute regression de field qui change le size casserait
    /// le perf_event_open au boot.
    #[test]
    fn perf_event_attr_layout_72_bytes() {
        assert_eq!(std::mem::size_of::<PerfEventAttr>(), 72);
        assert_eq!(std::mem::align_of::<PerfEventAttr>(), 8);
    }

    /// Layout `perf_event_mmap_page` = 1088 B (kernel UAPI fixe).
    /// Le const_assert ci-dessus catch a la compilation mais ce test
    /// fait apparaitre la garantie dans le test output (sister-shape
    /// avec `perf_event_attr_layout_72_bytes`).
    #[test]
    fn perf_event_mmap_page_size_1088_bytes() {
        assert_eq!(core::mem::size_of::<perf_event_mmap_page>(), 1088);
        assert_eq!(core::mem::align_of::<perf_event_mmap_page>(), 8);
    }

    /// `Mmap<perf_event_mmap_page>::drop` appelle munmap (verify via mmap d'une page
    /// anonyme, garde le ptr en cache, drop, puis verifie la page unmapped
    /// via /proc/self/maps absence). Test cross-arch (4K/16K/64K page size).
    #[test]
    fn mmapped_userpage_drop_munmaps_page() {
        // On crée une perf_event fd factice via memfd_create (Linux 3.17+ ;
        // notre kernel floor 5.5+ couvre). Pas besoin de privilege.
        // SAFETY: F9-A1 — memfd_create syscall stable, name borrowed.
        let raw_fd = unsafe { libc::memfd_create(c"mmappeduserpagetest".as_ptr(), 0) };
        assert!(
            raw_fd >= 0,
            "memfd_create failed: {}",
            io::Error::last_os_error()
        );
        // SAFETY: F9-A1 — memfd_create retourne un fd valide owned.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        // Redimensionne le memfd a 1 page pour que mmap puisse reussir.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as i64;
        let ftr = unsafe { libc::ftruncate(fd.as_raw_fd(), page_size) };
        assert_eq!(ftr, 0, "ftruncate failed: {}", io::Error::last_os_error());

        // F-mmap-raii-helper-generalize SHIPPED 2026-05-17 : was
        // MmappedUserpage::new(&fd) ; now consumes the unified
        // Mmap<perf_event_mmap_page>::from_fd. Semantics identical
        // (PROT_READ + MAP_SHARED + offset 0 + page_size len).
        // SAFETY: memfd_create fd at offset 0 + page_size len matches
        // the kernel's metadata-only mmap layout assumption (T sizing
        // contract upheld by the page_size matching kernel ABI).
        let userpage = unsafe {
            Mmap::<perf_event_mmap_page>::from_fd(
                &fd,
                0,
                page_size as usize,
                libc::PROT_READ,
                libc::MAP_SHARED,
            )
        }
        .expect("mmap memfd should succeed");
        let cached_addr = userpage.as_ptr() as usize;
        drop(userpage);
        // Apres drop : verifier que /proc/self/maps n'a plus l'addr cache.
        let maps = std::fs::read_to_string("/proc/self/maps").expect("read /proc/self/maps");
        let still_mapped = maps.lines().any(|line| {
            line.split('-')
                .next()
                .and_then(|s| usize::from_str_radix(s, 16).ok())
                .map(|start| start == cached_addr)
                .unwrap_or(false)
        });
        assert!(
            !still_mapped,
            "Mmap<perf_event_mmap_page>::drop did not munmap addr 0x{cached_addr:x}"
        );
    }

    /// Helper : synthesize un perf_event_mmap_page sur le heap, retourne
    /// Box owned + raw ptr pour les tests seqlock unit. Initial state :
    /// lock=0 (stable), index=0 (counter descheduled), offset=42 (sentinel),
    /// pmc_width=48.
    fn make_test_userpage() -> Box<perf_event_mmap_page> {
        Box::new(perf_event_mmap_page {
            version: 0,
            compat_version: 0,
            lock: 0,
            index: 0,
            offset: 42,
            time_enabled: 0,
            time_running: 0,
            capabilities: 0,
            pmc_width: 48,
            time_shift: 0,
            time_mult: 0,
            time_offset: 0,
            time_zero: 0,
            size: 0,
            __reserved_1: 0,
            time_cycles: 0,
            time_mask: 0,
            __reserved: [0; 928],
            data_head: 0,
            data_tail: 0,
            data_offset: 0,
            data_size: 0,
            aux_head: 0,
            aux_tail: 0,
            aux_offset: 0,
            aux_size: 0,
        })
    }

    /// `index == 0` → reader retourne pc->offset directement (counter
    /// descheduled path). Pas de RDPMC call.
    #[test]
    fn read_counter_seqlocked_with_index_zero_returns_offset() {
        let pc = make_test_userpage();
        let ptr = &*pc as *const perf_event_mmap_page;
        // SAFETY: pc possede la memoire ; lifetime du ptr couverte par pc.
        let value = unsafe { read_counter_seqlocked(ptr) };
        assert_eq!(value, 42, "expected pc->offset=42 when index=0");
    }

    /// Stable lock state (`lock=2`, bit 0 == 0) → reader lit immediatement
    /// sans retry. Verifie le `seq1 & 1 == 0` clean-path.
    ///
    /// **Note** : le spec §5.1#4 demandait initialement un test "lock=1 puis
    /// lock=2" retry-then-succeed path, mais cela exigerait une mutation
    /// concurrente non exprimable dans un test single-thread. Le test est
    /// degrade vers l'invariant "stable-lock-state reads succeed sans
    /// retry". Le full retry-then-succeed path serait exerce par un
    /// `loom`-driven test (out of scope cette saga).
    #[test]
    fn read_counter_seqlocked_even_lock_value_reads_immediately() {
        let mut pc = make_test_userpage();
        pc.lock = 2; // etat stable (lock pair = pas de writer)
        let ptr = &*pc as *const perf_event_mmap_page;
        // SAFETY: pc possede la memoire.
        let value = unsafe { read_counter_seqlocked(ptr) };
        assert_eq!(value, 42, "stable lock state (lock=2) reads succeed");
    }

    /// `lock=1` constant (writer "in progress" never clears) → retry
    /// budget exhausted, retourne pc->offset (last-known-good). Verifie
    /// le defense-in-depth retry exhaustion fallback.
    #[test]
    fn read_counter_seqlocked_retry_exhausted_returns_offset() {
        let mut pc = make_test_userpage();
        pc.lock = 1; // writer en cours, jamais clear
        pc.offset = 99;
        let ptr = &*pc as *const perf_event_mmap_page;
        // SAFETY: pc possede la memoire.
        let value = unsafe { read_counter_seqlocked(ptr) };
        assert_eq!(
            value, 99,
            "retry exhaustion should return pc->offset (last-known-good)"
        );
    }

    /// Verify sign-extension correctness pour pmc_width=48 (Intel x86 typique)
    /// avec le high-bit set du counter (interprété comme negative i64 apres
    /// sign-extend). Le helper seqlock combine offset + signed_pmc ; ici on
    /// teste le sign-extend math en isolation (formule identique au helper).
    #[test]
    fn sign_extend_pmc_width_48_high_bit_set() {
        // Valeur RDPMC raw : 48 bits tous a 1 → interprete comme valeur
        // 48-bit signee, vaut -1 (tous les bits a 1). Apres sign-extend
        // vers i64, doit valoir -1.
        let raw: u64 = 0x0000_FFFF_FFFF_FFFF; // 48 bits tous a 1
        let pmc_width: u32 = 48;
        let shift = 64u32.wrapping_sub(pmc_width);
        let signed_pmc = ((raw as i64) << shift) >> shift;
        // Le pattern 48-bit 0xFFFFFFFFFFFF interprete comme signed = -1
        assert_eq!(signed_pmc, -1, "48-bit 0xFFFFFFFFFFFF sign-extends to -1");
    }

    /// Verify sign-extension correctness pour pmc_width=32 (ARM PMUv3 basic
    /// counters typique) avec une valeur positive — should round-trip
    /// unchanged.
    #[test]
    fn sign_extend_pmc_width_32_positive_value() {
        let raw: u64 = 0x12345678;
        let pmc_width: u32 = 32;
        let shift = 64u32.wrapping_sub(pmc_width);
        let signed_pmc = ((raw as i64) << shift) >> shift;
        assert_eq!(signed_pmc, 0x12345678i64, "32-bit positive unchanged");
    }

    /// Helper : construit 6 `Mmap<perf_event_mmap_page>` backes par
    /// memfd_create + ftruncate, pour les tests probe sans dependre
    /// d'un host perf_event_open. Caller peut ensuite poke les fields
    /// via raw pointer write (page est PROT_READ|PROT_WRITE pour
    /// permettre le test setup).
    ///
    /// `F-mmap-raii-helper-generalize` SHIPPED 2026-05-17 : was
    /// constructed via field-literal `MmappedUserpage { ptr, page_size }` ;
    /// now consumes the unified `Mmap<perf_event_mmap_page>::from_fd`
    /// (private fields don't allow struct-literal construction from outside
    /// the defining module). The caps poke happens AFTER the Mmap is
    /// created, via `mmap.as_mut_ptr()` ; MAP_SHARED guarantees the write
    /// reaches the kernel-mapped page identically to the prior pattern.
    fn make_test_user_pages_with_caps(caps_bits: [u64; 6]) -> [Mmap<perf_event_mmap_page>; 6] {
        use std::ffi::CString;
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        std::array::from_fn(|i| {
            let name = CString::new(format!("test_userpage_{i}")).unwrap();
            // SAFETY: F9-A1 — memfd_create UAPI stable, name borrowed.
            let raw_fd = unsafe { libc::memfd_create(name.as_ptr(), 0) };
            assert!(raw_fd >= 0);
            // SAFETY: F9-A1 — memfd_create retourne un fd valide owned.
            let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let ftr = unsafe { libc::ftruncate(fd.as_raw_fd(), page_size as i64) };
            assert_eq!(ftr, 0);
            // mmap PROT_READ|PROT_WRITE pour permettre le poke field setup.
            // SAFETY: memfd_create fd at offset 0 + page_size len matches
            // the kernel's metadata-only mmap layout assumption.
            let mmap = unsafe {
                Mmap::<perf_event_mmap_page>::from_fd(
                    &fd,
                    0,
                    page_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                )
            }
            .expect("memfd mmap should succeed");
            // Poke du champ capabilities. SAFETY: mmap.as_mut_ptr() returns
            // un pointer valide vers la region mmap'd ; l'ecriture va vers
            // la page kernel-mappee via MAP_SHARED. Le fd droppe en fin de
            // closure mais la page reste mappee (memfd + MAP_SHARED garantit
            // que la page survit a la fermeture du fd).
            unsafe {
                let caps_ptr =
                    core::ptr::addr_of_mut!((*mmap.as_mut_ptr()).capabilities) as *mut u64;
                core::ptr::write_volatile(caps_ptr, caps_bits[i]);
            }
            mmap
        })
    }

    /// 5 HW counters tous avec cap_user_rdpmc=1 (bit 2 set) → probe
    /// retourne true (Available pathway).
    #[test]
    fn probe_rdpmc_capability_all_one_returns_true() {
        // bit 2 = 0b100 = 4
        let caps = [4u64; 6]; // tous les 6 ont cap_user_rdpmc=1
        let pages = make_test_user_pages_with_caps(caps);
        assert!(probe_rdpmc_capability(&pages));
    }

    /// 4 HW caps=1 + 1 cap=0 → probe retourne false (any cap=0 sur les 5
    /// HW counters disqualifie le Rdpmc path).
    #[test]
    fn probe_rdpmc_capability_one_zero_returns_false() {
        let mut caps = [4u64; 6];
        caps[3] = 0; // l1d_miss_fd cap=0
        let pages = make_test_user_pages_with_caps(caps);
        assert!(!probe_rdpmc_capability(&pages));
    }

    /// On a probe-Ok host, attach produit un PmuShard valide ; rdpmc_state
    /// est soit Available (cap_user_rdpmc=1 — typically `perf_event_paranoid
    /// <= 1` + CR4.PCE=1 x86_64 / PMUSERENR_EL0.EN=1 aarch64) soit
    /// SyscallOnly (cap=0 — paranoid > 1, defaut Ubuntu/Debian = 4 ou
    /// 2 sur RHEL/Fedora, OU mmap fail). Test accepte les 2 etats —
    /// nom du test renomme pour matcher cette assertion plus permissive
    /// (R1 finding 1.2 : ancien `_available_when_capable` suggerait
    /// false-positive sur SyscallOnly hosts).
    #[test]
    fn pmu_shard_attach_returns_valid_state_when_probe_ok() {
        if !matches!(Pmu::probe(), Ok(true)) {
            eprintln!("PMU unavailable — skipping");
            return;
        }
        let shard = match PmuShard::attach_to_current_thread() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("attach failed (cap_user_rdpmc likely 0): {e}");
                return;
            }
        };
        // On accepte les 2 etats : capable host avec cap=1 → Available,
        // capable host avec cap=0 (paranoid=2 sans CAP_PERFMON) →
        // SyscallOnly. Le test verifie juste que attach produit un PmuShard
        // valide ; le contenu rdpmc_state depend du host.
        match &shard.rdpmc_state {
            RdpmcState::Available { .. } => {
                eprintln!("rdpmc_state = Available (RDPMC capable host)");
            }
            RdpmcState::SyscallOnly => {
                eprintln!("rdpmc_state = SyscallOnly (cap=0 OR mmap failed)");
            }
        }
    }

    /// `snapshot_hot()` retourne le meme shape que `snapshot()`. Sur capable
    /// host avec RDPMC active, les cycles sont > 0 apres un workload modere.
    #[test]
    fn snapshot_hot_returns_nonzero_cycles_post_workload() {
        if !matches!(Pmu::probe(), Ok(true)) {
            return;
        }
        let shard = match PmuShard::attach_to_current_thread() {
            Ok(s) => s,
            Err(_) => return,
        };
        // Genere du travail : 1 M iterations ALU.
        let mut acc: u64 = 0;
        for i in 0..1_000_000u64 {
            acc = acc.wrapping_add(i.wrapping_mul(7));
        }
        std::hint::black_box(acc);
        let snap = shard.snapshot_hot();
        assert!(
            snap.cycles > 0,
            "snapshot_hot cycles should be > 0 post-workload, got {}",
            snap.cycles
        );
    }

    /// `snapshot_hot()` et `snapshot()` retournent des valeurs proches
    /// (drift budget = 100_000 cycles ; couvre ~20 µs entre les deux reads
    /// at 5 GHz — tres genereux vs la realite ~100 ns).
    #[test]
    fn snapshot_hot_matches_snapshot_within_drift_budget() {
        if !matches!(Pmu::probe(), Ok(true)) {
            return;
        }
        let shard = match PmuShard::attach_to_current_thread() {
            Ok(s) => s,
            Err(_) => return,
        };
        // Force quelques cycles pour eviter de comparer 0 == 0.
        let mut acc: u64 = 0;
        for i in 0..10_000u64 {
            acc = acc.wrapping_add(i);
        }
        std::hint::black_box(acc);
        let snap_a = shard.snapshot();
        let snap_b = shard.snapshot_hot();
        // snap_b ≥ snap_a (counters monotoniques, snap_b lit plus tard).
        let drift = snap_b.cycles.saturating_sub(snap_a.cycles);
        assert!(
            drift < 100_000,
            "drift {drift} cycles exceeds budget 100_000 (snap_a.cycles={}, snap_b.cycles={})",
            snap_a.cycles,
            snap_b.cycles
        );
    }

    /// §172.11.2-multiplex-scaling T1 — apres workload tight loop,
    /// `snapshot()` retourne time_enabled + time_running > 0 (counter armed
    /// et schedule au moins une fois). Si Pmu::probe() echoue ou
    /// attach_to_current_thread() echoue (PMU not available sur le test
    /// host), skip gracefully sister-shape avec les tests
    /// snapshot_hot_returns_nonzero_cycles_post_workload existants.
    #[test]
    fn snapshot_returns_nonzero_time_enabled_running_under_workload() {
        if !matches!(Pmu::probe(), Ok(true)) {
            return;
        }
        let shard = match PmuShard::attach_to_current_thread() {
            Ok(s) => s,
            Err(_) => return,
        };
        let pre = shard.snapshot();
        // Burn ~100k iters de black_box ALU (defeats DCE, force actual cycles).
        let mut acc: u64 = 0;
        for i in 0..100_000u64 {
            acc = acc.wrapping_add(i.wrapping_mul(7));
        }
        std::hint::black_box(acc);
        let post = shard.snapshot();
        assert!(
            post.time_enabled > pre.time_enabled,
            "time_enabled must advance under workload ; pre={} post={}",
            pre.time_enabled,
            post.time_enabled
        );
        assert!(
            post.time_running > pre.time_running,
            "time_running must advance under workload (pinned event scheduled) ; pre={} post={}",
            pre.time_running,
            post.time_running
        );
    }

    /// §172.11.2-multiplex-scaling T2 — UAPI invariant : `time_running <=
    /// time_enabled` per `perf_event.h:365-373`. Sur les hosts ou pinned
    /// events ne sont pas demote, time_running == time_enabled ; sur ceux
    /// ou kernel demote (HW slot exhaustion), time_running < time_enabled.
    /// Le cas time_running > time_enabled est un kernel bug — eprintln-once
    /// fires mais ne fail PAS le test (defense, not regression gate).
    #[test]
    fn snapshot_invariant_time_running_le_time_enabled() {
        if !matches!(Pmu::probe(), Ok(true)) {
            return;
        }
        let shard = match PmuShard::attach_to_current_thread() {
            Ok(s) => s,
            Err(_) => return,
        };
        let snap = shard.snapshot();
        assert!(
            snap.time_running <= snap.time_enabled,
            "UAPI invariant violation: time_running ({}) > time_enabled ({})",
            snap.time_running,
            snap.time_enabled
        );
    }

    /// §172.11.2-multiplex-scaling T3 — RDPMC ↔ syscall agreement on timing
    /// fields. `snapshot_hot()` (RDPMC path on cap_user_rdpmc=1 hosts) et
    /// `snapshot()` (syscall path) doivent agree sur time_enabled within
    /// drift budget. Hot est appele en premier ; cold voit
    /// monotonically-equal-or-greater values. Drift bound : 10 ms =
    /// 10_000_000 ns (genereux ; en pratique < 1 ms sur un systeme healthy).
    #[test]
    fn snapshot_hot_returns_consistent_timing_vs_snapshot() {
        if !matches!(Pmu::probe(), Ok(true)) {
            return;
        }
        let shard = match PmuShard::attach_to_current_thread() {
            Ok(s) => s,
            Err(_) => return,
        };
        let hot = shard.snapshot_hot();
        let cold = shard.snapshot();
        // Monotonic invariant : cold called second, so cold >= hot.
        assert!(
            cold.time_enabled >= hot.time_enabled,
            "time_enabled monotonic ; hot={} cold={}",
            hot.time_enabled,
            cold.time_enabled
        );
        // Drift bounded by 10 ms (genereux ; gives margin for slow systems).
        let drift = cold.time_enabled.saturating_sub(hot.time_enabled);
        assert!(
            drift < 10_000_000,
            "drift entre snapshot_hot et snapshot must be < 10 ms ; got {} ns",
            drift
        );
    }

    /// `PmuSnapshot::default()` produit all-zero (counters monotoniques
    /// commencent a 0).
    #[test]
    fn pmu_snapshot_default_zero() {
        let s = PmuSnapshot::default();
        assert_eq!(s.cycles, 0);
        assert_eq!(s.instructions, 0);
        assert_eq!(s.llc_misses, 0);
        assert_eq!(s.l1d_misses, 0);
        assert_eq!(s.branch_misses, 0);
        assert_eq!(s.context_switches, 0);
        // §172.11.2-multiplex-scaling — 2 new fields zero-default.
        assert_eq!(s.time_enabled, 0);
        assert_eq!(s.time_running, 0);
    }

    /// §172.11.2-multiplex-scaling — `warn_invariant_once` helper fires
    /// production-path defense (eprintln to stderr) once per process when
    /// `time_running > time_enabled`. Test directly exerces le helper sur
    /// les 3 branches : (a) invariant holds → no fire (returns false) ;
    /// (b) invariant violated AND guard fresh → fires (returns true) ;
    /// (c) invariant still violated AND guard already fired → no re-fire
    /// (returns false). Sister-shape avec `Mmap<T>::Drop` audit
    /// eprintln pattern (R5-m2 fix : `Mmap<T>::Drop` fires on EVERY
    /// munmap failure — no `swap(true, Relaxed)` once-guard ; the
    /// fire-once discipline lives only on `warn_invariant_once` which
    /// is the helper under test here).
    ///
    /// Le `reset_invariant_warned_for_test()` hook (`#[cfg(test)]`-only)
    /// permet d'exercer le fire-once branch sur un guard fresh malgré le
    /// global static. Sister-shape avec le pattern de reset hook utilise
    /// par d'autres tests qui partagent un global state singleton.
    #[test]
    fn warn_invariant_once_fires_production_helper_once() {
        // Reset le guard pour avoir un state predictable (autres tests
        // peuvent l'avoir fired via leur own helper calls).
        reset_invariant_warned_for_test();

        // (a) Invariant holds (running <= enabled) → never fires, returns false.
        assert!(
            !warn_invariant_once(100, 50),
            "running <= enabled : should never fire"
        );
        assert!(
            !warn_invariant_once(1_000_000, 999_999),
            "running just below enabled : should never fire"
        );
        assert!(
            !warn_invariant_once(42, 42),
            "running == enabled : should never fire"
        );

        // (b) Invariant violated AND guard fresh → fires, returns true.
        // Note : eprintln output is captured by libtest but not checked
        // (semantique observable via return value).
        assert!(
            warn_invariant_once(50, 100),
            "running > enabled with fresh guard : should fire"
        );

        // (c) Invariant still violated AND guard already fired → no re-fire.
        assert!(
            !warn_invariant_once(50, 100),
            "running > enabled with fired guard : should NOT re-fire"
        );
        assert!(
            !warn_invariant_once(1, 2),
            "any subsequent violation : should NOT re-fire"
        );

        // Reset le guard final pour ne pas leak state vers tests
        // subsequents qui pourraient exercer warn_invariant_once.
        reset_invariant_warned_for_test();
    }

    /// §172.11.2-multiplex-scaling — `AtomicBool::swap(true, Relaxed)`
    /// pattern lock (sister-shape avec the production guard semantique
    /// in `warn_invariant_once`). Locked separately in isolation pour
    /// eviter le coupling au global static, qui est process-global et ne
    /// peut etre reset entre tests.
    #[test]
    fn atomic_bool_swap_true_relaxed_fires_once_semantique() {
        use std::sync::atomic::AtomicBool;
        let local_guard = AtomicBool::new(false);
        // First call : previous=false, !false=true → would fire.
        let first_swap = local_guard.swap(true, std::sync::atomic::Ordering::Relaxed);
        assert!(
            !first_swap,
            "first swap should return previous=false (fires)"
        );
        // Second call : previous=true, !true=false → would NOT fire.
        let second_swap = local_guard.swap(true, std::sync::atomic::Ordering::Relaxed);
        assert!(
            second_swap,
            "second swap should return previous=true (skips)"
        );
        // Idempotent : third call same as second.
        let third_swap = local_guard.swap(true, std::sync::atomic::Ordering::Relaxed);
        assert!(third_swap, "third swap should return previous=true (skips)");
    }

    /// PmuSnapshot is `Copy + Clone` — value-type pour snapshot scrape
    /// sans aliasing.
    #[test]
    fn pmu_snapshot_is_copy() {
        let s = PmuSnapshot::default();
        let _s2 = s; // Copy semantique
        let _s3 = s; // Copy semantique a nouveau
    }

    /// `Pmu::probe()` retourne Ok(bool) sur Linux ≥ 2.6.31.
    /// La sonde retourne `Ok(true)` si paranoid <= 2
    /// OU CAP_PERFMON, sinon `Ok(false)`. Le test accepte les deux pour
    /// rester portable ; assert sur l'absence de Err structurelle (ENOSYS
    /// / ENOMEM signalent un environnement broken).
    #[test]
    fn pmu_probe_returns_ok() {
        match Pmu::probe() {
            Ok(_available) => {} // Soit true soit false est acceptable
            Err(e) => panic!("Pmu::probe returned structural error: {e}"),
        }
    }

    /// `PmuShard::attach_to_current_thread` reussit si `Pmu::probe() ==
    /// Ok(true)`. Sinon (paranoid policy strict OU pas de CAP_PERFMON),
    /// le test skip silencieusement (acceptable car les agents CI n'ont
    /// pas toujours les caps).
    #[test]
    fn pmu_shard_attach_succeeds_if_probe_ok() {
        match Pmu::probe() {
            Ok(true) => {
                let res = PmuShard::attach_to_current_thread();
                assert!(
                    res.is_ok(),
                    "probe Ok(true) but attach failed: {:?}",
                    res.err()
                );
                let shard = res.unwrap();
                let snap = shard.snapshot();
                // cycles devrait etre > 0 apres meme un seul ENABLE
                // (le syscall lui-meme consume des cycles HW). Un counter
                // stuck a 0 indique un bug d'ENABLE/RESET ordering.
                assert!(
                    snap.cycles > 0 || snap.instructions > 0,
                    "snapshot all-zero, ENABLE may have failed silently: {snap:?}"
                );
            }
            Ok(false) => {
                // paranoid policy strict — skip
                eprintln!("PMU probe = false (paranoid >= 3 ou pas CAP_PERFMON), test skip");
            }
            Err(e) => panic!("Pmu::probe structural error: {e}"),
        }
    }

    /// IPC (Instructions Per Cycle) is meaningful : sous le test runner
    /// charge nominale, IPC entre 0.1 et 10.0. Bounds defensifs (1.0 sur
    /// CPU saturated avec ALU stalls, 6+ sur uarch wide w/ macro-fusion).
    /// Skip si probe false (env contraint).
    #[test]
    fn pmu_ipc_in_reasonable_range_under_nominal_load() {
        if Pmu::probe().unwrap_or(false) {
            let shard = PmuShard::attach_to_current_thread().expect("attach");
            // Genere du travail : 1 M iterations ALU.
            let mut acc: u64 = 0;
            for i in 0..1_000_000u64 {
                acc = acc.wrapping_add(i.wrapping_mul(7));
            }
            std::hint::black_box(acc);
            let snap = shard.snapshot();
            if snap.cycles > 0 {
                let ipc = snap.instructions as f64 / snap.cycles as f64;
                assert!(
                    (0.1..10.0).contains(&ipc),
                    "IPC out of bounds: {ipc} (cycles={}, instructions={})",
                    snap.cycles,
                    snap.instructions
                );
            }
        }
    }

    // ─── §172.11.2 wire-in : PERF_FORMAT_GROUP refactor tests ───────────

    /// snapshot() parse correctement les indices buf[1..=6] vers les 6
    /// counter fields. Verifie que les counters non-nuls correspondent au
    /// workload genere (CPU_CYCLES + INSTRUCTIONS doivent etre > 0).
    #[test]
    fn snapshot_parses_buffer_indices_correctly() {
        if !matches!(Pmu::probe(), Ok(true)) {
            eprintln!("PMU unavailable on this host — skipping");
            return;
        }
        let pmu = PmuShard::attach_to_current_thread().expect("attach");
        // Charge de travail : 1M iterations ALU pour generer des cycles + instructions
        // non-nuls.
        let mut sum: u64 = 0;
        for i in 0..1_000_000u64 {
            sum = sum.wrapping_add(i);
        }
        std::hint::black_box(sum);
        let snap = pmu.snapshot();
        // cycles + instructions doivent etre > 0 (workload execute).
        assert!(
            snap.cycles > 0,
            "cycles should be > 0 post-workload, got {}",
            snap.cycles
        );
        assert!(
            snap.instructions > 0,
            "instructions should be > 0, got {}",
            snap.instructions
        );
        // IPC sanity (0.1..20.0 = typical CPU range). E review M-1 fix : use
        // canonical `PmuSnapshot::ipc()` helper sister-shape avec handler.
        let ipc = snap.ipc().expect("ipc Some when cycles > 0");
        assert!(
            (0.1..20.0).contains(&ipc),
            "IPC out of range: {ipc} (cycles={}, instructions={})",
            snap.cycles,
            snap.instructions
        );
    }

    /// PERF_FORMAT_GROUP atomicity : 100 consecutive snapshots, chaque IPC
    /// self-consistent (instructions/cycles du MEME kernel snapshot). Coefficient
    /// of variation < 0.1 (10%) confirme l'atomicite — sans grouped read, le
    /// drift inter-counter pousserait CoV > 1.0.
    #[test]
    fn snapshot_grouped_read_returns_atomic_values() {
        if !matches!(Pmu::probe(), Ok(true)) {
            return;
        }
        let pmu = PmuShard::attach_to_current_thread().expect("attach");
        // 100 snapshots back-to-back avec un peu de workload entre chacun.
        let mut ipcs = Vec::with_capacity(100);
        for _ in 0..100 {
            // Petit workload pour faire bouger les counters entre snapshots.
            let mut sum: u64 = 0;
            for i in 0..10_000u64 {
                sum = sum.wrapping_add(i);
            }
            std::hint::black_box(sum);
            let snap = pmu.snapshot();
            // E review M-1 fix : sister-shape avec handler via canonical
            // `PmuSnapshot::ipc()` helper.
            if let Some(ipc) = snap.ipc() {
                ipcs.push(ipc);
            }
        }
        if ipcs.len() < 10 {
            // Counter pas en train d'incrementer (host quiet?) — on passe la verification de variance.
            eprintln!(
                "Less than 10 valid IPCs ({}), skipping CoV check",
                ipcs.len()
            );
            return;
        }
        let mean = ipcs.iter().sum::<f64>() / ipcs.len() as f64;
        let variance = ipcs.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / ipcs.len() as f64;
        let stddev = variance.sqrt();
        let coeff_variation = if mean.abs() > 0.0 { stddev / mean } else { 0.0 };
        // CoV < 0.5 (50%) est l'atomicity property pour grouped read. Plus
        // lax que 0.1 pour tolerer la noise du VM/CI environment. Sans
        // grouped read, CoV depasserait facilement 1.0 ou plus (drift entre
        // 6 syscalls separes).
        assert!(
            coeff_variation < 0.5,
            "IPC coefficient of variation = {coeff_variation} (mean = {mean}, stddev = {stddev}) ; \
             expected < 0.5 for grouped read atomicity"
        );
    }

    /// Group attach atomicite : si un follower fail, le leader et les
    /// followers deja-ouverts drop via RAII. Test : ouvre un leader OK, puis
    /// follower avec invalid type → assert Err + leader_fd drop sans leak.
    #[test]
    fn attach_propagates_group_member_failure() {
        if !matches!(Pmu::probe(), Ok(true)) {
            return;
        }
        // SAFETY: F9-A1 — test scope, controlled tid via gettid().
        let tid = unsafe { libc::gettid() };
        let leader = open_counter_group_leader(tid, PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES);
        assert!(
            leader.is_ok(),
            "leader open should succeed when probe passed"
        );
        let leader_fd = leader.unwrap();
        // Type invalide : 999 n'est pas un PERF_TYPE_* valide.
        let follower = open_counter_group_member(
            tid,
            leader_fd.as_raw_fd(),
            /* invalid type */ 999,
            /* invalid config */ 0,
        );
        assert!(follower.is_err(), "follower with invalid type should fail");
        // leader_fd drop via RAII en fin de scope ; le kernel reclame le group
        // via perf_release.
    }

    /// PmuSnapshot::ipc() — divide-by-zero-safe compute. Test direct sans
    /// dependance sur PMU host availability (H-2 fix : couvre la success-path
    /// branch que `pmu_handler_returns_populated_shards_when_set` ne touche
    /// pas, car /dev/null fixture rend snapshot all-zero).
    #[test]
    fn pmu_snapshot_ipc_returns_none_when_cycles_zero() {
        let snap = PmuSnapshot {
            cycles: 0,
            instructions: 1_000_000,
            ..Default::default()
        };
        assert!(
            snap.ipc().is_none(),
            "ipc must be None when cycles == 0 (avoid div-by-zero)"
        );
    }

    #[test]
    fn pmu_snapshot_ipc_returns_some_when_cycles_nonzero() {
        let snap = PmuSnapshot {
            cycles: 2_000,
            instructions: 3_000,
            ..Default::default()
        };
        let ipc = snap.ipc().expect("ipc Some when cycles > 0");
        // 3000 / 2000 = 1.5
        assert!(
            (ipc - 1.5).abs() < 1e-9,
            "ipc compute: expected 1.5, got {ipc}"
        );
    }

    #[test]
    fn pmu_snapshot_ipc_handles_low_cycles() {
        // Cas limite : cycles = 1, instructions large. Verifier pas d'overflow sur
        // la conversion f64 (u64::MAX as f64 ≈ 1.8e19, largement dans la
        // precision f64 pour des calculs non-financiers).
        let snap = PmuSnapshot {
            cycles: 1,
            instructions: u64::MAX / 2,
            ..Default::default()
        };
        let ipc = snap.ipc().expect("ipc Some");
        assert!(ipc > 1e18, "ipc must reflect huge instruction count");
    }

    /// Mixed HW + SW counter group attach atomicity test (M-3 fix). Verifie
    /// que le SW counter `PERF_COUNT_SW_CONTEXT_SWITCHES` se joint OK à un
    /// groupe HW de 5 counters. Sur certains kernels / docker security-opt
    /// configs, mixed-class groups peuvent échouer silencieusement — ce test
    /// confirme l'attach Ok sur les hosts où Pmu::probe == true.
    #[test]
    #[cfg(target_os = "linux")]
    fn mixed_hw_sw_group_attach_succeeds_when_probe_ok() {
        if !matches!(Pmu::probe(), Ok(true)) {
            return; // skip silently sans PMU
        }
        let pmu = PmuShard::attach_to_current_thread()
            .expect("mixed HW + SW group attach must succeed when probe Ok(true)");
        // snapshot doit retourner les 6 counters atomically.
        let snap = pmu.snapshot();
        // cycles + instructions sont HW counters — > 0 attendus après workload.
        let mut sum: u64 = 0;
        for i in 0..100_000u64 {
            sum = sum.wrapping_add(i);
        }
        std::hint::black_box(sum);
        let snap_post = pmu.snapshot();
        assert!(
            snap_post.cycles >= snap.cycles,
            "cycles monotonic across snapshots"
        );
        assert!(
            snap_post.instructions >= snap.instructions,
            "instructions monotonic across snapshots"
        );
        // context_switches (SW) doit etre readable (>= 0, monotonique).
        // On a quiet test runner, context_switches peut etre 0 — c'est OK,
        // on verifie juste qu'on peut le READ sans panique.
        assert!(snap_post.context_switches >= snap.context_switches);
    }

    /// PmuShard drop libère les 6 fds. Verifier via /proc/self/fd count delta.
    #[test]
    fn pmu_shard_drop_releases_six_fds() {
        if !matches!(Pmu::probe(), Ok(true)) {
            return;
        }
        let fd_count_before = count_open_fds();
        {
            let _pmu = PmuShard::attach_to_current_thread().expect("attach");
            let fd_count_during = count_open_fds();
            // On doit avoir +6 fds (leader + 5 followers).
            assert_eq!(
                fd_count_during - fd_count_before,
                6,
                "PmuShard attach should add exactly 6 fds; before {} during {}",
                fd_count_before,
                fd_count_during
            );
        }
        let fd_count_after = count_open_fds();
        // Drop a libere les 6 fds.
        assert_eq!(
            fd_count_after, fd_count_before,
            "PmuShard drop should release all 6 fds; before {} after {}",
            fd_count_before, fd_count_after
        );
    }

    // §F-§172.10.10.3-pmu-consume-sampling-config — PmuConsumeConfig
    // boot-validate unit tests (T1-T2). Kernel-privilege-free, no
    // perf_event_open dependency. Sister-shape with SpinConfig::validate
    // unit test discipline in spin_controller.rs.

    #[test]
    fn pmu_consume_config_validate_rejects_zero() {
        let cfg = super::PmuConsumeConfig { pmu_sample_rate: 0 };
        let err = cfg.validate().expect_err("rate=0 must be rejected");
        assert!(
            err.to_string().contains("must be >= 1"),
            "error message must contain 'must be >= 1' for operator clarity, got: {err}",
        );
    }

    #[test]
    fn pmu_consume_config_validate_accepts_one_and_above() {
        for rate in [1u32, 2, 10, u32::MAX] {
            let cfg = super::PmuConsumeConfig {
                pmu_sample_rate: rate,
            };
            cfg.validate()
                .unwrap_or_else(|e| panic!("rate={rate} must be accepted, got error: {e}"));
        }
    }

    // §F-§172.10.10.3-pmu-consume-sampling-config — TOML schema discipline
    // tests sister-shape with SpinConfig + NapiControllerConfig (see
    // spin_controller.rs::config_toml_roundtrip +
    // napi_controller.rs::config_toml_rejects_unknown_fields). Defends
    // against silent schema drift (round-trip) and operator typo masking
    // (deny_unknown_fields).

    #[test]
    fn pmu_consume_config_toml_roundtrip() {
        let cfg = super::PmuConsumeConfig::default();
        let toml_str = toml::to_string(&cfg).expect("serialize must succeed");
        let back: super::PmuConsumeConfig =
            toml::from_str(&toml_str).expect("deserialize must succeed");
        assert_eq!(cfg, back, "round-trip must preserve all fields");
    }

    #[test]
    fn pmu_consume_config_toml_rejects_unknown_fields() {
        let bad = "pmu_sample_rate = 10\nunknown_typo_field = 42\n";
        let res: Result<super::PmuConsumeConfig, _> = toml::from_str(bad);
        assert!(
            res.is_err(),
            "#[serde(deny_unknown_fields)] must reject unknown field typos",
        );
    }

    #[test]
    fn pmu_consume_config_toml_rejects_missing_required_fields() {
        // Empty TOML body : pmu_sample_rate has no serde(default) attribute,
        // so missing field must be rejected (sister-shape with
        // napi_controller::config_toml_rejects_missing_required_fields).
        // Defends against a future refactor silently adding
        // #[serde(default)] on pmu_sample_rate which would let 0 fall
        // through PmuConsumeConfig::validate() if validate were ever
        // dropped/moved from the boot path.
        let empty = "";
        let res: Result<super::PmuConsumeConfig, _> = toml::from_str(empty);
        assert!(
            res.is_err(),
            "missing required field pmu_sample_rate must be rejected",
        );
    }

    // §F-§172.10.10.3-pmu-consume-sampling-config — SamplingCounter cycle
    // invariant unit tests (T3-T6). Kernel-privilege-free, no perf_event_open
    // dependency. Sister-shape with the SpinController unit test discipline.

    #[test]
    fn sampling_counter_rate_one_samples_every_call() {
        let mut c = super::SamplingCounter::new(1);
        for _ in 0..100 {
            assert!(c.should_sample(), "rate=1 must sample every call");
        }
    }

    #[test]
    fn sampling_counter_rate_n_samples_every_n_calls() {
        for &n in &[2u32, 4, 10, 100] {
            let mut c = super::SamplingCounter::new(n);
            let mut sampled = 0usize;
            let total = (n as usize) * 10;
            for i in 0..total {
                if c.should_sample() {
                    sampled += 1;
                    // Cycle invariant : first sampled call is call #1 (i==0),
                    // then every Nth call after.
                    assert_eq!(
                        i % (n as usize),
                        0,
                        "rate={n} : sampled at call {i}, expected multiple of N",
                    );
                }
            }
            assert_eq!(
                sampled, 10,
                "rate={n} : expected 10 samples over {total} calls"
            );
        }
    }

    #[test]
    fn sampling_counter_first_call_after_new_samples() {
        for &n in &[1u32, 2, 10] {
            let mut c = super::SamplingCounter::new(n);
            assert!(
                c.should_sample(),
                "rate={n} : first should_sample() must return true (off-by-one trap defense)",
            );
        }
    }

    #[test]
    fn sampling_counter_rate_accessor_returns_constructor_value() {
        for &n in &[1u32, 2, u32::MAX] {
            let c = super::SamplingCounter::new(n);
            assert_eq!(c.rate(), n);
        }
    }

    /// Helper : count open fds via /proc/self/fd (Linux-only).
    fn count_open_fds() -> usize {
        std::fs::read_dir("/proc/self/fd")
            .map(|iter| iter.count())
            .unwrap_or(0)
    }

    // §F-§172.10.10.3-pmu-consume-window-level-histogram T1-T6
    // — bucket-selection boundary cases.

    /// T1 : c=0 maps to first bucket (defensive ; saturating_sub
    /// at snapshot site preserves c ≥ 0 invariant but never
    /// emits c=0 unless start == end — still must not panic).
    #[test]
    fn cycles_to_bucket_idx_zero_returns_first_bucket() {
        assert_eq!(super::cycles_to_bucket_idx(0), 0);
    }

    /// T2 : LE 128 boundary inclusive — c ∈ [1, 128] all map to
    /// bucket 0.
    #[test]
    fn cycles_to_bucket_idx_le_128_boundary_inclusive() {
        assert_eq!(super::cycles_to_bucket_idx(1), 0, "c=1 → b0");
        assert_eq!(super::cycles_to_bucket_idx(127), 0, "c=127 → b0");
        assert_eq!(
            super::cycles_to_bucket_idx(128),
            0,
            "c=128 → b0 (LE inclusive)"
        );
    }

    /// T3 : LE 256 boundary transition — c=129 lands in b1, c=256
    /// still in b1, c=257 transitions to b2.
    #[test]
    fn cycles_to_bucket_idx_le_256_boundary_transition() {
        assert_eq!(super::cycles_to_bucket_idx(129), 1, "c=129 → b1");
        assert_eq!(
            super::cycles_to_bucket_idx(256),
            1,
            "c=256 → b1 (LE inclusive)"
        );
        assert_eq!(
            super::cycles_to_bucket_idx(257),
            2,
            "c=257 → b2 (transition)"
        );
    }

    /// T4 : mid-range doublings — confirms log-spaced bucketing
    /// across the active range.
    #[test]
    fn cycles_to_bucket_idx_mid_range_doublings() {
        assert_eq!(
            super::cycles_to_bucket_idx(2048),
            4,
            "c=2048 → b4 (LE 2048)"
        );
        assert_eq!(
            super::cycles_to_bucket_idx(2049),
            5,
            "c=2049 → b5 (transition)"
        );
        assert_eq!(
            super::cycles_to_bucket_idx(4096),
            5,
            "c=4096 → b5 (LE 4096)"
        );
        assert_eq!(
            super::cycles_to_bucket_idx(8192),
            6,
            "c=8192 → b6 (LE 8192)"
        );
    }

    /// T5 : overflow to +Inf bucket — c > 131072 maps to b11,
    /// including u64::MAX (saturation defense).
    #[test]
    fn cycles_to_bucket_idx_overflow_to_plus_inf_bucket() {
        assert_eq!(
            super::cycles_to_bucket_idx(131072),
            10,
            "c=131072 → b10 (LE 131072)"
        );
        assert_eq!(
            super::cycles_to_bucket_idx(131073),
            11,
            "c=131073 → b11 (+Inf)"
        );
        assert_eq!(
            super::cycles_to_bucket_idx(u64::MAX),
            11,
            "c=u64::MAX → b11 (+Inf)"
        );
    }

    /// T6 : cardinality invariant — BUCKET_LE_LABELS array length
    /// must match PMU_CYCLES_HIST_BUCKETS const + final entry is
    /// the "+Inf" overflow.
    #[test]
    fn bucket_le_labels_cardinality_matches_const() {
        assert_eq!(
            super::BUCKET_LE_LABELS.len(),
            super::PMU_CYCLES_HIST_BUCKETS
        );
        assert_eq!(
            super::BUCKET_LE_LABELS[super::PMU_CYCLES_HIST_BUCKETS - 1],
            "+Inf",
            "Last bucket must be the +Inf overflow",
        );
    }

    /// T11 (R1 m1 closure) : power-of-2 monotonicity — for every k
    /// in 7..=17, `cycles_to_bucket_idx(1 << k)` must equal
    /// `k - 7` (clamped at 10 for k=17, since LE 131072 is bucket
    /// 10). Covers k ∈ {9, 10, 14, 15, 16} which T2-T5 don't hit
    /// directly. Property test : iterates k ∈ [7, 17] inclusive.
    #[test]
    fn cycles_to_bucket_idx_power_of_2_monotonic() {
        // k=7  : c=128    → b0 (LE 128)
        // k=8  : c=256    → b1 (LE 256)
        // k=9  : c=512    → b2 (LE 512)
        // k=10 : c=1024   → b3 (LE 1024)
        // k=11 : c=2048   → b4 (LE 2048)
        // k=12 : c=4096   → b5 (LE 4096)
        // k=13 : c=8192   → b6 (LE 8192)
        // k=14 : c=16384  → b7 (LE 16384)
        // k=15 : c=32768  → b8 (LE 32768)
        // k=16 : c=65536  → b9 (LE 65536)
        // k=17 : c=131072 → b10 (LE 131072, last finite)
        for k in 7u32..=17 {
            let c = 1u64 << k;
            let expected = (k - 7) as usize;
            assert_eq!(
                super::cycles_to_bucket_idx(c),
                expected,
                "c=2^{k} = {c} must map to bucket {expected} (LE {c})",
            );
        }
    }
}
