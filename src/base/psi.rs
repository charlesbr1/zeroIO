//! §172.12.3.3 — PSI (Pressure Stall Information) reader over
//! `/proc/pressure/memory`.
//!
//! The Linux kernel exposes per-resource pressure metrics since 4.20
//! (`CONFIG_PSI=y`). The memory file reports two lines :
//!
//! ```text
//! some avg10=2.37 avg60=1.05 avg300=0.41 total=12345678
//! full avg10=1.02 avg60=0.53 avg300=0.22 total=5678901
//! ```
//!
//! - `some` — share of wall-clock time over the window during which **at
//!   least one** task stalled on memory (reclaim, refault, thrash).
//! - `full` — share during which **all** non-idle tasks stalled.
//!
//! [`PoolAdaptiveController`] (`base/pool/adaptive.rs`) samples the `some
//! avg10` figure on its cold tick to drive the memory-pressure-aggressive
//! shrink path and the HABSS `psi_force_min` backpressure latch
//! (`F-§172.12.3-psi-force-cap`). `avg10` (not `avg60`/`avg300`) is the
//! reaction signal — the controller wants the freshest 10 s window so it
//! can shed memory before the longer averages would even register the spike.
//!
//! # Caps gating
//!
//! The caller gates construction on [`KernelCapabilities::has_psi`]
//! (`/proc/pressure/memory` existence probe, §172.12.3.1 foundation). When
//! the file is absent (`CONFIG_PSI=n`, container without the cgroup PSI
//! controller, kernel < 4.20) the controller keeps `pressure: None` and
//! degrades to watermark-only sizing (no aggressive shrink, no force-cap).
//!
//! # Cost
//!
//! One `lseek(SEEK_SET, 0)` + one `read(2)` per call (~2 syscalls, < 1 µs).
//! Called at most once per controller cold tick (1–10 s cadence, PSI-adaptive
//! over the 1 Hz cold tick — see [`PoolAdaptiveController::reschedule_next_check`]),
//! so the syscall cost is negligible. The file is a kernel `seq_file` : it is
//! regenerated on every read, so re-`lseek(0)`-ing to the start before each
//! read yields a fresh coherent snapshot.
//!
//! [`PoolAdaptiveController`]: crate::base::pool::adaptive::PoolAdaptiveController
//! [`PoolAdaptiveController::reschedule_next_check`]: crate::base::pool::adaptive::PoolAdaptiveController
//! [`KernelCapabilities::has_psi`]: crate::io::linux_uring::capabilities::KernelCapabilities

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

/// Path canonique du fichier PSI mémoire (kernel 4.20+).
const PSI_MEMORY_PATH: &str = "/proc/pressure/memory";

/// Reader RAII sur `/proc/pressure/memory` (cf. module rustdoc).
///
/// Owns the open fd for its lifetime ; the cold-tick controller keeps a
/// single instance and re-reads via [`some_avg10`](Self::some_avg10) each
/// tick (no per-read open/close churn).
#[derive(Debug)]
pub struct PsiReader {
    /// fd vers `/proc/pressure/memory`, ouvert read-only au boot du shard.
    fd: OwnedFd,
}

impl PsiReader {
    /// Ouvre `/proc/pressure/memory` read-only.
    ///
    /// Caller MUST gate this on [`KernelCapabilities::has_psi`] — calling it
    /// when PSI is unavailable returns the `open(2)` `ENOENT` error rather
    /// than silently fabricating a reader.
    ///
    /// [`KernelCapabilities::has_psi`]: crate::io::linux_uring::capabilities::KernelCapabilities
    pub fn open() -> io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .open(PSI_MEMORY_PATH)?;
        Ok(Self {
            fd: OwnedFd::from(file),
        })
    }

    /// Retourne la pression "some" moyennée sur 10 s, en pourcentage entier
    /// `[0, 100]` (le format kernel est un float `avg10=X.XX`, tronqué u8).
    ///
    /// Re-`lseek(0)` avant chaque `read` : les fichiers `/proc` sont "live"
    /// (regénérés on-read), donc repartir de l'offset 0 donne le snapshot
    /// courant. Un échec de read (fd stale, EINTR non-retry) retourne `0`
    /// (pression nulle) — fail-safe : le controller ne déclenche pas de
    /// shrink agressif sur une lecture ratée plutôt que d'agir sur du
    /// garbage.
    pub fn some_avg10(&mut self) -> u8 {
        let mut buf = [0u8; PSI_READ_BUF];
        // SAFETY : F9-A — `self.fd` est un fd owned valide, offset 0, SEEK_SET.
        // lseek ne déréférence aucune mémoire user. Errno ignoré : si le seek
        // échoue le read repart de l'offset courant (toujours un snapshot
        // cohérent pour un seq_file) ou retourne 0 ⇒ pression nulle.
        let _ = unsafe { libc::lseek(self.fd.as_raw_fd(), 0, libc::SEEK_SET) };
        // SAFETY : F9-A — fd valide, `buf.len()` (256) tient dans isize donc
        // le cast de longueur est sûr ; le kernel écrit au plus `buf.len()`
        // octets dans `buf` (borne respectée par read(2)).
        let n = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        if n <= 0 {
            return 0;
        }
        // `n as usize` sûr : `n > 0` vérifié juste au-dessus, et `n <=
        // buf.len()` garanti par read(2).
        parse_some_avg10(&buf[..n as usize])
    }

    /// Test-only : construit un `PsiReader` sur un fd arbitraire (typiquement un
    /// `memfd` pré-rempli d'un snapshot PSI synthétique). Permet d'exercer le
    /// chemin complet `some_avg10` (lseek + read + parse) de façon déterministe
    /// sans dépendre du `/proc/pressure/memory` réel de l'hôte, ET d'injecter
    /// une pression contrôlée dans `PoolAdaptiveController` pour le test du
    /// wire-in `pool_adaptive_tick`.
    #[cfg(test)]
    pub(crate) fn from_fd_for_test(fd: OwnedFd) -> Self {
        Self { fd }
    }
}

/// Taille du buffer de lecture PSI. Les deux lignes (`some` + `full`) font
/// ~120 octets ; 256 absorbe toute variation de formatage future sans heap.
const PSI_READ_BUF: usize = 256;

/// Parse la ligne `some avg10=…` d'un snapshot `/proc/pressure/memory` et
/// retourne le pourcentage entier `[0, 100]` (float kernel tronqué u8).
///
/// Fonction pure (pas de syscall) pour testabilité directe sur input
/// synthétique. Retourne `0` si la ligne `some` ou le token `avg10=` est
/// absent / non-parsable (fail-safe, cf. [`PsiReader::some_avg10`]).
fn parse_some_avg10(bytes: &[u8]) -> u8 {
    // UTF-8 invalide ⇒ "" ⇒ aucune ligne ⇒ 0 (fail-safe).
    let text = std::str::from_utf8(bytes).unwrap_or("");
    for line in text.lines() {
        // La ligne "full …" est ignorée : seul "some" pilote la réaction.
        if let Some(rest) = line.strip_prefix("some ") {
            for token in rest.split_ascii_whitespace() {
                if let Some(v) = token.strip_prefix("avg10=") {
                    if let Ok(f) = v.parse::<f32>() {
                        // Clamp [0, 100] défensif (le kernel ne dépasse jamais
                        // 100 mais une lecture corrompue pourrait) + cast u8
                        // tronquant (2.37 → 2 — suffisant pour comparer à un
                        // seuil entier `pressure_shrink_threshold_psi`).
                        return f.clamp(0.0, 100.0) as u8;
                    }
                    // Token `avg10=` trouvé mais non-parsable : 0, on ne
                    // continue pas à scanner d'autres tokens (avg60/avg300
                    // ne sont pas la métrique voulue).
                    return 0;
                }
            }
        }
    }
    0
}

/// Test-only : `PsiReader` adossé à un `memfd` pré-rempli d'un snapshot PSI
/// synthétique. `pub(crate)` pour le test du wire-in `pool_adaptive_tick`
/// (udp.rs) qui injecte une pression contrôlée dans `PoolAdaptiveController`.
#[cfg(test)]
pub(crate) fn psi_reader_from_synthetic(content: &[u8]) -> PsiReader {
    use std::os::fd::{AsRawFd, FromRawFd};
    // SAFETY: F9-A — `memfd_create` avec un nom NUL-terminé valide + flags 0
    // retourne un fd anonyme frais (ou -1, asserté ci-dessous).
    let raw = unsafe { libc::memfd_create(c"psi_test".as_ptr(), 0) };
    assert!(raw >= 0, "memfd_create failed");
    // SAFETY: F9-A — `raw` vient d'être créé (owned), on en prend possession.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: F9-A — fd valide, `content` est un slice valide de `len` octets.
    let n = unsafe { libc::write(owned.as_raw_fd(), content.as_ptr().cast(), content.len()) };
    assert_eq!(n, content.len() as isize, "memfd write short");
    PsiReader::from_fd_for_test(owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_some_avg10_canonical_two_line_snapshot() {
        let snap = b"some avg10=2.37 avg60=1.05 avg300=0.41 total=12345678\n\
                     full avg10=1.02 avg60=0.53 avg300=0.22 total=5678901\n";
        assert_eq!(parse_some_avg10(snap), 2, "2.37 truncates to 2");
    }

    #[test]
    fn parse_some_avg10_zero_pressure() {
        let snap = b"some avg10=0.00 avg60=0.00 avg300=0.00 total=7385176570\n\
                     full avg10=0.00 avg60=0.00 avg300=0.00 total=6421091123\n";
        assert_eq!(parse_some_avg10(snap), 0);
    }

    #[test]
    fn parse_some_avg10_high_pressure_clamped() {
        // Kernel ne dépasse pas 100, mais on vérifie le clamp défensif.
        let snap = b"some avg10=99.99 avg60=80.00 avg300=50.00 total=1\n";
        assert_eq!(parse_some_avg10(snap), 99);
        let over = b"some avg10=150.0 avg60=80.00 avg300=50.00 total=1\n";
        assert_eq!(parse_some_avg10(over), 100, "clamped to 100");
    }

    #[test]
    fn parse_some_avg10_picks_some_not_full() {
        // "full" vient en premier ici : on doit quand même lire "some".
        let snap = b"full avg10=42.00 avg60=1.05 avg300=0.41 total=1\n\
                     some avg10=7.50 avg60=1.05 avg300=0.41 total=2\n";
        assert_eq!(parse_some_avg10(snap), 7, "reads `some` line, not `full`");
    }

    #[test]
    fn parse_some_avg10_missing_some_line_returns_zero() {
        let snap = b"full avg10=42.00 avg60=1.05 avg300=0.41 total=1\n";
        assert_eq!(parse_some_avg10(snap), 0);
    }

    #[test]
    fn parse_some_avg10_garbage_returns_zero() {
        assert_eq!(parse_some_avg10(b""), 0);
        assert_eq!(parse_some_avg10(b"\xff\xfe garbage"), 0);
        assert_eq!(parse_some_avg10(b"some avg10=notanumber\n"), 0);
        assert_eq!(parse_some_avg10(b"some avg60=5.0\n"), 0, "no avg10 token");
    }

    #[test]
    fn parse_some_avg10_prefix_strictness() {
        // "somewhat" ne doit PAS matcher "some " (prefix avec espace).
        let snap = b"somewhat avg10=9.0\nsome avg10=3.0\n";
        assert_eq!(parse_some_avg10(snap), 3);
    }

    /// Lecture réelle de `/proc/pressure/memory` quand le kernel expose PSI.
    /// Skippé silencieusement si absent (CI sans CONFIG_PSI / container).
    #[test]
    fn psi_reader_real_proc_read_when_available() {
        if !std::path::Path::new(PSI_MEMORY_PATH).exists() {
            // Pas de PSI sur cet hôte — rien à valider (pas un échec).
            return;
        }
        let mut reader = PsiReader::open().expect("open /proc/pressure/memory");
        // La valeur exacte dépend de la charge ; on vérifie juste qu'elle
        // tient dans la borne [0, 100] (le parse a réussi sur du vrai input).
        let pct = reader.some_avg10();
        assert!(pct <= 100, "some_avg10 must be a percentage, got {pct}");
        // Deux lectures consécutives doivent toutes deux rester bornées
        // (re-lseek fonctionne, pas de drift d'offset).
        let pct2 = reader.some_avg10();
        assert!(pct2 <= 100, "second read also bounded, got {pct2}");
    }

    /// E-review M5 — deterministic full open→lseek→read→parse chain via a
    /// memfd-backed reader (no dependency on the host's real PSI ; this is the
    /// non-vacuous syscall-path test the idle-host real-read one cannot be).
    #[test]
    fn psi_reader_memfd_full_chain_parses_some_avg10() {
        let mut reader = psi_reader_from_synthetic(
            b"some avg10=42.50 avg60=1.05 avg300=0.41 total=1\n\
              full avg10=99.00 avg60=0.53 avg300=0.22 total=2\n",
        );
        // Reads the `some` line (42), NOT `full` (99) ; truncates 42.50 → 42.
        assert_eq!(reader.some_avg10(), 42);
        // Re-lseek determinism : a second read yields the same value.
        assert_eq!(reader.some_avg10(), 42, "re-lseek re-reads from offset 0");
    }
}
