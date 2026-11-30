//! F4 — EWMA fast-update primitive shared by adaptive controllers.
//!
//! Generalist transport applicability : HTTP edge proxy / CDN cache shard /
//! message broker partition / trading order-router — any controller needing
//! low-overhead exponential smoothing of latency samples. The shift-based
//! update path is branch-free and avoids floating-point or division
//! entirely (cheap on every µarch including embedded ARM cores).
//!
//! Used internally by ASBB park-overhead EWMA (§172.10.10.3, F4 forward-flag).

/// EWMA in ns with `α = 1 / 2^log2` (fast shift-based update).
///
/// Update form (no division, no float) :
/// ```text
/// ewma = ewma × (1 - α) + sample × α
///      = (ewma × ((1 << log2) - 1) + sample) >> log2
/// ```
///
/// `alpha_log2 = 0` collapses to "sample replaces value" (`α = 1`, no
/// smoothing). `alpha_log2 = 31` is the slowest practical setting
/// (`α = 1 / 2^31 ≈ 4.7 × 10⁻¹⁰`). Beyond 31 the shift `1 << log2`
/// overflows `u64` and would invoke shift-overflow UB in release builds —
/// the constructor + `record` both `debug_assert!(alpha_log2 < 32)` to
/// fail-fast in debug instead.
///
/// **Saturation guarantee.** All arithmetic widens to `u64` before the
/// shift; the final cast back to `u32` is bounded by the shift-back math
/// (`out = (a × ((1<<log2) - 1) + s) >> log2`, both `a, s ≤ u32::MAX`).
/// `(u32::MAX as u64) << 31 = 2^63 - 2^31` fits `u64` without overflow.
#[derive(Debug, Clone, Copy)]
pub struct EwmaNs {
    value: u32,
    alpha_log2: u32,
}

impl EwmaNs {
    /// Creates a new EWMA seeded with `initial` and a smoothing factor
    /// `α = 1 / 2^alpha_log2`. Panics in debug if `alpha_log2 >= 32`.
    pub fn new(initial: u32, alpha_log2: u32) -> Self {
        // alpha_log2 = 0 → α = 1 (no smoothing, sample remplace value).
        // alpha_log2 = 31 → α = 1/2^31 (lentissime). Au-dela, le shift
        // `value as u64 << log2` dans `record` (cf. body ci-dessous)
        // depasserait la largeur u64 (Rust UB sur shift count >= type
        // width). Reject au constructor pour fail-fast au lieu d'UB
        // en hot path. Le bound `< 32` est conservateur : `(u32::MAX
        // as u64) << 31 = 2^63 - 2^31` fit u64 sans overflow.
        debug_assert!(
            alpha_log2 < 32,
            "EwmaNs::new : alpha_log2 must be < 32 (else `value as u64 << log2` overflows u64 in record)",
        );
        Self {
            value: initial,
            alpha_log2,
        }
    }

    /// Folds a new `sample_ns` into the running EWMA.
    ///
    /// `ewma = ewma × (1 - α) + sample × α`
    ///       `= (ewma × ((1 << log2) - 1) + sample) >> log2`
    #[inline]
    pub fn record(&mut self, sample_ns: u32) {
        // Defense-in-depth : meme assert qu'au constructor (au cas ou
        // alpha_log2 serait modifie par accesseur futur).
        debug_assert!(
            self.alpha_log2 < 32,
            "EwmaNs::record : alpha_log2 must be < 32 (else `value as u64 << log2` overflows u64)",
        );
        let old = self.value as u64;
        let sample = sample_ns as u64;
        let log2 = self.alpha_log2;
        // `(old << log2)` <= (u32::MAX as u64) << 31 = 2^63 - 2^31 — fits u64.
        // Soustraction `- old` reste >= 0 (shift left strictement croissant
        // pour log2 > 0 ; pour log2 == 0 le terme `(old << 0) - old + sample
        // == sample`, equivalent a `α = 1` no-smoothing).
        self.value = (((old << log2) - old + sample) >> log2) as u32;
    }

    /// Returns the current EWMA value in nanoseconds.
    #[inline]
    pub fn get(&self) -> u32 {
        self.value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ewma_new_initial_value_returned() {
        let ewma = EwmaNs::new(1234, 4);
        assert_eq!(ewma.get(), 1234);
    }

    #[test]
    fn ewma_record_alpha_zero_replaces_value() {
        // alpha_log2 = 0 → α = 1, sample remplace value entierement.
        let mut ewma = EwmaNs::new(1000, 0);
        ewma.record(50);
        assert_eq!(ewma.get(), 50);
        ewma.record(9999);
        assert_eq!(ewma.get(), 9999);
    }

    #[test]
    fn ewma_record_smooths_with_higher_alpha() {
        // alpha_log2 = 4 → α = 1/16. Initial 1000, sample 0 →
        // (1000 × 15 + 0) >> 4 = 15000 >> 4 = 937.
        let mut ewma = EwmaNs::new(1000, 4);
        ewma.record(0);
        assert_eq!(ewma.get(), 937);

        // Plusieurs samples a 0 doivent decroitre monotonement.
        let mut prev = ewma.get();
        for _ in 0..10 {
            ewma.record(0);
            let now = ewma.get();
            assert!(now <= prev, "ewma must monotonically decrease toward 0");
            prev = now;
        }
        // Apres ~50 records on a converge vers 0.
        for _ in 0..50 {
            ewma.record(0);
        }
        assert!(
            ewma.get() < 50,
            "ewma should converge near 0 ; got {}",
            ewma.get()
        );
    }

    #[test]
    fn ewma_record_saturates_no_overflow() {
        // u32::MAX initial + sample u32::MAX, alpha_log2 max usable = 31.
        // Old << 31 = (u32::MAX as u64) << 31 = 0x7FFF_FFFF_8000_0000 — fits u64.
        let mut ewma = EwmaNs::new(u32::MAX, 31);
        ewma.record(u32::MAX);
        // Resultat doit rester u32::MAX (idempotent quand value == sample).
        assert_eq!(ewma.get(), u32::MAX);
    }

    #[test]
    fn ewma_record_alpha_log2_31_does_not_overflow() {
        // Cas extreme : alpha_log2 == 31 (max autorise). Sample bouge a peine
        // value. Verification que le calcul ne panic / overflow pas.
        let mut ewma = EwmaNs::new(1_000_000, 31);
        ewma.record(0);
        // (1_000_000 × (2^31 - 1) + 0) >> 31 = ~999_999.
        let after = ewma.get();
        assert!(
            (999_990..=1_000_000).contains(&after),
            "expected ~999_999 ; got {}",
            after,
        );
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "alpha_log2 must be < 32")]
    fn ewma_new_alpha_log2_32_panics_debug() {
        // Match the substring `"alpha_log2 must be < 32"` shared by both
        // constructor + record asserts. E-fix P2-4 message alignment.
        let _ = EwmaNs::new(0, 32);
    }
}
