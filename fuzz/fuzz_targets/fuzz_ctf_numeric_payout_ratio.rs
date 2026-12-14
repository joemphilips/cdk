#![no_main]

//! NUT-CTF-numeric payout ratio of `(value, lo_bound, hi_bound)` and the payout
//! of `amount`, from four little-endian 64-bit words. The model is
//! `hi_payout_ratio = (clamp(value) - lo_bound) / (hi_bound - lo_bound)`.

use cashu::nuts::nut_ctf::{compute_numeric_payout, numeric_payout_ratio};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some(words) = data.get(..32) else {
        return;
    };
    let word = |index: usize| {
        u64::from_le_bytes(words[index * 8..index * 8 + 8].try_into().expect("8 bytes"))
    };
    let (value, lo_bound, hi_bound, amount) =
        (word(0) as i64, word(1) as i64, word(2) as i64, word(3));
    let ratio = numeric_payout_ratio(value, lo_bound, hi_bound);
    let payout = compute_numeric_payout(amount, value, lo_bound, hi_bound);
    if lo_bound >= hi_bound {
        assert!(ratio.is_err() && payout.is_err());
        return;
    }
    let (hi_numerator, lo_numerator, denominator) = ratio.expect("lo_bound < hi_bound");
    let (lo, hi) = (i128::from(lo_bound), i128::from(hi_bound));
    let above = (i128::from(value).clamp(lo, hi) - lo) as u128;
    let span = (hi - lo) as u128;
    assert!(denominator > 0);
    assert_eq!(
        u128::from(hi_numerator) + u128::from(lo_numerator),
        u128::from(denominator)
    );
    assert_eq!(
        u128::from(hi_numerator) * span,
        above * u128::from(denominator)
    );
    let amount = u128::from(amount);
    let floor = |numerator: u128| (amount * numerator / span) as u64;
    assert_eq!(
        payout.expect("lo_bound < hi_bound"),
        (floor(above), floor(span - above))
    );
    let (next_hi, _, next_denominator) =
        numeric_payout_ratio(value.saturating_add(1), lo_bound, hi_bound).expect("valid range");
    assert!(
        u128::from(hi_numerator) * u128::from(next_denominator)
            <= u128::from(next_hi) * u128::from(denominator)
    );
});
