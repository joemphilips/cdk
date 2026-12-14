#![no_main]

//! NUT-CTF-split-merge payout of a nested token: an amount (8 bytes), then up
//! to eight `(numerator, denominator)` pairs (16 bytes each), little-endian.
//! The payout `p` of valid ratios satisfies `p * D <= amount * N < (p + 1) * D`.

use cashu::nuts::nut_ctf::{compute_nested_payout, Error};
use cdk_fuzz::ctf_models::{compare, product};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((amount, rest)) = data.split_first_chunk::<8>() else {
        return;
    };
    let amount = u64::from_le_bytes(*amount);
    let word = |bytes: &[u8]| u64::from_le_bytes(bytes.try_into().expect("8 bytes"));
    let ratios = rest
        .chunks_exact(16)
        .take(8)
        .map(|pair| (word(&pair[..8]), word(&pair[8..])))
        .collect::<Vec<_>>();
    let valid = ratios.iter().all(|&(n, d)| d != 0 && n <= d);
    let payout = match compute_nested_payout(amount, &ratios) {
        Ok(payout) => payout,
        Err(error) => {
            assert!(!valid && matches!(error, Error::PayoutCalculationOverflow));
            return;
        }
    };
    assert!(valid);
    let (numerators, denominators): (Vec<u64>, Vec<u64>) = ratios.iter().copied().unzip();
    let scaled = product(amount.into(), &numerators);
    assert!(compare(&product(payout.into(), &denominators), &scaled).is_le());
    assert!(compare(&scaled, &product(u128::from(payout) + 1, &denominators)).is_lt());
    assert!(payout <= amount);
    let reversed = ratios.iter().rev().copied().collect::<Vec<_>>();
    assert_eq!(compute_nested_payout(amount, &reversed).ok(), Some(payout));
});
