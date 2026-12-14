//! Models from the protocol text of NUT-CTF-split-merge and NUT-CTF-settle,
//! for the `fuzz_ctf_*` targets. They do not call the code under test.

use std::cmp::Ordering;

/// Hexadecimal decoding: an even number of ASCII hex digits of either case.
pub fn model_decode(text: &str) -> Option<Vec<u8>> {
    let digits = text
        .chars()
        .map(|c| c.to_digit(16))
        .collect::<Option<Vec<_>>>()?;
    (digits.len() % 2 == 0).then(|| {
        digits
            .chunks(2)
            .map(|pair| ((pair[0] << 4) | pair[1]) as u8)
            .collect()
    })
}

/// The wire form of a 32-byte ID: 64 lowercase hexadecimal characters.
pub fn is_wire_id(text: &str) -> bool {
    text.len() == 64 && text.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

/// `condition_ids` of a joint request: two or more wire IDs, ascending as byte
/// strings, without duplicates.
pub fn model_condition_ids(ids: &[String]) -> bool {
    ids.len() >= 2
        && ids.iter().all(|id| is_wire_id(id))
        && ids
            .windows(2)
            .all(|pair| model_decode(&pair[0]) < model_decode(&pair[1]))
}

/// `value * factor_1 * ... * factor_k` exactly, in little-endian `u64` limbs.
pub fn product(value: u128, factors: &[u64]) -> Vec<u64> {
    let mut limbs = vec![value as u64, (value >> 64) as u64];
    for &factor in factors {
        let mut carry = 0u128;
        for limb in &mut limbs {
            let product = u128::from(*limb) * u128::from(factor) + carry;
            *limb = product as u64;
            carry = product >> 64;
        }
        limbs.push(carry as u64);
    }
    limbs
}

/// Compare two numbers in little-endian `u64` limbs.
pub fn compare(a: &[u64], b: &[u64]) -> Ordering {
    let limb = |number: &[u64], index: usize| number.get(index).copied().unwrap_or(0);
    (0..a.len().max(b.len()))
        .rev()
        .map(|index| limb(a, index).cmp(&limb(b, index)))
        .find(|ordering| ordering.is_ne())
        .unwrap_or(Ordering::Equal)
}
