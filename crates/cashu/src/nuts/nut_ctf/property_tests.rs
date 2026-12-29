//! Property tests of nested collections, the joint convert and the joint
//! settlement (NUT-CTF-split-merge, NUT-CTF-settle, NUT-CTF-numeric).
//!
//! Every test draws its inputs from a fixed seed and checks them against a
//! model written from the protocol text. The environment variable
//! `CTF_PROPERTY_CASES` multiplies the number of cases. A failing case prints
//! its seed and its number, from which [`check`] derives its generator.

use std::cell::Cell;
use std::cmp::Ordering;
use std::fmt::Debug;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::str::FromStr;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::rand::rngs::StdRng;
use bitcoin::secp256k1::rand::seq::SliceRandom;
use bitcoin::secp256k1::rand::{Rng, RngCore, SeedableRng};
use bitcoin::secp256k1::{Parity, PublicKey as SecpPublicKey, Scalar, XOnlyPublicKey};
use serde_json::json;

use super::*;
use crate::nuts::nut00::Proof;
use crate::nuts::nut01::{Keys, PublicKey};
use crate::secret::Secret;
use crate::{Amount, SECP256K1};

// --- Harness and generators ---

/// Check `property` on `cases` inputs (times `CTF_PROPERTY_CASES`, at least
/// one) from `draw`.
#[allow(clippy::use_debug)]
pub(crate) fn check<T: Debug>(
    seed: u64,
    cases: u64,
    draw: impl Fn(&mut StdRng) -> T,
    property: impl Fn(&T),
) {
    let factor = std::env::var("CTF_PROPERTY_CASES")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(1)
        .max(1);
    for case in 0..cases * factor {
        let mut rng = StdRng::seed_from_u64((seed << 32) | case);
        let input = draw(&mut rng);
        if let Err(panic) = catch_unwind(AssertUnwindSafe(|| property(&input))) {
            eprintln!("property failed: seed {seed}, case {case}, input {input:?}");
            resume_unwind(panic);
        }
    }
}

/// A `u64` that is an edge value more often than not.
fn edge_u64(rng: &mut StdRng) -> u64 {
    const EDGES: [u64; 8] = [0, 1, 2, 3, u64::MAX, u64::MAX - 1, 1 << 63, 1 << 32];
    match rng.gen_range(0..5) {
        0 => EDGES[rng.gen_range(0..EDGES.len())],
        1 => rng.gen_range(0..=16),
        2 => u64::MAX - rng.gen_range(0..=16),
        3 => rng.gen::<u64>() >> rng.gen_range(0..64),
        _ => rng.gen(),
    }
}

/// An `i64` that is an edge value more often than not.
fn edge_i64(rng: &mut StdRng) -> i64 {
    const EDGES: [i64; 7] = [0, 1, -1, i64::MIN, i64::MIN + 1, i64::MAX, i64::MAX - 1];
    match rng.gen_range(0..4) {
        0 => EDGES[rng.gen_range(0..EDGES.len())],
        1 => rng.gen_range(-16..=16),
        2 => rng.gen::<i64>() >> rng.gen_range(0..64),
        _ => rng.gen(),
    }
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

fn random_hex(rng: &mut StdRng, len: usize) -> String {
    let mut bytes = vec![0u8; len.div_ceil(2)];
    rng.fill_bytes(&mut bytes);
    let mut hex = model_hex(&bytes);
    hex.truncate(len);
    hex
}

/// Lowercase hexadecimal, two digits per byte, written out.
fn model_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 15])
        .map(|digit| char::from(HEX_DIGITS[usize::from(digit)]))
        .collect()
}

/// Hexadecimal decoding: an even number of ASCII hex digits of either case.
pub(crate) fn model_decode(text: &str) -> Option<Vec<u8>> {
    let digits = text
        .chars()
        .map(|c| "0123456789abcdef".find(c.to_ascii_lowercase()))
        .collect::<Option<Vec<_>>>()?;
    (digits.len() % 2 == 0).then(|| {
        digits
            .chunks(2)
            .map(|pair| ((pair[0] as u8) << 4) | pair[1] as u8)
            .collect()
    })
}

/// The wire form of a 32-byte ID: 64 lowercase hexadecimal characters.
pub(crate) fn is_wire_id(text: &str) -> bool {
    text.len() == 64 && text.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

/// `condition_ids` of a joint convert: two or more wire IDs, ascending as byte
/// strings, without duplicates.
pub(crate) fn model_condition_ids(ids: &[String]) -> bool {
    ids.len() >= 2
        && ids.iter().all(|id| is_wire_id(id))
        && ids
            .windows(2)
            .all(|pair| model_decode(&pair[0]) < model_decode(&pair[1]))
}

/// The text of one ID: valid, or valid with one defect. `previous` lets the
/// draw repeat an earlier ID or share a prefix with it.
pub(crate) fn draw_id_text(rng: &mut StdRng, previous: Option<&str>) -> String {
    let valid = match previous {
        Some(previous) if is_wire_id(previous) && rng.gen_bool(0.3) => {
            let keep = rng.gen_range(0..64);
            format!("{}{}", &previous[..keep], random_hex(rng, 64 - keep))
        }
        _ => random_hex(rng, 64),
    };
    match rng.gen_range(0..16) {
        0 => previous.map_or(valid, str::to_string),
        1 => valid.to_uppercase(),
        2 => valid[..63].to_string(),
        3 => format!("{valid}0"),
        4 => {
            let at = rng.gen_range(0..64);
            let bad = ['A', 'F', 'g', 'G', ' ', '+', '-', '\0'][rng.gen_range(0..8)];
            format!("{}{bad}{}", &valid[..at], &valid[at + 1..])
        }
        // 64 bytes, but 63 characters.
        5 => format!("{}\u{e9}", &valid[..62]),
        6 => String::new(),
        7 => "*".to_string(),
        8 => "0".repeat(64),
        9 => "f".repeat(64),
        _ => valid,
    }
}

/// A list of condition IDs from empty to 256 entries: either valid and
/// ascending with at most one defect, or drawn one by one.
pub(crate) fn draw_id_list(rng: &mut StdRng) -> Vec<String> {
    let len = match rng.gen_range(0..16) {
        0 => 0,
        1 => 1,
        2 => rng.gen_range(255..=256),
        _ => rng.gen_range(2..=6),
    };
    let mut ids: Vec<String> = Vec::with_capacity(len);
    if rng.gen_bool(0.5) {
        for _ in 0..len {
            ids.push(random_hex(rng, 64));
        }
        ids.sort();
        if len >= 2 {
            let at = rng.gen_range(1..len);
            match rng.gen_range(0..4) {
                0 => ids.swap(at - 1, at),
                1 => ids[at] = ids[at - 1].clone(),
                2 => ids[at] = draw_id_text(rng, Some(&ids[at - 1])),
                _ => {}
            }
        }
        return ids;
    }
    for _ in 0..len {
        let id = draw_id_text(rng, ids.last().map(String::as_str));
        ids.push(id);
    }
    if rng.gen_bool(0.5) {
        ids.sort();
    }
    ids
}

/// `value * factor_1 * ... * factor_k` exactly, in little-endian `u64` limbs.
fn product(value: u128, factors: &[u64]) -> Vec<u64> {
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
fn compare(a: &[u64], b: &[u64]) -> Ordering {
    let limb = |number: &[u64], index: usize| number.get(index).copied().unwrap_or(0);
    (0..a.len().max(b.len()))
        .rev()
        .map(|index| limb(a, index).cmp(&limb(b, index)))
        .find(|ordering| ordering.is_ne())
        .unwrap_or(Ordering::Equal)
}

// --- compute_nested_collection_id ---

/// BIP-340 `lift_x`: the point with this x and even y.
fn lift_x(x: &[u8; 32]) -> Option<SecpPublicKey> {
    XOnlyPublicKey::from_slice(x)
        .ok()
        .map(|x| SecpPublicKey::from_x_only_public_key(x, Parity::Even))
}

fn x_only(point: &SecpPublicKey) -> [u8; 32] {
    point.x_only_public_key().0.serialize()
}

fn doubled(point: &SecpPublicKey) -> SecpPublicKey {
    let mut two = [0u8; 32];
    two[31] = 2;
    point
        .mul_tweak(
            &*SECP256K1,
            &Scalar::from_be_bytes(two).expect("2 is a scalar"),
        )
        .expect("2P of a point of prime order is not infinity")
}

/// `x_only(lift_x(id_1) + ... + lift_x(id_k))`; `None` when an ID has no
/// point or the sum is the point at infinity.
fn model_nested_id(ids: &[[u8; 32]]) -> Option<[u8; 32]> {
    let points = ids.iter().map(lift_x).collect::<Option<Vec<_>>>()?;
    let refs = points.iter().collect::<Vec<_>>();
    SecpPublicKey::combine_keys(&refs)
        .ok()
        .map(|sum| x_only(&sum))
}

/// A random x with a point (`on_curve`) or without one.
fn random_x(rng: &mut StdRng, on_curve: bool) -> [u8; 32] {
    loop {
        let mut x = [0u8; 32];
        rng.fill_bytes(&mut x);
        if lift_x(&x).is_some() == on_curve {
            return x;
        }
    }
}

fn on_curve_x(rng: &mut StdRng) -> [u8; 32] {
    random_x(rng, true)
}

/// An x without a point: 0 (7 is not a square mod p), the field prime p,
/// 2^256 - 1, or random.
fn off_curve_x(rng: &mut StdRng) -> [u8; 32] {
    let prime = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
    match rng.gen_range(0..4) {
        0 => [0; 32],
        1 => model_decode(prime).unwrap().try_into().unwrap(),
        2 => [0xff; 32],
        _ => random_x(rng, false),
    }
}

#[test]
fn nested_collection_id_is_the_sum_of_the_lifted_components_in_any_order() {
    check(
        11,
        100,
        |rng| {
            let len = match rng.gen_range(0..10) {
                0 => 255,
                _ => rng.gen_range(2..=8),
            };
            let mut ids: Vec<[u8; 32]> = Vec::with_capacity(len + 1);
            for _ in 0..len {
                let id = match rng.gen_range(0..6) {
                    0 if !ids.is_empty() => ids[rng.gen_range(0..ids.len())],
                    _ => on_curve_x(rng),
                };
                ids.push(id);
            }
            match rng.gen_range(0..4) {
                // A component whose lift cancels the sum when its y is odd.
                0 => ids.push(model_nested_id(&ids).expect("random points")),
                1 => ids.insert(rng.gen_range(0..=len), off_curve_x(rng)),
                _ => {}
            }
            let mut shuffled = ids.clone();
            shuffled.shuffle(rng);
            (ids, shuffled)
        },
        |(ids, shuffled)| {
            let id = compute_nested_collection_id(ids);
            match model_nested_id(ids) {
                Some(expected) => assert_eq!(id.as_ref().ok(), Some(&expected)),
                None => assert!(matches!(id, Err(Error::EcPointOperationFailed))),
            }
            assert_eq!(compute_nested_collection_id(shuffled).ok(), id.ok());
        },
    );
}

#[test]
fn nested_collection_id_of_two_points_and_their_sum() {
    let parities = Cell::new((0, 0));
    check(
        12,
        200,
        |rng| (on_curve_x(rng), on_curve_x(rng)),
        |(x_p, x_q)| {
            let (p, q) = (lift_x(x_p).unwrap(), lift_x(x_q).unwrap());
            // Both have even y, so Q is not -P and S is not infinity.
            let s = p.combine(&q).expect("P + Q");
            let (x_s, parity) = s.x_only_public_key();
            let id = compute_nested_collection_id(&[*x_p, *x_q, x_s.serialize()]);
            let (odd, even) = parities.get();
            if parity == Parity::Odd {
                // lift_x(x(S)) is -S: P + Q - S is the point at infinity.
                assert!(matches!(id, Err(Error::EcPointOperationFailed)));
                parities.set((odd + 1, even));
            } else {
                assert_eq!(id.unwrap(), x_only(&doubled(&s)));
                parities.set((odd, even + 1));
            }
        },
    );
    let (odd, even) = parities.get();
    assert!(
        odd > 0 && even > 0,
        "both parities of S: {odd} odd, {even} even"
    );
}

#[test]
fn nested_collection_id_rejects_an_x_without_a_point() {
    check(
        13,
        200,
        |rng| {
            let mut ids = (0..rng.gen_range(1..=8))
                .map(|_| on_curve_x(rng))
                .collect::<Vec<_>>();
            ids.insert(rng.gen_range(0..=ids.len()), off_curve_x(rng));
            ids
        },
        |ids| {
            assert!(matches!(
                compute_nested_collection_id(ids),
                Err(Error::EcPointOperationFailed)
            ));
        },
    );
}

#[test]
fn nested_collection_id_needs_two_components_and_doubles_an_equal_pair() {
    check(14, 50, on_curve_x, |x| {
        for ids in [&[][..], &[*x], &[[0; 32]]] {
            assert!(matches!(
                compute_nested_collection_id(ids),
                Err(Error::InvalidParentCollectionOrDepth)
            ));
        }
        let point = lift_x(x).unwrap();
        assert_eq!(
            compute_nested_collection_id(&[*x, *x]).unwrap(),
            x_only(&doubled(&point))
        );
    });
}

// --- compute_nested_payout ---

fn draw_ratio(rng: &mut StdRng) -> (u64, u64) {
    let denominator = edge_u64(rng).max(1);
    let numerator = match rng.gen_range(0..5) {
        0 => 0,
        1 => denominator,
        2 => denominator - rng.gen_range(0..=denominator.min(3)),
        3 => 1,
        _ => rng.gen_range(0..=denominator),
    };
    (numerator, denominator)
}

/// A ratio of one, or `(d - k, d)` with `k <= 3` and `d >= 2^32`, or rarely
/// any ratio: a long product of these is seldom zero.
fn draw_ratio_near_one(rng: &mut StdRng) -> (u64, u64) {
    match rng.gen_range(0..64) {
        0 => draw_ratio(rng),
        1..=31 => (1, 1),
        _ => {
            let denominator = rng.gen_range(1u64 << 32..=u64::MAX);
            (denominator - rng.gen_range(0..=3), denominator)
        }
    }
}

#[derive(Debug)]
struct PayoutCase {
    amount: u64,
    other_amount: u64,
    ratios: Vec<(u64, u64)>,
    shuffled: Vec<(u64, u64)>,
}

#[test]
fn nested_payout_is_the_floor_of_amount_times_the_product_of_ratios() {
    check(
        21,
        3000,
        |rng| {
            // About one case in ten has 9 to 255 ratios, most of them near one.
            let ratios: Vec<(u64, u64)> = match rng.gen_range(0..10) {
                0 => {
                    let count = rng.gen_range(9..=255);
                    (0..count).map(|_| draw_ratio_near_one(rng)).collect()
                }
                _ => {
                    let count = match rng.gen_range(0..6) {
                        0 => 0,
                        1 => 8,
                        _ => rng.gen_range(1..=8),
                    };
                    (0..count).map(|_| draw_ratio(rng)).collect()
                }
            };
            let mut shuffled = ratios.clone();
            shuffled.shuffle(rng);
            PayoutCase {
                amount: edge_u64(rng),
                other_amount: edge_u64(rng),
                ratios,
                shuffled,
            }
        },
        |case| {
            let payout = |amount| compute_nested_payout(amount, &case.ratios).expect("ratios <= 1");
            let p = payout(case.amount);
            let (numerators, denominators): (Vec<u64>, Vec<u64>) =
                case.ratios.iter().copied().unzip();
            // p = floor(amount * N / D): p * D <= amount * N < (p + 1) * D.
            let scaled = product(case.amount.into(), &numerators);
            assert!(compare(&product(p.into(), &denominators), &scaled).is_le());
            assert!(compare(&scaled, &product(u128::from(p) + 1, &denominators)).is_lt());
            assert!(p <= case.amount);
            assert_eq!(
                compute_nested_payout(case.amount, &case.shuffled).unwrap(),
                p
            );
            let (low, high) = (
                case.amount.min(case.other_amount),
                case.amount.max(case.other_amount),
            );
            assert!(payout(low) <= payout(high));
            if let Some(next) = case.amount.checked_add(1) {
                // A ratio of at most one adds at most one per unit of amount.
                assert!((p..=p + 1).contains(&payout(next)));
            }
        },
    );
}

#[test]
fn nested_payout_rejects_a_ratio_above_one_or_a_zero_denominator() {
    check(
        22,
        1000,
        |rng| {
            let mut ratios = (0..rng.gen_range(0..=7))
                .map(|_| draw_ratio(rng))
                .collect::<Vec<_>>();
            let bad = if rng.gen_bool(0.5) {
                (edge_u64(rng), 0)
            } else {
                let denominator = edge_u64(rng).min(u64::MAX - 1);
                let numerator = match rng.gen_range(0..3) {
                    0 => denominator + 1,
                    1 => u64::MAX,
                    _ => rng.gen_range(denominator + 1..=u64::MAX),
                };
                (numerator, denominator)
            };
            ratios.insert(rng.gen_range(0..=ratios.len()), bad);
            (edge_u64(rng), ratios)
        },
        |(amount, ratios)| {
            assert!(matches!(
                compute_nested_payout(*amount, ratios),
                Err(Error::PayoutCalculationOverflow)
            ));
        },
    );
    // The product of no ratios is one. A redemption removes at least one
    // component (error 13014); the caller checks that.
    for amount in [0, 1, u64::MAX] {
        assert_eq!(compute_nested_payout(amount, &[]).unwrap(), amount);
    }
}

// --- numeric_payout_ratio ---

/// `(clamp(V) - lo_bound, hi_bound - lo_bound)`: `hi_payout_ratio` as a fraction.
fn model_ratio(value: i64, lo_bound: i64, hi_bound: i64) -> (u128, u128) {
    let (lo, hi) = (i128::from(lo_bound), i128::from(hi_bound));
    let clamped = i128::from(value).clamp(lo, hi);
    ((clamped - lo) as u128, (hi - lo) as u128)
}

fn near(rng: &mut StdRng, value: i64) -> i64 {
    value.saturating_add(rng.gen_range(-2..=2))
}

#[derive(Debug, Clone, Copy)]
struct NumericCase {
    value: i64,
    other_value: i64,
    lo_bound: i64,
    hi_bound: i64,
    amount: u64,
}

fn draw_numeric_case(rng: &mut StdRng) -> NumericCase {
    let lo_bound = edge_i64(rng);
    let hi_bound = match rng.gen_range(0..4) {
        0 => near(rng, lo_bound),
        1 => lo_bound.saturating_add(rng.gen_range(1..=1000)),
        _ => edge_i64(rng),
    };
    let mut value = || match rng.gen_range(0..3) {
        0 => near(rng, lo_bound),
        1 => near(rng, hi_bound),
        _ => edge_i64(rng),
    };
    let (value, other_value) = (value(), value());
    NumericCase {
        value,
        other_value,
        lo_bound,
        hi_bound,
        amount: edge_u64(rng),
    }
}

#[test]
fn numeric_payout_ratio_is_the_clamped_ratio() {
    check(31, 5000, draw_numeric_case, |&case| {
        let NumericCase {
            value,
            other_value,
            lo_bound,
            hi_bound,
            amount,
        } = case;
        let ratio = numeric_payout_ratio(value, lo_bound, hi_bound);
        let payout = compute_numeric_payout(amount, value, lo_bound, hi_bound);
        if lo_bound >= hi_bound {
            assert!(matches!(ratio, Err(Error::InvalidNumericRange(_))));
            assert!(matches!(payout, Err(Error::InvalidNumericRange(_))));
            return;
        }
        let (hi_numerator, lo_numerator, denominator) = ratio.expect("lo_bound < hi_bound");
        let (above, span) = model_ratio(value, lo_bound, hi_bound);
        assert!(denominator > 0);
        assert_eq!(
            u128::from(hi_numerator) + u128::from(lo_numerator),
            u128::from(denominator)
        );
        // hi_numerator / denominator == above / span, cross-multiplied.
        assert_eq!(
            u128::from(hi_numerator) * span,
            above * u128::from(denominator)
        );
        if value <= lo_bound {
            assert_eq!((hi_numerator, lo_numerator), (0, denominator));
        }
        if value >= hi_bound {
            assert_eq!((hi_numerator, lo_numerator), (denominator, 0));
        }
        // HI redeems floor(amount * hi_payout_ratio), LO floor(amount * lo_payout_ratio).
        let amount = u128::from(amount);
        let floor = |numerator: u128| u64::try_from(amount * numerator / span).unwrap();
        assert_eq!(payout.unwrap(), (floor(above), floor(span - above)));
        let hi_ratio = |value| {
            let (hi, _, denominator) = numeric_payout_ratio(value, lo_bound, hi_bound).unwrap();
            (u128::from(hi), u128::from(denominator))
        };
        let (low, high) = (
            hi_ratio(value.min(other_value)),
            hi_ratio(value.max(other_value)),
        );
        assert!(low.0 * high.1 <= high.0 * low.1, "monotone in value");
    });
    // The widest range has the largest denominator.
    assert_eq!(
        numeric_payout_ratio(0, i64::MIN, i64::MAX).unwrap().2,
        u64::MAX
    );
}

// --- compute_joint_id ---

/// BIP-340 `tagged_hash` written out: `SHA256(SHA256(tag) || SHA256(tag) || ids)`.
pub(crate) fn model_joint_id(ids: &[[u8; 32]]) -> [u8; 32] {
    let tag = sha256::Hash::hash(b"Cashu_joint_conditions").to_byte_array();
    let mut preimage = [tag, tag].concat();
    for id in ids {
        preimage.extend_from_slice(id);
    }
    sha256::Hash::hash(&preimage).to_byte_array()
}

#[test]
fn joint_id_is_the_tagged_hash_of_the_ids_in_list_order() {
    check(
        41,
        500,
        |rng| {
            let len = match rng.gen_range(0..8) {
                0 => 0,
                1 => 1,
                2 => 255,
                _ => rng.gen_range(2..=8),
            };
            let mut ids: Vec<[u8; 32]> = Vec::with_capacity(len);
            for _ in 0..len {
                let id = match rng.gen_range(0..6) {
                    0 => [0; 32],
                    1 => [0xff; 32],
                    2 if !ids.is_empty() => ids[rng.gen_range(0..ids.len())],
                    _ => {
                        let mut id = [0u8; 32];
                        rng.fill_bytes(&mut id);
                        id
                    }
                };
                ids.push(id);
            }
            let swap = (len >= 2).then(|| (rng.gen_range(0..len), rng.gen_range(0..len)));
            (ids, swap)
        },
        |(ids, swap)| {
            let joint_id = compute_joint_id(ids);
            assert_eq!(joint_id, model_joint_id(ids));
            if let Some((i, j)) = *swap {
                if ids[i] != ids[j] {
                    let mut swapped = ids.clone();
                    swapped.swap(i, j);
                    assert_ne!(compute_joint_id(&swapped), joint_id);
                }
            }
        },
    );
}

// --- from_hex and to_hex ---

#[test]
fn hex_round_trips_any_bytes() {
    check(
        51,
        1000,
        |rng| {
            let mut bytes = vec![0u8; rng.gen_range(0..=64)];
            rng.fill_bytes(&mut bytes);
            bytes
        },
        |bytes| {
            let hex = to_hex(bytes);
            assert_eq!(hex, model_hex(bytes));
            assert_eq!(from_hex(&hex).unwrap(), *bytes);
            assert_eq!(from_hex(&hex.to_uppercase()).unwrap(), *bytes);
        },
    );
}

#[allow(clippy::use_debug)]
fn assert_from_hex_matches_model(text: &str) {
    match model_decode(text) {
        Some(bytes) => assert_eq!(from_hex(text).ok(), Some(bytes), "{text:?}"),
        None => assert!(
            matches!(from_hex(text), Err(Error::InvalidConditionId)),
            "{text:?}"
        ),
    }
}

#[test]
fn from_hex_accepts_exactly_an_even_number_of_hex_digits() {
    // Every string of two ASCII characters.
    for first in 0..128u8 {
        for second in 0..128u8 {
            assert_from_hex_matches_model(&format!("{}{}", char::from(first), char::from(second)));
        }
    }
    // Signs, spaces, letters after f, and digits or letters of two to four bytes.
    let other = "+- \t\0gGx\u{e9}\u{20ac}\u{1f600}\u{ff10}"
        .chars()
        .collect::<Vec<_>>();
    check(
        52,
        3000,
        |rng| {
            (0..rng.gen_range(0..=12))
                .map(|_| match rng.gen_range(0..5) {
                    0 => other[rng.gen_range(0..other.len())],
                    1 => char::from(b"ABCDEF"[rng.gen_range(0..6)]),
                    _ => char::from(HEX_DIGITS[rng.gen_range(0..16)]),
                })
                .collect::<String>()
        },
        |text| assert_from_hex_matches_model(text),
    );
}

// --- Id::v2_from_data_nested ---

fn units() -> [(CurrencyUnit, &'static str); 6] {
    [
        (CurrencyUnit::Sat, "sat"),
        (CurrencyUnit::Msat, "msat"),
        (CurrencyUnit::Usd, "usd"),
        (CurrencyUnit::Eur, "eur"),
        (CurrencyUnit::Auth, "auth"),
        (CurrencyUnit::custom("btc"), "btc"),
    ]
}

/// The NUT-02 version 2 preimage, then `|condition_id:..|outcome_collection_id:..`
/// for each component (NUT-CTF, NUT-CTF-split-merge).
fn model_keyset_id(
    keys: &Keys,
    unit: &str,
    fee: u64,
    expiry: Option<u64>,
    components: &[(String, String)],
) -> String {
    let mut sorted = keys.iter().collect::<Vec<_>>();
    sorted.sort_by_key(|(amount, _)| amount.to_u64());
    let mut preimage = sorted
        .iter()
        .map(|(amount, key)| format!("{}:{}", amount.to_u64(), model_hex(&key.to_bytes())))
        .collect::<Vec<_>>()
        .join(",");
    preimage.push_str(&format!("|unit:{unit}"));
    if fee != 0 {
        preimage.push_str(&format!("|input_fee_ppk:{fee}"));
    }
    if let Some(expiry) = expiry.filter(|expiry| *expiry != 0) {
        preimage.push_str(&format!("|final_expiry:{expiry}"));
    }
    for (condition_id, collection_id) in components {
        preimage.push_str(&format!(
            "|condition_id:{condition_id}|outcome_collection_id:{collection_id}"
        ));
    }
    format!(
        "01{}",
        model_hex(&sha256::Hash::hash(preimage.as_bytes()).to_byte_array())
    )
}

#[derive(Debug)]
struct KeysetCase {
    keys: Keys,
    unit: usize,
    fee: u64,
    expiry: Option<u64>,
    components: Vec<(String, String)>,
    other_unit: usize,
    other_fee: u64,
    other_expiry: Option<u64>,
    /// Component, condition (else collection) ID, position, new digit.
    edit: (usize, bool, usize, u8),
    swap: (usize, usize),
}

fn draw_expiry(rng: &mut StdRng) -> Option<u64> {
    match rng.gen_range(0..3) {
        0 => None,
        1 => Some(0),
        _ => Some(edge_u64(rng)),
    }
}

#[test]
fn nested_keyset_id_extends_the_preimage_with_every_component() {
    check(
        61,
        400,
        |rng| {
            let keys = (0..rng.gen_range(1..=5))
                .map(|_| {
                    let point = lift_x(&on_curve_x(rng)).expect("on the curve");
                    (
                        Amount::from(1u64 << rng.gen_range(0..64)),
                        PublicKey::from(point),
                    )
                })
                .collect();
            let count = if rng.gen_bool(0.1) {
                8
            } else {
                rng.gen_range(1..=4)
            };
            let components = (0..count)
                .map(|_| (random_hex(rng, 64), random_hex(rng, 64)))
                .collect::<Vec<_>>();
            KeysetCase {
                keys: Keys::new(keys),
                unit: rng.gen_range(0..6),
                fee: edge_u64(rng),
                expiry: draw_expiry(rng),
                other_unit: rng.gen_range(0..6),
                other_fee: edge_u64(rng),
                other_expiry: draw_expiry(rng),
                edit: (
                    rng.gen_range(0..count),
                    rng.gen(),
                    rng.gen_range(0..64),
                    HEX_DIGITS[rng.gen_range(0..16)],
                ),
                swap: (rng.gen_range(0..count), rng.gen_range(0..count)),
                components,
            }
        },
        |case| {
            let units = units();
            let id = |unit: usize, fee, expiry, components: &[(String, String)]| {
                let pairs = components
                    .iter()
                    .map(|(condition, collection)| (condition.as_str(), collection.as_str()))
                    .collect::<Vec<_>>();
                Id::v2_from_data_nested(&case.keys, &units[unit].0, fee, expiry, &pairs)
            };
            let (unit, fee, expiry, components) =
                (case.unit, case.fee, case.expiry, &case.components);
            let base = id(unit, fee, expiry, components);
            assert_eq!(
                base.to_string(),
                model_keyset_id(&case.keys, units[unit].1, fee, expiry, components)
            );
            if let [(condition_id, collection_id)] = components.as_slice() {
                let root = Id::v2_from_data_conditional(
                    &case.keys,
                    &units[unit].0,
                    fee,
                    expiry,
                    condition_id,
                    collection_id,
                );
                assert_eq!(base, root);
            }

            let (component, condition, at, digit) = case.edit;
            let mut edited = components.clone();
            let text = if condition {
                &mut edited[component].0
            } else {
                &mut edited[component].1
            };
            if text.as_bytes()[at] != digit {
                text.replace_range(at..=at, &char::from(digit).to_string());
                assert_ne!(id(unit, fee, expiry, &edited), base);
            }
            if units[case.other_unit].1 != units[unit].1 {
                assert_ne!(id(case.other_unit, fee, expiry, components), base);
            }
            if case.other_fee != fee {
                assert_ne!(id(unit, case.other_fee, expiry, components), base);
            }
            // An expiry of zero is omitted from the preimage, as no expiry is.
            let effective = |expiry: Option<u64>| expiry.filter(|expiry| *expiry != 0);
            let other = id(unit, fee, case.other_expiry, components);
            assert_eq!(
                other == base,
                effective(case.other_expiry) == effective(expiry)
            );
            let (i, j) = case.swap;
            if components[i] != components[j] {
                let mut swapped = components.clone();
                swapped.swap(i, j);
                assert_ne!(id(unit, fee, expiry, &swapped), base);
            }
        },
    );
}

// --- CtfJointConvertRequest ---

#[derive(Debug)]
struct ShapeCase {
    condition_ids: Vec<String>,
    input_keys: Vec<String>,
    output_keys: Vec<String>,
    /// Which map gets a duplicate key, which key, and whether it is escaped.
    duplicate: (bool, usize, bool),
}

fn draw_keys(rng: &mut StdRng) -> Vec<String> {
    let mut keys = (0..rng.gen_range(0..=4))
        .map(|_| match rng.gen_range(0..6) {
            0 => "*".to_string(),
            1 => ["**", "", "YES", "* ", "\u{e9}"][rng.gen_range(0..5)].to_string(),
            _ => draw_id_text(rng, None),
        })
        .collect::<Vec<_>>();
    keys.sort();
    keys.dedup();
    keys
}

/// A JSON object with these keys, each with an empty array, and optionally
/// one key again, written with `\u` escapes when `escaped`.
fn map_json(keys: &[String], duplicate: Option<(usize, bool)>) -> String {
    let mut entries = keys
        .iter()
        .map(|key| format!("{}:[]", serde_json::to_string(key).unwrap()))
        .collect::<Vec<_>>();
    if let Some((index, escaped)) = duplicate {
        let key = &keys[index % keys.len()];
        let text = if escaped {
            let units = key.encode_utf16().map(|unit| format!("\\u{unit:04x}"));
            format!("\"{}\"", units.collect::<String>())
        } else {
            serde_json::to_string(key).unwrap()
        };
        entries.push(format!("{text}:[]"));
    }
    format!("{{{}}}", entries.join(","))
}

#[test]
fn joint_convert_shape_is_the_protocol_predicate() {
    let keyset = Id::from_str("009a1f293253e41e").unwrap();
    let point =
        PublicKey::from_hex("02bc9097997d81afb2cc7346b5e4345a9346bd2a506eb7958598a72f0cf85163ea")
            .unwrap();
    let proof = Proof::new(Amount::from(8), keyset, Secret::new("407915bc"), point);
    let output = BlindedMessage::new(Amount::from(8), keyset, point);
    check(
        71,
        1000,
        |rng| ShapeCase {
            condition_ids: draw_id_list(rng),
            input_keys: draw_keys(rng),
            output_keys: draw_keys(rng),
            duplicate: (rng.gen(), rng.gen_range(0..4), rng.gen()),
        },
        |case| {
            let request = CtfJointConvertRequest {
                condition_ids: case.condition_ids.clone(),
                inputs: case
                    .input_keys
                    .iter()
                    .map(|key| (key.clone(), vec![proof.clone()]))
                    .collect(),
                outputs: case
                    .output_keys
                    .iter()
                    .map(|key| (key.clone(), vec![output.clone()]))
                    .collect(),
            };
            let expected = model_condition_ids(&case.condition_ids)
                && case
                    .input_keys
                    .iter()
                    .chain(&case.output_keys)
                    .all(|key| key == "*" || is_wire_id(key));
            match request.validate_shape() {
                Ok(()) => assert!(expected),
                Err(error) => {
                    assert!(!expected);
                    assert!(matches!(error, Error::ConvertPayoffFeeViolation));
                }
            }

            let json = serde_json::to_string(&request).unwrap();
            let decoded: CtfJointConvertRequest = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded.condition_ids, request.condition_ids);
            assert_eq!(decoded.inputs, request.inputs);
            assert_eq!(decoded.outputs, request.outputs);

            let body = |inputs: String, outputs: String| {
                let ids = serde_json::to_string(&case.condition_ids).unwrap();
                format!(r#"{{"condition_ids":{ids},"inputs":{inputs},"outputs":{outputs}}}"#)
            };
            let decode = |json: String| serde_json::from_str::<CtfJointConvertRequest>(&json);
            let (inputs, outputs) = (
                map_json(&case.input_keys, None),
                map_json(&case.output_keys, None),
            );
            assert!(decode(body(inputs.clone(), outputs.clone())).is_ok());
            let (in_inputs, index, escaped) = case.duplicate;
            let keys = if in_inputs {
                &case.input_keys
            } else {
                &case.output_keys
            };
            if !keys.is_empty() {
                let twice = map_json(keys, Some((index, escaped)));
                let json = if in_inputs {
                    body(twice, outputs)
                } else {
                    body(inputs, twice)
                };
                assert!(decode(json).is_err(), "duplicate key accepted");
            }
        },
    );
}

// --- RegisterConditionRequest::nested_parent_collection_id ---

#[test]
fn register_parent_collection_id_is_none_some_or_an_error() {
    check(
        81,
        1500,
        |rng| match rng.gen_range(0..10) {
            0 => None,
            1 => Some("0".repeat(64)),
            2 => Some(format!("+{}", random_hex(rng, 63))),
            3 => Some(format!(" {}", random_hex(rng, 63))),
            4 => {
                let len = [0, 2, 62, 66, 128][rng.gen_range(0..5)];
                Some(random_hex(rng, len))
            }
            _ => Some(draw_id_text(rng, None)),
        },
        |parent| {
            let mut json = json!({"announcements": []});
            if let Some(parent) = parent {
                json["parent_collection_id"] = json!(parent);
            }
            let request: RegisterConditionRequest = serde_json::from_value(json).unwrap();
            let result = request.nested_parent_collection_id();
            match parent.as_deref() {
                None => assert_eq!(result.unwrap(), None),
                Some(parent) if parent == "0".repeat(64) => assert_eq!(result.unwrap(), None),
                Some(parent) if is_wire_id(parent) => {
                    let bytes = model_decode(parent).unwrap();
                    assert_eq!(result.unwrap().map(Vec::from), Some(bytes));
                }
                Some(_) => assert!(matches!(result, Err(Error::InvalidParentCollectionOrDepth))),
            }
        },
    );
    // An explicit null is an omitted value.
    let request: RegisterConditionRequest =
        serde_json::from_value(json!({"announcements": [], "parent_collection_id": null})).unwrap();
    assert_eq!(request.nested_parent_collection_id().unwrap(), None);
}

// --- ConditionalKeySetInfo ---

fn draw_text(rng: &mut StdRng) -> String {
    // Letters, the preimage separator, characters that JSON escapes, and
    // characters of two and four bytes.
    let chars = "YES|\\\"*\n\u{e9}\u{1f600}".chars().collect::<Vec<_>>();
    (0..rng.gen_range(0..=8))
        .map(|_| chars[rng.gen_range(0..chars.len())])
        .collect()
}

fn draw_keyset_info(rng: &mut StdRng) -> ConditionalKeySetInfo {
    let nested = rng.gen_bool(0.5);
    let id = if rng.gen_bool(0.5) {
        format!("00{}", random_hex(rng, 14))
    } else {
        format!("01{}", random_hex(rng, 64))
    };
    ConditionalKeySetInfo {
        id: Id::from_str(&id).unwrap(),
        unit: draw_text(rng),
        active: rng.gen(),
        input_fee_ppk: rng.gen_bool(0.5).then(|| edge_u64(rng)),
        final_expiry: rng.gen_bool(0.5).then(|| edge_u64(rng)),
        condition_id: (!nested).then(|| random_hex(rng, 64)),
        outcome_collection: (!nested).then(|| draw_text(rng)),
        outcome_collection_id: random_hex(rng, 64),
        components: nested.then(|| {
            (0..rng.gen_range(2..=4))
                .map(|_| NestedComponent {
                    condition_id: random_hex(rng, 64),
                    outcome_collection: draw_text(rng),
                    outcome_collection_id: random_hex(rng, 64),
                })
                .collect()
        }),
        registered_at: edge_u64(rng),
    }
}

#[test]
#[allow(clippy::use_debug)]
fn conditional_keyset_info_round_trips_root_and_nested_entries() {
    check(91, 1000, draw_keyset_info, |info| {
        let json = serde_json::to_value(info).unwrap();
        let nested = info.components.is_some();
        assert_eq!(json.get("components").is_some(), nested);
        assert_eq!(json.get("condition_id").is_some(), !nested);
        assert_eq!(json.get("outcome_collection").is_some(), !nested);
        let decoded: ConditionalKeySetInfo =
            serde_json::from_str(&serde_json::to_string(info).unwrap()).unwrap();
        // The type has no `PartialEq`; its derived `Debug` shows every field.
        assert_eq!(format!("{decoded:?}"), format!("{info:?}"));
    });
}

/// The protocol gives a nested entry `components` in place of `condition_id`
/// and `outcome_collection`. The decoder does not enforce it: an entry with
/// both decodes with both and serializes them again.
#[test]
fn conditional_keyset_info_with_components_and_condition_id_keeps_both() {
    let body = json!({
        "id": "009a1f293253e41e",
        "unit": "sat",
        "active": true,
        "input_fee_ppk": 100,
        "final_expiry": null,
        "condition_id": "a1".repeat(32),
        "outcome_collection": "YES",
        "outcome_collection_id": "c3".repeat(32),
        "components": [{
            "condition_id": "a1".repeat(32),
            "outcome_collection": "YES",
            "outcome_collection_id": "d4".repeat(32)
        }],
        "registered_at": 7
    });
    let info: ConditionalKeySetInfo = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(info.condition_id, Some("a1".repeat(32)));
    assert_eq!(info.outcome_collection.as_deref(), Some("YES"));
    assert_eq!(info.components.as_ref().map(Vec::len), Some(1));
    assert_eq!(serde_json::to_value(&info).unwrap(), body);
}

#[test]
fn vesting_period_round_trips_unsigned_seconds() {
    check(101, 1000, edge_u64, |&seconds| {
        let settings = NutCtfSettings {
            vesting_period: Some(seconds),
            ..Default::default()
        };
        let served = serde_json::to_value(&settings).unwrap();
        assert_eq!(served["vesting_period"], seconds);
        let decoded: NutCtfSettings = serde_json::from_value(served).unwrap();
        assert_eq!(decoded, settings);
    });
}

// --- max_depth of the split-merge settings ---

#[test]
fn split_merge_max_depth_is_one_to_255_and_one_is_not_served() {
    assert_eq!(NutCtfSplitMergeSettings::default().max_depth(), 1);
    assert_eq!(NutCtfSplitMergeSettings::single_party(false).max_depth(), 1);
    for depth in 0..=u8::MAX {
        let built = NutCtfSplitMergeSettings::default().with_max_depth(depth);
        let decoded = serde_json::from_value::<NutCtfSplitMergeSettings>(
            json!({"supported": true, "max_depth": depth}),
        );
        if depth == 0 {
            assert!(built.is_err() && decoded.is_err());
            continue;
        }
        let settings = built.unwrap();
        assert_eq!(settings.max_depth(), depth);
        assert_eq!(decoded.unwrap(), settings);
        let served = serde_json::to_value(&settings).unwrap();
        assert_eq!(
            served.get("max_depth"),
            (depth > 1).then(|| json!(depth)).as_ref()
        );
    }
    for out_of_range in [
        json!(256),
        json!(-1),
        json!(1.5),
        json!("2"),
        json!(u64::MAX),
    ] {
        let body = json!({"supported": true, "max_depth": out_of_range});
        assert!(serde_json::from_value::<NutCtfSplitMergeSettings>(body).is_err());
    }
    for absent in [
        json!({"supported": true}),
        json!({"supported": true, "max_depth": null}),
    ] {
        let settings: NutCtfSplitMergeSettings = serde_json::from_value(absent).unwrap();
        assert_eq!(settings, NutCtfSplitMergeSettings::default());
    }
}
