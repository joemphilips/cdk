//! DLC oracle helpers for NUT-CTF
//!
//! Uses the `dlc-messages` crate for announcement TLV parsing
//! and verification of oracle attestation signatures.

use bitcoin::secp256k1::{schnorr::Signature, Secp256k1, XOnlyPublicKey};
use dlc_messages::oracle_msgs::{
    tagged_attestation_msg, EnumEventDescriptor, EventDescriptor, OracleAnnouncement, OracleEvent,
};
use dlc_messages::ser_impls::read_as_tlv;

use super::{Error, OracleSig, OracleWitness, MAX_ATTESTATION_SUBMISSION_BYTES};

/// Validate the invariants shared by every announcement in one condition.
pub fn validate_announcement_set(
    announcements: &[OracleAnnouncement],
    threshold: u32,
) -> Result<(), Error> {
    let Some(first) = announcements.first() else {
        return Err(announcement_set_error(
            "at least one oracle announcement is required",
        ));
    };
    if threshold == 0 || threshold as usize > announcements.len() {
        return Err(announcement_set_error(format!(
            "threshold {threshold} must be between 1 and {}",
            announcements.len()
        )));
    }

    let mut oracle_pubkeys = std::collections::HashSet::with_capacity(announcements.len());
    for announcement in announcements {
        if !oracle_pubkeys.insert(announcement.oracle_public_key.serialize()) {
            return Err(announcement_set_error(
                "oracle announcement public keys must be distinct",
            ));
        }
        if announcement.oracle_event.event_id != first.oracle_event.event_id {
            return Err(announcement_set_error(
                "all oracle announcements must share the same event_id",
            ));
        }
        if announcement.oracle_event.event_descriptor != first.oracle_event.event_descriptor {
            return Err(announcement_set_error(
                "all oracle announcements must share the same ordered event descriptor",
            ));
        }
    }
    // Each announcement can carry its own nonce count; take the largest.
    let mut size = 0;
    for announcement in announcements {
        size = size.max(minimal_submission_bytes(announcement, threshold)?);
    }
    if size > MAX_ATTESTATION_SUBMISSION_BYTES {
        return Err(announcement_set_error(format!(
            "the smallest attestation submission needs {size} bytes, above the limit of {MAX_ATTESTATION_SUBMISSION_BYTES}"
        )));
    }

    Ok(())
}

/// The compact JSON size of the smallest submission that records the result
/// with the largest evidence: `threshold` entries with one signature for each
/// announced nonce and, for an enum event, the longest outcome.
fn minimal_submission_bytes(
    announcement: &OracleAnnouncement,
    threshold: u32,
) -> Result<usize, Error> {
    let signature = "0".repeat(128);
    let entry = OracleSig {
        oracle_pubkey: "0".repeat(64),
        oracle_sig: None,
        outcome: None,
        digit_sigs: None,
    };
    let entries: Vec<OracleSig> = match &announcement.oracle_event.event_descriptor {
        EventDescriptor::EnumEvent(EnumEventDescriptor { outcomes }) => outcomes
            .iter()
            .map(|outcome| OracleSig {
                oracle_sig: Some(signature.clone()),
                outcome: Some(outcome.clone()),
                ..entry.clone()
            })
            .collect(),
        EventDescriptor::DigitDecompositionEvent(_) => vec![OracleSig {
            digit_sigs: Some(vec![
                signature;
                announcement.oracle_event.oracle_nonces.len()
            ]),
            ..entry
        }],
    };
    let mut largest = 0;
    for entry in entries {
        let submission = OracleWitness {
            oracle_sigs: vec![entry; threshold as usize],
        };
        let size = serde_json::to_vec(&submission)
            .map_err(|err| Error::Dlc(err.to_string()))?
            .len();
        largest = largest.max(size);
    }
    Ok(largest)
}

fn announcement_set_error(message: impl Into<String>) -> Error {
    Error::OracleAnnouncementVerificationFailed(message.into())
}

/// Parse a hex-encoded oracle announcement TLV into an OracleAnnouncement struct.
pub fn parse_oracle_announcement(hex_tlv: &str) -> Result<OracleAnnouncement, Error> {
    let bytes = super::from_hex(hex_tlv)?;
    let mut cursor = std::io::Cursor::new(&bytes);
    read_as_tlv::<OracleAnnouncement, _>(&mut cursor)
        .map_err(|e| Error::OracleAnnouncementVerificationFailed(format!("TLV parse: {}", e)))
}

/// Extract the event_id from a parsed announcement.
pub fn extract_event_id(announcement: &OracleAnnouncement) -> String {
    announcement.oracle_event.event_id.clone()
}

/// Extract the oracle's x-only public key bytes from a parsed announcement.
pub fn extract_oracle_pubkey(announcement: &OracleAnnouncement) -> Vec<u8> {
    announcement.oracle_public_key.serialize().to_vec()
}

/// Extract outcomes from an event descriptor.
///
/// For enum events, returns the outcomes list directly.
/// For digit decomposition events (NUT-CTF-numeric), returns `["HI", "LO"]` as the two
/// outcome collections for numeric conditions.
pub fn extract_outcomes(announcement: &OracleAnnouncement) -> Result<Vec<String>, Error> {
    match &announcement.oracle_event.event_descriptor {
        EventDescriptor::EnumEvent(EnumEventDescriptor { outcomes }) => Ok(outcomes.clone()),
        EventDescriptor::DigitDecompositionEvent(_) => {
            // For numeric conditions, the partition is always HI/LO
            Ok(vec!["HI".to_string(), "LO".to_string()])
        }
    }
}

/// Descriptor info for digit decomposition events (NUT-CTF-numeric).
#[derive(Debug)]
pub struct DigitDecompositionInfo {
    /// Base for digit decomposition (e.g. 2, 10)
    pub base: u64,
    /// Whether the first digit is a sign digit
    pub is_signed: bool,
    /// Number of digits (including sign digit if present)
    pub nb_digits: usize,
    /// Unit string from the event descriptor
    pub unit: String,
    /// Precision value from the event descriptor
    pub precision: i32,
}

/// Extract digit decomposition parameters from a numeric announcement.
pub fn extract_digit_decomposition(
    announcement: &OracleAnnouncement,
) -> Result<DigitDecompositionInfo, Error> {
    match &announcement.oracle_event.event_descriptor {
        EventDescriptor::DigitDecompositionEvent(dd) if dd.nb_digits > 0 => {
            Ok(DigitDecompositionInfo {
                base: dd.base as u64,
                is_signed: dd.is_signed,
                nb_digits: dd.nb_digits as usize,
                unit: dd.unit.clone(),
                precision: dd.precision,
            })
        }
        _ => Err(announcement_set_error(
            "the announcement has no digit decomposition event",
        )),
    }
}

/// Verify digit attestation signatures and reconstruct the attested value (NUT-CTF-numeric).
///
/// Each digit signature corresponds to one nonce point. The oracle signs each digit
/// independently. This function verifies all digit signatures and reconstructs the
/// integer value.
///
/// Returns the reconstructed attested value as i64.
pub fn verify_digit_attestation(
    oracle_pubkey: &[u8],
    digit_sigs: &[Vec<u8>],
    nonce_points: &[XOnlyPublicKey],
    base: u64,
    is_signed: bool,
) -> Result<i64, Error> {
    if digit_sigs.len() != nonce_points.len() {
        return Err(Error::DigitSignatureVerificationFailed(format!(
            "Expected {} digit signatures but got {}",
            nonce_points.len(),
            digit_sigs.len()
        )));
    }

    if !(2..=65535).contains(&base) || digit_sigs.is_empty() || (is_signed && digit_sigs.len() < 2)
    {
        return Err(Error::DigitSignatureVerificationFailed(
            "Invalid digit descriptor".to_string(),
        ));
    }
    let nb_digits = digit_sigs.len();
    let value_digits_start = if is_signed { 1 } else { 0 };

    // Determine sign
    let sign: i64 = if is_signed {
        // First digit is sign: "+" or "-"
        let sign_outcome =
            find_attested_digit(oracle_pubkey, &digit_sigs[0], &nonce_points[0], &["+", "-"])?;
        if sign_outcome == "+" {
            1
        } else {
            -1
        }
    } else {
        1
    };

    // Reconstruct absolute value from remaining digits
    let mut abs_value: i128 = 0;
    for i in value_digits_start..nb_digits {
        let digit_outcomes: Vec<String> = (0..base).map(|d| d.to_string()).collect();
        let digit_strs: Vec<&str> = digit_outcomes.iter().map(String::as_str).collect();

        let digit_str =
            find_attested_digit(oracle_pubkey, &digit_sigs[i], &nonce_points[i], &digit_strs)?;

        let digit_val: i128 = digit_str.parse().map_err(|_| {
            Error::DigitSignatureVerificationFailed(format!("Invalid digit value: {}", digit_str))
        })?;

        // Most significant digit first
        abs_value = abs_value
            .checked_mul(i128::from(base))
            .and_then(|value| value.checked_add(digit_val))
            .filter(|value| *value <= i128::from(i64::MAX) + i128::from(sign < 0))
            .ok_or_else(|| {
                Error::AttestedValueOutsideRange("Numeric witness exceeds i64".to_string())
            })?;
    }

    i64::try_from(i128::from(sign) * abs_value)
        .map_err(|_| Error::AttestedValueOutsideRange("Numeric witness exceeds i64".to_string()))
}

/// Brute-force find which outcome a digit signature attests to.
///
/// Tries each possible outcome and returns the one whose signature verifies.
fn find_attested_digit(
    oracle_pubkey: &[u8],
    sig_bytes: &[u8],
    nonce_point: &XOnlyPublicKey,
    possible_outcomes: &[&str],
) -> Result<String, Error> {
    for outcome in possible_outcomes {
        if verify_oracle_attestation(oracle_pubkey, sig_bytes, outcome, nonce_point).is_ok() {
            return Ok(outcome.to_string());
        }
    }

    Err(Error::DigitSignatureVerificationFailed(
        "No matching outcome found for digit signature".into(),
    ))
}

/// Extract the nonce points (R-values) from the oracle event.
pub fn extract_nonce_points(event: &OracleEvent) -> Vec<XOnlyPublicKey> {
    event.oracle_nonces.clone()
}

/// Verify a DLC oracle attestation signature.
///
/// Per `dlcspecs/Oracle.md`, the oracle signs the UTF-8 outcome using the
/// DLC attestation tagged hash `"DLC/oracle/attestation/v0"`. The announcement
/// nonce remains binding: the signature's embedded R value must equal the
/// event's committed nonce point.
pub fn verify_oracle_attestation(
    oracle_pubkey: &[u8],
    oracle_sig: &[u8],
    outcome: &str,
    nonce_point: &XOnlyPublicKey,
) -> Result<(), Error> {
    let secp = Secp256k1::verification_only();

    // Parse oracle public key
    let pk =
        XOnlyPublicKey::from_slice(oracle_pubkey).map_err(|_| Error::InvalidOracleSignature)?;

    // Parse the 64-byte signature
    let sig = Signature::from_slice(oracle_sig).map_err(|_| Error::InvalidOracleSignature)?;
    if sig.as_ref()[..32] != nonce_point.serialize() {
        return Err(Error::InvalidOracleSignature);
    }

    let message = tagged_attestation_msg(outcome);

    secp.verify_schnorr(&sig, &message, &pk)
        .map_err(|_| Error::InvalidOracleSignature)
}

/// Verify that an oracle announcement's signature is valid.
///
/// Delegates to DDK's `ddk-messages` `OracleAnnouncement::validate()`, which
/// follows the current DLC spec announcement tagged hash.
pub fn verify_announcement_signature(announcement: &OracleAnnouncement) -> Result<(), Error> {
    let secp = Secp256k1::verification_only();
    announcement
        .validate(&secp)
        .map_err(|e| Error::OracleAnnouncementVerificationFailed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nuts::nut_ctf::test_helpers::{
        create_digit_decomposition_announcement, create_oracle_witness, create_test_announcement,
        create_test_oracle, create_test_oracle_2, sign_ctf_attestation,
    };
    use crate::nuts::nut_ctf::{to_hex, MAX_ATTESTATION_SUBMISSION_BYTES};

    #[test]
    fn test_d2_numeric_signed_full_range_and_overflow_refusal() {
        use crate::nuts::nut_ctf::test_helpers::sign_digit_attestation;
        let oracle = create_test_oracle();
        let (announcement, _) =
            create_digit_decomposition_announcement(&oracle, 10, true, 19, "sat", 0, "full-range");
        let nonces = extract_nonce_points(&announcement.oracle_event);
        for value in [i64::MIN, i64::MAX] {
            let signatures = sign_digit_attestation(&oracle, value, 10, true, 19)
                .iter()
                .map(|signature| signature.to_vec())
                .collect::<Vec<_>>();
            assert_eq!(
                verify_digit_attestation(
                    &oracle.public_key.serialize(),
                    &signatures,
                    &nonces,
                    10,
                    true
                )
                .unwrap(),
                value
            );
        }
        let mut signatures = sign_digit_attestation(&oracle, i64::MIN, 10, true, 19)
            .iter()
            .map(|signature| signature.to_vec())
            .collect::<Vec<_>>();
        // The same magnitude cannot be represented with a positive sign.
        signatures[0] = sign_ctf_attestation(&oracle, "+").to_vec();
        assert!(matches!(
            verify_digit_attestation(
                &oracle.public_key.serialize(),
                &signatures,
                &nonces,
                10,
                true
            ),
            Err(Error::AttestedValueOutsideRange(_))
        ));
    }

    #[test]
    fn test_parse_announcement_roundtrip() {
        let oracle = create_test_oracle();
        let (original, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "test-event");

        let parsed = parse_oracle_announcement(&hex_tlv).expect("parse should succeed");
        assert_eq!(parsed.oracle_public_key, original.oracle_public_key);
        assert_eq!(parsed.oracle_event.event_id, original.oracle_event.event_id);
    }

    #[test]
    fn test_parse_announcement_invalid_hex() {
        assert!(parse_oracle_announcement("not_valid_hex!!").is_err());
        assert!(parse_oracle_announcement("").is_err());
        assert!(parse_oracle_announcement("deadbeef").is_err());
    }

    #[test]
    fn test_extract_event_id() {
        let oracle = create_test_oracle();
        let (ann, _) = create_test_announcement(&oracle, &["YES", "NO"], "my-event-123");
        assert_eq!(extract_event_id(&ann), "my-event-123");
    }

    #[test]
    fn test_extract_oracle_pubkey() {
        let oracle = create_test_oracle();
        let (ann, _) = create_test_announcement(&oracle, &["YES", "NO"], "evt");

        let pubkey_bytes = extract_oracle_pubkey(&ann);
        assert_eq!(pubkey_bytes.len(), 32);
        assert_eq!(pubkey_bytes, oracle.public_key.serialize().to_vec());
    }

    #[test]
    fn test_extract_outcomes() {
        let oracle = create_test_oracle();
        let (ann, _) = create_test_announcement(&oracle, &["WIN", "LOSE", "DRAW"], "game");

        let outcomes = extract_outcomes(&ann).expect("should extract outcomes");
        assert_eq!(outcomes, vec!["WIN", "LOSE", "DRAW"]);
    }

    #[test]
    fn test_extract_nonce_points() {
        let oracle = create_test_oracle();
        let (ann, _) = create_test_announcement(&oracle, &["YES", "NO"], "evt");

        let nonces = extract_nonce_points(&ann.oracle_event);
        assert_eq!(nonces.len(), 1);
        assert_eq!(nonces[0], oracle.nonce_public);
    }

    #[test]
    fn test_verify_attestation_valid() {
        let oracle = create_test_oracle();
        let outcome = "YES";
        let sig = sign_ctf_attestation(&oracle, outcome);

        let result = verify_oracle_attestation(
            &oracle.public_key.serialize(),
            &sig,
            outcome,
            &oracle.nonce_public,
        );
        assert!(
            result.is_ok(),
            "valid attestation should verify: {:?}",
            result
        );
    }

    #[test]
    fn test_verify_attestation_wrong_outcome() {
        let oracle = create_test_oracle();
        let sig = sign_ctf_attestation(&oracle, "YES");

        let result = verify_oracle_attestation(
            &oracle.public_key.serialize(),
            &sig,
            "NO", // wrong outcome
            &oracle.nonce_public,
        );
        assert!(result.is_err(), "wrong outcome should fail verification");
    }

    #[test]
    fn test_verify_attestation_wrong_pubkey() {
        let oracle = create_test_oracle();
        let oracle2 = create_test_oracle_2();
        let sig = sign_ctf_attestation(&oracle, "YES");

        let result = verify_oracle_attestation(
            &oracle2.public_key.serialize(), // wrong pubkey
            &sig,
            "YES",
            &oracle.nonce_public,
        );
        assert!(result.is_err(), "wrong pubkey should fail verification");
    }

    #[test]
    fn test_verify_attestation_wrong_nonce() {
        let oracle = create_test_oracle();
        let oracle2 = create_test_oracle_2();
        let sig = sign_ctf_attestation(&oracle, "YES");

        let result = verify_oracle_attestation(
            &oracle.public_key.serialize(),
            &sig,
            "YES",
            &oracle2.nonce_public, // wrong nonce
        );
        assert!(result.is_err(), "wrong nonce should fail verification");
    }

    #[test]
    fn test_verify_announcement_signature_valid() {
        let oracle = create_test_oracle();
        let (ann, _) = create_test_announcement(&oracle, &["YES", "NO"], "evt");

        let result = verify_announcement_signature(&ann);
        assert!(
            result.is_ok(),
            "valid announcement signature should verify: {:?}",
            result
        );
    }

    #[test]
    fn test_verify_browser_wasm_announcement_signature_valid() {
        let hex_tlv = "fdd824b0d6e582137fef6dd61d2047b4700104c0e97be005af979e100d8a007cf45d28f562f01d6817fc8f7d6b343d2cb5a6f0c2da87090da93508e26f671e30d50a6d577e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4efdd8224c0001ab5cbc99b45a936368081a43a7f14c9be0a821ba5beba722c27d61cef31a78d96a27e00dfdd80609000203594553024e4f18646961672d6576656e742d31373830393131373537303935";
        let ann = parse_oracle_announcement(hex_tlv).expect("browser wasm announcement parses");

        let result = verify_announcement_signature(&ann);
        assert!(
            result.is_ok(),
            "browser wasm announcement should verify: {result:?}"
        );
    }

    #[test]
    fn test_verify_kormir_cli_announcement_signature_valid() {
        let hex_tlv = "fdd824b2257ec5d354c438e7bc7e29693b9ab755e5dcba65bb4c618664876a1b1b670f1d03201c9f5f215f75a524461f58545e382ccf529c1c6e99072321831253c46cff4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aafdd8224e0001466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f276b49d200fdd80609000203594553024e4f1a6269746361737465722d72656772657373696f6e2d6576656e74";
        let ann = parse_oracle_announcement(hex_tlv).expect("kormir CLI announcement parses");

        let result = verify_announcement_signature(&ann);
        assert!(
            result.is_ok(),
            "kormir CLI announcement should verify: {result:?}"
        );
    }

    #[test]
    fn test_verify_announcement_signature_corrupted() {
        let oracle = create_test_oracle();
        let (mut ann, _) = create_test_announcement(&oracle, &["YES", "NO"], "evt");

        // Corrupt the event_id after signing
        ann.oracle_event.event_id = "tampered".to_string();

        let result = verify_announcement_signature(&ann);
        assert!(
            result.is_err(),
            "corrupted announcement should fail verification"
        );
    }

    #[test]
    fn announcement_set_requires_distinct_oracles_and_valid_threshold() {
        let oracle = create_test_oracle();
        let (announcement, _) = create_test_announcement(&oracle, &["YES", "NO"], "evt");

        assert!(validate_announcement_set(std::slice::from_ref(&announcement), 0).is_err());
        assert!(validate_announcement_set(std::slice::from_ref(&announcement), 2).is_err());
        assert!(validate_announcement_set(&[announcement.clone(), announcement], 2).is_err());
    }

    #[test]
    fn announcement_set_rejects_mixed_event_ids_and_outcome_orders() {
        let first_oracle = create_test_oracle();
        let second_oracle = create_test_oracle_2();
        let (first, _) = create_test_announcement(&first_oracle, &["YES", "NO"], "evt");
        let (wrong_event, _) =
            create_test_announcement(&second_oracle, &["YES", "NO"], "other-evt");
        let (wrong_order, _) = create_test_announcement(&second_oracle, &["NO", "YES"], "evt");

        assert!(validate_announcement_set(&[first.clone(), wrong_event], 2).is_err());
        assert!(validate_announcement_set(&[first, wrong_order], 2).is_err());
    }

    #[test]
    fn announcement_set_requires_a_result_that_fits_one_submission() {
        let oracle = create_test_oracle();
        // A real signed submission grows by one byte for each ASCII outcome character.
        let base = serde_json::to_vec(&create_oracle_witness(&oracle, "x"))
            .expect("json")
            .len();
        let largest = "x".repeat(1 + MAX_ATTESTATION_SUBMISSION_BYTES - base);
        let witness = create_oracle_witness(&oracle, &largest);
        let size = serde_json::to_vec(&witness).expect("json").len();
        assert_eq!(size, MAX_ATTESTATION_SUBMISSION_BYTES);
        let (fits, _) = create_test_announcement(&oracle, &[&largest, "NO"], "evt");
        assert!(validate_announcement_set(&[fits], 1).is_ok());
        let over = format!("{largest}x");
        let (too_large, _) = create_test_announcement(&oracle, &["NO", &over], "evt");
        assert!(matches!(
            validate_announcement_set(&[too_large], 1),
            Err(Error::OracleAnnouncementVerificationFailed(_))
        ));
    }

    #[test]
    fn announcement_set_rejects_mixed_numeric_descriptors() {
        let first_oracle = create_test_oracle();
        let second_oracle = create_test_oracle_2();
        let (first, _) =
            create_digit_decomposition_announcement(&first_oracle, 10, false, 5, "usd", 0, "evt");
        let (different_precision, _) =
            create_digit_decomposition_announcement(&second_oracle, 10, false, 5, "usd", 2, "evt");

        assert!(validate_announcement_set(&[first, different_precision], 2).is_err());
    }

    #[test]
    fn test_create_oracle_witness_roundtrip() {
        let oracle = create_test_oracle();
        let witness = create_oracle_witness(&oracle, "YES");

        assert_eq!(witness.oracle_sigs.len(), 1);
        assert_eq!(witness.oracle_sigs[0].outcome.as_deref(), Some("YES"));
        assert_eq!(
            witness.oracle_sigs[0].oracle_pubkey,
            to_hex(&oracle.public_key.serialize())
        );
        assert!(witness.oracle_sigs[0].oracle_sig.is_some());
    }

    #[test]
    fn test_verify_attestation_multi_oracle_threshold() {
        let oracle = create_test_oracle();

        // Sign and verify each outcome with the same oracle (single oracle, multiple outcomes)
        for outcome in &["A", "B", "C", "DRAW"] {
            let sig = sign_ctf_attestation(&oracle, outcome);
            let result = verify_oracle_attestation(
                &oracle.public_key.serialize(),
                &sig,
                outcome,
                &oracle.nonce_public,
            );
            assert!(
                result.is_ok(),
                "attestation for outcome '{}' should verify: {:?}",
                outcome,
                result
            );
        }
    }

    #[test]
    fn test_extract_outcomes_digit_decomposition() {
        use crate::nuts::nut_ctf::test_helpers::create_digit_decomposition_announcement;

        let oracle = create_test_oracle();
        let (ann, _) =
            create_digit_decomposition_announcement(&oracle, 10, false, 5, "sat", 0, "dd-event");

        let outcomes = extract_outcomes(&ann).expect("should extract outcomes");
        assert_eq!(outcomes, vec!["HI", "LO"]);
    }

    #[test]
    fn test_extract_digit_decomposition_info() {
        use crate::nuts::nut_ctf::test_helpers::create_digit_decomposition_announcement;

        let oracle = create_test_oracle();
        let (ann, _) =
            create_digit_decomposition_announcement(&oracle, 10, true, 4, "usd", 2, "dd-event");

        let info = extract_digit_decomposition(&ann).expect("should extract dd info");
        assert_eq!(info.base, 10);
        assert!(info.is_signed);
        assert_eq!(info.nb_digits, 4); // nb_digits counts value digits only, sign is separate
        assert_eq!(info.unit, "usd");
        assert_eq!(info.precision, 2);
    }

    #[test]
    fn a_numeric_announcement_without_digits_is_refused() {
        let oracle = create_test_oracle();
        // A signed descriptor still has the nonce of the sign.
        for (digits, accepted) in [(0, false), (1, true)] {
            let (announcement, _) = create_digit_decomposition_announcement(
                &oracle,
                2,
                true,
                digits,
                "sat",
                0,
                "no-digits",
            );
            assert_eq!(
                extract_digit_decomposition(&announcement).is_ok(),
                accepted,
                "{digits}"
            );
        }
    }

    #[test]
    fn test_verify_digit_attestation_unsigned() {
        use crate::nuts::nut_ctf::test_helpers::{
            create_digit_decomposition_announcement, sign_digit_attestation,
        };

        let oracle = create_test_oracle();
        let (ann, _) =
            create_digit_decomposition_announcement(&oracle, 10, false, 3, "sat", 0, "dd-test");

        let nonce_points = extract_nonce_points(&ann.oracle_event);
        let dd_info = extract_digit_decomposition(&ann).unwrap();

        // Attest value 42 (digits: 0, 4, 2 in base 10, 3 digits)
        let sigs = sign_digit_attestation(&oracle, 42, 10, false, 3);
        let sig_bytes: Vec<Vec<u8>> = sigs.iter().map(|s| s.to_vec()).collect();

        let value = verify_digit_attestation(
            &oracle.public_key.serialize(),
            &sig_bytes,
            &nonce_points,
            dd_info.base,
            dd_info.is_signed,
        )
        .unwrap();

        assert_eq!(value, 42);
    }

    #[test]
    fn test_verify_digit_attestation_zero() {
        use crate::nuts::nut_ctf::test_helpers::{
            create_digit_decomposition_announcement, sign_digit_attestation,
        };

        let oracle = create_test_oracle();
        let (ann, _) =
            create_digit_decomposition_announcement(&oracle, 10, false, 5, "sat", 0, "dd-zero");

        let nonce_points = extract_nonce_points(&ann.oracle_event);
        let dd_info = extract_digit_decomposition(&ann).unwrap();

        let sigs = sign_digit_attestation(&oracle, 0, 10, false, 5);
        let sig_bytes: Vec<Vec<u8>> = sigs.iter().map(|s| s.to_vec()).collect();

        let value = verify_digit_attestation(
            &oracle.public_key.serialize(),
            &sig_bytes,
            &nonce_points,
            dd_info.base,
            dd_info.is_signed,
        )
        .unwrap();

        assert_eq!(value, 0);
    }

    #[test]
    fn test_verify_digit_attestation_large_value() {
        use crate::nuts::nut_ctf::test_helpers::{
            create_digit_decomposition_announcement, sign_digit_attestation,
        };

        let oracle = create_test_oracle();
        let (ann, _) =
            create_digit_decomposition_announcement(&oracle, 10, false, 5, "sat", 0, "dd-large");

        let nonce_points = extract_nonce_points(&ann.oracle_event);
        let dd_info = extract_digit_decomposition(&ann).unwrap();

        // Value 99999 = max for 5 unsigned base-10 digits
        let sigs = sign_digit_attestation(&oracle, 99999, 10, false, 5);
        let sig_bytes: Vec<Vec<u8>> = sigs.iter().map(|s| s.to_vec()).collect();

        let value = verify_digit_attestation(
            &oracle.public_key.serialize(),
            &sig_bytes,
            &nonce_points,
            dd_info.base,
            dd_info.is_signed,
        )
        .unwrap();

        assert_eq!(value, 99999);
    }

    #[test]
    fn test_verify_digit_attestation_wrong_digit_count() {
        use crate::nuts::nut_ctf::test_helpers::{
            create_digit_decomposition_announcement, sign_digit_attestation,
        };

        let oracle = create_test_oracle();
        let (ann, _) =
            create_digit_decomposition_announcement(&oracle, 10, false, 5, "sat", 0, "dd-wrong");

        let nonce_points = extract_nonce_points(&ann.oracle_event);
        let dd_info = extract_digit_decomposition(&ann).unwrap();

        // Sign with wrong number of digits (3 instead of 5)
        let sigs = sign_digit_attestation(&oracle, 42, 10, false, 3);
        let sig_bytes: Vec<Vec<u8>> = sigs.iter().map(|s| s.to_vec()).collect();

        let result = verify_digit_attestation(
            &oracle.public_key.serialize(),
            &sig_bytes,
            &nonce_points,
            dd_info.base,
            dd_info.is_signed,
        );

        assert!(result.is_err(), "wrong digit count should fail");
    }

    #[test]
    fn test_verify_announcement_signature_digit_decomposition() {
        use crate::nuts::nut_ctf::test_helpers::create_digit_decomposition_announcement;

        let oracle = create_test_oracle();
        let (ann, hex_tlv) =
            create_digit_decomposition_announcement(&oracle, 10, false, 5, "sat", 0, "dd-sig");

        // Verify announcement signature
        let result = verify_announcement_signature(&ann);
        assert!(
            result.is_ok(),
            "digit decomposition announcement signature should verify: {:?}",
            result
        );

        // Also verify roundtrip via TLV parsing
        let parsed = parse_oracle_announcement(&hex_tlv).expect("parse should succeed");
        assert_eq!(parsed.oracle_public_key, ann.oracle_public_key);
    }

    /// Cross-language parity fixture: pins byte-for-byte compatibility with the engine's
    /// C# `OracleEventVerifier` fixture (`DlcAttestationParityFixtureTests`).
    ///
    /// The fixture was produced by a real DDK/kormir oracle (pubkey P, nonce R, outcome "Yes").
    /// The C# test verifies the same (P, R, outcome, sig) tuple using
    /// `tagged_hash("DLC/oracle/attestation/v0", outcome)` + BIP-340 Schnorr verify.
    /// This test must accept exactly the same attestation bytes as the C# side.
    #[test]
    fn test_verify_csharp_fixture_attestation_parity() {
        // DDK/kormir-produced fixture — identical to DlcAttestationParityFixtureTests
        // in BitCaster.MatchingEngine.Unit.
        const DDK_PUBKEY_HEX: &str =
            "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e";
        const DDK_SIG_HEX: &str = concat!(
            "ab5cbc99b45a936368081a43a7f14c9be0a821ba5beba722c27d61cef31a78d9",
            "ca67037f0b2d79d3a336533e5b28f9ad454273954ab06ab3adee38307d5fbcb0",
        );
        const OUTCOME: &str = "Yes";

        let pubkey_bytes =
            crate::nuts::nut_ctf::from_hex(DDK_PUBKEY_HEX).expect("DDK pubkey hex should be valid");
        let sig_bytes =
            crate::nuts::nut_ctf::from_hex(DDK_SIG_HEX).expect("DDK sig hex should be valid");

        // Nonce point R is encoded in the first 32 bytes of the BIP-340 signature.
        let nonce_point = XOnlyPublicKey::from_slice(&sig_bytes[..32])
            .expect("nonce bytes should be a valid x-only pubkey");

        // --- positive: valid fixture must verify ---
        let result = verify_oracle_attestation(&pubkey_bytes, &sig_bytes, OUTCOME, &nonce_point);
        assert!(
            result.is_ok(),
            "DDK/kormir fixture attestation should verify against C# parity fixture: {:?}",
            result
        );

        // --- negative: a single flipped byte in the signature must fail ---
        let mut corrupted_sig = sig_bytes.clone();
        corrupted_sig[32] ^= 0xff; // flip first byte of the `s` scalar
        let corrupted_result =
            verify_oracle_attestation(&pubkey_bytes, &corrupted_sig, OUTCOME, &nonce_point);
        assert!(
            corrupted_result.is_err(),
            "corrupted signature should fail verification"
        );
    }
}
