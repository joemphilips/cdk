//! NUT-CTF: Conditional Token Framework
//!
//! <https://github.com/cashubtc/nuts/blob/main/CTF.md>

use std::collections::{HashMap, HashSet};
use std::marker::PhantomData;

use bitcoin::hashes::sha256::Hash as Sha256Hash;
use bitcoin::hashes::Hash;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use unicode_normalization::UnicodeNormalization;

use super::nut00::{BlindSignature, BlindedMessage, CurrencyUnit, Proofs};
use super::nut02::Id;
use crate::dhke;

pub mod dlc;
pub(crate) mod serde_oracle_witness;
pub mod settlement;
pub use settlement::{
    NutCtfSettlementSettings, NutCtfSettlementSettingsError, NutCtfSplitMergeSettings,
};

#[cfg(any(test, feature = "test-utils"))]
pub mod test_helpers;

#[cfg(test)]
mod property_tests;

/// NUT-CTF Error
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Invalid condition ID
    #[error("Invalid condition ID")]
    InvalidConditionId,
    /// Condition not found
    #[error("Condition not found")]
    ConditionNotFound,
    /// Duplicate canonical outcome collection
    #[error("Duplicate canonical outcome collection")]
    OverlappingOutcomeCollections,
    /// Unknown outcome in outcome collection
    #[error("Unknown outcome in outcome collection")]
    IncompletePartition,
    /// Invalid oracle signature
    #[error("Invalid oracle signature")]
    InvalidOracleSignature,
    /// Oracle announcement verification failed
    #[error("Oracle announcement verification failed: {0}")]
    OracleAnnouncementVerificationFailed(String),
    /// No attestation recorded for this condition
    #[error("No attestation recorded for this condition")]
    AttestationNotRecorded,
    /// Oracle has not attested to this outcome collection
    #[error("Oracle has not attested to this outcome collection")]
    OracleNotAttestedOutcome,
    /// Inputs must use the same conditional keyset
    #[error("Inputs must use the same conditional keyset")]
    InputsMustUseSameConditionalKeyset,
    /// Outputs must use a regular keyset
    #[error("Outputs must use a regular keyset")]
    OutputsMustUseRegularKeyset,
    /// Oracle threshold not met
    #[error("Oracle threshold not met")]
    OracleThresholdNotMet,
    /// Condition already exists with different configuration
    #[error("Condition already exists with different configuration")]
    ConditionAlreadyExists,
    /// DLC messages error
    #[error("DLC error: {0}")]
    Dlc(String),
    /// Hash to curve failed
    #[error("Hash to curve failed: {0}")]
    HashToCurve(String),
    /// EC point operation failed
    #[error("EC point operation failed")]
    EcPointOperationFailed,
    /// Input size limit exceeded
    #[error("Input size limit exceeded: {0}")]
    InputSizeLimitExceeded(String),
    /// Empty outcome string
    #[error("Empty outcome string is not allowed")]
    EmptyOutcomeString,
    /// Full-set or reserved outcome collection
    #[error("Full-set or reserved outcome collection")]
    FullSetOrSingleElementPartition,
    /// Conflicting oracle attestations
    #[error("Oracle signatures attest to different outcomes")]
    ConflictingOracleAttestations,
    /// Invalid numeric range (NUT-CTF-numeric)
    #[error("Invalid numeric range: {0}")]
    InvalidNumericRange(String),
    /// Digit signature verification failed (NUT-CTF-numeric)
    #[error("Digit signature verification failed: {0}")]
    DigitSignatureVerificationFailed(String),
    /// Attested value outside representable range (NUT-CTF-numeric)
    #[error("Attested value outside range: {0}")]
    AttestedValueOutsideRange(String),
    /// Payout calculation overflow (NUT-CTF-numeric)
    #[error("Payout calculation overflow")]
    PayoutCalculationOverflow,
    /// Convert payoff/fee violation (NUT-CTF-split-merge, 13041)
    #[error("Convert payoff/fee violation")]
    ConvertPayoffFeeViolation,
    /// Invalid parent collection or depth (NUT-CTF-split-merge, 13051)
    #[error("Invalid parent collection or depth")]
    InvalidParentCollectionOrDepth,
}

/// Zero collection ID (32 zero bytes)
pub const ZERO_COLLECTION_ID: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum number of outcomes allowed per condition (must fit in u8 for condition_id hashing)
pub const MAX_OUTCOMES: usize = 255;

/// Maximum number of outcome collection keysets per condition registration
pub const MAX_OUTCOME_COLLECTIONS: usize = 256;

/// Maximum number of oracle announcements per condition
pub const MAX_ANNOUNCEMENTS: usize = 32;

/// Maximum number of oracle signature entries the mint will iterate in a redemption
/// witness. Caps the cost of the per-entry parse/HashMap-lookup loop on attacker
/// input. Set to 2 * `MAX_ANNOUNCEMENTS` to leave headroom for retry/resigning.
pub const MAX_ORACLE_WITNESS_SIGS: usize = MAX_ANNOUNCEMENTS * 2;

/// Maximum byte length of tags when serialized as JSON
pub const MAX_TAGS_JSON_LENGTH: usize = 16 * 1024;

/// Maximum body of an attestation submission. Oracle evidence is small, and the
/// cap bounds the JSON parse for every client. Redemption pays only from a
/// recorded result, so registration refuses a condition whose smallest valid
/// submission is larger.
pub const MAX_ATTESTATION_SUBMISSION_BYTES: usize = 16 * 1024;

/// Maximum length of a single announcement hex string (64 KB)
pub const MAX_ANNOUNCEMENT_HEX_LENGTH: usize = 131_072;

// --- Request/Response Types ---

/// POST /v1/conditions request body
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterConditionRequest {
    /// Minimum oracles required for attestation (default: 1)
    #[serde(default = "default_threshold")]
    pub threshold: u32,
    /// NIP-88 tag array (display-only metadata, does not affect condition_id)
    #[serde(default)]
    pub tags: Vec<Vec<String>>,
    /// Array of hex-encoded oracle announcement TLV bytes
    pub announcements: Vec<String>,
    /// Collateral unit for root conditional keysets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collateral: Option<String>,
    /// Outcome collections to create keysets for. Omitted means mint default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome_collections: Option<Vec<String>>,
    /// Parent collection for nested keysets (NUT-CTF-split-merge). Omitted or
    /// all zeros registers a root condition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_collection_id: Option<String>,
    /// Optional regular ecash proofs paying the registration fee.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee: Option<Proofs>,
    /// Optional blank regular ecash outputs for registration fee change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outputs: Option<Vec<BlindedMessage>>,
    /// Condition type: "enum" (default) or "numeric"
    #[serde(default = "default_condition_type")]
    #[serde(skip_serializing_if = "is_default_condition_type")]
    pub condition_type: String,
    /// Lower bound for numeric conditions (inclusive)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lo_bound: Option<i64>,
    /// Upper bound for numeric conditions (inclusive)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hi_bound: Option<i64>,
    /// Precision for numeric conditions (number of decimal places)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub precision: Option<i32>,
}

impl RegisterConditionRequest {
    /// Return the non-zero `parent_collection_id`, or `None` when it is absent
    /// or all zeros. Anything other than 64 lowercase hex characters is an
    /// error.
    pub fn nested_parent_collection_id(&self) -> Result<Option<[u8; 32]>, Error> {
        let Some(hex) = self.parent_collection_id.as_deref() else {
            return Ok(None);
        };
        if !is_lower_hex_32(hex) {
            return Err(Error::InvalidParentCollectionOrDepth);
        }
        let bytes: [u8; 32] = from_hex(hex)?
            .try_into()
            .map_err(|_| Error::InvalidParentCollectionOrDepth)?;
        Ok((bytes != [0u8; 32]).then_some(bytes))
    }
}

fn default_condition_type() -> String {
    "enum".to_string()
}

fn is_default_condition_type(s: &str) -> bool {
    s == "enum"
}

fn default_threshold() -> u32 {
    1
}

/// POST /v1/conditions response body
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterConditionResponse {
    /// Computed condition identifier (64 hex characters)
    pub condition_id: String,
    /// Mapping of outcome_collection -> keyset_id
    pub keysets: HashMap<String, Id>,
    /// Optional regular ecash change from overpaid registration fee inputs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<Vec<BlindSignature>>,
}

/// GET /v1/conditions query parameters
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GetConditionsRequest {
    /// Opaque continuation from the previous page. Keep the same filters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// Unix timestamp; only return conditions registered at or after this time
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
    /// Maximum number of conditions to return
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    /// Repeatable status filter (e.g. ?status=pending&status=attested)
    #[serde(default)]
    pub status: Vec<String>,
}

/// GET /v1/conditions response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetConditionsResponse {
    /// Opaque continuation, or null when the listing is complete.
    #[serde(deserialize_with = "deserialize_next_cursor")]
    pub next_cursor: Option<String>,
    /// Array of available conditions
    pub conditions: Vec<ConditionInfo>,
}

fn deserialize_next_cursor<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)
}

/// Full condition detail
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConditionInfo {
    /// Condition identifier
    pub condition_id: String,
    /// Oracle threshold
    pub threshold: u32,
    /// NIP-88 tag array (display-only metadata)
    #[serde(default)]
    pub tags: Vec<Vec<String>>,
    /// Hex-encoded oracle announcement TLV bytes
    pub announcements: Vec<String>,
    /// Collateral unit accepted during registration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collateral: Option<CurrencyUnit>,
    /// Registered root-level outcome collection keysets
    #[serde(default)]
    pub keysets: HashMap<String, Id>,
    /// Attestation state (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation: Option<AttestationState>,
    /// Condition type: "enum" or "numeric" (NUT-CTF-numeric)
    #[serde(default = "default_condition_type")]
    #[serde(skip_serializing_if = "is_default_condition_type")]
    pub condition_type: String,
    /// Lower bound for numeric conditions (NUT-CTF-numeric)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lo_bound: Option<i64>,
    /// Upper bound for numeric conditions (NUT-CTF-numeric)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hi_bound: Option<i64>,
    /// Precision for numeric conditions (NUT-CTF-numeric)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub precision: Option<i32>,
    /// Unix timestamp when this condition was registered
    #[serde(default)]
    pub registered_at: u64,
}

/// Attestation state for a condition
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationState {
    /// Status: pending, attested, expired, violation
    pub status: AttestationStatus,
    /// The attested winning outcome string (null if pending)
    pub winning_outcome: Option<String>,
    /// Unix timestamp of attestation (null if pending)
    pub attested_at: Option<u64>,
    /// Accepted public oracle evidence, included when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oracle_sigs: Option<Vec<OracleSig>>,
}

/// Options for an individual condition read.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GetConditionRequest {
    /// Include the first accepted oracle evidence.
    #[serde(default)]
    pub include_oracle_sigs: bool,
}

/// Attestation status enum
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AttestationStatus {
    /// No attestation yet
    Pending,
    /// Oracle has attested, redemption active
    Attested,
    /// Vesting period ended
    Expired,
    /// Multiple attestations detected (DLC violation)
    Violation,
}

// --- NUT-CTF-split-merge Convert Types ---

fn zero_parent_collection_id() -> Option<String> {
    Some(ZERO_COLLECTION_ID.to_string())
}

fn deserialize_unique_map<'de, D, K, V>(deserializer: D) -> Result<HashMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Eq + std::hash::Hash,
    V: Deserialize<'de>,
{
    struct UniqueMapVisitor<K, V> {
        marker: PhantomData<fn() -> HashMap<K, V>>,
    }

    impl<'de, K, V> Visitor<'de> for UniqueMapVisitor<K, V>
    where
        K: Deserialize<'de> + Eq + std::hash::Hash,
        V: Deserialize<'de>,
    {
        type Value = HashMap<K, V>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a map with unique keys")
        }

        fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut values = HashMap::with_capacity(access.size_hint().unwrap_or(0));
            while let Some((key, value)) = access.next_entry()? {
                if values.insert(key, value).is_some() {
                    return Err(serde::de::Error::custom("duplicate map key"));
                }
            }
            Ok(values)
        }
    }

    deserializer.deserialize_map(UniqueMapVisitor {
        marker: PhantomData,
    })
}

/// POST /v1/ctf/convert request body
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CtfConvertRequest {
    /// Condition identifier
    pub condition_id: String,
    /// Reserved for future nested conditions. Must be omitted or all zeros.
    #[serde(
        default = "zero_parent_collection_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub parent_collection_id: Option<String>,
    /// Input proofs per outcome collection key, or "*" for collateral.
    #[serde(deserialize_with = "deserialize_unique_map")]
    pub inputs: HashMap<String, Proofs>,
    /// Output blinded messages per outcome collection key, or "*" for collateral.
    #[serde(deserialize_with = "deserialize_unique_map")]
    pub outputs: HashMap<String, Vec<BlindedMessage>>,
}

/// POST /v1/ctf/convert request body of a joint convert over two or more
/// conditions (NUT-CTF-split-merge).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CtfJointConvertRequest {
    /// Condition identifiers in ascending byte order.
    pub condition_ids: Vec<String>,
    /// Input proofs per outcome collection ID, or "*" for collateral.
    #[serde(deserialize_with = "deserialize_unique_map")]
    pub inputs: HashMap<String, Proofs>,
    /// Output blinded messages per outcome collection ID, or "*" for collateral.
    #[serde(deserialize_with = "deserialize_unique_map")]
    pub outputs: HashMap<String, Vec<BlindedMessage>>,
}

fn is_lower_hex_32(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl CtfJointConvertRequest {
    /// Check the request shape: two or more condition IDs, each 64 lowercase
    /// hex characters, strictly ascending; every map key is `"*"` or 64
    /// lowercase hex characters.
    pub fn validate_shape(&self) -> Result<(), Error> {
        if self.condition_ids.len() < 2
            || !self.condition_ids.iter().all(|id| is_lower_hex_32(id))
            // Lowercase hex of equal length orders like its bytes.
            || !self.condition_ids.windows(2).all(|pair| pair[0] < pair[1])
        {
            return Err(Error::ConvertPayoffFeeViolation);
        }
        if !self
            .inputs
            .keys()
            .chain(self.outputs.keys())
            .all(|key| key == "*" || is_lower_hex_32(key))
        {
            return Err(Error::ConvertPayoffFeeViolation);
        }
        Ok(())
    }
}

/// POST /v1/ctf/convert response body
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CtfConvertResponse {
    /// Blind signatures per request output key.
    pub signatures: HashMap<String, Vec<BlindSignature>>,
}

/// NUT-06 mint info extension for NUT-CTF-numeric (numeric conditions)
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NutCtfNumericSettings {
    /// Whether NUT-CTF-numeric (numeric conditional tokens) is supported
    pub supported: bool,
}

impl Default for NutCtfNumericSettings {
    fn default() -> Self {
        Self { supported: true }
    }
}

/// POST /v1/redeem_outcome request body
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedeemOutcomeRequest {
    /// Input proofs from a single conditional keyset. The mint pays from its
    /// recorded result and ignores an oracle witness.
    pub inputs: Proofs,
    /// Output blinded messages of one keyset: the regular keyset, or for a
    /// nested keyset also a keyset of the components that stay
    pub outputs: Vec<BlindedMessage>,
}

/// POST /v1/redeem_outcome response body
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedeemOutcomeResponse {
    /// Blind signatures for the outputs
    pub signatures: Vec<BlindSignature>,
}

/// Single oracle signature entry in witness
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OracleSig {
    /// Oracle's 32-byte x-only public key (64-char hex)
    pub oracle_pubkey: String,
    /// Oracle's 64-byte Schnorr signature (128-char hex) on the attested outcome (enum mode)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oracle_sig: Option<String>,
    /// The outcome string this oracle attested to
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// Per-digit Schnorr signatures (128-char hex each) for digit decomposition (NUT-CTF-numeric)
    /// Mutually exclusive with oracle_sig
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digit_sigs: Option<Vec<String>>,
}

/// Oracle witness for conditional token redemption
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OracleWitness {
    /// Array of oracle attestation entries
    pub oracle_sigs: Vec<OracleSig>,
}

impl OracleWitness {
    /// Check signature encodings, distinct keys, and the condition-specific shape.
    pub fn validate_shape(&self, numeric: bool) -> Result<(), Error> {
        if self.oracle_sigs.is_empty() || self.oracle_sigs.len() > MAX_ORACLE_WITNESS_SIGS {
            return Err(Error::OracleThresholdNotMet);
        }
        let mut keys = std::collections::HashSet::new();
        for entry in &self.oracle_sigs {
            if entry.oracle_pubkey.len() != 64 {
                return Err(Error::InvalidOracleSignature);
            }
            let key = from_hex(&entry.oracle_pubkey).map_err(|_| Error::InvalidOracleSignature)?;
            if key.len() != 32 || !keys.insert(key) {
                return Err(Error::InvalidOracleSignature);
            }
            let valid_signature = |hex: &str| -> bool { hex.len() == 128 && from_hex(hex).is_ok() };
            if numeric {
                let digits = entry
                    .digit_sigs
                    .as_ref()
                    .ok_or(Error::InvalidOracleSignature)?;
                if entry.outcome.is_some()
                    || entry.oracle_sig.is_some()
                    || digits.is_empty()
                    || digits.len() > MAX_ANNOUNCEMENT_HEX_LENGTH / 64
                    || !digits.iter().all(|sig| valid_signature(sig))
                {
                    return Err(Error::InvalidOracleSignature);
                }
            } else if entry.digit_sigs.is_some()
                || entry.outcome.as_ref().is_none_or(String::is_empty)
                || entry
                    .oracle_sig
                    .as_ref()
                    .is_none_or(|sig| !valid_signature(sig))
            {
                return Err(Error::InvalidOracleSignature);
            }
        }
        Ok(())
    }
}

/// Conditional keyset info (extends KeySetInfo for conditional keyset discovery)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConditionalKeySetInfo {
    /// Keyset ID
    pub id: Id,
    /// Currency unit
    pub unit: String,
    /// Active flag
    pub active: bool,
    /// Input fee ppk
    pub input_fee_ppk: Option<u64>,
    /// Final expiry timestamp
    pub final_expiry: Option<u64>,
    /// Condition identifier. Absent for a nested keyset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition_id: Option<String>,
    /// Outcome collection string. Absent for a nested keyset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_collection: Option<String>,
    /// Outcome collection identifier (the nested collection ID for a nested keyset)
    pub outcome_collection_id: String,
    /// Components of a nested keyset, ordered by ascending condition ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub components: Option<Vec<NestedComponent>>,
    /// Unix timestamp when this keyset was registered
    #[serde(default)]
    pub registered_at: u64,
}

/// One root component of a nested keyset (NUT-CTF-split-merge).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NestedComponent {
    /// Condition identifier
    pub condition_id: String,
    /// Canonical outcome collection string
    pub outcome_collection: String,
    /// Root outcome collection identifier
    pub outcome_collection_id: String,
}

/// GET /v1/conditional_keysets query parameters
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GetConditionalKeysetsRequest {
    /// Opaque continuation from the previous page. Keep the same filters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// Unix timestamp; only return keysets registered at or after this time
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
    /// Maximum number of keysets to return
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    /// Filter by active status
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    /// Exact condition filter. Requires `condition_keyset_filter: true` in NUT-CTF settings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition_id: Option<String>,
}

/// GET /v1/conditional_keysets response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConditionalKeysetsResponse {
    /// Opaque continuation, or null when the listing is complete.
    #[serde(deserialize_with = "deserialize_next_cursor")]
    pub next_cursor: Option<String>,
    /// Array of conditional keyset info
    pub keysets: Vec<ConditionalKeySetInfo>,
}

/// Per-unit condition registration fee settings.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RegistrationFeeSetting {
    /// Collateral unit this fee setting applies to.
    pub unit: String,
    /// Flat registration fee per new condition, denominated in the smallest unit of `unit`.
    #[serde(default)]
    pub registration_fee_base: u64,
    /// Additional registration fee per created keyset, denominated in the smallest unit of `unit`.
    #[serde(default)]
    pub registration_fee_per_keyset: u64,
}

/// NUT-06 mint info extension for NUT-CTF
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NutCtfSettings {
    /// Whether NUT-CTF is supported
    pub supported: bool,
    /// Whether `/v1/conditional_keysets` supports condition-scoped discovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition_keyset_filter: Option<bool>,
    /// DLC protocol version
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dlc_version: Option<String>,
    /// Vesting period in seconds after event maturity
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vesting_period: Option<u64>,
    /// Default keyset creation rule: none, one-vs-rest, or all.
    #[serde(default = "default_keyset_creation")]
    pub default_keyset_creation: String,
    /// Per-unit condition registration fee settings.
    #[serde(default)]
    pub registration_fees: Vec<RegistrationFeeSetting>,
}

fn default_keyset_creation() -> String {
    "none".to_string()
}

impl Default for NutCtfSettings {
    fn default() -> Self {
        Self {
            supported: true,
            condition_keyset_filter: None,
            dlc_version: Some("0".to_string()),
            vesting_period: Some(2592000), // 30 days
            default_keyset_creation: default_keyset_creation(),
            registration_fees: Vec::new(),
        }
    }
}

// --- Computation Functions ---

/// Compute a BIP-340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || msg)
pub fn tagged_hash(tag: &str, msg: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256Hash::hash(tag.as_bytes()).to_byte_array();
    let mut engine = Sha256Hash::engine();
    bitcoin::hashes::HashEngine::input(&mut engine, &tag_hash);
    bitcoin::hashes::HashEngine::input(&mut engine, &tag_hash);
    bitcoin::hashes::HashEngine::input(&mut engine, msg);
    Sha256Hash::from_engine(engine).to_byte_array()
}

/// Compute the `joint_id` of the listed conditions of a joint settlement
/// (NUT-CTF-settle), each condition ID as 32 raw bytes in list order:
///
/// ```text
/// joint_id = tagged_hash("Cashu_joint_conditions",
///   condition_ids[0] || condition_ids[1] || ...)
/// ```
pub fn compute_joint_id(condition_ids: &[[u8; 32]]) -> [u8; 32] {
    tagged_hash("Cashu_joint_conditions", &condition_ids.concat())
}

/// Compute condition_id from oracle parameters.
///
/// ```text
/// condition_id = tagged_hash("Cashu_condition_id",
///   sorted_oracle_pubkeys || event_id || outcome_count)
/// ```
pub fn compute_condition_id(
    oracle_pubkeys: &[Vec<u8>],
    event_id: &str,
    outcome_count: u8,
) -> [u8; 32] {
    // Sort oracle pubkeys lexicographically
    let mut sorted_pubkeys = oracle_pubkeys.to_vec();
    sorted_pubkeys.sort();

    // Build message
    let mut msg = Vec::new();

    // Concatenate sorted oracle pubkeys
    for pk in &sorted_pubkeys {
        msg.extend_from_slice(pk);
    }

    // Event ID as UTF-8
    msg.extend_from_slice(event_id.as_bytes());

    // Outcome count as 1 byte
    msg.push(outcome_count);

    tagged_hash("Cashu_condition_id", &msg)
}

/// Compute condition_id for numeric conditions (NUT-CTF-numeric).
///
/// Extends the enum formula with a `0x01` type byte and bound/precision parameters:
/// ```text
/// condition_id = tagged_hash("Cashu_condition_id",
///   sorted_oracle_pubkeys || event_id || outcome_count || 0x01 || lo_bound_i64be || hi_bound_i64be || precision_i32be)
/// ```
pub fn compute_condition_id_numeric(
    oracle_pubkeys: &[Vec<u8>],
    event_id: &str,
    outcome_count: u8,
    lo_bound: i64,
    hi_bound: i64,
    precision: i32,
) -> [u8; 32] {
    let mut sorted_pubkeys = oracle_pubkeys.to_vec();
    sorted_pubkeys.sort();

    let mut msg = Vec::new();
    for pk in &sorted_pubkeys {
        msg.extend_from_slice(pk);
    }
    msg.extend_from_slice(event_id.as_bytes());
    msg.push(outcome_count);

    // Numeric type marker
    msg.push(0x01);
    msg.extend_from_slice(&lo_bound.to_be_bytes());
    msg.extend_from_slice(&hi_bound.to_be_bytes());
    msg.extend_from_slice(&precision.to_be_bytes());

    tagged_hash("Cashu_condition_id", &msg)
}

/// Compute proportional payout for numeric conditions (NUT-CTF-numeric).
///
/// Given a face amount, attested value, and bounds [lo, hi]:
/// - HI payout = floor(amount * (V - lo) / (hi - lo))
/// - LO payout = floor(amount * (hi - V) / (hi - lo))
///
/// At boundaries: V <= lo → HI=0, LO=amount; V >= hi → HI=amount, LO=0.
///
/// Returns (hi_payout, lo_payout).
pub fn compute_numeric_payout(
    face_amount: u64,
    attested_value: i64,
    lo_bound: i64,
    hi_bound: i64,
) -> Result<(u64, u64), Error> {
    let (hi_numerator, lo_numerator, denominator) =
        numeric_payout_ratio(attested_value, lo_bound, hi_bound)?;

    // Use u128 intermediate arithmetic for overflow safety. A numerator is at
    // most the denominator, so each payout fits u64.
    let amount_128 = u128::from(face_amount);
    let denominator = u128::from(denominator);
    let hi_payout = (amount_128 * u128::from(hi_numerator) / denominator) as u64;
    let lo_payout = (amount_128 * u128::from(lo_numerator) / denominator) as u64;

    Ok((hi_payout, lo_payout))
}

/// Exact payout ratios of a numeric condition (NUT-CTF-numeric), the ones that
/// [`compute_numeric_payout`] applies.
///
/// The attested value is clamped to `[lo_bound, hi_bound]`. Returns
/// `(hi_numerator, lo_numerator, denominator)`: `hi_payout_ratio` is
/// `hi_numerator / denominator` and `lo_payout_ratio` is
/// `lo_numerator / denominator`. The numerators sum to the denominator, which
/// is positive.
pub fn numeric_payout_ratio(
    attested_value: i64,
    lo_bound: i64,
    hi_bound: i64,
) -> Result<(u64, u64, u64), Error> {
    if lo_bound >= hi_bound {
        return Err(Error::InvalidNumericRange(format!(
            "lo_bound ({}) must be less than hi_bound ({})",
            lo_bound, hi_bound
        )));
    }
    let clamped = attested_value.clamp(lo_bound, hi_bound);
    // Each difference of two i64 values in this order is in [0, 2^64 - 1].
    let difference = |high: i64, low: i64| {
        u64::try_from(i128::from(high) - i128::from(low))
            .map_err(|_| Error::PayoutCalculationOverflow)
    };
    Ok((
        difference(clamped, lo_bound)?,
        difference(hi_bound, clamped)?,
        difference(hi_bound, lo_bound)?,
    ))
}

/// Payout of a nested token (NUT-CTF-split-merge): `floor(amount * r)`, where
/// `r` is the product of `ratios`, each `(numerator, denominator)`.
///
/// The product is exact and rounds once. A ratio above 1 or with a zero
/// denominator is rejected, so the payout never exceeds `amount`.
pub fn compute_nested_payout(amount: u64, ratios: &[(u64, u64)]) -> Result<u64, Error> {
    if ratios
        .iter()
        .any(|&(numerator, denominator)| denominator == 0 || numerator > denominator)
    {
        return Err(Error::PayoutCalculationOverflow);
    }
    // Little-endian u64 limbs of amount * product(numerators). Each step fits
    // u128: limb * numerator + carry <= (2^64 - 1) * 2^64.
    let mut limbs = vec![amount];
    for &(numerator, _) in ratios {
        let mut carry = 0u128;
        for limb in &mut limbs {
            let product = u128::from(*limb) * u128::from(numerator) + carry;
            *limb = product as u64;
            carry = product >> 64;
        }
        if carry != 0 {
            limbs.push(carry as u64);
        }
    }
    // Short division by each denominator. floor(floor(x / a) / b) equals
    // floor(x / (a * b)), so this rounds once. The remainder stays below the
    // denominator, so (remainder << 64) | limb fits u128.
    for &(_, denominator) in ratios {
        let denominator = u128::from(denominator);
        let mut remainder = 0u128;
        for limb in limbs.iter_mut().rev() {
            let current = (remainder << 64) | u128::from(*limb);
            *limb = (current / denominator) as u64;
            remainder = current % denominator;
        }
    }
    match limbs.split_first() {
        Some((&payout, high)) if high.iter().all(|&limb| limb == 0) => Ok(payout),
        _ => Err(Error::PayoutCalculationOverflow),
    }
}

/// Compute outcome_collection_id using EC point operations.
///
/// ```text
/// h = tagged_hash("Cashu_outcome_collection_id", condition_id || outcome_collection_string)
/// P = hash_to_curve(h)
/// if parent_collection_id is identity (all zeros): return x_only(P)
/// else: Q = lift_x(parent_collection_id); return x_only(Q + P)
/// ```
pub fn compute_outcome_collection_id(
    parent_collection_id: &[u8; 32],
    condition_id: &[u8; 32],
    outcome_collection_string: &str,
) -> Result<[u8; 32], Error> {
    use bitcoin::secp256k1::{Parity, PublicKey as SecpPublicKey, XOnlyPublicKey};

    // 1. Tagged hash: condition_id || outcome_collection_string
    let mut msg = Vec::new();
    msg.extend_from_slice(condition_id);
    msg.extend_from_slice(outcome_collection_string.as_bytes());
    let h = tagged_hash("Cashu_outcome_collection_id", &msg);

    // 2. hash_to_curve(h) -> secp256k1 point P
    let p_cashu = dhke::hash_to_curve(&h).map_err(|e| Error::HashToCurve(e.to_string()))?;
    let p = SecpPublicKey::from_slice(&p_cashu.to_bytes())
        .map_err(|_| Error::EcPointOperationFailed)?;

    // 3. Check if parent is identity (all zeros)
    let is_identity = parent_collection_id.iter().all(|&b| b == 0);

    if is_identity {
        // Return x_only(P)
        let (xonly, _parity) = p.x_only_public_key();
        Ok(xonly.serialize())
    } else {
        // lift_x(parent) -> Q, then Q + P
        let parent_xonly = XOnlyPublicKey::from_slice(parent_collection_id)
            .map_err(|_| Error::EcPointOperationFailed)?;
        let q = SecpPublicKey::from_x_only_public_key(parent_xonly, Parity::Even);
        let result = q.combine(&p).map_err(|_| Error::EcPointOperationFailed)?;
        let (result_xonly, _parity) = result.x_only_public_key();
        Ok(result_xonly.serialize())
    }
}

/// Compute the ID of a nested collection from the `outcome_collection_id`
/// values of its root components (NUT-CTF-split-merge).
///
/// ```text
/// nested_collection_id = x_only(lift_x(id_1) + ... + lift_x(id_k))
/// ```
///
/// Needs at least two components. The result does not depend on their order.
pub fn compute_nested_collection_id(component_ids: &[[u8; 32]]) -> Result<[u8; 32], Error> {
    use bitcoin::secp256k1::{Parity, PublicKey as SecpPublicKey, XOnlyPublicKey};

    if component_ids.len() < 2 {
        return Err(Error::InvalidParentCollectionOrDepth);
    }
    let points = component_ids
        .iter()
        .map(|id| {
            XOnlyPublicKey::from_slice(id)
                .map(|x| SecpPublicKey::from_x_only_public_key(x, Parity::Even))
                .map_err(|_| Error::EcPointOperationFailed)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let refs: Vec<&SecpPublicKey> = points.iter().collect();
    // `combine_keys` fails only when the whole sum is the point at infinity.
    let sum = SecpPublicKey::combine_keys(&refs).map_err(|_| Error::EcPointOperationFailed)?;
    Ok(sum.x_only_public_key().0.serialize())
}

/// Escape a single outcome component for an outcome collection string.
pub fn escape_outcome_component(outcome: &str) -> String {
    outcome.replace('\\', "\\\\").replace('|', "\\|")
}

/// Parse outcome collection string into individual outcomes.
///
/// Handles escaping: `\|` is a literal pipe, `\\` is a literal backslash, and
/// `|` is a separator.
pub fn parse_outcome_collection(oc: &str) -> Vec<String> {
    let mut outcomes = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = oc.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            match chars[i + 1] {
                '|' => {
                    current.push('|');
                    i += 2;
                }
                '\\' => {
                    current.push('\\');
                    i += 2;
                }
                _ => {
                    current.push(chars[i]);
                    i += 1;
                }
            }
        } else if chars[i] == '|' {
            outcomes.push(std::mem::take(&mut current));
            i += 1;
        } else {
            current.push(chars[i]);
            i += 1;
        }
    }
    outcomes.push(current);
    outcomes
}

/// Normalize a single outcome atom.
pub fn normalize_outcome(outcome: &str) -> String {
    outcome.nfc().collect()
}

/// Canonicalize an outcome collection according to the condition's outcome order.
pub fn canonical_outcome_collection(
    outcomes_in_index_order: &[String],
    members: &[String],
) -> Result<String, Error> {
    if members.is_empty() {
        return Err(Error::EmptyOutcomeString);
    }

    let ordered_outcomes: Vec<String> = outcomes_in_index_order
        .iter()
        .map(|o| normalize_outcome(o))
        .collect();
    let mut member_set = HashSet::new();

    for member in members {
        let normalized = normalize_outcome(member);
        if normalized.is_empty() {
            return Err(Error::EmptyOutcomeString);
        }
        if normalized == "*" {
            return Err(Error::FullSetOrSingleElementPartition);
        }
        if !ordered_outcomes.iter().any(|o| o == &normalized) {
            return Err(Error::IncompletePartition);
        }
        if !member_set.insert(normalized) {
            return Err(Error::OverlappingOutcomeCollections);
        }
    }

    if member_set.len() == ordered_outcomes.len() {
        return Err(Error::FullSetOrSingleElementPartition);
    }

    let canonical = ordered_outcomes
        .iter()
        .filter(|outcome| member_set.contains(*outcome))
        .map(|outcome| escape_outcome_component(outcome))
        .collect::<Vec<_>>()
        .join("|");

    Ok(canonical)
}

/// Convert bytes to hex string
pub fn to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<String>()
}

/// Convert hex string to bytes
pub fn from_hex(hex: &str) -> Result<Vec<u8>, Error> {
    // Slicing a string inside a multi-byte character panics, and
    // `from_str_radix` accepts a leading `+`, so only hex digits reach them.
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::InvalidConditionId);
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| Error::InvalidConditionId))
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn d3_listing_responses_require_explicit_string_or_null_continuation() {
        for next_cursor in ["null", "\"opaque-cursor\""] {
            let conditions = format!(r#"{{"conditions":[],"next_cursor":{next_cursor}}}"#);
            let keysets = format!(r#"{{"keysets":[],"next_cursor":{next_cursor}}}"#);
            assert!(serde_json::from_str::<GetConditionsResponse>(&conditions).is_ok());
            assert!(serde_json::from_str::<ConditionalKeysetsResponse>(&keysets).is_ok());
        }
        for invalid in [
            r#"{"conditions":[]}"#,
            r#"{"conditions":[],"next_cursor":false}"#,
        ] {
            assert!(serde_json::from_str::<GetConditionsResponse>(invalid).is_err());
        }
        for invalid in [r#"{"keysets":[]}"#, r#"{"keysets":[],"next_cursor":0}"#] {
            assert!(serde_json::from_str::<ConditionalKeysetsResponse>(invalid).is_err());
        }
        let conditions = GetConditionsResponse {
            conditions: Vec::new(),
            next_cursor: None,
        };
        let keysets = ConditionalKeysetsResponse {
            keysets: Vec::new(),
            next_cursor: None,
        };
        assert_eq!(
            serde_json::to_value(conditions).unwrap(),
            serde_json::json!({"conditions": [], "next_cursor": null})
        );
        assert_eq!(
            serde_json::to_value(keysets).unwrap(),
            serde_json::json!({"keysets": [], "next_cursor": null})
        );
    }

    use super::*;

    #[test]
    fn test_tagged_hash() {
        // Basic sanity: same inputs produce same output
        let h1 = tagged_hash("test_tag", b"hello");
        let h2 = tagged_hash("test_tag", b"hello");
        assert_eq!(h1, h2);

        // Different tags produce different outputs
        let h3 = tagged_hash("other_tag", b"hello");
        assert_ne!(h1, h3);
    }

    #[test]
    fn test_compute_condition_id_deterministic() {
        let pubkeys = vec![vec![0x02; 32]];
        let event_id = "test_event";

        let id1 = compute_condition_id(&pubkeys, event_id, 2);
        let id2 = compute_condition_id(&pubkeys, event_id, 2);
        assert_eq!(id1, id2);
    }

    #[test]
    fn test_compute_outcome_collection_id() {
        let condition_id = [0xab; 32];
        let parent = [0u8; 32]; // identity
        let oc_id1 = compute_outcome_collection_id(&parent, &condition_id, "YES").unwrap();
        let oc_id2 = compute_outcome_collection_id(&parent, &condition_id, "YES").unwrap();
        assert_eq!(oc_id1, oc_id2);

        let oc_id3 = compute_outcome_collection_id(&parent, &condition_id, "NO").unwrap();
        assert_ne!(oc_id1, oc_id3);
    }

    #[test]
    fn test_parse_outcome_collection() {
        assert_eq!(parse_outcome_collection("YES"), vec!["YES"]);
        assert_eq!(parse_outcome_collection("ALICE|BOB"), vec!["ALICE", "BOB"]);
        assert_eq!(
            parse_outcome_collection("ALICE|BOB|CAROL"),
            vec!["ALICE", "BOB", "CAROL"]
        );
        // Escaped pipe
        assert_eq!(parse_outcome_collection("A\\|B|C"), vec!["A|B", "C"]);
    }

    #[test]
    fn test_hex_roundtrip() {
        let bytes = vec![0xde, 0xad, 0xbe, 0xef];
        let hex_str = to_hex(&bytes);
        assert_eq!(hex_str, "deadbeef");
        let decoded = from_hex(&hex_str).expect("valid hex");
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn test_from_hex_invalid() {
        // Odd-length hex
        assert!(from_hex("abc").is_err());
        // Invalid hex chars
        assert!(from_hex("zzzz").is_err());
        // Empty hex should work
        assert_eq!(from_hex("").unwrap(), Vec::<u8>::new());
        // A two-byte character across a slice boundary is an error, not a panic.
        assert!(from_hex("a\u{e9}b").is_err());
        assert!(from_hex("\u{e9}\u{e9}").is_err());
    }

    #[test]
    fn test_compute_condition_id_different_pubkeys() {
        let event_id = "event1";

        let pubkeys_a = vec![vec![0x02; 32]];
        let pubkeys_b = vec![vec![0x03; 32]];

        let id_a = compute_condition_id(&pubkeys_a, event_id, 2);
        let id_b = compute_condition_id(&pubkeys_b, event_id, 2);
        assert_ne!(id_a, id_b);
    }

    #[test]
    fn test_compute_condition_id_different_event_ids() {
        let pubkeys = vec![vec![0x02; 32]];

        let id_a = compute_condition_id(&pubkeys, "event_A", 2);
        let id_b = compute_condition_id(&pubkeys, "event_B", 2);
        assert_ne!(id_a, id_b);
    }

    #[test]
    fn test_compute_condition_id_different_outcome_count() {
        let pubkeys = vec![vec![0x02; 32]];

        let id_a = compute_condition_id(&pubkeys, "event1", 2);
        let id_b = compute_condition_id(&pubkeys, "event1", 3);
        assert_ne!(id_a, id_b);
    }

    #[test]
    fn test_compute_condition_id_pubkey_order_invariant() {
        let event_id = "event1";

        let pubkeys_ab = vec![vec![0x02; 32], vec![0x03; 32]];
        let pubkeys_ba = vec![vec![0x03; 32], vec![0x02; 32]];

        let id_ab = compute_condition_id(&pubkeys_ab, event_id, 2);
        let id_ba = compute_condition_id(&pubkeys_ba, event_id, 2);
        assert_eq!(id_ab, id_ba, "pubkey order should not affect condition_id");
    }

    #[test]
    fn test_compute_outcome_collection_id_deterministic_and_unique() {
        let cid = [0xab; 32];
        let parent = [0u8; 32]; // identity

        let oc1_a = compute_outcome_collection_id(&parent, &cid, "YES").unwrap();
        let oc1_b = compute_outcome_collection_id(&parent, &cid, "YES").unwrap();
        assert_eq!(oc1_a, oc1_b, "same inputs must produce same output");

        let oc2 = compute_outcome_collection_id(&parent, &cid, "NO").unwrap();
        assert_ne!(oc1_a, oc2, "different outcomes must produce different IDs");

        let cid2 = [0xcd; 32];
        let oc3 = compute_outcome_collection_id(&parent, &cid2, "YES").unwrap();
        assert_ne!(
            oc1_a, oc3,
            "different condition IDs must produce different IDs"
        );
    }

    #[test]
    fn test_compute_outcome_collection_id_with_parent() {
        let cid = [0xab; 32];
        let parent_zero = [0u8; 32];

        let oc_root = compute_outcome_collection_id(&parent_zero, &cid, "YES").unwrap();

        // With a non-zero parent, result should differ
        let parent_nonzero = oc_root; // use the root result as parent
        let oc_nested = compute_outcome_collection_id(&parent_nonzero, &cid, "YES").unwrap();
        assert_ne!(
            oc_root, oc_nested,
            "different parents must produce different IDs"
        );
    }

    #[test]
    fn test_oracle_witness_serde_roundtrip() {
        let witness = OracleWitness {
            oracle_sigs: vec![OracleSig {
                oracle_pubkey: "a".repeat(64),
                oracle_sig: Some("b".repeat(128)),
                outcome: Some("YES".to_string()),
                digit_sigs: None,
            }],
        };

        let json = serde_json::to_string(&witness).expect("serialize");
        let deser: OracleWitness = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(witness, deser);
    }

    #[test]
    fn test_oracle_witness_serde_no_sig() {
        let witness = OracleWitness {
            oracle_sigs: vec![OracleSig {
                oracle_pubkey: "a".repeat(64),
                oracle_sig: None,
                outcome: Some("YES".to_string()),
                digit_sigs: None,
            }],
        };

        let json = serde_json::to_string(&witness).expect("serialize");
        // oracle_sig: None should be skipped in serialization
        // But "oracle_sigs" (the array field) will be present, so check for the value key
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let sig_entry = &value["oracle_sigs"][0];
        assert!(
            sig_entry.get("oracle_sig").is_none(),
            "oracle_sig should be skipped when None"
        );
        let deser: OracleWitness = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(witness, deser);
    }

    #[test]
    fn test_ctf_settings_default() {
        let settings = NutCtfSettings::default();
        assert!(settings.supported);
        assert_eq!(settings.dlc_version, Some("0".to_string()));
        assert_eq!(settings.vesting_period, Some(2592000));
        assert_eq!(settings.default_keyset_creation, "none");
        assert!(settings.registration_fees.is_empty());
    }

    #[test]
    fn test_ctf_settings_serde() {
        let settings = NutCtfSettings {
            supported: true,
            condition_keyset_filter: Some(true),
            dlc_version: Some("0".to_string()),
            vesting_period: None,
            default_keyset_creation: "none".to_string(),
            registration_fees: vec![RegistrationFeeSetting {
                unit: "msat".to_string(),
                registration_fee_base: 10000,
                registration_fee_per_keyset: 10000,
            }],
        };
        let json = serde_json::to_string(&settings).expect("serialize");
        assert!(!json.contains("vesting_period"));
        let deser: NutCtfSettings = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(settings, deser);

        let legacy: NutCtfSettings = serde_json::from_str(
            r#"{"supported":true,"dlc_version":"0","default_keyset_creation":"none","registration_fees":[]}"#,
        )
        .expect("legacy NUT-CTF settings deserialize");
        assert_eq!(legacy.condition_keyset_filter, None);
    }

    #[test]
    fn test_ctf_registration_fee_setting_defaults() {
        let setting: RegistrationFeeSetting =
            serde_json::from_str(r#"{"unit":"msat"}"#).expect("deserialize fee setting");

        assert_eq!(setting.unit, "msat");
        assert_eq!(setting.registration_fee_base, 0);
        assert_eq!(setting.registration_fee_per_keyset, 0);
    }

    #[test]
    fn test_condition_id_is_32_bytes() {
        let pubkeys = vec![vec![0x02; 32]];
        let cid = compute_condition_id(&pubkeys, "event", 2);
        assert_eq!(cid.len(), 32);
    }

    #[test]
    fn test_outcome_collection_id_is_32_bytes() {
        let cid = [0x00; 32];
        let parent = [0u8; 32];
        let ocid = compute_outcome_collection_id(&parent, &cid, "YES").unwrap();
        assert_eq!(ocid.len(), 32);
    }

    #[test]
    fn test_zero_collection_id_format() {
        assert_eq!(ZERO_COLLECTION_ID.len(), 64);
        assert!(ZERO_COLLECTION_ID.chars().all(|c| c == '0'));
    }

    #[test]
    fn test_compute_condition_id_numeric_differs_from_enum() {
        let pubkeys = vec![vec![0x02; 32]];
        let event_id = "test_event";

        let enum_id = compute_condition_id(&pubkeys, event_id, 2);
        let numeric_id = compute_condition_id_numeric(&pubkeys, event_id, 2, 0, 100000, 0);
        assert_ne!(
            enum_id, numeric_id,
            "numeric and enum condition IDs should differ"
        );
    }

    #[test]
    fn test_compute_condition_id_numeric_deterministic() {
        let pubkeys = vec![vec![0x02; 32]];
        let id1 = compute_condition_id_numeric(&pubkeys, "evt", 2, 0, 100000, 0);
        let id2 = compute_condition_id_numeric(&pubkeys, "evt", 2, 0, 100000, 0);
        assert_eq!(id1, id2);
    }

    #[test]
    fn test_compute_condition_id_numeric_different_bounds() {
        let pubkeys = vec![vec![0x02; 32]];
        let id1 = compute_condition_id_numeric(&pubkeys, "evt", 2, 0, 100000, 0);
        let id2 = compute_condition_id_numeric(&pubkeys, "evt", 2, 0, 200000, 0);
        assert_ne!(id1, id2);
    }

    #[test]
    fn test_numeric_payout_midpoint() {
        // Range [0, 100000], V=50000, amount=100 → HI=50, LO=50
        let (hi, lo) = compute_numeric_payout(100, 50000, 0, 100000).unwrap();
        assert_eq!(hi, 50);
        assert_eq!(lo, 50);
        assert_eq!(hi + lo, 100); // conservation
    }

    #[test]
    fn test_numeric_payout_at_lo_boundary() {
        // V <= lo_bound → HI=0, LO=amount
        let (hi, lo) = compute_numeric_payout(100, 0, 0, 100000).unwrap();
        assert_eq!(hi, 0);
        assert_eq!(lo, 100);

        // V below lo_bound
        let (hi, lo) = compute_numeric_payout(100, -5, 0, 100000).unwrap();
        assert_eq!(hi, 0);
        assert_eq!(lo, 100);
    }

    #[test]
    fn test_numeric_payout_at_hi_boundary() {
        // V >= hi_bound → HI=amount, LO=0
        let (hi, lo) = compute_numeric_payout(100, 100000, 0, 100000).unwrap();
        assert_eq!(hi, 100);
        assert_eq!(lo, 0);

        // V above hi_bound
        let (hi, lo) = compute_numeric_payout(100, 150000, 0, 100000).unwrap();
        assert_eq!(hi, 100);
        assert_eq!(lo, 0);
    }

    #[test]
    fn test_numeric_payout_conservation() {
        // For any value, hi + lo = face_amount
        for v in [0, 20000, 50000, 80000, 100000] {
            let (hi, lo) = compute_numeric_payout(100, v, 0, 100000).unwrap();
            assert_eq!(hi + lo, 100, "conservation violated at V={}", v);
        }
    }

    #[test]
    fn test_numeric_payout_partial() {
        // Range [0, 100000], V=20000, amount=100 → HI=20, LO=80
        let (hi, lo) = compute_numeric_payout(100, 20000, 0, 100000).unwrap();
        assert_eq!(hi, 20);
        assert_eq!(lo, 80);
    }

    #[test]
    fn test_numeric_payout_invalid_range() {
        // lo >= hi should fail
        assert!(compute_numeric_payout(100, 50, 100, 100).is_err());
        assert!(compute_numeric_payout(100, 50, 200, 100).is_err());
    }

    #[test]
    fn test_numeric_payout_precision() {
        // Range [0, 3], V=1, amount=3: HI = floor(3 * 1/3) = 1, LO = 2
        let (hi, lo) = compute_numeric_payout(3, 1, 0, 3).unwrap();
        assert_eq!(hi, 1);
        assert_eq!(lo, 2);
        assert_eq!(hi + lo, 3);

        // Range [0, 3], V=2, amount=3: HI = floor(3 * 2/3) = 2, LO = 1
        let (hi, lo) = compute_numeric_payout(3, 2, 0, 3).unwrap();
        assert_eq!(hi, 2);
        assert_eq!(lo, 1);
        assert_eq!(hi + lo, 3);

        // Range [0, 10], V=3, amount=10: HI = floor(10 * 3/10) = 3, LO = 7
        let (hi, lo) = compute_numeric_payout(10, 3, 0, 10).unwrap();
        assert_eq!(hi, 3);
        assert_eq!(lo, 7);
        assert_eq!(hi + lo, 10);
    }

    #[test]
    fn test_d2_numeric_independent_floors_and_full_range() {
        assert_eq!(compute_numeric_payout(1, 50, 0, 100).unwrap(), (0, 0));
        assert_eq!(compute_numeric_payout(3, 50, 0, 100).unwrap(), (1, 1));
        assert_eq!(
            compute_numeric_payout(u64::MAX, 0, i64::MIN, i64::MAX).unwrap(),
            (1u64 << 63, i64::MAX as u64)
        );
    }

    #[test]
    fn test_numeric_payout_single_unit() {
        // amount=1: result is always 0 or 1, never a fraction
        // At midpoint, each leg floors independently to zero.
        let (hi, lo) = compute_numeric_payout(1, 50, 0, 100).unwrap();
        assert_eq!(hi, 0);
        assert_eq!(lo, 0);
        assert_eq!(hi + lo, 0);

        // Near the upper bound, each leg still floors to zero.
        let (hi, lo) = compute_numeric_payout(1, 99, 0, 100).unwrap();
        assert_eq!(hi, 0);
        assert_eq!(lo, 0);
        assert_eq!(hi + lo, 0);

        // At hi boundary: HI = 1, LO = 0
        let (hi, lo) = compute_numeric_payout(1, 100, 0, 100).unwrap();
        assert_eq!(hi, 1);
        assert_eq!(lo, 0);
        assert_eq!(hi + lo, 1);
    }

    #[test]
    fn numeric_payout_ratio_agrees_with_numeric_payout() {
        let bounds = [(0, 3), (0, 100000), (-7, 11), (i64::MIN, i64::MAX)];
        let amounts = [0, 1, 3, 100, 12345, u64::MAX];
        for (lo_bound, hi_bound) in bounds {
            for value in [i64::MIN, lo_bound, -1, 0, 1, 2, 50000, hi_bound, i64::MAX] {
                let (hi, lo, denominator) =
                    numeric_payout_ratio(value, lo_bound, hi_bound).unwrap();
                assert_eq!(hi + lo, denominator);
                for amount in amounts {
                    assert_eq!(
                        compute_numeric_payout(amount, value, lo_bound, hi_bound).unwrap(),
                        (
                            compute_nested_payout(amount, &[(hi, denominator)]).unwrap(),
                            compute_nested_payout(amount, &[(lo, denominator)]).unwrap(),
                        ),
                        "amount {amount}, value {value}, bounds [{lo_bound}, {hi_bound}]"
                    );
                }
            }
        }
        assert!(numeric_payout_ratio(5, 3, 3).is_err());
    }

    #[test]
    fn nested_payout_rejects_ratios_above_one() {
        assert_eq!(compute_nested_payout(9, &[]).unwrap(), 9);
        assert_eq!(compute_nested_payout(9, &[(1, 1), (0, 1)]).unwrap(), 0);
        assert_eq!(
            compute_nested_payout(u64::MAX, &[(u64::MAX, u64::MAX)]).unwrap(),
            u64::MAX
        );
        for ratio in [(2, 1), (1, 0), (0, 0)] {
            assert!(matches!(
                compute_nested_payout(9, &[(1, 2), ratio]),
                Err(Error::PayoutCalculationOverflow)
            ));
        }
    }

    #[test]
    fn test_oracle_witness_serde_digit_sigs() {
        let witness = OracleWitness {
            oracle_sigs: vec![OracleSig {
                oracle_pubkey: "a".repeat(64),
                oracle_sig: None,
                outcome: None,
                digit_sigs: Some(vec!["c".repeat(128), "d".repeat(128)]),
            }],
        };

        let json = serde_json::to_string(&witness).expect("serialize");
        let deser: OracleWitness = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(witness, deser);
        assert_eq!(deser.oracle_sigs[0].digit_sigs.as_ref().unwrap().len(), 2);
    }

    fn root_id(condition_id: [u8; 32], collection: &str) -> [u8; 32] {
        compute_outcome_collection_id(&[0u8; 32], &condition_id, collection).unwrap()
    }

    #[test]
    fn nested_collection_id_does_not_depend_on_component_order() {
        let a = root_id([0xa1; 32], "PARTY_A");
        let b = root_id([0xb2; 32], "UP");
        let c = root_id([0xc3; 32], "LO");
        let ab = compute_nested_collection_id(&[a, b]).unwrap();
        assert_eq!(ab, compute_nested_collection_id(&[b, a]).unwrap());

        let abc = compute_nested_collection_id(&[a, b, c]).unwrap();
        for order in [[a, c, b], [b, a, c], [b, c, a], [c, a, b], [c, b, a]] {
            assert_eq!(abc, compute_nested_collection_id(&order).unwrap());
        }
        assert_ne!(abc, ab);
    }

    #[test]
    fn nested_collection_id_at_depth_two_equals_chained_helper() {
        let (cid_a, cid_b) = ([0xa1; 32], [0xb2; 32]);
        let a = root_id(cid_a, "PARTY_A");
        let b = root_id(cid_b, "UP");
        let nested = compute_nested_collection_id(&[a, b]).unwrap();
        assert_eq!(
            nested,
            compute_outcome_collection_id(&a, &cid_b, "UP").unwrap()
        );
        assert_eq!(
            nested,
            compute_outcome_collection_id(&b, &cid_a, "PARTY_A").unwrap()
        );
    }

    /// The collection ID vectors of the NUT-CTF and NUT-CTF-split-merge test
    /// files. The constants come from a separate implementation of the
    /// protocol text (tagged hash, NUT-00 `hash_to_curve`, point addition).
    #[test]
    fn collection_ids_match_the_protocol_test_vectors() {
        let bytes = |hex: &str| -> [u8; 32] { from_hex(hex).unwrap().try_into().unwrap() };
        let root = |condition_id: &str, collection: &str| root_id(bytes(condition_id), collection);
        let election = "a1b2c3d4e5f6789012345678901234567890123456789012345678901234abcd";
        let btc_price = "b2c3d4e5f67890123456789012345678901234567890123456789012345678ef";
        let third = "8264d7b0373740ef0b372e4801c6c63b9228253f263d98bc51001d94757240a4";

        for (condition_id, collection, expected) in [
            (
                "3a7f8d2e1b4c5a6f9e0d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f",
                "YES",
                "190ef5f2508f52eb1eaf6796ca894f1d37dc44279ef350ed73e563258e5be91d",
            ),
            (
                "7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d",
                "ALICE|BOB",
                "cfff91bc00bc42678afcfb880f1952f8cd0f4a5a4843445e47329b2ef69305ea",
            ),
            (
                election,
                "YES",
                "381e62445852a95248d3acc3ac80eec774d9646c913e399ee2d5f347b733ad44",
            ),
            (
                election,
                "PARTY_A",
                "74a6ab5ca7d84a6b920d0359acdc60fa381e1ec52d1705f14c8abd85ed73f880",
            ),
            (
                btc_price,
                "UP",
                "f040868cae811647c769354135c53267459ab741b2295cc0df095be6eb6b94bb",
            ),
            (
                third,
                "HI",
                "dcec1d1a312f6d3353b59d711d6e80f3222c5f37f823208892c505deafe7d03f",
            ),
        ] {
            assert_eq!(to_hex(&root(condition_id, collection)), expected);
        }

        let (party_a, up, hi) = (
            root(election, "PARTY_A"),
            root(btc_price, "UP"),
            root(third, "HI"),
        );
        let two = compute_nested_collection_id(&[party_a, up]).unwrap();
        assert_eq!(
            to_hex(&two),
            "bf87fef713fc73328fdf8ab69bef529c3c7d7c050f38b5f4ee8f81e3f7799b53"
        );
        let three = compute_nested_collection_id(&[party_a, up, hi]).unwrap();
        assert_eq!(
            to_hex(&three),
            "18d7c1e98c35b48b38a04345ff9b276ef6997a8f68f03e7d0b857e4fd4b86b7d"
        );
        // The sum of the first two points has odd y. Adding the third point
        // to the lift of their ID gives another value, which is not the ID.
        let from_lift = compute_nested_collection_id(&[two, hi]).unwrap();
        assert_eq!(
            to_hex(&from_lift),
            "d75bc43ba77dcc84f2b80915247200445ce3d123da059bc8bbe98672c8b71604"
        );
        assert_ne!(from_lift, three);

        // The `joint_id` of a joint settlement over the first two conditions.
        assert_eq!(
            to_hex(&compute_joint_id(&[bytes(election), bytes(btc_price)])),
            "e405718900f8a0ea33f6a8873cd9e17612810f60872f8b15e5c690e8b36d614e"
        );
        // Over three conditions, in ascending order (NUT-CTF-settle test file).
        assert_eq!(
            to_hex(&compute_joint_id(&[
                bytes(third),
                bytes(election),
                bytes(btc_price)
            ])),
            "5d197fd7738b726021f88722bf633db2a82059c26b2db07c57be5f54c2e78732"
        );
    }

    #[test]
    fn nested_collection_id_rejects_invalid_input() {
        let a = root_id([0xa1; 32], "PARTY_A");
        assert!(matches!(
            compute_nested_collection_id(&[]),
            Err(Error::InvalidParentCollectionOrDepth)
        ));
        assert!(matches!(
            compute_nested_collection_id(&[a]),
            Err(Error::InvalidParentCollectionOrDepth)
        ));
        // x = 0 is not on secp256k1 (0^3 + 7 is not a square mod p).
        assert!(matches!(
            compute_nested_collection_id(&[a, [0u8; 32]]),
            Err(Error::EcPointOperationFailed)
        ));
        // x >= p is not a valid coordinate.
        assert!(matches!(
            compute_nested_collection_id(&[a, [0xff; 32]]),
            Err(Error::EcPointOperationFailed)
        ));
        // P + P is 2P, not infinity: lift_x never yields both P and -P.
        assert!(compute_nested_collection_id(&[a, a]).is_ok());
    }

    #[test]
    fn register_request_parent_collection_id_parsing() {
        let parse = |value: Option<String>| -> Result<Option<[u8; 32]>, Error> {
            let mut json = serde_json::json!({"announcements": []});
            if let Some(value) = value {
                json["parent_collection_id"] = serde_json::Value::String(value);
            }
            let request: RegisterConditionRequest = serde_json::from_value(json).unwrap();
            request.nested_parent_collection_id()
        };
        assert_eq!(parse(None).unwrap(), None);
        assert_eq!(parse(Some(ZERO_COLLECTION_ID.to_string())).unwrap(), None);
        assert_eq!(parse(Some("ab".repeat(32))).unwrap(), Some([0xab; 32]));
        // A 32-byte ID on the wire is lowercase, as everywhere in nested
        // collections and joint requests.
        for invalid in [
            &"AB".repeat(32),
            "",
            "ab",
            &"ab".repeat(33),
            &"zz".repeat(32),
            &"é".repeat(32),
        ] {
            assert!(matches!(
                parse(Some(invalid.to_string())),
                Err(Error::InvalidParentCollectionOrDepth)
            ));
        }

        // Absent stays absent on the wire.
        let request: RegisterConditionRequest =
            serde_json::from_value(serde_json::json!({"announcements": []})).unwrap();
        let json = serde_json::to_value(&request).unwrap();
        assert!(json.get("parent_collection_id").is_none());
    }

    fn keyset_info(components: Option<Vec<NestedComponent>>) -> ConditionalKeySetInfo {
        use std::str::FromStr;
        let root = components.is_none();
        ConditionalKeySetInfo {
            id: Id::from_str("009a1f293253e41e").unwrap(),
            unit: "sat".to_string(),
            active: true,
            input_fee_ppk: Some(100),
            final_expiry: None,
            condition_id: root.then(|| "a1".repeat(32)),
            outcome_collection: root.then(|| "YES".to_string()),
            outcome_collection_id: "c3".repeat(32),
            components,
            registered_at: 7,
        }
    }

    #[test]
    fn root_conditional_keyset_info_serializes_as_before() {
        let expected = format!(
            r#"{{"id":"009a1f293253e41e","unit":"sat","active":true,"input_fee_ppk":100,"final_expiry":null,"condition_id":"{}","outcome_collection":"YES","outcome_collection_id":"{}","registered_at":7}}"#,
            "a1".repeat(32),
            "c3".repeat(32)
        );
        assert_eq!(serde_json::to_string(&keyset_info(None)).unwrap(), expected);
        let decoded: ConditionalKeySetInfo = serde_json::from_str(&expected).unwrap();
        assert_eq!(decoded.condition_id, Some("a1".repeat(32)));
        assert_eq!(decoded.outcome_collection.as_deref(), Some("YES"));
        assert!(decoded.components.is_none());
    }

    #[test]
    fn nested_conditional_keyset_info_has_components_in_place_of_root_fields() {
        let components = vec![
            NestedComponent {
                condition_id: "a1".repeat(32),
                outcome_collection: "PARTY_A".to_string(),
                outcome_collection_id: "d4".repeat(32),
            },
            NestedComponent {
                condition_id: "b2".repeat(32),
                outcome_collection: "UP".to_string(),
                outcome_collection_id: "e5".repeat(32),
            },
        ];
        let json = serde_json::to_value(keyset_info(Some(components.clone()))).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "id": "009a1f293253e41e",
                "unit": "sat",
                "active": true,
                "input_fee_ppk": 100,
                "final_expiry": null,
                "outcome_collection_id": "c3".repeat(32),
                "components": [
                    {
                        "condition_id": "a1".repeat(32),
                        "outcome_collection": "PARTY_A",
                        "outcome_collection_id": "d4".repeat(32)
                    },
                    {
                        "condition_id": "b2".repeat(32),
                        "outcome_collection": "UP",
                        "outcome_collection_id": "e5".repeat(32)
                    }
                ],
                "registered_at": 7
            })
        );
        let decoded: ConditionalKeySetInfo = serde_json::from_value(json).unwrap();
        assert!(decoded.condition_id.is_none());
        assert!(decoded.outcome_collection.is_none());
        assert_eq!(decoded.components, Some(components));
    }

    fn joint_request(condition_ids: &[String], keys: &[&str]) -> CtfJointConvertRequest {
        CtfJointConvertRequest {
            condition_ids: condition_ids.to_vec(),
            inputs: keys.iter().map(|k| (k.to_string(), Vec::new())).collect(),
            outputs: keys.iter().map(|k| (k.to_string(), Vec::new())).collect(),
        }
    }

    #[test]
    fn joint_convert_shape_accepts_valid_request() {
        let ids = ["a1".repeat(32), "b2".repeat(32), "c3".repeat(32)];
        let key = "d4".repeat(32);
        assert!(joint_request(&ids, &["*", &key]).validate_shape().is_ok());
    }

    #[test]
    fn joint_convert_shape_requires_two_conditions() {
        for ids in [vec![], vec!["a1".repeat(32)]] {
            assert!(matches!(
                joint_request(&ids, &["*"]).validate_shape(),
                Err(Error::ConvertPayoffFeeViolation)
            ));
        }
    }

    #[test]
    fn joint_convert_shape_requires_lowercase_hex_condition_ids() {
        for bad in [
            "A1".repeat(32),
            "a1".repeat(31),
            "zz".repeat(32),
            "é".repeat(32),
        ] {
            let ids = ["00".repeat(32), bad];
            assert!(matches!(
                joint_request(&ids, &["*"]).validate_shape(),
                Err(Error::ConvertPayoffFeeViolation)
            ));
        }
    }

    #[test]
    fn joint_convert_shape_requires_strictly_ascending_condition_ids() {
        let (low, high) = ("0f".repeat(32), "a0".repeat(32));
        for ids in [[high.clone(), low.clone()], [low.clone(), low.clone()]] {
            assert!(matches!(
                joint_request(&ids, &["*"]).validate_shape(),
                Err(Error::ConvertPayoffFeeViolation)
            ));
        }
        assert!(joint_request(&[low, high], &["*"]).validate_shape().is_ok());
    }

    #[test]
    fn joint_convert_shape_requires_star_or_lowercase_hex_keys() {
        let ids = ["a1".repeat(32), "b2".repeat(32)];
        for bad in ["YES", "**", "", &"D4".repeat(32), &"d4".repeat(33)] {
            let mut request = joint_request(&ids, &["*"]);
            request.inputs.insert(bad.to_string(), Vec::new());
            assert!(matches!(
                request.validate_shape(),
                Err(Error::ConvertPayoffFeeViolation)
            ));
            let mut request = joint_request(&ids, &["*"]);
            request.outputs.insert(bad.to_string(), Vec::new());
            assert!(matches!(
                request.validate_shape(),
                Err(Error::ConvertPayoffFeeViolation)
            ));
        }
    }

    #[test]
    fn joint_convert_rejects_duplicate_map_keys() {
        let ids = format!(r#"["{}","{}"]"#, "a1".repeat(32), "b2".repeat(32));
        let inputs =
            format!(r#"{{"condition_ids":{ids},"inputs":{{"*":[],"*":[]}},"outputs":{{}}}}"#);
        let outputs =
            format!(r#"{{"condition_ids":{ids},"inputs":{{}},"outputs":{{"*":[],"*":[]}}}}"#);
        assert!(serde_json::from_str::<CtfJointConvertRequest>(&inputs).is_err());
        assert!(serde_json::from_str::<CtfJointConvertRequest>(&outputs).is_err());
        let valid = format!(r#"{{"condition_ids":{ids},"inputs":{{"*":[]}},"outputs":{{}}}}"#);
        assert!(serde_json::from_str::<CtfJointConvertRequest>(&valid).is_ok());
    }
}
