//! NUT-CTF Conditional token condition registration and query logic

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use cdk_common::database::DynMintTransaction;
use cdk_common::mint::StoredCondition;
use cdk_common::nuts::nut_ctf::{
    canonical_outcome_collection, compute_condition_id, compute_condition_id_numeric,
    compute_nested_collection_id, compute_outcome_collection_id, dlc, from_hex,
    parse_outcome_collection, to_hex, AttestationState, AttestationStatus, ConditionInfo,
    ConditionalKeysetsResponse, GetConditionsResponse, NestedComponent, RegisterConditionRequest,
    RegisterConditionResponse, MAX_ANNOUNCEMENTS, MAX_ANNOUNCEMENT_HEX_LENGTH, MAX_OUTCOMES,
    MAX_OUTCOME_COLLECTIONS, MAX_TAGS_JSON_LENGTH,
};
use cdk_common::nuts::{BlindSignature, BlindedMessage, Id};
use cdk_common::CurrencyUnit;
use cdk_signatory::signatory::PreparedConditionalKeySet;
use tracing::instrument;

use super::Mint;
use crate::Error;

mod pagination;
use self::pagination::{page_limit, validate_condition_id, validate_since, ListingFilter};

/// Maximum number of items returned per paginated request.
const MAX_PAGE_SIZE: u64 = 100;

/// Valid values for the `status` query parameter on conditions.
const VALID_CONDITION_STATUSES: &[&str] = &["pending", "attested", "expired", "violation"];

/// Attestation status string constants matching DB storage values.
pub(super) const STATUS_PENDING: &str = "pending";
pub(super) const STATUS_ATTESTED: &str = "attested";

/// Bases of a digit decomposition announcement. An attestation costs up to one
/// signature check for each possible value of each digit.
const DIGIT_BASES: std::ops::RangeInclusive<u64> = 2..=16;

const CONDITION_TYPE_ENUM: &str = "enum";
const CONDITION_TYPE_NUMERIC: &str = "numeric";
const KEYSET_POLICY_NONE: &str = "none";
const KEYSET_POLICY_ONE_VS_REST: &str = "one-vs-rest";
const KEYSET_POLICY_ALL: &str = "all";

struct RegistrationFeeVerification {
    proofs: cdk_common::Proofs,
    amount: cdk_common::Amount<cdk_common::CurrencyUnit>,
    change_messages: Vec<BlindedMessage>,
    change_blinded_secrets: Vec<cdk_common::PublicKey>,
    change: Vec<BlindSignature>,
}

/// The condition of a registration request: its outcomes and its ID.
struct RequestedCondition {
    outcomes: Vec<String>,
    condition_id_bytes: [u8; 32],
    condition_id: String,
    is_numeric: bool,
}

/// The nested keysets of a request with a `parent_collection_id`, read and
/// prepared before its transaction (NUT-CTF-split-merge).
pub(crate) struct NestedKeysetPlan {
    condition_id: String,
    /// Every condition of the new collections, in ascending order.
    condition_ids: Vec<String>,
    /// The keyset of each requested collection, existing or new.
    keysets: HashMap<String, Id>,
    /// The keysets to create, with their nested collection ID and components.
    new_keysets: Vec<(PreparedConditionalKeySet, String, Vec<NestedComponent>)>,
    fee: Option<RegistrationFeeVerification>,
}

impl Mint {
    fn check_announcement_count(request: &RegisterConditionRequest) -> Result<(), Error> {
        if request.announcements.is_empty() || request.announcements.len() > MAX_ANNOUNCEMENTS {
            return Err(Error::Custom(format!(
                "Number of announcements must be between 1 and {}",
                MAX_ANNOUNCEMENTS
            )));
        }
        Ok(())
    }

    /// The precision of the requested condition: 0 when a numeric request omits it.
    fn precision(request: &RegisterConditionRequest) -> Option<i32> {
        let default = (request.condition_type == CONDITION_TYPE_NUMERIC).then_some(0);
        request.precision.or(default)
    }

    /// Validate and parse the announcements of a request and compute its
    /// condition ID (NUT-CTF registration steps 1 and 2).
    fn requested_condition(
        &self,
        request: &RegisterConditionRequest,
    ) -> Result<RequestedCondition, Error> {
        Self::check_announcement_count(request)?;
        for ann_hex in &request.announcements {
            if ann_hex.len() > MAX_ANNOUNCEMENT_HEX_LENGTH {
                return Err(Error::Custom(format!(
                    "Announcement hex exceeds maximum length of {}",
                    MAX_ANNOUNCEMENT_HEX_LENGTH
                )));
            }
        }

        // 1. Parse and verify announcements
        let announcements: Vec<_> = request
            .announcements
            .iter()
            .map(|hex| dlc::parse_oracle_announcement(hex))
            .collect::<Result<Vec<_>, _>>()?;

        for ann in &announcements {
            dlc::verify_announcement_signature(ann)?;
        }
        dlc::validate_announcement_set(&announcements, request.threshold)?;

        // 2. Extract info from announcements
        let oracle_pubkeys: Vec<Vec<u8>> = announcements
            .iter()
            .map(|a| dlc::extract_oracle_pubkey(a).to_vec())
            .collect();
        let event_id = dlc::extract_event_id(&announcements[0]);

        // 3. Branch on condition_type
        if request.condition_type != CONDITION_TYPE_ENUM
            && request.condition_type != CONDITION_TYPE_NUMERIC
        {
            return Err(Error::Custom(format!(
                "Unsupported condition_type: {}",
                request.condition_type
            )));
        }
        let is_numeric = request.condition_type == CONDITION_TYPE_NUMERIC;
        let (outcomes, _outcome_count, condition_id_bytes) = if is_numeric {
            // NUT-CTF-numeric: numeric condition
            let lo_bound = request
                .lo_bound
                .ok_or_else(|| Error::Custom("lo_bound required for numeric conditions".into()))?;
            let hi_bound = request
                .hi_bound
                .ok_or_else(|| Error::Custom("hi_bound required for numeric conditions".into()))?;
            if lo_bound >= hi_bound {
                return Err(Error::InvalidNumericRange);
            }
            let precision = Self::precision(request).unwrap_or(0);
            // All announcements have the same descriptor.
            let digits = dlc::extract_digit_decomposition(&announcements[0])?;
            if !DIGIT_BASES.contains(&digits.base) || digits.precision != precision {
                return Err(Error::InvalidNumericRange);
            }

            // Numeric conditions always have 2 outcome collections: HI, LO
            let outcomes = vec!["HI".to_string(), "LO".to_string()];
            let cid = compute_condition_id_numeric(
                &oracle_pubkeys,
                &event_id,
                2,
                lo_bound,
                hi_bound,
                precision,
            );
            (outcomes, 2u8, cid)
        } else {
            // NUT-CTF: enum condition
            if dlc::extract_digit_decomposition(&announcements[0]).is_ok() {
                return Err(Error::OracleAnnouncementVerificationFailed);
            }
            let outcomes = dlc::extract_outcomes(&announcements[0])?;
            if outcomes.len() > self.max_outcomes_per_condition {
                return Err(Error::Custom(format!(
                    "Outcome count {} exceeds configured maximum of {}",
                    outcomes.len(),
                    self.max_outcomes_per_condition
                )));
            }
            let outcome_count = u8::try_from(outcomes.len()).map_err(|_| {
                Error::Custom(format!(
                    "Outcome count {} exceeds protocol maximum of {}",
                    outcomes.len(),
                    MAX_OUTCOMES
                ))
            })?;
            let cid = compute_condition_id(&oracle_pubkeys, &event_id, outcome_count);
            (outcomes, outcome_count, cid)
        };
        Ok(RequestedCondition {
            outcomes,
            condition_id_bytes,
            condition_id: to_hex(&condition_id_bytes),
            is_numeric,
        })
    }

    fn collateral_unit(request: &RegisterConditionRequest) -> Result<Option<CurrencyUnit>, Error> {
        request
            .collateral
            .as_deref()
            .map(CurrencyUnit::from_str)
            .transpose()
            .map_err(|_| {
                Error::Custom(format!(
                    "Invalid collateral unit: {}",
                    request.collateral.as_deref().unwrap_or_default()
                ))
            })
    }

    /// Whether a stored condition has the parameters of a request, its tags
    /// aside. condition_id binds to the *sorted* oracle pubkeys, so two
    /// requests with the same announcement set in different submission orders
    /// produce the same condition_id: compare the announcements as a multiset.
    fn same_condition_parameters(
        existing: &StoredCondition,
        request: &RegisterConditionRequest,
        collateral_unit: &Option<CurrencyUnit>,
    ) -> Result<bool, Error> {
        let mut existing_announcements: Vec<String> =
            serde_json::from_str(&existing.announcements_json)?;
        existing_announcements.sort();
        let mut request_announcements = request.announcements.clone();
        request_announcements.sort();
        Ok(existing.threshold == request.threshold
            && existing.condition_type == request.condition_type
            && existing_announcements == request_announcements
            && existing.lo_bound == request.lo_bound
            && existing.hi_bound == request.hi_bound
            && existing.precision == Self::precision(request)
            && existing.collateral == *collateral_unit)
    }

    /// Register a new condition (POST /v1/conditions)
    ///
    /// Registers the condition and creates any requested outcome-collection
    /// keysets. A non-zero `parent_collection_id` creates nested keysets of a
    /// registered condition instead (NUT-CTF-split-merge).
    #[instrument(skip_all)]
    pub async fn register_condition(
        &self,
        request: RegisterConditionRequest,
    ) -> Result<RegisterConditionResponse, Error> {
        if let Some(parent) = request.nested_parent_collection_id()? {
            return self.register_nested_keysets(&request, parent).await;
        }

        // 0. Input size validation
        Self::check_announcement_count(&request)?;
        let tags_json = serde_json::to_string(&request.tags)?;
        if tags_json.len() > MAX_TAGS_JSON_LENGTH {
            return Err(Error::Custom(format!(
                "Tags JSON exceeds maximum length of {}",
                MAX_TAGS_JSON_LENGTH
            )));
        }
        for tag in &request.tags {
            if tag.is_empty() {
                return Err(Error::Custom(
                    "Each tag must contain at least one element".to_string(),
                ));
            }
        }
        let RequestedCondition {
            outcomes,
            condition_id_bytes,
            condition_id,
            is_numeric,
        } = self.requested_condition(&request)?;
        let default_keyset_creation = self.default_keyset_creation_policy().await?;
        let requested_collections = self.requested_outcome_collections(
            &outcomes,
            &request,
            is_numeric,
            &default_keyset_creation,
        )?;
        let collateral_unit = Self::collateral_unit(&request)?;
        let required_fee = self
            .required_registration_fee(
                requested_collections.len(),
                collateral_unit.as_ref().unwrap_or(&CurrencyUnit::Sat),
            )
            .await?;

        // 4. Check for existing condition (idempotency or conflict)
        if let Some(existing) = self.localstore.get_condition(&condition_id).await? {
            // Validate parameters match for true idempotency. Tags are compared
            // as a multiset, as the announcements are.
            let mut existing_tags: Vec<Vec<String>> =
                serde_json::from_str(&existing.tags_json).unwrap_or_default();
            existing_tags.sort();
            let mut request_tags = request.tags.clone();
            request_tags.sort();
            if existing_tags != request_tags
                || !Self::same_condition_parameters(&existing, &request, &collateral_unit)?
            {
                return Err(Error::ConditionAlreadyExists);
            }

            let existing_keysets = self
                .localstore
                .get_conditional_keysets_for_condition(&condition_id)
                .await?;
            let existing_set: HashSet<String> = existing_keysets.keys().cloned().collect();
            let requested_set: HashSet<String> = requested_collections.iter().cloned().collect();
            if existing_set != requested_set {
                return Err(Error::ConditionAlreadyExists);
            }

            self.refresh_registered_keysets().await?;
            return Ok(RegisterConditionResponse {
                condition_id,
                keysets: existing_keysets,
                change: None,
            });
        }

        if !requested_collections.is_empty() || required_fee > 0 {
            let collateral = request.collateral.as_deref().ok_or_else(|| {
                Error::Custom(
                    "collateral is required when creating keysets or paying registration fees"
                        .to_string(),
                )
            })?;
            if collateral_unit.is_none() {
                return Err(Error::Custom(format!(
                    "Invalid collateral unit: {}",
                    collateral
                )));
            }
        }

        let fee_verification = if required_fee > 0 {
            let collateral = request
                .collateral
                .as_deref()
                .ok_or(Error::RegistrationFeeInsufficient)?;
            Some(
                self.verify_registration_fee(
                    request.fee.as_ref(),
                    request.outputs.as_deref(),
                    collateral,
                    required_fee,
                )
                .await?,
            )
        } else {
            None
        };

        // 5. Store the condition
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let stored = StoredCondition {
            condition_id: condition_id.clone(),
            threshold: request.threshold,
            tags_json,
            announcements_json: serde_json::to_string(&request.announcements)?,
            collateral: collateral_unit,
            attestation_status: STATUS_PENDING.to_string(),
            winning_outcome: None,
            attested_at: None,
            oracle_sigs: None,
            created_at: now,
            condition_type: request.condition_type.clone(),
            lo_bound: request.lo_bound,
            hi_bound: request.hi_bound,
            precision: Self::precision(&request),
        };

        let prepared_keysets = self
            .prepare_condition_keysets(
                &condition_id,
                &condition_id_bytes,
                &requested_collections,
                request.collateral.as_deref(),
            )
            .await?;
        let keysets = prepared_keysets
            .iter()
            .map(|(collection, prepared)| (collection.clone(), prepared.keyset.id))
            .collect::<HashMap<_, _>>();

        let mut tx = self.localstore.begin_transaction().await?;
        tx.acquire_conditional_keyset_write_lock().await?;
        if let Some(fee_verification) = &fee_verification {
            if let Err(err) = Self::persist_registration_fee(&mut tx, fee_verification).await {
                tx.rollback().await?;
                return Err(err);
            }
        }
        if let Err(err) = tx.add_condition(stored).await {
            tx.rollback().await?;
            return Err(err.into());
        }
        for (_, prepared) in prepared_keysets {
            if let Err(err) = tx.add_conditional_keyset(prepared.info, now).await {
                tx.rollback().await?;
                return Err(err.into());
            }
        }
        tx.commit().await?;

        self.refresh_registered_keysets().await?;

        Ok(RegisterConditionResponse {
            condition_id,
            keysets,
            change: fee_verification.and_then(|verification| {
                (!verification.change.is_empty()).then_some(verification.change)
            }),
        })
    }

    /// Spend the registration fee proofs and store the change signatures in
    /// `tx`. The caller rolls the transaction back on an error.
    async fn persist_registration_fee(
        tx: &mut DynMintTransaction,
        fee: &RegistrationFeeVerification,
    ) -> Result<(), Error> {
        let operation = cdk_common::mint::Operation::new(
            uuid::Uuid::new_v4(),
            cdk_common::mint::OperationKind::Swap,
            cdk_common::Amount::ZERO,
            fee.amount.clone().into(),
            fee.amount.clone().into(),
            None,
            None,
        );
        let mut fee_records = tx.add_proofs(fee.proofs.clone(), None, &operation).await?;
        Self::update_proofs_state(tx, &mut fee_records, cdk_common::State::Spent).await?;
        if !fee.change_messages.is_empty() {
            tx.add_blinded_messages(None, &fee.change_messages, &operation)
                .await?;
            tx.add_blind_signatures(&fee.change_blinded_secrets, &fee.change, None)
                .await?;
        }
        Ok(())
    }

    pub(super) async fn refresh_registered_keysets(&self) -> Result<(), Error> {
        // No database transaction remains open while the signatory reloads.
        let _store = self.keyset_store_lock.lock().await;
        let _lifecycle = self.ctf_keyset_lifecycle.write().await;
        self.signatory.reload_keysets_from_storage().await?;
        let latest = self.signatory.keysets().await?;
        self.keysets.store(latest.keysets.into());
        Ok(())
    }

    async fn required_registration_fee(
        &self,
        num_keysets: usize,
        collateral_unit: &CurrencyUnit,
    ) -> Result<u64, Error> {
        self.registration_fee(num_keysets, collateral_unit, true)
            .await
    }

    /// `registration_fee_per_keyset` times `num_keysets`, plus
    /// `registration_fee_base` when `with_base` (a new condition).
    async fn registration_fee(
        &self,
        num_keysets: usize,
        collateral_unit: &CurrencyUnit,
        with_base: bool,
    ) -> Result<u64, Error> {
        let settings = self.mint_info().await?.nuts.nut_ctf.unwrap_or_default();
        let fee_setting = settings
            .registration_fees
            .iter()
            .find(|fee| fee.unit == collateral_unit.to_string())
            .ok_or(Error::UnsupportedCollateralUnit)?;
        let per_keyset = fee_setting
            .registration_fee_per_keyset
            .checked_mul(num_keysets as u64)
            .ok_or(Error::AmountOverflow)?;
        if !with_base {
            return Ok(per_keyset);
        }
        fee_setting
            .registration_fee_base
            .checked_add(per_keyset)
            .ok_or(Error::AmountOverflow)
    }

    async fn verify_registration_fee(
        &self,
        fee: Option<&cdk_common::Proofs>,
        outputs: Option<&[BlindedMessage]>,
        collateral: &str,
        required_fee: u64,
    ) -> Result<RegistrationFeeVerification, Error> {
        let fee = fee.ok_or(Error::RegistrationFeeInsufficient)?;
        if fee.is_empty() {
            return Err(Error::RegistrationFeeInsufficient);
        }
        super::reject_pay_to_unlock_spend(fee)?;
        super::verify_individual_spending_conditions(fee)?;

        let collateral_unit = cdk_common::CurrencyUnit::from_str(collateral)
            .map_err(|_| Error::Custom(format!("Invalid collateral unit: {}", collateral)))?;

        for proof in fee {
            if self
                .localstore
                .get_condition_for_keyset(&proof.keyset_id)
                .await?
                .is_some()
            {
                return Err(Error::OutputsMustUseRegularKeyset);
            }
            let keyset_info = self
                .get_keyset_info(&proof.keyset_id)
                .ok_or(Error::UnknownKeySet)?;
            if keyset_info.unit != collateral_unit {
                return Err(Error::OutputsMustUseRegularKeyset);
            }
        }

        let verification = self.verify_inputs(fee).await?;
        if verification.amount.value() < required_fee {
            return Err(Error::RegistrationFeeInsufficient);
        }

        let change_amount = verification
            .amount
            .value()
            .checked_sub(required_fee)
            .ok_or(Error::AmountOverflow)?;
        let (change_messages, change_blinded_secrets, change) = if change_amount > 0 {
            self.sign_registration_fee_change(outputs, collateral_unit, change_amount)
                .await?
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };

        Ok(RegistrationFeeVerification {
            proofs: fee.clone(),
            amount: verification.amount,
            change_messages,
            change_blinded_secrets,
            change,
        })
    }

    async fn sign_registration_fee_change(
        &self,
        outputs: Option<&[BlindedMessage]>,
        collateral_unit: cdk_common::CurrencyUnit,
        change_amount: u64,
    ) -> Result<
        (
            Vec<BlindedMessage>,
            Vec<cdk_common::PublicKey>,
            Vec<BlindSignature>,
        ),
        Error,
    > {
        let outputs = outputs.ok_or(Error::RegistrationFeeChangeOutputs)?;
        if outputs.is_empty() {
            return Err(Error::RegistrationFeeChangeOutputs);
        }
        if outputs.len() > self.max_outputs {
            return Err(Error::RegistrationFeeChangeOutputs);
        }
        Mint::check_outputs_unique(outputs).map_err(|_| Error::RegistrationFeeChangeOutputs)?;
        let output_unit = self.verify_outputs_keyset(outputs)?;
        if output_unit != collateral_unit {
            return Err(Error::OutputsMustUseRegularKeyset);
        }
        for output in outputs {
            if self
                .localstore
                .get_condition_for_keyset(&output.keyset_id)
                .await?
                .is_some()
            {
                return Err(Error::OutputsMustUseRegularKeyset);
            }
        }

        let fee_and_amounts =
            super::melt::shared::get_keyset_fee_and_amounts(&self.keysets, outputs);
        let amounts = cdk_common::Amount::from(change_amount)
            .split(&fee_and_amounts)
            .map_err(|_| Error::RegistrationFeeChangeOutputs)?;
        if outputs.len() < amounts.len() {
            return Err(Error::RegistrationFeeChangeOutputs);
        }

        let change_messages = amounts
            .iter()
            .zip(outputs.iter().cloned())
            .map(|(amount, mut output)| {
                output.amount = *amount;
                output
            })
            .collect::<Vec<_>>();
        let change_blinded_secrets = change_messages
            .iter()
            .map(|message| message.blinded_secret)
            .collect::<Vec<_>>();
        let change = self.blind_sign(change_messages.clone()).await?;

        Ok((change_messages, change_blinded_secrets, change))
    }

    fn requested_outcome_collections(
        &self,
        outcomes: &[String],
        request: &RegisterConditionRequest,
        is_numeric: bool,
        default_keyset_creation: &str,
    ) -> Result<Vec<String>, Error> {
        if request.outcome_collections.is_some()
            && matches!(
                default_keyset_creation,
                KEYSET_POLICY_ONE_VS_REST | KEYSET_POLICY_ALL
            )
        {
            return Err(Error::Custom(format!(
                "outcome_collections must be omitted when default_keyset_creation is {}",
                default_keyset_creation
            )));
        };

        let raw = match (is_numeric, request.outcome_collections.as_ref()) {
            (true, Some(collections)) => collections.clone(),
            (true, None) => vec!["HI".to_string(), "LO".to_string()],
            (false, Some(collections)) => collections.clone(),
            (false, None) => self.default_outcome_collections(outcomes, default_keyset_creation)?,
        };
        let canonical = Self::canonical_outcome_collections(outcomes, &raw)?;

        if is_numeric {
            let expected: HashSet<String> =
                ["HI".to_string(), "LO".to_string()].into_iter().collect();
            let actual: HashSet<String> = canonical.iter().cloned().collect();
            if actual != expected {
                return Err(Error::Custom(
                    "Numeric conditions only support HI and LO outcome collections".to_string(),
                ));
            }
        }

        Ok(canonical)
    }

    /// Canonicalize requested collections of a condition with `outcomes`:
    /// at most `MAX_OUTCOME_COLLECTIONS`, each canonical, none twice.
    fn canonical_outcome_collections(
        outcomes: &[String],
        raw: &[String],
    ) -> Result<Vec<String>, Error> {
        if raw.len() > MAX_OUTCOME_COLLECTIONS {
            return Err(Error::Custom(format!(
                "Outcome collections exceed maximum of {}",
                MAX_OUTCOME_COLLECTIONS
            )));
        }

        let mut canonical = Vec::with_capacity(raw.len());
        let mut seen = HashSet::with_capacity(raw.len());
        for key in raw {
            let members = parse_outcome_collection(key);
            let collection =
                canonical_outcome_collection(outcomes, &members).map_err(Error::from)?;
            if !seen.insert(collection.clone()) {
                return Err(Error::OverlappingOutcomeCollections);
            }
            canonical.push(collection);
        }
        Ok(canonical)
    }

    async fn default_keyset_creation_policy(&self) -> Result<String, Error> {
        let policy = self
            .mint_info()
            .await?
            .nuts
            .nut_ctf
            .map(|settings| settings.default_keyset_creation)
            .unwrap_or_else(|| KEYSET_POLICY_NONE.to_string());

        match policy.as_str() {
            KEYSET_POLICY_NONE | KEYSET_POLICY_ONE_VS_REST | KEYSET_POLICY_ALL => Ok(policy),
            _ => Err(Error::Custom(format!(
                "Unsupported default_keyset_creation policy: {}",
                policy
            ))),
        }
    }

    fn default_outcome_collections(
        &self,
        outcomes: &[String],
        policy: &str,
    ) -> Result<Vec<String>, Error> {
        match policy {
            KEYSET_POLICY_NONE => Ok(Vec::new()),
            KEYSET_POLICY_ONE_VS_REST => self.one_vs_rest_collections(outcomes),
            KEYSET_POLICY_ALL => self.all_non_full_collections(outcomes),
            _ => Err(Error::Custom(format!(
                "Unsupported default_keyset_creation policy: {}",
                policy
            ))),
        }
    }

    fn one_vs_rest_collections(&self, outcomes: &[String]) -> Result<Vec<String>, Error> {
        let mut collections = Vec::with_capacity(outcomes.len().saturating_mul(2));
        let mut seen = HashSet::new();

        for outcome in outcomes {
            let singleton = canonical_outcome_collection(outcomes, std::slice::from_ref(outcome))
                .map_err(Error::from)?;
            if seen.insert(singleton.clone()) {
                collections.push(singleton);
            }

            let complement_members = outcomes
                .iter()
                .filter(|candidate| *candidate != outcome)
                .cloned()
                .collect::<Vec<_>>();
            if complement_members.is_empty() {
                continue;
            }
            let complement =
                canonical_outcome_collection(outcomes, &complement_members).map_err(Error::from)?;
            if seen.insert(complement.clone()) {
                collections.push(complement);
            }
        }

        if collections.len() > MAX_OUTCOME_COLLECTIONS {
            return Err(Error::Custom(format!(
                "default_keyset_creation one-vs-rest expands to {} outcome collections, exceeding maximum of {}",
                collections.len(),
                MAX_OUTCOME_COLLECTIONS
            )));
        }

        Ok(collections)
    }

    fn all_non_full_collections(&self, outcomes: &[String]) -> Result<Vec<String>, Error> {
        if outcomes.len() >= usize::BITS as usize {
            return Err(Error::Custom(
                "default_keyset_creation all exceeds platform subset capacity".to_string(),
            ));
        }

        let count = (1usize << outcomes.len()).saturating_sub(2);
        if count > MAX_OUTCOME_COLLECTIONS {
            return Err(Error::Custom(format!(
                "default_keyset_creation all expands to {} outcome collections, exceeding maximum of {}",
                count,
                MAX_OUTCOME_COLLECTIONS
            )));
        }

        let mut collections = Vec::with_capacity(count);
        for mask in 1usize..((1usize << outcomes.len()) - 1) {
            let members = outcomes
                .iter()
                .enumerate()
                .filter_map(|(index, outcome)| {
                    if mask & (1usize << index) != 0 {
                        Some(outcome.clone())
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>();
            collections
                .push(canonical_outcome_collection(outcomes, &members).map_err(Error::from)?);
        }

        Ok(collections)
    }

    async fn prepare_condition_keysets(
        &self,
        condition_id: &str,
        condition_id_bytes: &[u8; 32],
        outcome_collections: &[String],
        collateral: Option<&str>,
    ) -> Result<Vec<(String, cdk_signatory::signatory::PreparedConditionalKeySet)>, Error> {
        if outcome_collections.is_empty() {
            return Ok(Vec::new());
        }

        let collateral = collateral.ok_or_else(|| {
            Error::Custom(
                "collateral is required when creating outcome collection keysets".to_string(),
            )
        })?;
        let unit = cdk_common::CurrencyUnit::from_str(collateral)
            .map_err(|_| Error::Custom(format!("Invalid collateral unit: {}", collateral)))?;
        let (amounts, input_fee_ppk) = self.conditional_keyset_terms(&unit)?;
        let parent_collection_id_bytes = [0u8; 32];
        let mut keysets = Vec::with_capacity(outcome_collections.len());

        for outcome_collection_string in outcome_collections {
            let outcome_collection_id_bytes = compute_outcome_collection_id(
                &parent_collection_id_bytes,
                condition_id_bytes,
                outcome_collection_string,
            )?;
            let outcome_collection_id = to_hex(&outcome_collection_id_bytes);

            let keyset = self
                .signatory
                .prepare_conditional_keyset(
                    cdk_signatory::signatory::PrepareConditionalKeysetArguments {
                        unit: unit.clone(),
                        condition_id: condition_id.to_string(),
                        outcome_collection: outcome_collection_string.clone(),
                        outcome_collection_id,
                        amounts: amounts.clone(),
                        input_fee_ppk,
                        final_expiry: None,
                    },
                )
                .await?;

            keysets.push((outcome_collection_string.clone(), keyset));
        }

        Ok(keysets)
    }

    /// Largest collection depth that this mint supports, and the largest
    /// number of conditions in a joint convert (`max_depth`, default 1).
    pub(crate) async fn ctf_max_depth(&self) -> Result<usize, Error> {
        let settings = self.mint_info().await?.nuts.nut_ctf_split_merge;
        Ok(settings.map_or(1, |settings| usize::from(settings.max_depth())))
    }

    /// Whether the ID of a loaded keyset is the one derived from its signing
    /// keys and `components` (NUT-CTF-split-merge, Nested Keysets). Stored
    /// components that describe another keyset fail here, even when they are
    /// consistent with each other.
    pub(super) fn nested_keyset_id_matches(
        &self,
        keyset_id: &Id,
        components: &[NestedComponent],
    ) -> bool {
        let snapshot = self.keysets.load();
        let Some(keyset) = snapshot.iter().find(|keyset| &keyset.id == keyset_id) else {
            return false;
        };
        let pairs = components
            .iter()
            .map(|c| (c.condition_id.as_str(), c.outcome_collection_id.as_str()))
            .collect::<Vec<_>>();
        Id::v2_from_data_nested(
            &keyset.keys,
            &keyset.unit,
            keyset.input_fee_ppk,
            keyset.final_expiry,
            &pairs,
        ) == *keyset_id
    }

    /// [`Self::nested_keyset_id_matches`] for a keyset read from the database.
    /// Another request or another instance may have stored it since this
    /// instance last loaded its keysets, so load them again when it is absent.
    async fn stored_nested_keyset_id_matches(
        &self,
        keyset_id: &Id,
        components: &[NestedComponent],
    ) -> Result<bool, Error> {
        if self.get_keyset_info(keyset_id).is_none() {
            self.refresh_registered_keysets().await?;
        }
        Ok(self.nested_keyset_id_matches(keyset_id, components))
    }

    /// Denominations and input fee of a new conditional keyset of `unit`: the
    /// fee of the one active regular keyset of that unit.
    fn conditional_keyset_terms(&self, unit: &CurrencyUnit) -> Result<(Vec<u64>, u64), Error> {
        let snapshot = self.keysets.load();
        let mut eligible = snapshot.iter().filter(|keyset| {
            &keyset.unit == unit
                && Self::is_regular_keyset(keyset)
                && keyset.active
                && !keyset.is_expired()
        });
        let input_fee_ppk = eligible.next().ok_or(Error::UnknownKeySet)?.input_fee_ppk;
        if eligible.next().is_some() {
            return Err(Error::Custom(format!(
                "Multiple active regular keysets for collateral unit: {}",
                unit
            )));
        }
        Ok(((0..32).map(|n| 2u64.pow(n)).collect(), input_fee_ppk))
    }

    /// Prepare the keyset of the nested collection of `components`, which are
    /// in strictly ascending condition ID order. Nothing is persisted and no
    /// fee is taken: the caller stores the keyset with
    /// `add_nested_conditional_keyset` under the conditional keyset write lock
    /// and then calls `refresh_registered_keysets`.
    pub(crate) async fn prepare_nested_keyset(
        &self,
        unit: CurrencyUnit,
        components: Vec<NestedComponent>,
    ) -> Result<(PreparedConditionalKeySet, String), Error> {
        let nested_collection_id = nested_collection_id(&components)?;
        let (amounts, input_fee_ppk) = self.conditional_keyset_terms(&unit)?;
        let prepared = self
            .signatory
            .prepare_nested_keyset(cdk_signatory::signatory::PrepareNestedKeysetArguments {
                unit,
                components,
                nested_collection_id: nested_collection_id.clone(),
                amounts,
                input_fee_ppk,
                final_expiry: None,
            })
            .await?;
        Ok((prepared, nested_collection_id))
    }

    /// Create nested keysets (NUT-CTF-split-merge, Nested Keyset Creation).
    /// When a keyset to create appears under the lock, the request runs once
    /// more from step 1 and then finds that keyset.
    async fn register_nested_keysets(
        &self,
        request: &RegisterConditionRequest,
        parent: [u8; 32],
    ) -> Result<RegisterConditionResponse, Error> {
        // With the default max_depth of 1, reject before any state is read.
        let max_depth = self.ctf_max_depth().await?;
        if max_depth < 2 {
            return Err(Error::InvalidParentCollectionOrDepth);
        }
        for _ in 0..2 {
            let plan = self.plan_nested_keysets(request, parent, max_depth).await?;
            if let Some(response) = self.create_nested_keysets(plan).await? {
                return Ok(response);
            }
        }
        Err(Error::Custom(
            "Nested keysets changed during the request".to_string(),
        ))
    }

    /// Steps 1 to 5 of nested keyset creation up to the transaction: every
    /// check, the fee and the preparation of the new keysets.
    pub(crate) async fn plan_nested_keysets(
        &self,
        request: &RegisterConditionRequest,
        parent: [u8; 32],
        max_depth: usize,
    ) -> Result<NestedKeysetPlan, Error> {
        // Step 1: the condition is registered with the same parameters.
        let condition = self.requested_condition(request)?;
        let stored = self
            .localstore
            .get_condition(&condition.condition_id)
            .await?
            .ok_or(Error::ConditionNotFound)?;
        if !Self::same_condition_parameters(&stored, request, &Self::collateral_unit(request)?)? {
            return Err(Error::ConditionAlreadyExists);
        }

        // Step 2: the parent collection.
        let parent = self
            .localstore
            .get_conditional_keyset_by_collection_id(&to_hex(&parent))
            .await?
            .ok_or(Error::InvalidParentCollectionOrDepth)?;
        if parent
            .components
            .iter()
            .any(|component| component.condition_id == condition.condition_id)
            || stored.collateral.as_ref() != Some(&parent.unit)
            || parent.depth >= max_depth
            || (parent.depth > 1
                && !self
                    .stored_nested_keyset_id_matches(&parent.keyset_id, &parent.components)
                    .await?)
        {
            return Err(Error::InvalidParentCollectionOrDepth);
        }
        let unit = parent.unit;

        let collections = match &request.outcome_collections {
            Some(raw) => Self::canonical_outcome_collections(&condition.outcomes, raw)?,
            None => {
                let mut roots = self
                    .localstore
                    .get_conditional_keysets_for_condition(&condition.condition_id)
                    .await?
                    .into_keys()
                    .collect::<Vec<_>>();
                roots.sort();
                roots
            }
        };

        // Step 3: every collection without one component has a keyset.
        let mut keysets = HashMap::new();
        let mut missing = Vec::new();
        for collection in collections {
            let root_id = compute_outcome_collection_id(
                &[0u8; 32],
                &condition.condition_id_bytes,
                &collection,
            )?;
            let mut components = parent.components.clone();
            components.push(NestedComponent {
                condition_id: condition.condition_id.clone(),
                outcome_collection: collection.clone(),
                outcome_collection_id: to_hex(&root_id),
            });
            components.sort_by(|a, b| a.condition_id.cmp(&b.condition_id));
            for removed in 0..components.len() {
                let mut rest = components.clone();
                rest.remove(removed);
                self.keyset_of_components(&unit, &rest)
                    .await?
                    .ok_or(Error::UnknownKeySet)?;
            }
            match self.keyset_of_components(&unit, &components).await? {
                Some(keyset_id) => {
                    keysets.insert(collection, keyset_id);
                }
                None => missing.push((collection, components)),
            }
        }

        // Step 4: no condition of the new collections has a result.
        let mut condition_ids = parent
            .components
            .iter()
            .map(|component| component.condition_id.clone())
            .chain([condition.condition_id.clone()])
            .collect::<Vec<_>>();
        condition_ids.sort();
        for condition_id in &condition_ids {
            let attestation_status = match condition_id == &condition.condition_id {
                true => stored.attestation_status.clone(),
                false => {
                    self.localstore
                        .get_condition(condition_id)
                        .await?
                        .ok_or(Error::ConditionNotFound)?
                        .attestation_status
                }
            };
            if attestation_status != STATUS_PENDING {
                return Err(Error::ConvertNotPermitted);
            }
        }

        // Step 5: the per-keyset fee for each keyset to create, no base fee.
        // Existing keysets are returned also when the mint no longer has a
        // fee setting for the unit.
        let required_fee = match missing.is_empty() {
            true => 0,
            false => self.registration_fee(missing.len(), &unit, false).await?,
        };
        let fee = match required_fee {
            0 => None,
            _ => Some(
                self.verify_registration_fee(
                    request.fee.as_ref(),
                    request.outputs.as_deref(),
                    &unit.to_string(),
                    required_fee,
                )
                .await?,
            ),
        };
        let mut new_keysets = Vec::with_capacity(missing.len());
        for (collection, components) in missing {
            let (prepared, nested_collection_id) = self
                .prepare_nested_keyset(unit.clone(), components.clone())
                .await?;
            keysets.insert(collection, prepared.info.id);
            new_keysets.push((prepared, nested_collection_id, components));
        }
        Ok(NestedKeysetPlan {
            condition_id: condition.condition_id,
            condition_ids,
            keysets,
            new_keysets,
            fee,
        })
    }

    /// The active keyset of exactly `components` with `unit`: a root keyset
    /// for one component. A keyset of their collection ID with other
    /// components or another unit is an error (12001).
    async fn keyset_of_components(
        &self,
        unit: &CurrencyUnit,
        components: &[NestedComponent],
    ) -> Result<Option<Id>, Error> {
        let collection_id = match components {
            [root] => root.outcome_collection_id.clone(),
            _ => nested_collection_id(components)?,
        };
        match self
            .localstore
            .get_conditional_keyset_by_collection_id(&collection_id)
            .await?
        {
            None => Ok(None),
            Some(keyset)
                if &keyset.unit == unit
                    && keyset.components == components
                    && (components.len() == 1
                        || self
                            .stored_nested_keyset_id_matches(&keyset.keyset_id, components)
                            .await?) =>
            {
                Ok(Some(keyset.keyset_id))
            }
            Some(_) => Err(Error::UnknownKeySet),
        }
    }

    /// Store the planned keysets and spend the fee in one transaction.
    /// `None` when a keyset to create appeared before the lock: nothing is
    /// stored or charged, and the caller runs the request again.
    pub(crate) async fn create_nested_keysets(
        &self,
        plan: NestedKeysetPlan,
    ) -> Result<Option<RegisterConditionResponse>, Error> {
        if !plan.new_keysets.is_empty() {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let mut tx = self.localstore.begin_transaction().await?;
            match Self::store_nested_keysets(&mut tx, &plan, now).await {
                Ok(true) => tx.commit().await?,
                Ok(false) => {
                    tx.rollback().await?;
                    return Ok(None);
                }
                Err(err) => {
                    tx.rollback().await?;
                    return Err(err);
                }
            }
        }
        // As for a repeated registration, load keysets that another instance
        // may have stored.
        self.refresh_registered_keysets().await?;
        Ok(Some(RegisterConditionResponse {
            condition_id: plan.condition_id,
            keysets: plan.keysets,
            change: plan
                .fee
                .and_then(|fee| (!fee.change.is_empty()).then_some(fee.change)),
        }))
    }

    /// The writes of nested keyset creation. Lock order: the keyset write
    /// lock, then each condition row in ascending condition ID order, as a
    /// convert, settlement or attestation locks its one condition row.
    async fn store_nested_keysets(
        tx: &mut DynMintTransaction,
        plan: &NestedKeysetPlan,
        now: u64,
    ) -> Result<bool, Error> {
        tx.acquire_conditional_keyset_write_lock().await?;
        for (_, nested_collection_id, _) in &plan.new_keysets {
            if tx
                .get_conditional_keyset_by_collection_id(nested_collection_id)
                .await?
                .is_some()
            {
                return Ok(false);
            }
        }
        for condition_id in &plan.condition_ids {
            let condition = tx
                .get_condition_for_update(condition_id)
                .await?
                .ok_or(Error::ConditionNotFound)?;
            if condition.attestation_status != STATUS_PENDING {
                return Err(Error::ConvertNotPermitted);
            }
        }
        if let Some(fee) = &plan.fee {
            Self::persist_registration_fee(tx, fee).await?;
        }
        for (prepared, nested_collection_id, components) in &plan.new_keysets {
            tx.add_nested_conditional_keyset(
                prepared.info.clone(),
                nested_collection_id,
                components,
                now,
            )
            .await?;
        }
        Ok(true)
    }

    /// Read the first bounded page of conditions.
    #[instrument(skip_all)]
    pub async fn get_conditions(
        &self,
        since: Option<u64>,
        limit: Option<u64>,
        status: &[String],
    ) -> Result<GetConditionsResponse, Error> {
        self.get_conditions_page(since, limit, status, None).await
    }

    /// Read a condition page using an opaque continuation and fixed filters.
    #[instrument(skip_all)]
    pub async fn get_conditions_page(
        &self,
        since: Option<u64>,
        limit: Option<u64>,
        status: &[String],
        cursor: Option<&str>,
    ) -> Result<GetConditionsResponse, Error> {
        for value in status {
            if !VALID_CONDITION_STATUSES.contains(&value.as_str()) {
                return Err(Error::Custom("Invalid condition status filter".to_string()));
            }
        }
        validate_since(since)?;
        let limit = page_limit(limit)?;
        let mut status = status.to_vec();
        status.sort();
        status.dedup();
        let filter = ListingFilter::Conditions {
            since: since.unwrap_or(0),
            status: status.clone(),
        };
        let after = filter.decode(cursor)?;
        let mut conditions = self
            .localstore
            .get_conditions_page(since, Some(limit + 1), &status, after.as_ref())
            .await?;
        let has_more = conditions.len() > limit as usize;
        conditions.truncate(limit as usize);
        let next_cursor = match conditions.last().filter(|_| has_more) {
            Some(last) => Some(filter.encode(last.created_at, last.condition_id.clone())?),
            None => None,
        };
        let ids = conditions
            .iter()
            .map(|condition| condition.condition_id.clone())
            .collect::<Vec<_>>();
        let mut keysets = self
            .localstore
            .get_conditional_keysets_for_conditions(&ids)
            .await?;
        let infos = conditions
            .into_iter()
            .map(|condition| {
                let keys = keysets.remove(&condition.condition_id).unwrap_or_default();
                Self::condition_info(condition, keys, false)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(GetConditionsResponse {
            conditions: infos,
            next_cursor,
        })
    }

    /// Get a specific condition (GET /v1/conditions/{condition_id})
    #[instrument(skip_all)]
    pub async fn get_condition(&self, condition_id: &str) -> Result<ConditionInfo, Error> {
        self.get_condition_with_oracle_sigs(condition_id, false)
            .await
    }

    /// Read an individual condition with optional accepted public oracle evidence.
    #[instrument(skip_all)]
    pub async fn get_condition_with_oracle_sigs(
        &self,
        condition_id: &str,
        include_oracle_sigs: bool,
    ) -> Result<ConditionInfo, Error> {
        let condition = self
            .localstore
            .get_condition(condition_id)
            .await?
            .ok_or(Error::ConditionNotFound)?;

        self.build_condition_info(condition, include_oracle_sigs)
            .await
    }

    /// Build a ConditionInfo from a StoredCondition, including keysets
    async fn build_condition_info(
        &self,
        condition: StoredCondition,
        include_oracle_sigs: bool,
    ) -> Result<ConditionInfo, Error> {
        let keysets = self
            .localstore
            .get_conditional_keysets_for_condition(&condition.condition_id)
            .await?;
        Self::condition_info(condition, keysets, include_oracle_sigs)
    }

    fn condition_info(
        condition: StoredCondition,
        keysets: HashMap<String, cdk_common::nuts::Id>,
        include_oracle_sigs: bool,
    ) -> Result<ConditionInfo, Error> {
        condition.validate()?;
        let announcements: Vec<String> = serde_json::from_str(&condition.announcements_json)?;
        Ok(ConditionInfo {
            condition_id: condition.condition_id,
            threshold: condition.threshold,
            tags: serde_json::from_str(&condition.tags_json)?,
            announcements,
            collateral: condition.collateral,
            keysets,
            attestation: Some(AttestationState {
                status: match condition.attestation_status.as_str() {
                    STATUS_ATTESTED => AttestationStatus::Attested,
                    "expired" => AttestationStatus::Expired,
                    "violation" => AttestationStatus::Violation,
                    STATUS_PENDING => AttestationStatus::Pending,
                    _ => {
                        return Err(Error::Custom(
                            "Invalid stored attestation status".to_string(),
                        ))
                    }
                },
                winning_outcome: condition.winning_outcome,
                attested_at: condition.attested_at,
                oracle_sigs: if include_oracle_sigs {
                    condition.oracle_sigs
                } else {
                    None
                },
            }),
            condition_type: condition.condition_type,
            lo_bound: condition.lo_bound,
            hi_bound: condition.hi_bound,
            precision: condition.precision,
            registered_at: condition.created_at,
        })
    }

    /// Read the first bounded page of conditional keysets.
    #[instrument(skip_all)]
    pub async fn get_conditional_keysets(
        &self,
        since: Option<u64>,
        limit: Option<u64>,
        active: Option<bool>,
    ) -> Result<ConditionalKeysetsResponse, Error> {
        self.get_conditional_keysets_page(since, limit, active, None)
            .await
    }

    /// Read conditional keysets using an opaque continuation and fixed filters.
    #[instrument(skip_all)]
    pub async fn get_conditional_keysets_page(
        &self,
        since: Option<u64>,
        limit: Option<u64>,
        active: Option<bool>,
        cursor: Option<&str>,
    ) -> Result<ConditionalKeysetsResponse, Error> {
        self.get_conditional_keysets_page_with_condition(since, limit, active, cursor, None)
            .await
    }

    /// Read conditional keysets using an opaque continuation and fixed filters,
    /// optionally scoped to one exact condition identifier.
    #[instrument(skip_all)]
    pub async fn get_conditional_keysets_page_with_condition(
        &self,
        since: Option<u64>,
        limit: Option<u64>,
        active: Option<bool>,
        cursor: Option<&str>,
        condition_id: Option<&str>,
    ) -> Result<ConditionalKeysetsResponse, Error> {
        validate_since(since)?;
        validate_condition_id(condition_id)?;
        let limit = page_limit(limit)?;
        let filter = ListingFilter::ConditionalKeysets {
            since: since.unwrap_or(0),
            active: active.into(),
            condition_id: condition_id.map(str::to_string),
        };
        let after = filter.decode(cursor)?;
        let mut keysets = self
            .localstore
            .get_conditional_keyset_infos_page_with_condition(
                since,
                Some(limit + 1),
                active,
                condition_id,
                after.as_ref(),
            )
            .await?;
        let has_more = keysets.len() > limit as usize;
        keysets.truncate(limit as usize);
        let next_cursor = match keysets.last().filter(|_| has_more) {
            Some(last) => Some(filter.encode(last.registered_at, last.id.to_string())?),
            None => None,
        };
        Ok(ConditionalKeysetsResponse {
            keysets,
            next_cursor,
        })
    }
}

/// The nested collection ID of `components`, from their root collection IDs.
fn nested_collection_id(components: &[NestedComponent]) -> Result<String, Error> {
    let component_ids = components
        .iter()
        .map(|component| {
            from_hex(&component.outcome_collection_id)?
                .try_into()
                .map_err(|_| Error::InvalidParentCollectionOrDepth)
        })
        .collect::<Result<Vec<[u8; 32]>, Error>>()?;
    Ok(to_hex(&compute_nested_collection_id(&component_ids)?))
}

#[cfg(test)]
mod tests {
    use cdk_common::nuts::nut_ctf::{NutCtfSettings, RegistrationFeeSetting};
    use cdk_common::CurrencyUnit;

    use super::*;

    async fn mint_with_registration_fee(base: u64, per_keyset: u64) -> Mint {
        let mint = crate::test_helpers::mint::create_test_mint()
            .await
            .expect("test mint should be created");
        let mut mint_info = mint.mint_info().await.expect("mint info should load");
        mint_info.nuts.nut_ctf = Some(NutCtfSettings {
            registration_fees: vec![RegistrationFeeSetting {
                unit: CurrencyUnit::Sat.to_string(),
                registration_fee_base: base,
                registration_fee_per_keyset: per_keyset,
            }],
            ..NutCtfSettings::default()
        });
        mint.set_mint_info(mint_info)
            .await
            .expect("mint info should be updated");
        mint
    }

    #[cfg(feature = "test-utils")]
    fn metadata_boundary_request(description: String) -> RegisterConditionRequest {
        use cdk_common::nuts::nut_ctf::test_helpers::{
            create_test_announcement, create_test_oracle,
        };
        let oracle = create_test_oracle();
        let (_, announcement) =
            create_test_announcement(&oracle, &["Yes", "No"], "metadata-boundary");
        RegisterConditionRequest {
            threshold: 1,
            tags: vec![vec!["description".to_string(), description]],
            announcements: vec![announcement],
            collateral: Some("sat".to_string()),
            outcome_collections: Some(vec!["Yes".to_string(), "No".to_string()]),
            parent_collection_id: None,
            fee: None,
            outputs: None,
            condition_type: "enum".to_string(),
            lo_bound: None,
            hi_bound: None,
            precision: None,
        }
    }

    #[cfg(feature = "test-utils")]
    #[tokio::test]
    async fn registration_preserves_multilingual_tags_at_serialized_metadata_limit() {
        let mint = mint_with_registration_fee(0, 0).await;
        // 16,384 UTF-8 bytes including JSON punctuation; use a multi-byte value
        // so a character count cannot accidentally replace the wire-byte bound.
        let overhead = serde_json::to_vec(&vec![vec!["description", ""]])
            .expect("serialize fixture")
            .len();
        let value_bytes = 16_384 - overhead;
        let description = "題".repeat(value_bytes / 3) + &"x".repeat(value_bytes % 3);
        let request = metadata_boundary_request(description);
        assert_eq!(serde_json::to_vec(&request.tags).unwrap().len(), 16_384);
        let expected_tags = request.tags.clone();

        let result = mint
            .register_condition(request)
            .await
            .expect("metadata fits");
        let stored = mint.get_condition(&result.condition_id).await.unwrap();
        assert_eq!(stored.tags, expected_tags);
    }

    #[cfg(feature = "test-utils")]
    #[test]
    fn a_request_names_at_most_the_maximum_number_of_outcome_collections() {
        // 23 outcomes have 253 pairs. With four single outcomes these are
        // one collection more than the maximum.
        let outcomes: Vec<String> = (0..23).map(|n| format!("O{n:02}")).collect();
        let mut raw = Vec::new();
        for (first, a) in outcomes.iter().enumerate() {
            for b in &outcomes[first + 1..] {
                raw.push(format!("{a}|{b}"));
            }
        }
        raw.extend(outcomes[..4].iter().cloned());
        assert_eq!(raw.len(), MAX_OUTCOME_COLLECTIONS + 1);

        let at_the_maximum = &raw[..MAX_OUTCOME_COLLECTIONS];
        assert_eq!(
            Mint::canonical_outcome_collections(&outcomes, at_the_maximum).unwrap(),
            at_the_maximum
        );
        let error = Mint::canonical_outcome_collections(&outcomes, &raw).unwrap_err();
        assert!(
            matches!(&error, Error::Custom(message) if message.contains("exceed maximum")),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn registration_rejects_serialized_metadata_limit_plus_one_before_fee_validation() {
        let mint = mint_with_registration_fee(1, 1).await;
        let overhead = serde_json::to_vec(&vec![vec!["description", ""]])
            .expect("serialize fixture")
            .len();
        let request = metadata_boundary_request("x".repeat(16_385 - overhead));
        assert_eq!(serde_json::to_vec(&request.tags).unwrap().len(), 16_385);

        let result = mint.register_condition(request).await;
        assert!(matches!(result, Err(Error::Custom(message))
            if message == "Tags JSON exceeds maximum length of 16384"));
    }

    #[cfg(feature = "test-utils")]
    #[tokio::test]
    async fn registration_reports_the_announcement_count_before_the_tags() {
        let mint = mint_with_registration_fee(0, 0).await;
        let mut request = metadata_boundary_request(String::new());
        request.announcements.clear();
        request.tags = vec![Vec::new()];

        let result = mint.register_condition(request).await;
        assert!(matches!(result, Err(Error::Custom(message))
            if message == "Number of announcements must be between 1 and 32"));
    }

    #[cfg(feature = "test-utils")]
    #[tokio::test]
    async fn registration_rejects_non_zero_parent_collection_id_with_13051() {
        // A fee is required, so a request that got past the check would fail
        // with a fee error instead.
        let mint = mint_with_registration_fee(1, 1).await;
        for parent in ["ab".repeat(32), "not hex".to_string()] {
            let mut request = metadata_boundary_request("nested".to_string());
            request.parent_collection_id = Some(parent);
            let error = mint
                .register_condition(request)
                .await
                .expect_err("nested registration is not supported");
            assert!(matches!(error, Error::InvalidParentCollectionOrDepth));
            assert_eq!(
                cdk_common::error::ErrorResponse::from(error).code.to_code(),
                13051
            );
        }
        assert!(mint
            .get_conditions(None, None, &[])
            .await
            .expect("conditions")
            .conditions
            .is_empty());

        // An all-zero parent is a normal registration.
        let mint = mint_with_registration_fee(0, 0).await;
        let mut request = metadata_boundary_request("root".to_string());
        request.parent_collection_id = Some("00".repeat(32));
        mint.register_condition(request)
            .await
            .expect("zero parent registers a root condition");
    }

    #[tokio::test]
    async fn required_registration_fee_overflows_when_max_base_is_added_to_per_keyset_fee() {
        let mint = mint_with_registration_fee(u64::MAX, 1).await;

        let result = mint.required_registration_fee(1, &CurrencyUnit::Sat).await;

        assert!(matches!(result, Err(Error::AmountOverflow)));
    }

    #[tokio::test]
    async fn required_registration_fee_overflows_when_max_per_keyset_is_multiplied() {
        let mint = mint_with_registration_fee(0, u64::MAX).await;

        let result = mint.required_registration_fee(2, &CurrencyUnit::Sat).await;

        assert!(matches!(result, Err(Error::AmountOverflow)));
    }

    #[tokio::test]
    async fn required_registration_fee_overflows_for_large_num_keysets() {
        let mint = mint_with_registration_fee(1, (u64::MAX / 2) + 1).await;

        let result = mint.required_registration_fee(2, &CurrencyUnit::Sat).await;

        assert!(matches!(result, Err(Error::AmountOverflow)));
    }
}
