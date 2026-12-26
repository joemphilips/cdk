//! NUT-CTF attestation submission and outcome redemption

use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use cdk_common::mint::StoredCondition;
use cdk_common::nuts::nut_ctf::dlc;
use cdk_common::nuts::nut_ctf::{
    compute_nested_collection_id, compute_nested_payout, compute_numeric_payout,
    compute_outcome_collection_id, from_hex, normalize_outcome, numeric_payout_ratio,
    parse_outcome_collection, to_hex, ConditionInfo, NestedComponent, OracleWitness,
    RedeemOutcomeRequest, RedeemOutcomeResponse,
};
use cdk_common::nuts::Id;
use cdk_common::CurrencyUnit;
use tracing::instrument;

use super::conditions::STATUS_PENDING;
use super::Mint;
use crate::Error;

/// Parse announcements JSON and build a pubkey-to-hex-string lookup map.
/// Returns (parsed announcement hex strings, pubkey->index map).
fn parse_announcements_with_index(
    announcements_json: &str,
) -> Result<(Vec<String>, HashMap<String, usize>), Error> {
    let hex_strings: Vec<String> = serde_json::from_str(announcements_json)?;
    let mut pubkey_index = HashMap::with_capacity(hex_strings.len());
    for (i, hex) in hex_strings.iter().enumerate() {
        let ann = dlc::parse_oracle_announcement(hex)?;
        let pubkey_hex = to_hex(&dlc::extract_oracle_pubkey(&ann));
        pubkey_index.insert(pubkey_hex, i);
    }
    Ok((hex_strings, pubkey_index))
}

fn is_lowercase_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate all supplied signatures against the registered oracle announcements.
fn verify_threshold(condition: &StoredCondition, witness: &OracleWitness) -> Result<String, Error> {
    let numeric = condition.condition_type == "numeric";
    let (announcements, index) = parse_announcements_with_index(&condition.announcements_json)?;
    // Bound the work before any signature check. Only a new submission must be
    // lowercase: a stored record keeps the hex form that an earlier mint accepted.
    let lowercase = witness.oracle_sigs.iter().all(|entry| {
        is_lowercase_hex(&entry.oracle_pubkey)
            && entry.oracle_sig.as_deref().is_none_or(is_lowercase_hex)
            && entry
                .digit_sigs
                .iter()
                .flatten()
                .all(|sig| is_lowercase_hex(sig))
    });
    if witness.oracle_sigs.len() > announcements.len() || !lowercase {
        return Err(Error::InvalidOracleSignature);
    }
    witness.validate_shape(numeric)?;
    let mut result: Option<String> = None;
    let mut conflicting = false;
    for entry in &witness.oracle_sigs {
        let key = from_hex(&entry.oracle_pubkey)?;
        let registered_key = to_hex(&key);
        let idx = index
            .get(&registered_key)
            .ok_or(Error::InvalidOracleSignature)?;
        let announcement = dlc::parse_oracle_announcement(&announcements[*idx])?;
        let nonces = dlc::extract_nonce_points(&announcement.oracle_event);
        let value = if numeric {
            let descriptor = dlc::extract_digit_decomposition(&announcement)?;
            let expected_nonces = descriptor.nb_digits + usize::from(descriptor.is_signed);
            if nonces.len() != expected_nonces {
                return Err(Error::InvalidOracleSignature);
            }
            let digits = entry
                .digit_sigs
                .as_ref()
                .ok_or(Error::InvalidOracleSignature)?;
            let signatures = digits
                .iter()
                .map(|value| from_hex(value))
                .collect::<Result<Vec<_>, _>>()?;
            dlc::verify_digit_attestation(
                &key,
                &signatures,
                &nonces,
                descriptor.base,
                descriptor.is_signed,
            )?
            .to_string()
        } else {
            if nonces.len() != 1 {
                return Err(Error::InvalidOracleSignature);
            }
            let outcome = entry
                .outcome
                .as_deref()
                .ok_or(Error::InvalidOracleSignature)?;
            let normalized = normalize_outcome(outcome);
            if !dlc::extract_outcomes(&announcement)?
                .iter()
                .any(|value| normalize_outcome(value) == normalized)
            {
                return Err(Error::InvalidOracleSignature);
            }
            let signature = from_hex(
                entry
                    .oracle_sig
                    .as_deref()
                    .ok_or(Error::InvalidOracleSignature)?,
            )?;
            dlc::verify_oracle_attestation(&key, &signature, outcome, &nonces[0])?;
            normalized
        };
        conflicting |= result.as_ref().is_some_and(|previous| previous != &value);
        result = Some(value);
    }
    // NUT-CTF submission steps 4 and 5: every entry verified above, so compare
    // the outcomes, also with an existing record, before the threshold. The
    // locked compare in `record_attestation` stays authoritative.
    let result = result.ok_or(Error::OracleThresholdNotMet)?;
    if conflicting
        || condition
            .winning_outcome
            .as_ref()
            .is_some_and(|recorded| recorded != &result)
    {
        tracing::warn!(condition_id = %condition.condition_id, "Conflicting valid oracle attestations");
        return Err(Error::ConflictingOracleAttestations);
    }
    if witness.oracle_sigs.len() < condition.threshold as usize {
        return Err(Error::OracleThresholdNotMet);
    }
    Ok(result)
}

/// The recorded result. Redemption parses an input witness but never reads it.
fn recorded_result(condition: &StoredCondition) -> Result<&str, Error> {
    condition
        .winning_outcome
        .as_deref()
        .ok_or(Error::AttestationNotRecorded)
}

/// Preserve the first result and evidence under the same lock used by convert.
async fn record_attestation(
    localstore: &(dyn cdk_common::database::MintDatabase<cdk_common::database::Error>
          + Send
          + Sync),
    condition_id: &str,
    winning_value: &str,
    witness: &OracleWitness,
) -> Result<(), Error> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Custom("System clock precedes Unix epoch".to_string()))?
        .as_secs();
    let mut tx = localstore.begin_transaction().await?;
    let condition = tx
        .get_condition_for_update(condition_id)
        .await?
        .ok_or(Error::ConditionNotFound)?;
    match condition.winning_outcome.as_deref() {
        // An equal outcome keeps the first record and its evidence.
        Some(recorded) if recorded == winning_value => {}
        Some(_) => {
            tracing::warn!(condition_id, "Conflicting valid oracle attestations");
            return Err(Error::ConflictingOracleAttestations);
        }
        None if condition.attestation_status != STATUS_PENDING => {
            return Err(Error::ConditionNotAcceptingAttestation);
        }
        None => {
            tx.record_condition_attestation(&condition, winning_value, now, &witness.oracle_sigs)
                .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

impl Mint {
    /// Record oracle evidence (POST /v1/conditions/{condition_id}/attestation)
    ///
    /// A valid oracle signature is the only authorization. The response is the
    /// condition info with the recorded evidence, read after the record commits.
    #[instrument(skip_all)]
    pub async fn process_condition_attestation(
        &self,
        condition_id: &str,
        evidence: OracleWitness,
    ) -> Result<ConditionInfo, Error> {
        if condition_id.len() != 64 || !is_lowercase_hex(condition_id) {
            return Err(Error::InvalidConditionId);
        }
        let condition = self
            .localstore
            .get_condition(condition_id)
            .await?
            .ok_or(Error::ConditionNotFound)?;
        let value = verify_threshold(&condition, &evidence)?;
        record_attestation(&*self.localstore, condition_id, &value, &evidence).await?;
        self.get_condition_with_oracle_sigs(condition_id, true)
            .await
    }

    /// Process a redeem outcome request (POST /v1/redeem_outcome)
    #[instrument(skip_all)]
    pub async fn process_redeem_outcome(
        &self,
        request: RedeemOutcomeRequest,
    ) -> Result<RedeemOutcomeResponse, Error> {
        let inputs = &request.inputs;
        let outputs = &request.outputs;

        if inputs.is_empty() {
            return Err(Error::TransactionUnbalanced(0, 0, 0));
        }
        super::reject_pay_to_unlock_spend(inputs)?;
        super::verify_individual_spending_conditions(inputs)?;

        // 1. Verify all inputs use the same conditional keyset
        let input_keyset_ids: HashSet<_> = inputs.iter().map(|p| p.keyset_id).collect();
        if input_keyset_ids.len() != 1 {
            return Err(Error::InputsMustUseSameConditionalKeyset);
        }
        let input_keyset_id = inputs[0].keyset_id;

        // 2. Look up the condition for this keyset. A nested keyset is not a
        // keyset of its first component's condition: its redemption follows
        // NUT-CTF-split-merge.
        let components = self
            .localstore
            .get_conditional_keyset_components(&input_keyset_id)
            .await?
            .ok_or(Error::ConditionNotFound)?;
        let [root] = components.as_slice() else {
            return self
                .process_nested_redemption(&input_keyset_id, &components, inputs, outputs)
                .await;
        };
        let (condition_id, outcome_collection) =
            (root.condition_id.clone(), root.outcome_collection.clone());

        let condition = self
            .localstore
            .get_condition(&condition_id)
            .await?
            .ok_or(Error::ConditionNotFound)?;

        // 3. The outputs of a root redemption must use regular keysets in the
        // same unit.
        let output_keyset_ids: HashSet<_> = outputs.iter().map(|o| o.keyset_id).collect();
        for oid in &output_keyset_ids {
            let keyset_info = self.get_keyset_info(oid).ok_or(Error::UnknownKeySet)?;
            if !keyset_info.active {
                return Err(Error::InactiveKeyset);
            }
            if self
                .localstore
                .get_condition_for_keyset(oid)
                .await?
                .is_some()
            {
                return Err(Error::OutputsMustUseRegularKeyset);
            }
        }

        // Branch on condition type
        let is_numeric = condition.condition_type == "numeric";

        if is_numeric {
            // --- NUT-CTF-numeric: Numeric proportional redemption ---
            self.process_numeric_redemption(&condition, &outcome_collection, inputs, outputs)
                .await
        } else {
            // --- NUT-CTF: Enum winner-take-all redemption ---
            self.process_enum_redemption(&condition, &outcome_collection, inputs, outputs)
                .await
        }
    }

    /// NUT-CTF: Enum winner-take-all redemption
    async fn process_enum_redemption(
        &self,
        condition: &StoredCondition,
        outcome_collection: &str,
        inputs: &cdk_common::Proofs,
        outputs: &[cdk_common::nuts::nut00::BlindedMessage],
    ) -> Result<RedeemOutcomeResponse, Error> {
        let attested_outcome = recorded_result(condition)?;

        let covered = parse_outcome_collection(outcome_collection);
        if !covered.iter().any(|outcome| outcome == attested_outcome) {
            return Err(Error::OracleNotAttestedOutcome);
        }

        let input_amount: u64 = inputs
            .iter()
            .try_fold(0u64, |sum, proof| sum.checked_add(u64::from(proof.amount)))
            .ok_or(Error::AmountOverflow)?;
        let output_amount: u64 = outputs
            .iter()
            .try_fold(0u64, |sum, output| {
                sum.checked_add(u64::from(output.amount))
            })
            .ok_or(Error::AmountOverflow)?;

        if input_amount < output_amount {
            return Err(Error::TransactionUnbalanced(input_amount, output_amount, 0));
        }

        let input_verification = self.verify_inputs(inputs).await?;

        let init_saga = crate::mint::swap::swap_saga::SwapSaga::new(
            self,
            self.localstore.clone(),
            self.pubsub_manager.clone(),
        );

        let setup_saga = init_saga
            .setup_swap(inputs, outputs, None, input_verification)
            .await?;

        let signed_saga = setup_saga.sign_outputs().await?;
        let swap_response = signed_saga.finalize().await?;

        Ok(RedeemOutcomeResponse {
            signatures: swap_response.signatures,
        })
    }

    /// NUT-CTF-numeric: Numeric proportional redemption
    async fn process_numeric_redemption(
        &self,
        condition: &StoredCondition,
        outcome_collection: &str,
        inputs: &cdk_common::Proofs,
        outputs: &[cdk_common::nuts::nut00::BlindedMessage],
    ) -> Result<RedeemOutcomeResponse, Error> {
        // Validate outcome collection is HI or LO
        if outcome_collection != "HI" && outcome_collection != "LO" {
            return Err(Error::OracleNotAttestedOutcome);
        }

        let lo_bound = condition
            .lo_bound
            .ok_or_else(|| Error::Custom("Numeric condition missing lo_bound".into()))?;
        let hi_bound = condition
            .hi_bound
            .ok_or_else(|| Error::Custom("Numeric condition missing hi_bound".into()))?;

        let attested_value = recorded_result(condition)?
            .parse::<i64>()
            .map_err(|_| Error::Custom("Recorded numeric result is not an integer".to_string()))?;

        // Compute proportional payout
        let input_amount: u64 = inputs
            .iter()
            .try_fold(0u64, |sum, proof| sum.checked_add(u64::from(proof.amount)))
            .ok_or(Error::AmountOverflow)?;
        let (hi_payout, lo_payout) =
            compute_numeric_payout(input_amount, attested_value, lo_bound, hi_bound)?;

        let my_payout = if outcome_collection == "HI" {
            hi_payout
        } else {
            lo_payout
        };

        self.redeem_payout(my_payout, inputs, outputs).await
    }

    /// Spend `inputs` and sign `outputs` of exactly `my_payout` less the input
    /// fee, through the unbalanced swap saga. A smaller sum is refused, so that a
    /// client that computes another payout does not lose the difference.
    async fn redeem_payout(
        &self,
        my_payout: u64,
        inputs: &cdk_common::Proofs,
        outputs: &[cdk_common::nuts::nut00::BlindedMessage],
    ) -> Result<RedeemOutcomeResponse, Error> {
        // Balance check: output_amount == my_payout - fee
        let output_amount: u64 = outputs
            .iter()
            .try_fold(0u64, |sum, output| {
                sum.checked_add(u64::from(output.amount))
            })
            .ok_or(Error::AmountOverflow)?;
        let fee_breakdown = self.get_proofs_fee(inputs).await?;
        let fee: u64 = fee_breakdown.total.into();

        if my_payout.checked_sub(fee) != Some(output_amount) {
            return Err(Error::TransactionUnbalanced(my_payout, output_amount, fee));
        }

        // Verify inputs and execute via unbalanced swap saga
        let input_verification = self.verify_inputs(inputs).await?;

        let init_saga = crate::mint::swap::swap_saga::SwapSaga::new(
            self,
            self.localstore.clone(),
            self.pubsub_manager.clone(),
        );

        let setup_saga = init_saga
            .setup_swap_unbalanced(inputs, outputs, None, input_verification)
            .await?;

        let signed_saga = setup_saga.sign_outputs().await?;
        let swap_response = signed_saga.finalize().await?;

        Ok(RedeemOutcomeResponse {
            signatures: swap_response.signatures,
        })
    }

    /// NUT-CTF-split-merge: redemption of nested tokens. The keyset of the
    /// outputs selects the components that the redemption removes.
    async fn process_nested_redemption(
        &self,
        input_keyset_id: &Id,
        components: &[NestedComponent],
        inputs: &cdk_common::Proofs,
        outputs: &[cdk_common::nuts::nut00::BlindedMessage],
    ) -> Result<RedeemOutcomeResponse, Error> {
        if components.len() < 2 {
            return Err(Error::OutputsMustUseRegularKeyset);
        }
        self.verify_conditional_keyset_identity(input_keyset_id, components)
            .await?;
        let unit = self
            .get_keyset_info(input_keyset_id)
            .ok_or(Error::UnknownKeySet)?
            .unit;

        // All outputs use one keyset (13017).
        let mut output_keyset_ids = outputs
            .iter()
            .map(|output| output.keyset_id)
            .collect::<HashSet<_>>()
            .into_iter();
        let (Some(output_keyset_id), None) = (output_keyset_ids.next(), output_keyset_ids.next())
        else {
            return Err(Error::OutputsMustUseRegularKeyset);
        };
        let kept = self
            .nested_output_components(&output_keyset_id, &unit)
            .await?;

        // The output collection is made of some of the input's components
        // (13017). The redemption removes the others: at least one (13014).
        let same = |a: &NestedComponent, b: &NestedComponent| {
            a.condition_id == b.condition_id && a.outcome_collection_id == b.outcome_collection_id
        };
        if !kept
            .iter()
            .all(|output| components.iter().any(|input| same(input, output)))
        {
            return Err(Error::OutputsMustUseRegularKeyset);
        }
        let removed = components
            .iter()
            .filter(|input| !kept.iter().any(|output| same(input, output)));

        // Each removed component's condition has a recorded result (13014).
        let mut ratios = Vec::new();
        for component in removed {
            let condition = self
                .localstore
                .get_condition(&component.condition_id)
                .await?
                .ok_or(Error::ConditionNotFound)?;
            ratios.push(component_payout_ratio(
                &condition,
                &component.outcome_collection,
            )?);
        }
        if ratios.is_empty() {
            return Err(Error::AttestationNotRecorded);
        }

        let input_amount = inputs
            .iter()
            .try_fold(0u64, |sum, proof| sum.checked_add(u64::from(proof.amount)))
            .ok_or(Error::AmountOverflow)?;
        let payout = compute_nested_payout(input_amount, &ratios)?;
        if payout == 0 {
            return Err(Error::OracleNotAttestedOutcome);
        }
        self.redeem_payout(payout, inputs, outputs).await
    }

    /// Components of the output keyset of a nested redemption, none for a
    /// regular keyset. The keyset is known (12001), active (12002) and of the
    /// input's unit (13017).
    async fn nested_output_components(
        &self,
        keyset_id: &Id,
        unit: &CurrencyUnit,
    ) -> Result<Vec<NestedComponent>, Error> {
        let (active, regular, keyset_unit) = {
            let snapshot = self.keysets.load();
            let keyset = snapshot
                .iter()
                .find(|keyset| &keyset.id == keyset_id)
                .ok_or(Error::UnknownKeySet)?;
            (
                keyset.active,
                Self::is_regular_keyset(keyset),
                keyset.unit.clone(),
            )
        };
        if !active {
            return Err(Error::InactiveKeyset);
        }
        if &keyset_unit != unit {
            return Err(Error::OutputsMustUseRegularKeyset);
        }
        let components = self
            .localstore
            .get_conditional_keyset_components(keyset_id)
            .await?;
        match (regular, components) {
            (true, None) => Ok(Vec::new()),
            (false, Some(components)) => {
                self.verify_conditional_keyset_identity(keyset_id, &components)
                    .await?;
                Ok(components)
            }
            _ => Err(Error::OutputsMustUseRegularKeyset),
        }
    }

    /// Recompute the stored identity of a conditional keyset from its
    /// components: each root collection ID from its condition and collection
    /// string, the nested collection ID from the root collection IDs, and the
    /// ID of a nested keyset from its signing keys and components. The
    /// condition IDs ascend strictly. Any difference is rejected (13017).
    async fn verify_conditional_keyset_identity(
        &self,
        keyset_id: &Id,
        components: &[NestedComponent],
    ) -> Result<(), Error> {
        let mismatch = || {
            tracing::error!(%keyset_id, "Stored conditional keyset identity does not match its components");
            Error::OutputsMustUseRegularKeyset
        };
        let mut root_ids = Vec::with_capacity(components.len());
        for component in components {
            let condition_id: [u8; 32] = from_hex(&component.condition_id)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(mismatch)?;
            let root_id = compute_outcome_collection_id(
                &[0u8; 32],
                &condition_id,
                &component.outcome_collection,
            )?;
            if to_hex(&root_id) != component.outcome_collection_id {
                return Err(mismatch());
            }
            root_ids.push(root_id);
        }
        let collection_id = match root_ids.as_slice() {
            [] => return Err(mismatch()),
            [root_id] => *root_id,
            _ => compute_nested_collection_id(&root_ids)?,
        };
        let stored = self.localstore.get_condition_for_keyset(keyset_id).await?;
        if components
            .windows(2)
            .any(|pair| pair[0].condition_id >= pair[1].condition_id)
            || stored.map(|(_, _, collection_id)| collection_id) != Some(to_hex(&collection_id))
            || (components.len() > 1 && !self.nested_keyset_id_matches(keyset_id, components))
        {
            return Err(mismatch());
        }
        Ok(())
    }
}

/// `ratio(C, S)` of NUT-CTF-split-merge as `(numerator, denominator)`: the
/// payout ratio of the root collection `outcome_collection` of `condition`
/// after its recorded result (13014 without one).
fn component_payout_ratio(
    condition: &StoredCondition,
    outcome_collection: &str,
) -> Result<(u64, u64), Error> {
    let result = recorded_result(condition)?;
    if condition.condition_type != "numeric" {
        let wins = parse_outcome_collection(outcome_collection)
            .iter()
            .any(|outcome| outcome == result);
        return Ok((u64::from(wins), 1));
    }
    let (lo_bound, hi_bound) = condition
        .lo_bound
        .zip(condition.hi_bound)
        .ok_or_else(|| Error::Custom("Numeric condition missing bounds".to_string()))?;
    let value = result
        .parse::<i64>()
        .map_err(|_| Error::Custom("Recorded numeric result is not an integer".to_string()))?;
    let (hi_numerator, lo_numerator, denominator) =
        numeric_payout_ratio(value, lo_bound, hi_bound)?;
    match outcome_collection {
        "HI" => Ok((hi_numerator, denominator)),
        "LO" => Ok((lo_numerator, denominator)),
        _ => Err(Error::OracleNotAttestedOutcome),
    }
}
