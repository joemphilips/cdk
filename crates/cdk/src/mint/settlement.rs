//! Side-effect-free preparation for multi-party CTF settlement.

use std::collections::{BTreeSet, HashMap};
use std::ops::Range;
use std::sync::{Arc, Weak};

use cdk_common::database::mint::CtfSettlementReplay;
use cdk_common::mint::StoredCondition;
use cdk_common::nuts::nut00::{BlindedMessage, Proof, Proofs, ProofsMethods};
use cdk_common::nuts::nut02::Id;
use cdk_common::nuts::nut_ctf::settlement::{
    validate_ctf_range_authorization as validate_range_protocol, CanonicalHash,
    CtfJointSettlementRequest, CtfSettlementRequest, CtfSettlementResponse,
    Error as SettlementError, NutCtfSettlementSettings, NutCtfSettlementSettingsError,
    OutputConflicts, ParticipantMode, PayToUnlockAuthorization, PoolManifest,
};
use cdk_common::{CurrencyUnit, State};

use super::conditions::STATUS_PENDING;
use super::ctf_conservation::{
    CtfCoverageResolver, JointConservation, JointCoverage, JointCoverageResolver,
    OutcomeConservation, ResolvedCoverage,
};
use super::swap::atomic::{
    execute_atomic_ctf_settlement, reject_atomic_ctf_settlement, CtfSettlementOutcome,
};
use super::{Mint, Verification};
use crate::fees::ProofsFeeBreakdown;
use crate::Error;

/// Prepared facts required by a later atomic multi-party settlement execution.
pub(super) struct PreparedCtfSettlement {
    /// The condition whose row the commit locks first: the condition of a
    /// settlement on one condition, or the lowest listed condition.
    pub(super) condition_id: String,
    /// The other listed conditions of a joint settlement, in ascending order.
    /// Empty for a settlement on one condition.
    pub(super) further_condition_ids: Vec<String>,
    pub(super) participant_output_ranges: Vec<Range<usize>>,
    pub(super) inputs: Proofs,
    pub(super) outputs: Vec<BlindedMessage>,
    pub(super) input_verification: Verification,
    pub(super) output_verification: Verification,
    pub(super) fee: ProofsFeeBreakdown,
    /// The earliest `PAY_TO_UNLOCK` expiry of the request, which ends its
    /// no-commit records. `None` when the request has no `PAY_TO_UNLOCK`
    /// input. The mint does not list output conflicts for such a request,
    /// which gets the plain refusal.
    pub(super) cutoff: Option<u64>,
}

/// The result of preparation before the settlement commit transaction starts.
pub(super) enum CtfSettlementPreparation {
    /// The settlement can enter its commit transaction.
    Ready(Box<PreparedCtfSettlement>),
    /// The request reached its earliest authorization expiry before first commit.
    Expired {
        /// The conditions, in ascending order, that supply the shared
        /// commit-or-reject locks.
        condition_ids: Vec<String>,
        /// The earliest authorization expiry in the request.
        cutoff: u64,
    },
}

/// The conditions of a settlement: one, or the listed conditions of a joint
/// settlement (NUT-CTF-settle), in ascending order.
enum SettlementConditions {
    One(String),
    Joint(Vec<String>),
}

impl SettlementConditions {
    fn ids(&self) -> &[String] {
        match self {
            Self::One(condition_id) => std::slice::from_ref(condition_id),
            Self::Joint(condition_ids) => condition_ids,
        }
    }
}

/// Resolves the keysets of a settlement to their cover: of the outcomes of
/// one condition, or of the joint outcomes of the listed conditions.
enum SettlementResolver<'a> {
    One(CtfCoverageResolver<'a>),
    Joint(JointCoverageResolver<'a>),
}

/// The cover of one keyset of a settlement.
enum SettlementCover {
    One(ResolvedCoverage),
    Joint {
        cover: JointCoverage,
        conditional: bool,
    },
}

/// Input and output value of every outcome, or of every joint outcome.
enum SettlementConservation {
    One(OutcomeConservation),
    Joint(JointConservation),
}

impl<'a> SettlementResolver<'a> {
    fn new(
        mint: &'a Mint,
        scope: &SettlementConditions,
        conditions: &'a [StoredCondition],
    ) -> Result<Self, CtfSettlementError> {
        match (scope, conditions) {
            (SettlementConditions::One(_), [condition]) => {
                CtfCoverageResolver::new(mint, condition).map(Self::One)
            }
            (SettlementConditions::Joint(_), _) => {
                JointCoverageResolver::new(mint, conditions).map(Self::Joint)
            }
            _ => Err(Error::Internal),
        }
        .map_err(coverage_error)
    }

    fn check_collateral_unit(&self, unit: &CurrencyUnit) -> Result<(), Error> {
        match self {
            Self::One(resolver) => resolver.check_collateral_unit(unit),
            Self::Joint(resolver) => resolver.check_collateral_unit(unit),
        }
    }

    /// With `active_at`, the keyset must be active then. Without it, a known
    /// historical keyset passes, for a terminal cutoff rejection.
    async fn resolve(&self, keyset: &Id, active_at: Option<u64>) -> Result<SettlementCover, Error> {
        match self {
            Self::One(resolver) => match active_at {
                Some(now) => resolver.resolve_keyset_at(keyset, now).await,
                None => resolver.resolve_keyset_historically(keyset).await,
            }
            .map(SettlementCover::One),
            Self::Joint(resolver) => {
                let (cover, conditional) = resolver.resolve_keyset(None, keyset, active_at).await?;
                Ok(SettlementCover::Joint { cover, conditional })
            }
        }
    }

    fn conservation(&self) -> SettlementConservation {
        match self {
            Self::One(resolver) => {
                SettlementConservation::One(OutcomeConservation::new(resolver.outcomes()))
            }
            Self::Joint(resolver) => {
                SettlementConservation::Joint(JointConservation::new(resolver))
            }
        }
    }
}

impl SettlementCover {
    fn is_conditional(&self) -> bool {
        match self {
            Self::One(coverage) => coverage.is_conditional(),
            Self::Joint { conditional, .. } => *conditional,
        }
    }
}

impl SettlementConservation {
    fn add_input(&mut self, cover: &SettlementCover, proof: &Proof) -> Result<(), Error> {
        let proofs = std::slice::from_ref(proof);
        match (self, cover) {
            (Self::One(balance), SettlementCover::One(cover)) => balance.add_inputs(cover, proofs),
            (Self::Joint(balance), SettlementCover::Joint { cover, .. }) => {
                balance.add_inputs(cover, proofs)
            }
            _ => Err(Error::Internal),
        }
    }

    fn add_output(
        &mut self,
        cover: &SettlementCover,
        output: &BlindedMessage,
    ) -> Result<(), Error> {
        let outputs = std::slice::from_ref(output);
        match (self, cover) {
            (Self::One(balance), SettlementCover::One(cover)) => {
                balance.add_outputs(cover, outputs)
            }
            (Self::Joint(balance), SettlementCover::Joint { cover, .. }) => {
                balance.add_outputs(cover, outputs)
            }
            _ => Err(Error::Internal),
        }
    }

    fn validate_multi_party(&self, fee: u64) -> Result<(), Error> {
        match self {
            Self::One(balance) => balance.validate_multi_party(fee),
            Self::Joint(balance) => balance.validate_multi_party(fee),
        }
    }
}

#[derive(Debug, thiserror::Error)]
/// Validation, configuration, or persistence failure for CTF settlement.
pub enum CtfSettlementError {
    /// The request violates the NUT-CTF-settle wire protocol.
    #[error(transparent)]
    Protocol(#[from] SettlementError),
    /// The advertised settlement capability is internally inconsistent.
    #[error(transparent)]
    Settings(#[from] NutCtfSettlementSettingsError),
    /// Mint verification, signing, or persistence failed.
    #[error(transparent)]
    Mint(#[from] Error),
    /// The condition predates mandatory collateral-unit persistence.
    #[error("condition is missing its collateral unit")]
    MissingCollateralUnit,
    /// An involved keyset does not use the condition collateral unit.
    #[error("settlement keyset unit does not match condition collateral")]
    CollateralUnitMismatch,
    /// At least one participant authorization has already expired.
    #[error("settlement authorization has expired")]
    AuthorizationExpired,
    /// At least one participant authorization has already expired, and the
    /// mint holds its maximum of cutoff rejection records.
    ///
    /// The request has no record. The outcome is not definitive: the client
    /// retries the identical request.
    #[error("settlement authorization has expired, and the rejection records are full")]
    AuthorizationExpiredUnrecorded,
    /// A participant authorization outlives the refundable keyset horizon.
    #[error("settlement authorization does not precede the effective keyset expiry ceiling")]
    AuthorizationBeyondKeysetExpiry,
    /// Computing the bounded authorization horizon overflowed.
    #[error("settlement expiry arithmetic overflow")]
    ExpiryOverflow,
    /// Outputs of the request are signed or pending in another operation.
    ///
    /// The mint recorded that the request can never commit.
    #[error("settlement outputs are signed or pending in another operation")]
    OutputConflict(OutputConflicts),
    /// Outputs of the request are signed or pending in another operation,
    /// and the mint holds its maximum of conflict records.
    ///
    /// The request has no record, so an identical request can commit later.
    /// The refusal must not list the outputs.
    #[error("settlement outputs are signed or pending, and the conflict records are full")]
    OutputConflictUnrecorded(OutputConflicts),
    /// Another operation wrote an output row after each conflict scan.
    ///
    /// The request did not commit and has no record. The outcome is not
    /// definitive: the client retries the identical request.
    #[error("settlement output state changed during every commit attempt")]
    OutputConflictUnresolved,
}

impl Mint {
    /// Validate one fixed-input CTF range authorization without reserving or mutating it.
    ///
    /// The caller must apply its wire-body byte limit before decoding these typed NUT
    /// primitives. A successful validation is only a point-in-time admission check; final
    /// settlement revalidates proof state and every mint lifecycle invariant atomically.
    pub async fn validate_ctf_range_authorization(
        &self,
        condition_id: CanonicalHash,
        parent_collection_id: CanonicalHash,
        inputs: &Proofs,
        manifest: &PoolManifest,
        settings: NutCtfSettlementSettings,
        now: u64,
    ) -> Result<PayToUnlockAuthorization, CtfSettlementError> {
        let limits = settings.structural_limits()?;
        if !parent_collection_id.is_zero() {
            return Err(SettlementError::NonRootParentCollection.into());
        }
        let authorization = validate_range_protocol(inputs, manifest, limits)?;

        let _keyset_snapshot = self.ctf_keyset_lifecycle.read().await;
        let condition_id = condition_id.to_string();
        let condition = self.load_pending_condition(&condition_id).await?;
        let resolver = CtfCoverageResolver::new(self, &condition).map_err(coverage_error)?;
        let resolver = SettlementResolver::One(resolver);
        let expiry_ceiling = self
            .range_authorization_expiry_ceiling(&condition_id, settings, now)
            .await?;
        validate_authorization_expiries(&[authorization], now, expiry_ceiling)?;

        let keysets = range_authorization_keysets(inputs, manifest);
        self.resolve_involved_keysets(keysets, &resolver, Some(now))
            .await?;
        self.validate_manifest_denominations(manifest)?;
        self.verify_inputs(inputs).await?;
        self.require_inputs_unspent(inputs).await?;
        Ok(authorization)
    }

    /// Atomically execute or replay one validated multi-party CTF settlement.
    pub async fn process_ctf_settlement(
        &self,
        request: &CtfSettlementRequest,
        settings: NutCtfSettlementSettings,
        now: u64,
    ) -> Result<CtfSettlementResponse, CtfSettlementError> {
        let conditions = SettlementConditions::One(request.condition_id.to_string());
        self.settle(request, &conditions, settings, now).await
    }

    /// Atomically execute or replay one joint settlement over two or more
    /// conditions (NUT-CTF-settle). It is the settlement of
    /// [`CtfJointSettlementRequest::settlement`] with the listed conditions in
    /// place of its one condition.
    pub async fn process_ctf_joint_settlement(
        &self,
        request: &CtfJointSettlementRequest,
        settings: NutCtfSettlementSettings,
        now: u64,
    ) -> Result<CtfSettlementResponse, CtfSettlementError> {
        // Before any other read: with the default max_depth of 1, a mint
        // serves no joint settlement.
        if request.condition_ids().len() > self.ctf_max_depth().await? {
            return Err(Error::InvalidParentCollectionOrDepth.into());
        }
        let condition_ids = request.condition_ids().iter().map(ToString::to_string);
        let conditions = SettlementConditions::Joint(condition_ids.collect());
        self.settle(request.settlement(), &conditions, settings, now)
            .await
    }

    async fn settle(
        &self,
        request: &CtfSettlementRequest,
        conditions: &SettlementConditions,
        settings: NutCtfSettlementSettings,
        now: u64,
    ) -> Result<CtfSettlementResponse, CtfSettlementError> {
        request.verify_coordinator_authentication()?;
        let request_digest = request.request_digest()?;
        if let Some(replay) = self
            .localstore
            .get_ctf_settlement_replay(request_digest)
            .await
            .map_err(Error::from)?
        {
            return replay_ctf_settlement_result(replay, now, request);
        }

        let flight = self.ctf_settlement_flight(request_digest);
        let _flight_guard = flight.lock().await;
        if let Some(replay) = self
            .localstore
            .get_ctf_settlement_replay(request_digest)
            .await
            .map_err(Error::from)?
        {
            return replay_ctf_settlement_result(replay, now, request);
        }

        let _keyset_snapshot = self.ctf_keyset_lifecycle.read().await;
        match self
            .prepare_ctf_settlement_for_execution(request, conditions, settings, now)
            .await?
        {
            CtfSettlementPreparation::Ready(prepared) => {
                match execute_atomic_ctf_settlement(self, request_digest, *prepared)
                    .await
                    .map_err(CtfSettlementError::Mint)?
                {
                    CtfSettlementOutcome::Committed(response) => Ok(response),
                    CtfSettlementOutcome::OutputConflict(conflicts) => {
                        Err(CtfSettlementError::OutputConflict(conflicts))
                    }
                    CtfSettlementOutcome::OutputConflictUnrecorded(conflicts) => {
                        Err(CtfSettlementError::OutputConflictUnrecorded(conflicts))
                    }
                    CtfSettlementOutcome::OutputConflictUnresolved => {
                        Err(CtfSettlementError::OutputConflictUnresolved)
                    }
                }
            }
            CtfSettlementPreparation::Expired {
                condition_ids,
                cutoff,
            } => {
                let replay =
                    reject_atomic_ctf_settlement(self, &condition_ids, request_digest, cutoff, now)
                        .await
                        .map_err(CtfSettlementError::Mint)?
                        .ok_or(CtfSettlementError::AuthorizationExpiredUnrecorded)?;
                replay_ctf_settlement_result(replay, now, request)
            }
        }
    }

    fn ctf_settlement_flight(
        &self,
        request_digest: cdk_common::nuts::nut_ctf::settlement::CanonicalHash,
    ) -> Arc<tokio::sync::Mutex<()>> {
        let mut flights = match self.ctf_settlement_flights.lock() {
            Ok(flights) => flights,
            Err(poisoned) => poisoned.into_inner(),
        };
        flights.retain(|_, flight| flight.strong_count() > 0);
        if let Some(flight) = flights.get(&request_digest).and_then(Weak::upgrade) {
            return flight;
        }
        let flight = Arc::new(tokio::sync::Mutex::new(()));
        flights.insert(request_digest, Arc::downgrade(&flight));
        flight
    }

    #[cfg(test)]
    pub(super) async fn prepare_ctf_settlement(
        &self,
        request: &CtfSettlementRequest,
        settings: NutCtfSettlementSettings,
        now: u64,
    ) -> Result<PreparedCtfSettlement, CtfSettlementError> {
        let conditions = SettlementConditions::One(request.condition_id.to_string());
        match self
            .prepare_ctf_settlement_for_execution(request, &conditions, settings, now)
            .await?
        {
            CtfSettlementPreparation::Ready(prepared) => Ok(*prepared),
            CtfSettlementPreparation::Expired { .. } => {
                Err(CtfSettlementError::AuthorizationExpired)
            }
        }
    }

    /// Prepare `request` over `conditions`. A joint settlement differs from a
    /// settlement on one condition only in its conditions, its keyset cover,
    /// its outcomes and its expiry bound.
    async fn prepare_ctf_settlement_for_execution(
        &self,
        request: &CtfSettlementRequest,
        conditions: &SettlementConditions,
        settings: NutCtfSettlementSettings,
        now: u64,
    ) -> Result<CtfSettlementPreparation, CtfSettlementError> {
        let limits = settings.structural_limits()?;
        if !request.parent_collection_id.is_zero() {
            return Err(SettlementError::NonRootParentCollection.into());
        }
        request.verify_coordinator_authentication()?;
        let authorizations = request.validated_authorizations(limits)?;
        validate_individual_conditions(request)?;
        let cutoff = authorization_cutoff(&authorizations);
        let expired_cutoff = cutoff.filter(|cutoff| *cutoff <= now);
        let stored = self
            .load_settlement_conditions(conditions.ids(), expired_cutoff.is_none())
            .await?;
        let resolver = SettlementResolver::new(self, conditions, &stored)?;
        if let (None, SettlementConditions::One(condition_id)) = (expired_cutoff, conditions) {
            let effective_expiry_ceiling = self
                .settlement_expiry_ceiling(condition_id, settings, now)
                .await?;
            validate_authorization_expiry_ceiling(&authorizations, effective_expiry_ceiling)?;
        }

        for participant in &request.participants {
            if let ParticipantMode::Pool { manifest, .. } = &participant.mode {
                self.validate_manifest_denominations(manifest)?;
            }
        }
        let (coverages, conditional_expiries) = self
            .resolve_involved_keysets(
                involved_keysets(request),
                &resolver,
                expired_cutoff.is_none().then_some(now),
            )
            .await?;
        if let (None, SettlementConditions::Joint(_)) = (expired_cutoff, conditions) {
            let ceiling =
                joint_expiry_ceiling(&conditional_expiries, now, settings.max_expiry_seconds())?;
            validate_authorization_expiry_ceiling(&authorizations, ceiling)?;
        }
        let flat = flatten_settlement(request, &coverages, resolver.conservation())?;
        self.validate_output_denominations(&flat.outputs)?;
        let fee = self.get_proofs_fee(&flat.inputs).await?;
        flat.conservation.validate_multi_party(fee.total.into())?;
        let input_verification = match expired_cutoff {
            Some(_) => self.verify_inputs_historically(&flat.inputs).await?,
            None => self.verify_inputs(&flat.inputs).await?,
        };
        if expired_cutoff.is_none() {
            self.require_inputs_unspent(&flat.inputs).await?;
        }
        let output_verification = match expired_cutoff {
            Some(_) => self.verify_outputs_historically(&flat.outputs)?,
            None => self.verify_outputs(&flat.outputs)?,
        };

        if let Some(cutoff) = expired_cutoff {
            return Ok(CtfSettlementPreparation::Expired {
                condition_ids: conditions.ids().to_vec(),
                cutoff,
            });
        }

        let (condition_id, further_condition_ids) = conditions
            .ids()
            .split_first()
            .ok_or(CtfSettlementError::Mint(Error::Internal))?;
        let prepared = PreparedCtfSettlement {
            condition_id: condition_id.clone(),
            further_condition_ids: further_condition_ids.to_vec(),
            participant_output_ranges: flat.output_ranges,
            inputs: flat.inputs,
            outputs: flat.outputs,
            input_verification,
            output_verification,
            fee,
            cutoff,
        };
        Ok(CtfSettlementPreparation::Ready(Box::new(prepared)))
    }

    async fn load_pending_condition(
        &self,
        condition_id: &str,
    ) -> Result<cdk_common::mint::StoredCondition, CtfSettlementError> {
        let condition = self.load_condition(condition_id).await?;
        if condition.attestation_status != STATUS_PENDING {
            return Err(Error::ConvertNotPermitted.into());
        }
        Ok(condition)
    }

    /// Load the conditions of a settlement: each is registered (13021), all
    /// have one collateral unit (13051) and, when `open`, none has a recorded
    /// attestation (13042), as in a joint convert.
    async fn load_settlement_conditions(
        &self,
        condition_ids: &[String],
        open: bool,
    ) -> Result<Vec<StoredCondition>, CtfSettlementError> {
        let mut conditions = Vec::with_capacity(condition_ids.len());
        for condition_id in condition_ids {
            conditions.push(self.load_condition(condition_id).await?);
        }
        let collateral = conditions.first().map(|condition| &condition.collateral);
        if conditions
            .iter()
            .any(|condition| Some(&condition.collateral) != collateral)
        {
            return Err(Error::InvalidParentCollectionOrDepth.into());
        }
        if open
            && conditions
                .iter()
                .any(|condition| condition.attestation_status != STATUS_PENDING)
        {
            return Err(Error::ConvertNotPermitted.into());
        }
        Ok(conditions)
    }

    async fn load_condition(
        &self,
        condition_id: &str,
    ) -> Result<cdk_common::mint::StoredCondition, CtfSettlementError> {
        let condition = self
            .localstore
            .get_condition(condition_id)
            .await
            .map_err(Error::from)?
            .ok_or(Error::ConditionNotFound)?;
        Ok(condition)
    }

    async fn settlement_expiry_ceiling(
        &self,
        condition_id: &str,
        settings: NutCtfSettlementSettings,
        now: u64,
    ) -> Result<u64, CtfSettlementError> {
        let keysets = self
            .localstore
            .get_conditional_keyset_infos_for_condition(condition_id)
            .await
            .map_err(Error::from)?;
        if keysets.is_empty() {
            return Err(Error::ConditionNotFound.into());
        }
        let expiries = keysets
            .iter()
            .map(|keyset| keyset.final_expiry)
            .collect::<Vec<_>>();
        effective_expiry_ceiling(&expiries, now, settings.max_expiry_seconds())
    }

    async fn range_authorization_expiry_ceiling(
        &self,
        condition_id: &str,
        settings: NutCtfSettlementSettings,
        now: u64,
    ) -> Result<u64, CtfSettlementError> {
        let keyset_ceiling = self
            .settlement_expiry_ceiling(condition_id, settings, now)
            .await?;
        let advertised_ceiling = now
            .checked_add(settings.max_expiry_seconds())
            .ok_or(CtfSettlementError::ExpiryOverflow)?;
        Ok(keyset_ceiling.min(advertised_ceiling))
    }

    /// Resolve every keyset (rule 8). Also returns the `final_expiry` of each
    /// conditional keyset, which bounds a joint settlement.
    async fn resolve_involved_keysets(
        &self,
        keysets: BTreeSet<Id>,
        resolver: &SettlementResolver<'_>,
        active_at: Option<u64>,
    ) -> Result<(HashMap<Id, SettlementCover>, Vec<Option<u64>>), CtfSettlementError> {
        let mut resolved = HashMap::new();
        let mut conditional_expiries = Vec::new();
        for id in keysets {
            let info = self.get_keyset_info(&id).ok_or(Error::UnknownKeySet)?;
            resolver
                .check_collateral_unit(&info.unit)
                .map_err(coverage_error)?;
            if info.input_fee_ppk == 0 {
                return Err(SettlementError::ZeroFeeKeyset.into());
            }
            let coverage = resolver
                .resolve(&id, active_at)
                .await
                .map_err(coverage_error)?;
            if coverage.is_conditional() {
                conditional_expiries.push(info.final_expiry);
            }
            resolved.insert(id, coverage);
        }
        Ok((resolved, conditional_expiries))
    }

    fn validate_manifest_denominations(
        &self,
        manifest: &PoolManifest,
    ) -> Result<(), CtfSettlementError> {
        for entry in manifest.entries() {
            let info = self
                .get_keyset_info(&entry.keyset_id)
                .ok_or(Error::UnknownKeySet)?;
            if !info.amounts.contains(&entry.amount) {
                return Err(SettlementError::UnsupportedDenomination.into());
            }
        }
        Ok(())
    }

    fn validate_output_denominations(
        &self,
        outputs: &[BlindedMessage],
    ) -> Result<(), CtfSettlementError> {
        for output in outputs {
            let info = self
                .get_keyset_info(&output.keyset_id)
                .ok_or(Error::UnknownKeySet)?;
            if !info.amounts.contains(&output.amount.to_u64()) {
                return Err(SettlementError::UnsupportedDenomination.into());
            }
        }
        Ok(())
    }

    async fn require_inputs_unspent(&self, inputs: &Proofs) -> Result<(), CtfSettlementError> {
        let input_ys = inputs.ys().map_err(Error::from)?;
        let states = self
            .localstore
            .get_proofs_states(&input_ys)
            .await
            .map_err(Error::from)?;
        if states.len() != input_ys.len() {
            return Err(Error::UnknownPaymentState.into());
        }
        for state in states {
            match state {
                None | Some(State::Unspent) => {}
                Some(State::Spent) => return Err(Error::TokenAlreadySpent.into()),
                Some(State::Pending | State::Reserved | State::PendingSpent) => {
                    return Err(Error::TokenPending.into());
                }
            }
        }
        Ok(())
    }
}

/// Answer a request from its terminal outcome at time `now`.
///
/// A conflict record refuses every copy of its request, also when the
/// capability is now off. From the request's cutoff, the request cannot
/// commit for its expiry, so the copy gets the expiry refusal that it gets
/// after the record is deleted. Before it, the list is rebuilt from the
/// outputs of the copy, which the request digest binds.
fn replay_ctf_settlement_result(
    replay: CtfSettlementReplay,
    now: u64,
    request: &CtfSettlementRequest,
) -> Result<CtfSettlementResponse, CtfSettlementError> {
    match replay {
        CtfSettlementReplay::Committed(response) => Ok(response),
        CtfSettlementReplay::RejectedAfterCutoff { .. } => {
            Err(CtfSettlementError::AuthorizationExpired)
        }
        CtfSettlementReplay::RejectedOutputConflict { cutoff, .. } if cutoff <= now => {
            Err(CtfSettlementError::AuthorizationExpired)
        }
        CtfSettlementReplay::RejectedOutputConflict { record, .. } => {
            let outputs = request
                .participants
                .iter()
                .flat_map(|participant| &participant.outputs)
                .map(|output| output.blinded_secret)
                .collect::<Vec<_>>();
            let conflicts = record.conflicts(&outputs).map_err(Error::from)?;
            Err(CtfSettlementError::OutputConflict(conflicts))
        }
    }
}

fn validate_individual_conditions(
    request: &CtfSettlementRequest,
) -> Result<(), CtfSettlementError> {
    for participant in &request.participants {
        super::verify_individual_spending_conditions(&participant.inputs)?;
    }
    Ok(())
}

struct FlatSettlement {
    inputs: Proofs,
    outputs: Vec<BlindedMessage>,
    output_ranges: Vec<Range<usize>>,
    conservation: SettlementConservation,
}

/// Sum `in(o)` and `out(o)` across all participants (rule 10).
fn flatten_settlement(
    request: &CtfSettlementRequest,
    coverages: &HashMap<Id, SettlementCover>,
    conservation: SettlementConservation,
) -> Result<FlatSettlement, CtfSettlementError> {
    let mut flat = FlatSettlement {
        inputs: Vec::new(),
        outputs: Vec::new(),
        output_ranges: Vec::with_capacity(request.participants.len()),
        conservation,
    };
    for participant in &request.participants {
        for proof in &participant.inputs {
            let coverage = coverage_for(coverages, proof.keyset_id)?;
            flat.conservation.add_input(coverage, proof)?;
            flat.inputs.push(proof.clone());
        }
        let start = flat.outputs.len();
        for output in &participant.outputs {
            let coverage = coverage_for(coverages, output.keyset_id)?;
            flat.conservation.add_output(coverage, output)?;
            flat.outputs.push(output.clone());
        }
        flat.output_ranges.push(start..flat.outputs.len());
    }
    Ok(flat)
}

fn coverage_for(
    coverages: &HashMap<Id, SettlementCover>,
    keyset_id: Id,
) -> Result<&SettlementCover, Error> {
    coverages.get(&keyset_id).ok_or(Error::UnknownKeySet)
}

fn involved_keysets(request: &CtfSettlementRequest) -> BTreeSet<Id> {
    let mut keysets = BTreeSet::new();
    for participant in &request.participants {
        keysets.extend(participant.inputs.iter().map(|proof| proof.keyset_id));
        keysets.extend(participant.outputs.iter().map(|output| output.keyset_id));
        if let ParticipantMode::Pool { manifest, .. } = &participant.mode {
            keysets.extend(manifest.entries().iter().map(|entry| entry.keyset_id));
        }
    }
    keysets
}

fn range_authorization_keysets(inputs: &Proofs, manifest: &PoolManifest) -> BTreeSet<Id> {
    inputs
        .iter()
        .map(|proof| proof.keyset_id)
        .chain(manifest.entries().iter().map(|entry| entry.keyset_id))
        .collect()
}

fn coverage_error(error: Error) -> CtfSettlementError {
    match error {
        Error::UnsupportedCollateralUnit => CtfSettlementError::MissingCollateralUnit,
        Error::MultipleUnits => CtfSettlementError::CollateralUnitMismatch,
        other => CtfSettlementError::Mint(other),
    }
}

fn effective_expiry_ceiling(
    expiries: &[Option<u64>],
    now: u64,
    max_expiry_seconds: u64,
) -> Result<u64, CtfSettlementError> {
    let fallback = now
        .checked_add(max_expiry_seconds)
        .ok_or(CtfSettlementError::ExpiryOverflow)?;
    let explicit = expiries.iter().flatten().copied().min();
    if expiries.iter().any(Option::is_none) {
        Ok(explicit.map_or(fallback, |expiry| expiry.min(fallback)))
    } else {
        explicit.ok_or(CtfSettlementError::ExpiryOverflow)
    }
}

/// Additional rule 5 of a joint settlement, as the value that every expiry
/// must precede. An expiry precedes the earliest explicit `final_expiry`
/// among the conditional keysets of the request, with the relative ceiling
/// `now + max_expiry_seconds` in place of a missing one. It also does not
/// exceed the relative ceiling, which alone bounds a request without a
/// conditional keyset.
fn joint_expiry_ceiling(
    conditional_expiries: &[Option<u64>],
    now: u64,
    max_expiry_seconds: u64,
) -> Result<u64, CtfSettlementError> {
    // "Does not exceed the relative ceiling" as a value to precede.
    let after_relative = now
        .checked_add(max_expiry_seconds)
        .and_then(|relative| relative.checked_add(1))
        .ok_or(CtfSettlementError::ExpiryOverflow)?;
    if conditional_expiries.is_empty() {
        return Ok(after_relative);
    }
    let ceiling = effective_expiry_ceiling(conditional_expiries, now, max_expiry_seconds)?;
    Ok(ceiling.min(after_relative))
}

fn validate_authorization_expiries(
    authorizations: &[PayToUnlockAuthorization],
    now: u64,
    ceiling: u64,
) -> Result<(), CtfSettlementError> {
    if authorizations
        .iter()
        .any(|authorization| authorization.expiry <= now)
    {
        return Err(CtfSettlementError::AuthorizationExpired);
    }
    validate_authorization_expiry_ceiling(authorizations, ceiling)?;
    Ok(())
}

fn validate_authorization_expiry_ceiling(
    authorizations: &[PayToUnlockAuthorization],
    ceiling: u64,
) -> Result<(), CtfSettlementError> {
    if authorizations
        .iter()
        .any(|authorization| authorization.expiry >= ceiling)
    {
        return Err(CtfSettlementError::AuthorizationBeyondKeysetExpiry);
    }
    Ok(())
}

fn authorization_cutoff(authorizations: &[PayToUnlockAuthorization]) -> Option<u64> {
    authorizations
        .iter()
        .map(|authorization| authorization.expiry)
        .min()
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use cdk_common::nuts::nut02::Id;
    use cdk_common::nuts::nut_ctf::settlement::{PayToUnlockAuthorization, PayToUnlockCondition};
    use cdk_common::secret::Secret;
    use serde_json::json;

    use super::{
        effective_expiry_ceiling, joint_expiry_ceiling, validate_authorization_expiries,
        CtfSettlementError,
    };

    const KEYSET: &str = "00deadbeef123456";
    const REFUND_KEY: &str = "194603ffa36356f4a56b7df9371fc3192472351453ec7398b8da8117e7c3e104";

    #[test]
    fn effective_expiry_ceiling_matches_explicit_and_fallback_rules() {
        let cases = [
            (vec![Some(150), Some(140)], 200, 140),
            (vec![Some(250), None], 200, 200),
            (vec![Some(150), None], 200, 150),
            (vec![None, None], 200, 200),
        ];
        for (expiries, max_expiry_seconds, expected) in cases {
            assert_eq!(
                effective_expiry_ceiling(&expiries, 0, max_expiry_seconds).unwrap(),
                expected
            );
        }
        assert!(matches!(
            effective_expiry_ceiling(&[None], u64::MAX, 1),
            Err(CtfSettlementError::ExpiryOverflow)
        ));
    }

    /// An expiry must precede the returned value. With `now = 0` the
    /// relative ceiling is 200: an expiry may equal it, but must precede it
    /// where it stands in place of a missing `final_expiry`.
    #[test]
    fn joint_expiry_ceiling_keeps_both_bounds_of_rule_5() {
        let cases = [
            (vec![], 201),
            (vec![Some(250)], 201),
            (vec![Some(250), Some(150)], 150),
            (vec![Some(200)], 200),
            (vec![None], 200),
            (vec![Some(250), None], 200),
            (vec![Some(150), None], 150),
        ];
        for (expiries, expected) in cases {
            assert_eq!(
                joint_expiry_ceiling(&expiries, 0, 200).unwrap(),
                expected,
                "{expiries:?}"
            );
        }
        for now in [u64::MAX, u64::MAX - 1] {
            assert!(matches!(
                joint_expiry_ceiling(&[], now, 1),
                Err(CtfSettlementError::ExpiryOverflow)
            ));
        }
    }

    #[test]
    fn authorization_expiry_is_strict_at_now_and_ceiling() {
        let now = 100;
        let ceiling = 200;
        assert!(validate_authorization_expiries(&[authorization(101)], now, ceiling).is_ok());
        assert!(matches!(
            validate_authorization_expiries(&[authorization(now)], now, ceiling),
            Err(CtfSettlementError::AuthorizationExpired)
        ));
        assert!(matches!(
            validate_authorization_expiries(&[authorization(ceiling)], now, ceiling),
            Err(CtfSettlementError::AuthorizationBeyondKeysetExpiry)
        ));
    }

    fn authorization(expiry: u64) -> PayToUnlockAuthorization {
        let secret = Secret::new(
            json!([
                "PAY_TO_UNLOCK",
                {
                    "nonce": "01".repeat(32),
                    "data": "02".repeat(32),
                    "tags": [
                        ["offer_keyset", Id::from_str(KEYSET).unwrap().to_string()],
                        ["expiry", expiry.to_string()],
                        ["refund", REFUND_KEY]
                    ]
                }
            ])
            .to_string(),
        );
        PayToUnlockCondition::parse(&secret)
            .unwrap()
            .authorization()
    }
}
