//! Reusable CTF keyset coverage and per-outcome conservation.

use std::collections::{HashMap, HashSet};

use cdk_common::mint::{MintKeySetInfo, StoredCondition};
use cdk_common::nuts::nut00::{BlindedMessage, Proof};
use cdk_common::nuts::nut02::Id;
use cdk_common::nuts::nut_ctf::{
    canonical_outcome_collection, compute_nested_collection_id, compute_outcome_collection_id,
    from_hex, parse_outcome_collection, to_hex, NestedComponent, ZERO_COLLECTION_ID,
};
use cdk_common::CurrencyUnit;

use super::Mint;
use crate::Error;

/// Largest number of joint outcomes in a joint convert. Two conditions of at
/// most `MAX_OUTCOMES` atoms each always fit.
pub(crate) const MAX_JOINT_OUTCOMES: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
enum AssetKind {
    Collateral,
    Conditional {
        collection: String,
        collection_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AssetCoverage {
    kind: AssetKind,
    outcomes: Vec<String>,
}

/// Resolves mint keysets to their CTF payoff coverage.
pub(super) struct CtfCoverageResolver<'a> {
    mint: &'a Mint,
    condition_id: &'a str,
    condition_id_bytes: [u8; 32],
    outcomes: Vec<String>,
    collateral: &'a CurrencyUnit,
}

impl<'a> CtfCoverageResolver<'a> {
    pub(super) fn new(mint: &'a Mint, condition: &'a StoredCondition) -> Result<Self, Error> {
        let collateral = condition
            .collateral
            .as_ref()
            .ok_or(Error::UnsupportedCollateralUnit)?;
        Ok(Self {
            mint,
            condition_id: &condition.condition_id,
            condition_id_bytes: hex_32(&condition.condition_id)?,
            outcomes: condition_outcomes(condition)?,
            collateral,
        })
    }

    pub(super) fn outcomes(&self) -> &[String] {
        &self.outcomes
    }

    pub(super) fn check_collateral_unit(&self, unit: &CurrencyUnit) -> Result<(), Error> {
        if unit != self.collateral {
            return Err(Error::MultipleUnits);
        }
        Ok(())
    }

    pub(super) async fn resolve_input_entry(
        &self,
        key: &str,
        proofs: &[Proof],
    ) -> Result<ResolvedCoverage, Error> {
        self.resolve_declared_keysets(key, proofs.iter().map(|proof| &proof.keyset_id))
            .await
    }

    pub(super) async fn resolve_output_entry(
        &self,
        key: &str,
        outputs: &[BlindedMessage],
    ) -> Result<ResolvedCoverage, Error> {
        self.resolve_declared_keysets(key, outputs.iter().map(|output| &output.keyset_id))
            .await
    }

    async fn resolve_declared_keysets<'b>(
        &self,
        key: &str,
        keysets: impl Iterator<Item = &'b Id>,
    ) -> Result<ResolvedCoverage, Error> {
        let expected = self.expected_asset(key)?;
        let mut resolved = None;
        for keyset in keysets {
            let coverage = match self.resolve_keyset(keyset).await {
                Err(Error::OutputsMustUseRegularKeyset) => {
                    return Err(self.non_root_keyset_error(keyset).await?)
                }
                coverage => coverage?,
            };
            if coverage.kind != expected {
                return Err(Error::OutputsMustUseRegularKeyset);
            }
            resolved.get_or_insert(coverage);
        }
        resolved.map(ResolvedCoverage).ok_or(Error::UnknownKeySet)
    }

    /// Error of a convert keyset that is not collateral or a root keyset of
    /// this condition. A nested keyset gets 13041, also when one of its
    /// components belongs to this condition. Reads the keyset's components only
    /// on this rejection path.
    async fn non_root_keyset_error(&self, keyset: &Id) -> Result<Error, Error> {
        let components = self
            .mint
            .localstore
            .get_conditional_keyset_components(keyset)
            .await?;
        Ok(match components {
            Some(components) if components.len() > 1 => Error::ConvertPayoffFeeViolation,
            _ => Error::OutputsMustUseRegularKeyset,
        })
    }

    fn expected_asset(&self, key: &str) -> Result<AssetKind, Error> {
        if key == "*" {
            return Ok(AssetKind::Collateral);
        }
        let collection = canonical_collection(key, &self.outcomes)?;
        if collection != key {
            return Err(Error::ConvertPayoffFeeViolation);
        }
        Ok(AssetKind::Conditional {
            collection: collection.clone(),
            collection_id: root_collection_id(&self.condition_id_bytes, &collection)?,
        })
    }

    pub(super) async fn resolve_keyset_at(
        &self,
        keyset: &Id,
        now: u64,
    ) -> Result<ResolvedCoverage, Error> {
        self.resolve_keyset_with_lifecycle(keyset, Some(now)).await
    }

    /// Resolve a known historical keyset without requiring it to be active now.
    ///
    /// This supports a terminal cutoff rejection. The request still proves its
    /// keyset identity and condition binding. It cannot produce new signatures.
    pub(super) async fn resolve_keyset_historically(
        &self,
        keyset: &Id,
    ) -> Result<ResolvedCoverage, Error> {
        self.resolve_keyset_with_lifecycle(keyset, None).await
    }

    async fn resolve_keyset_with_lifecycle(
        &self,
        keyset: &Id,
        now: Option<u64>,
    ) -> Result<ResolvedCoverage, Error> {
        self.keyset_info(keyset, now)?;
        let binding = self
            .mint
            .localstore
            .get_condition_for_keyset(keyset)
            .await?;
        let kind = self.resolve_binding(binding)?;
        let outcomes = match &kind {
            AssetKind::Collateral => self.outcomes.to_vec(),
            AssetKind::Conditional { collection, .. } => parse_outcome_collection(collection),
        };
        Ok(ResolvedCoverage(AssetCoverage { kind, outcomes }))
    }

    async fn resolve_keyset(&self, keyset: &Id) -> Result<AssetCoverage, Error> {
        Ok(self
            .resolve_keyset_at(keyset, cdk_common::util::unix_time())
            .await?
            .0)
    }

    /// A nested keyset never passes: its row names its first component but
    /// stores the nested collection ID, which is not that component's root
    /// collection ID. A settlement therefore rejects it like a keyset of
    /// another condition.
    fn resolve_binding(
        &self,
        binding: Option<(String, String, String)>,
    ) -> Result<AssetKind, Error> {
        match binding {
            None => Ok(AssetKind::Collateral),
            Some((condition_id, collection, collection_id))
                if condition_id == self.condition_id =>
            {
                if !self.is_root_collection(&collection, &collection_id) {
                    return Err(Error::OutputsMustUseRegularKeyset);
                }
                Ok(AssetKind::Conditional {
                    collection,
                    collection_id,
                })
            }
            _ => Err(Error::OutputsMustUseRegularKeyset),
        }
    }

    /// Whether `collection` is a canonical collection string of this
    /// condition and `collection_id` its recomputed root collection ID.
    fn is_root_collection(&self, collection: &str, collection_id: &str) -> bool {
        let Ok(canonical) = canonical_collection(collection, &self.outcomes) else {
            return false;
        };
        root_collection_id(&self.condition_id_bytes, &canonical)
            .is_ok_and(|expected| canonical == collection && expected == collection_id)
    }

    /// Indices of the atoms of a stored component of this condition, after
    /// its collection string and root collection ID are recomputed.
    fn component_atoms(&self, component: &NestedComponent) -> Result<Vec<usize>, Error> {
        if !self.is_root_collection(
            &component.outcome_collection,
            &component.outcome_collection_id,
        ) {
            return Err(Error::ConvertPayoffFeeViolation);
        }
        parse_outcome_collection(&component.outcome_collection)
            .iter()
            .map(|atom| {
                self.outcomes
                    .iter()
                    .position(|outcome| outcome == atom)
                    .ok_or(Error::ConvertPayoffFeeViolation)
            })
            .collect()
    }

    fn keyset_info(&self, keyset: &Id, now: Option<u64>) -> Result<MintKeySetInfo, Error> {
        let info = self
            .mint
            .get_keyset_info(keyset)
            .ok_or(Error::UnknownKeySet)?;
        self.check_collateral_unit(&info.unit)?;
        if let Some(now) = now {
            if !info.active {
                return Err(Error::InactiveKeyset);
            }
            if info.final_expiry.is_some_and(|expiry| expiry < now) {
                return Err(Error::ExpiredKeyset);
            }
        }
        Ok(info)
    }
}

/// Coverage resolved from one declared CTF input or output entry.
#[derive(Clone)]
pub(super) struct ResolvedCoverage(AssetCoverage);

impl ResolvedCoverage {
    /// Whether the keyset is a conditional keyset, not collateral.
    pub(super) fn is_conditional(&self) -> bool {
        self.0.kind != AssetKind::Collateral
    }
}

/// Checked aggregate input/output value for every possible outcome.
pub(super) struct OutcomeConservation {
    balances: HashMap<String, OutcomeBalance>,
}

#[derive(Debug, Clone, Copy, Default)]
struct OutcomeBalance {
    inputs: u64,
    outputs: u64,
}

impl OutcomeConservation {
    pub(super) fn new(outcomes: &[String]) -> Self {
        Self {
            balances: outcomes
                .iter()
                .map(|outcome| (outcome.clone(), OutcomeBalance::default()))
                .collect(),
        }
    }

    pub(super) fn add_inputs(
        &mut self,
        coverage: &ResolvedCoverage,
        proofs: &[Proof],
    ) -> Result<(), Error> {
        let amount = checked_amount_sum(proofs.iter().map(|proof| u64::from(proof.amount)))?;
        self.add(coverage, amount, BalanceSide::Input)
    }

    pub(super) fn add_outputs(
        &mut self,
        coverage: &ResolvedCoverage,
        outputs: &[BlindedMessage],
    ) -> Result<(), Error> {
        let amount = checked_amount_sum(outputs.iter().map(|output| u64::from(output.amount)))?;
        self.add(coverage, amount, BalanceSide::Output)
    }

    pub(super) fn validate(&self, fee: u64) -> Result<(), Error> {
        validate_balances(self.balances.values(), fee)
    }

    /// Multi-party settlement must leave positive aggregate value in every outcome.
    pub(super) fn validate_multi_party(&self, fee: u64) -> Result<(), Error> {
        validate_multi_party_balances(self.balances.values(), fee)
    }

    fn add(
        &mut self,
        coverage: &ResolvedCoverage,
        amount: u64,
        side: BalanceSide,
    ) -> Result<(), Error> {
        if amount == 0 {
            return Err(Error::ConvertPayoffFeeViolation);
        }
        for outcome in &coverage.0.outcomes {
            self.balances
                .get_mut(outcome)
                .ok_or(Error::ConvertPayoffFeeViolation)?
                .add(side, amount)?;
        }
        Ok(())
    }
}

impl OutcomeBalance {
    fn add(&mut self, side: BalanceSide, amount: u64) -> Result<(), Error> {
        let value = match side {
            BalanceSide::Input => &mut self.inputs,
            BalanceSide::Output => &mut self.outputs,
        };
        *value = value
            .checked_add(amount)
            .ok_or(Error::ConvertPayoffFeeViolation)?;
        Ok(())
    }
}

/// The conservation rule: `F > 0`, and `in(o) >= F` and `out(o) == in(o) - F`
/// on every outcome.
fn validate_balances<'b>(
    mut balances: impl Iterator<Item = &'b OutcomeBalance>,
    fee: u64,
) -> Result<(), Error> {
    if fee == 0 || !balances.all(|balance| balance.inputs.checked_sub(fee) == Some(balance.outputs))
    {
        return Err(Error::ConvertPayoffFeeViolation);
    }
    Ok(())
}

/// The conservation rule of a multi-party settlement (NUT-CTF-settle rule
/// 10), which also requires a positive output on every outcome.
fn validate_multi_party_balances<'b>(
    mut balances: impl Iterator<Item = &'b OutcomeBalance> + Clone,
    fee: u64,
) -> Result<(), Error> {
    validate_balances(balances.clone(), fee)?;
    if balances.any(|balance| balance.outputs == 0) {
        return Err(Error::ConvertPayoffFeeViolation);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum BalanceSide {
    Input,
    Output,
}

/// Cover of one entry of a joint convert: for each listed condition, in
/// ascending condition ID order, the indices of the atoms that it covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct JointCoverage(Vec<Vec<usize>>);

impl JointCoverage {
    /// Indices of the covered joint outcomes. A joint outcome has the index
    /// `((a_1 * n_2 + a_2) * n_3 + a_3) ...` for the atoms `a_i` and the atom
    /// counts `n_i` of the listed conditions.
    fn joint_outcomes(&self, atom_counts: &[usize]) -> Vec<usize> {
        let mut indices = vec![0];
        for (atoms, count) in self.0.iter().zip(atom_counts) {
            indices = indices
                .iter()
                .flat_map(|base| atoms.iter().map(move |atom| base * count + atom))
                .collect();
        }
        indices
    }
}

/// Resolves the keysets of a joint convert over two or more conditions to
/// their cover of the joint outcomes (NUT-CTF-split-merge).
pub(super) struct JointCoverageResolver<'a> {
    mint: &'a Mint,
    /// One resolver for each listed condition, in ascending condition ID order.
    conditions: Vec<CtfCoverageResolver<'a>>,
    outcome_count: usize,
}

impl<'a> JointCoverageResolver<'a> {
    /// `conditions` are registered, in ascending condition ID order, and of
    /// one collateral unit. Rejects an empty `Ω` (13041) and one of more than
    /// [`MAX_JOINT_OUTCOMES`] joint outcomes (13051).
    pub(super) fn new(mint: &'a Mint, conditions: &'a [StoredCondition]) -> Result<Self, Error> {
        let conditions = conditions
            .iter()
            .map(|condition| CtfCoverageResolver::new(mint, condition))
            .collect::<Result<Vec<_>, _>>()?;
        if conditions.is_empty()
            || conditions
                .iter()
                .any(|condition| condition.outcomes.is_empty())
        {
            return Err(Error::ConvertPayoffFeeViolation);
        }
        let outcome_count = conditions
            .iter()
            .try_fold(1usize, |count, condition| {
                count
                    .checked_mul(condition.outcomes.len())
                    .filter(|count| *count <= MAX_JOINT_OUTCOMES)
            })
            .ok_or(Error::InvalidParentCollectionOrDepth)?;
        Ok(Self {
            mint,
            conditions,
            outcome_count,
        })
    }

    pub(super) async fn resolve_input_entry(
        &self,
        key: &str,
        proofs: &[Proof],
    ) -> Result<JointCoverage, Error> {
        self.resolve_declared_keysets(key, proofs.iter().map(|proof| &proof.keyset_id))
            .await
    }

    pub(super) async fn resolve_output_entry(
        &self,
        key: &str,
        outputs: &[BlindedMessage],
    ) -> Result<JointCoverage, Error> {
        self.resolve_declared_keysets(key, outputs.iter().map(|output| &output.keyset_id))
            .await
    }

    async fn resolve_declared_keysets<'b>(
        &self,
        key: &str,
        keysets: impl Iterator<Item = &'b Id>,
    ) -> Result<JointCoverage, Error> {
        let mut seen = HashSet::new();
        let mut resolved = None;
        for keyset in keysets {
            if !seen.insert(*keyset) {
                continue;
            }
            let now = cdk_common::util::unix_time();
            let (coverage, _) = self.resolve_keyset(Some(key), keyset, Some(now)).await?;
            if resolved.get_or_insert_with(|| coverage.clone()) != &coverage {
                return Err(Error::ConvertPayoffFeeViolation);
            }
        }
        resolved.ok_or(Error::UnknownKeySet)
    }

    /// The collateral unit of the listed conditions, which is one unit.
    pub(super) fn check_collateral_unit(&self, unit: &CurrencyUnit) -> Result<(), Error> {
        let first = self.conditions.first().ok_or(Error::Internal)?;
        first.check_collateral_unit(unit)
    }

    /// The cover of `keyset`, and whether it is a conditional keyset.
    ///
    /// `key` is the map key of a joint convert entry: `"*"` takes a regular
    /// keyset of the collateral unit, any other key a conditional keyset whose
    /// stored `outcome_collection_id` is the key. A joint settlement has no
    /// map key and takes either. A conditional keyset must have the identity
    /// that its stored components give it, and its components must all belong
    /// to listed conditions. With `active_at`, the keyset must be active and
    /// not expired at that time; without it, a known historical keyset passes,
    /// as in the cutoff rejection of a settlement.
    pub(super) async fn resolve_keyset(
        &self,
        key: Option<&str>,
        keyset: &Id,
        active_at: Option<u64>,
    ) -> Result<(JointCoverage, bool), Error> {
        let first = self.conditions.first().ok_or(Error::Internal)?;
        first.keyset_info(keyset, active_at)?;
        let Some(components) = self
            .mint
            .localstore
            .get_conditional_keyset_components(keyset)
            .await?
        else {
            // A regular keyset has no collection ID, so any other key differs
            // from it (13041).
            return match key {
                Some("*") | None => Ok((self.cover(&[])?, false)),
                Some(_) => Err(Error::ConvertPayoffFeeViolation),
            };
        };
        if key == Some("*") {
            return Err(Error::OutputsMustUseRegularKeyset);
        }
        // A nested row stores the nested collection ID beside its first component.
        let stored_id = match components.as_slice() {
            [root] => root.outcome_collection_id.clone(),
            _ => {
                self.mint
                    .localstore
                    .get_condition_for_keyset(keyset)
                    .await?
                    .ok_or(Error::ConvertPayoffFeeViolation)?
                    .2
            }
        };
        if key.is_some_and(|key| key != stored_id) || components.is_empty() {
            return Err(Error::ConvertPayoffFeeViolation);
        }
        let component_ids = components
            .iter()
            .map(|component| hex_32(&component.outcome_collection_id))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Error::ConvertPayoffFeeViolation)?;
        let recomputed_id = match component_ids.as_slice() {
            [root] => *root,
            _ => compute_nested_collection_id(&component_ids)
                .map_err(|_| Error::ConvertPayoffFeeViolation)?,
        };
        if to_hex(&recomputed_id) != stored_id
            || (components.len() > 1 && !self.mint.nested_keyset_id_matches(keyset, &components))
        {
            return Err(Error::ConvertPayoffFeeViolation);
        }
        Ok((self.cover(&components)?, true))
    }

    /// Cover of a keyset with these stored components: the atoms of its
    /// component for each listed condition that has one, every atom for the
    /// others. Each component is verified against its listed condition, and
    /// the components must be of different conditions in ascending order.
    fn cover(&self, components: &[NestedComponent]) -> Result<JointCoverage, Error> {
        let mut cover: Vec<Vec<usize>> = self
            .conditions
            .iter()
            .map(|condition| (0..condition.outcomes.len()).collect())
            .collect();
        let mut previous = None;
        for component in components {
            let index = self
                .conditions
                .iter()
                .position(|condition| condition.condition_id == component.condition_id)
                .filter(|index| previous.is_none_or(|previous| *index > previous))
                .ok_or(Error::ConvertPayoffFeeViolation)?;
            previous = Some(index);
            let atoms = cover.get_mut(index).ok_or(Error::Internal)?;
            *atoms = self
                .conditions
                .get(index)
                .ok_or(Error::Internal)?
                .component_atoms(component)?;
        }
        Ok(JointCoverage(cover))
    }
}

/// Checked aggregate input and output value of every joint outcome.
pub(super) struct JointConservation {
    atom_counts: Vec<usize>,
    balances: Vec<OutcomeBalance>,
}

impl JointConservation {
    pub(super) fn new(resolver: &JointCoverageResolver<'_>) -> Self {
        Self {
            atom_counts: resolver
                .conditions
                .iter()
                .map(|condition| condition.outcomes.len())
                .collect(),
            balances: vec![OutcomeBalance::default(); resolver.outcome_count],
        }
    }

    pub(super) fn add_inputs(
        &mut self,
        coverage: &JointCoverage,
        proofs: &[Proof],
    ) -> Result<(), Error> {
        let amount = checked_amount_sum(proofs.iter().map(|proof| u64::from(proof.amount)))?;
        self.add(coverage, amount, BalanceSide::Input)
    }

    pub(super) fn add_outputs(
        &mut self,
        coverage: &JointCoverage,
        outputs: &[BlindedMessage],
    ) -> Result<(), Error> {
        let amount = checked_amount_sum(outputs.iter().map(|output| u64::from(output.amount)))?;
        self.add(coverage, amount, BalanceSide::Output)
    }

    pub(super) fn validate(&self, fee: u64) -> Result<(), Error> {
        validate_balances(self.balances.iter(), fee)
    }

    /// Multi-party settlement must leave positive aggregate value in every
    /// joint outcome.
    pub(super) fn validate_multi_party(&self, fee: u64) -> Result<(), Error> {
        validate_multi_party_balances(self.balances.iter(), fee)
    }

    fn add(
        &mut self,
        coverage: &JointCoverage,
        amount: u64,
        side: BalanceSide,
    ) -> Result<(), Error> {
        if amount == 0 {
            return Err(Error::ConvertPayoffFeeViolation);
        }
        for index in coverage.joint_outcomes(&self.atom_counts) {
            self.balances
                .get_mut(index)
                .ok_or(Error::ConvertPayoffFeeViolation)?
                .add(side, amount)?;
        }
        Ok(())
    }
}

fn condition_outcomes(condition: &StoredCondition) -> Result<Vec<String>, Error> {
    if condition.condition_type == "numeric" {
        return Ok(vec!["HI".to_string(), "LO".to_string()]);
    }
    let announcements: Vec<String> = serde_json::from_str(&condition.announcements_json)?;
    let first = announcements.first().ok_or(Error::ConditionNotFound)?;
    let announcement = cdk_common::nuts::nut_ctf::dlc::parse_oracle_announcement(first)?;
    cdk_common::nuts::nut_ctf::dlc::extract_outcomes(&announcement).map_err(Error::from)
}

fn checked_amount_sum(mut amounts: impl Iterator<Item = u64>) -> Result<u64, Error> {
    amounts.try_fold(0u64, |sum, amount| {
        sum.checked_add(amount)
            .ok_or(Error::ConvertPayoffFeeViolation)
    })
}

fn canonical_collection(key: &str, outcomes: &[String]) -> Result<String, Error> {
    let members = parse_outcome_collection(key);
    canonical_outcome_collection(outcomes, &members).map_err(Error::from)
}

fn root_collection_id(condition_id: &[u8; 32], canonical: &str) -> Result<String, Error> {
    let zero_parent = hex_32(ZERO_COLLECTION_ID)?;
    let id = compute_outcome_collection_id(&zero_parent, condition_id, canonical)?;
    Ok(to_hex(&id))
}

fn hex_32(hex: &str) -> Result<[u8; 32], Error> {
    let bytes = from_hex(hex)?;
    bytes.try_into().map_err(|_| Error::InvalidConditionId)
}
