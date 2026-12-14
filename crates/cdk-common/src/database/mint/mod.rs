//! CDK Database

use std::collections::HashMap;
use std::ops::{Deref, DerefMut};

use async_trait::async_trait;
use cashu::quote_id::QuoteId;
use cashu::Amount;

use super::{DbTransactionFinalizer, Error};
use crate::mint::{
    self, MeltQuote, MintKeySetInfo, MintQuote as MintMintQuote, Operation, ProofsWithState,
};
#[cfg(feature = "conditional-tokens")]
use crate::mint::{StoredCondition, StoredConditionalKeyset};
#[cfg(feature = "conditional-tokens")]
use crate::nuts::nut_ctf::settlement::{CanonicalHash, CtfSettlementResponse, OutputConflictState};
#[cfg(feature = "conditional-tokens")]
use crate::nuts::nut_ctf::NestedComponent;
use crate::nuts::{
    BlindSignature, BlindedMessage, CurrencyUnit, Id, MeltQuoteState, PaymentMethod, Proof, Proofs,
    PublicKey, State,
};
use crate::payment::PaymentIdentifier;

mod auth;
#[cfg(feature = "conditional-tokens")]
mod output_conflict;

#[cfg(feature = "test")]
pub mod test;

pub use auth::{DynMintAuthDatabase, MintAuthDatabase, MintAuthTransaction};
#[cfg(feature = "conditional-tokens")]
pub use output_conflict::OutputConflictRecord;

// Re-export KVStore types from shared module for backward compatibility
pub use super::kvstore::{
    validate_kvstore_params, validate_kvstore_string, KVStore, KVStoreDatabase, KVStoreTransaction,
    KVSTORE_NAMESPACE_KEY_ALPHABET, KVSTORE_NAMESPACE_KEY_MAX_LEN,
};

/// A wrapper indicating that a resource has been acquired with a database lock.
///
/// This type is returned by database operations that lock rows for update
/// (e.g., `SELECT ... FOR UPDATE`). It serves as a compile-time marker that
/// the wrapped resource was properly locked before being returned, ensuring
/// that subsequent modifications are safe from race conditions.
///
/// # Usage
///
/// When you need to modify a database record, first acquire it using a locking
/// query method. The returned `Acquired<T>` guarantees the row is locked for
/// the duration of the transaction.
///
/// ```ignore
/// // Acquire a quote with a row lock
/// let mut quote: Acquired<MintQuote> = tx.get_mint_quote_for_update(&quote_id).await?;
///
/// // Safely modify the quote (row is locked)
/// quote.state = QuoteState::Paid;
///
/// // Persist the changes
/// tx.update_mint_quote(&mut quote).await?;
/// ```
///
/// # Deref Behavior
///
/// `Acquired<T>` implements `Deref` and `DerefMut`, allowing transparent access
/// to the inner value's methods and fields.
#[derive(Debug)]
pub struct Acquired<T> {
    inner: T,
}

impl<T> From<T> for Acquired<T> {
    /// Wraps a value to indicate it has been acquired with a lock.
    ///
    /// This is typically called by database layer implementations after
    /// executing a locking query.
    fn from(value: T) -> Self {
        Acquired { inner: value }
    }
}

impl<T> Acquired<T> {
    /// Consumes the wrapper and returns the inner resource.
    ///
    /// Use this when you need to take ownership of the inner value,
    /// for example when passing it to a function that doesn't accept
    /// `Acquired<T>`.
    pub fn inner(self) -> T {
        self.inner
    }
}

impl<T> Deref for Acquired<T> {
    type Target = T;

    /// Returns a reference to the inner resource.
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<T> DerefMut for Acquired<T> {
    /// Returns a mutable reference to the inner resource.
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

/// Information about a melt request stored in the database
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeltRequestInfo {
    /// Total amount of all input proofs in the melt request
    pub inputs_amount: Amount<CurrencyUnit>,
    /// Fee amount associated with the input proofs
    pub inputs_fee: Amount<CurrencyUnit>,
    /// Blinded messages for change outputs
    pub change_outputs: Vec<BlindedMessage>,
}

/// Result of locking a melt quote and all related quotes atomically.
///
/// This struct is returned by [`QuotesTransaction::lock_melt_quote_and_related`]
/// and contains both the target quote and all quotes sharing the same `request_lookup_id`.
#[derive(Debug)]
pub struct LockedMeltQuotes {
    /// The target quote that was requested, if found
    pub target: Option<Acquired<MeltQuote>>,
    /// All quotes sharing the same `request_lookup_id` (including the target)
    pub all_related: Vec<Acquired<MeltQuote>>,
}

/// KeysDatabaseWriter
#[async_trait]
pub trait KeysDatabaseTransaction<'a, Error>: DbTransactionFinalizer<Err = Error> {
    /// Add Active Keyset
    async fn set_active_keyset(&mut self, unit: CurrencyUnit, id: Id) -> Result<(), Error>;

    /// Add [`MintKeySetInfo`]
    async fn add_keyset_info(&mut self, keyset: MintKeySetInfo) -> Result<(), Error>;

    /// Allocate the next derivation-path index for a unit.
    ///
    /// Returns `max(derivation_path_index) + 1` for the unit (1 when the unit
    /// has no keysets yet). The transaction holds the global keyset advisory
    /// lock (taken when it begins), so all keyset transactions serialize and two
    /// signatory instances rotating the same unit cannot allocate the same index
    /// and derive divergent keysets. This is the authoritative index source;
    /// callers must not compute it from process-local state.
    async fn next_derivation_index(&mut self, unit: &CurrencyUnit) -> Result<u32, Error>;

    /// Read a unit's keyset infos inside the transaction, under the global
    /// keyset advisory lock the transaction holds.
    ///
    /// Boot-time reactivation uses this to pick a unit's highest-index keyset
    /// and reassign the active pointer as one atomic step. Both happen inside the
    /// transaction, under the global keyset lock, so a peer rotation cannot commit
    /// a higher keyset between the read and the reassignment and get clobbered
    /// back to the older one.
    async fn get_keyset_infos_by_unit(
        &mut self,
        unit: &CurrencyUnit,
    ) -> Result<Vec<MintKeySetInfo>, Error>;

    /// Read all active keyset pointers inside the transaction.
    ///
    /// Keyset reads go through a transaction, which holds the global keyset lock,
    /// so no other keyset transaction can commit between reads. The signatory
    /// uses these transaction reads to reload its in-memory keysets, so the
    /// collision check and default amounts see peers' committed rotations rather
    /// than a stale snapshot.
    async fn get_active_keysets(&mut self) -> Result<HashMap<CurrencyUnit, Id>, Error>;

    /// Read all keyset infos inside the transaction. See
    /// [`get_active_keysets`](Self::get_active_keysets) for why keyset reads go
    /// through the transaction.
    async fn get_keyset_infos(&mut self) -> Result<Vec<MintKeySetInfo>, Error>;

    /// Read conditional history in this locked keyset transaction.
    #[cfg(feature = "conditional-tokens")]
    async fn get_all_conditional_mint_keyset_infos(&mut self)
        -> Result<Vec<MintKeySetInfo>, Error>;

    /// Read the keyset epoch inside the transaction.
    ///
    /// Transaction-scoped counterpart of [`KeysDatabase::keysets_epoch`], used to
    /// gate the reload under the global lock.
    async fn keysets_epoch(&mut self) -> Result<u64, Error>;
}

/// Mint Keys Database trait
#[async_trait]
pub trait KeysDatabase {
    /// Mint Keys Database Error
    type Err: Into<Error> + From<Error>;

    /// Begins a transaction
    ///
    /// All keyset reads and writes go through a transaction: it takes the global
    /// keyset advisory lock, so the signatory's reload sees a consistent
    /// snapshot. The autocommit reads that once existed here are gone; use the
    /// transaction's read methods instead.
    async fn begin_transaction<'a>(
        &'a self,
    ) -> Result<Box<dyn KeysDatabaseTransaction<'a, Self::Err> + Send + Sync + 'a>, Error>;

    /// An opaque epoch for the current keyset set.
    ///
    /// It must change whenever the set changes, both when a keyset is added and
    /// when the active pointer is reassigned. Callers only compare it for
    /// equality to decide whether to reload their in-memory view, so an epoch
    /// that misses reactivations would leave peers serving a stale active
    /// keyset. The storage decides how to compute it cheaply (e.g. a counter
    /// bumped inside every keyset-writing transaction); there is deliberately no
    /// default, since a count-based fallback would not move on reactivation.
    async fn keysets_epoch(&self) -> Result<u64, Self::Err>;
    /// Add a conditional keyset row (NUT-CTF) into the dedicated `conditional_keyset` table.
    ///
    /// The `MintKeySetInfo` must have `condition_id`, `outcome_collection`, and
    /// `outcome_collection_id` all set; otherwise the implementation returns an error.
    #[cfg(feature = "conditional-tokens")]
    async fn add_conditional_keyset(
        &self,
        keyset_info: MintKeySetInfo,
        created_at: u64,
    ) -> Result<(), Self::Err> {
        let _ = (keyset_info, created_at);
        Err(
            Error::Internal("add_conditional_keyset not implemented by this backend".to_string())
                .into(),
        )
    }

    /// Load every conditional keyset row from the dedicated table.
    ///
    /// Used by the signatory's `reload_keys_from_db` path to populate the in-memory
    /// signing map for conditional keysets alongside the regular keysets.
    #[cfg(feature = "conditional-tokens")]
    async fn get_all_conditional_mint_keyset_infos(
        &self,
    ) -> Result<Vec<MintKeySetInfo>, Self::Err> {
        Ok(Vec::new())
    }
}

/// Mint Quote Database writer trait
#[async_trait]
pub trait QuotesTransaction {
    /// Mint Quotes Database Error
    type Err: Into<Error> + From<Error>;

    /// Add melt_request with quote_id, inputs_amount, and inputs_fee
    async fn add_melt_request(
        &mut self,
        quote_id: &QuoteId,
        inputs_amount: Amount<CurrencyUnit>,
        inputs_fee: Amount<CurrencyUnit>,
    ) -> Result<(), Self::Err>;

    /// Add blinded_messages for a quote_id
    async fn add_blinded_messages(
        &mut self,
        quote_id: Option<&QuoteId>,
        blinded_messages: &[BlindedMessage],
        operation: &Operation,
    ) -> Result<(), Self::Err>;

    /// Delete blinded_messages by their blinded secrets
    async fn delete_blinded_messages(
        &mut self,
        blinded_secrets: &[PublicKey],
    ) -> Result<(), Self::Err>;

    /// Get melt_request and associated blinded_messages by quote_id
    async fn get_melt_request_and_blinded_messages(
        &mut self,
        quote_id: &QuoteId,
    ) -> Result<Option<MeltRequestInfo>, Self::Err>;

    /// Delete melt_request and associated blinded_messages by quote_id
    async fn delete_melt_request(&mut self, quote_id: &QuoteId) -> Result<(), Self::Err>;

    /// Get [`MintMintQuote`] and lock it for update in this transaction
    async fn get_mint_quote(
        &mut self,
        quote_id: &QuoteId,
    ) -> Result<Option<Acquired<MintMintQuote>>, Self::Err>;

    /// Get multiple [`MintMintQuote`]s by their IDs and lock them for update in this transaction.
    ///
    /// Returns results in the same order as the input IDs, with `None` for any IDs not found.
    /// This method locks all found quotes to prevent race conditions during concurrent modifications.
    async fn get_mint_quotes_by_ids(
        &mut self,
        quote_ids: &[QuoteId],
    ) -> Result<Vec<Option<Acquired<MintMintQuote>>>, Self::Err>;

    /// Add [`MintMintQuote`]
    async fn add_mint_quote(
        &mut self,
        quote: MintMintQuote,
    ) -> Result<Acquired<MintMintQuote>, Self::Err>;

    /// Persists any pending changes made to the mint quote.
    ///
    /// This method extracts changes accumulated in the quote (via [`mint::MintQuote::take_changes`])
    /// and persists them to the database. Changes may include new payments received or new
    /// issuances recorded against the quote.
    ///
    /// If no changes are pending, this method returns successfully without performing
    /// any database operations.
    ///
    /// # Arguments
    ///
    /// * `quote` - A mutable reference to an acquired (row-locked) mint quote. The quote
    ///   must be locked to ensure transactional consistency when persisting changes.
    ///
    /// # Implementation Notes
    ///
    /// Implementations should call [`mint::MintQuote::take_changes`] to retrieve pending
    /// changes, then persist each payment and issuance record, and finally update the
    /// quote's aggregate counters (`amount_paid`, `amount_issued`) in the database.
    async fn update_mint_quote(
        &mut self,
        quote: &mut Acquired<mint::MintQuote>,
    ) -> Result<(), Self::Err>;

    /// Get [`mint::MeltQuote`] and lock it for update in this transaction
    async fn get_melt_quote(
        &mut self,
        quote_id: &QuoteId,
    ) -> Result<Option<Acquired<mint::MeltQuote>>, Self::Err>;

    /// Add [`mint::MeltQuote`]
    async fn add_melt_quote(&mut self, quote: mint::MeltQuote) -> Result<(), Self::Err>;

    /// Retrieves all melt quotes matching a payment lookup identifier and locks them for update.
    ///
    /// This method returns multiple quotes because certain payment methods (notably BOLT12 offers)
    /// can generate multiple payment attempts that share the same lookup identifier. Locking all
    /// related quotes prevents race conditions where concurrent melt operations could interfere
    /// with each other, potentially leading to double-spending or state inconsistencies.
    ///
    /// The returned quotes are locked within the current transaction to ensure safe concurrent
    /// modification. This is essential during melt saga initiation and finalization to guarantee
    /// atomic state transitions across all related quotes.
    ///
    /// # Arguments
    ///
    /// * `request_lookup_id` - The payment identifier used by the payment backend to track
    ///   payment state (e.g., payment hash, offer ID, or label).
    async fn get_melt_quotes_by_request_lookup_id(
        &mut self,
        request_lookup_id: &PaymentIdentifier,
    ) -> Result<Vec<Acquired<MeltQuote>>, Self::Err>;

    /// Locks a melt quote and all related quotes sharing the same request_lookup_id atomically.
    ///
    /// This method prevents deadlocks by acquiring all locks in a single query with consistent
    /// ordering, rather than locking the target quote first and then related quotes separately.
    ///
    /// # Deadlock Prevention
    ///
    /// When multiple transactions try to melt quotes sharing the same `request_lookup_id`,
    /// acquiring locks in two steps (first the target quote, then all related quotes) can cause
    /// circular wait deadlocks. This method avoids that by:
    /// 1. Using a subquery to find the `request_lookup_id` for the target quote
    /// 2. Locking ALL quotes with that `request_lookup_id` in one atomic operation
    /// 3. Ordering locks consistently by quote ID
    ///
    /// # Arguments
    ///
    /// * `quote_id` - The ID of the target melt quote
    ///
    /// # Returns
    ///
    /// A [`LockedMeltQuotes`] containing:
    /// - `target`: The target quote (if found)
    /// - `all_related`: All quotes sharing the same `request_lookup_id` (including the target)
    ///
    /// If the quote has no `request_lookup_id`, only the target quote is returned and locked.
    async fn lock_melt_quote_and_related(
        &mut self,
        quote_id: &QuoteId,
    ) -> Result<LockedMeltQuotes, Self::Err>;

    /// Updates the request lookup id for a melt quote.
    ///
    /// Requires an [`Acquired`] melt quote to ensure the row is locked before modification.
    async fn update_melt_quote_request_lookup_id(
        &mut self,
        quote: &mut Acquired<mint::MeltQuote>,
        new_request_lookup_id: &PaymentIdentifier,
    ) -> Result<(), Self::Err>;

    /// Update [`mint::MeltQuote`] state.
    ///
    /// Requires an [`Acquired`] melt quote to ensure the row is locked before modification.
    /// Returns the previous state.
    async fn update_melt_quote_state(
        &mut self,
        quote: &mut Acquired<mint::MeltQuote>,
        new_state: MeltQuoteState,
        payment_proof: Option<String>,
    ) -> Result<MeltQuoteState, Self::Err>;

    /// Get all [`MintMintQuote`]s and lock it for update in this transaction
    async fn get_mint_quote_by_request(
        &mut self,
        request: &str,
    ) -> Result<Option<Acquired<MintMintQuote>>, Self::Err>;

    /// Get all [`MintMintQuote`]s
    async fn get_mint_quote_by_request_lookup_id(
        &mut self,
        request_lookup_id: &PaymentIdentifier,
    ) -> Result<Option<Acquired<MintMintQuote>>, Self::Err>;
}

/// Mint Quote Database trait
#[async_trait]
pub trait QuotesDatabase {
    /// Mint Quotes Database Error
    type Err: Into<Error> + From<Error>;

    /// Get [`MintMintQuote`]
    async fn get_mint_quote(&self, quote_id: &QuoteId) -> Result<Option<MintMintQuote>, Self::Err>;

    /// Atomically claim a payment backend status check for a mint quote.
    ///
    /// Returns `true` when `last_checked` was updated, or `false` when another check occurred
    /// within `min_interval` seconds.
    async fn try_update_mint_quote_last_checked(
        &self,
        quote_id: &QuoteId,
        last_checked: u64,
        min_interval: u64,
    ) -> Result<bool, Self::Err>;

    /// Get multiple [`MintMintQuote`]s by their IDs.
    ///
    /// Returns results in the same order as the input IDs, with `None` for any IDs not found.
    async fn get_mint_quotes_by_ids(
        &self,
        quote_ids: &[QuoteId],
    ) -> Result<Vec<Option<MintMintQuote>>, Self::Err>;

    /// Get all [`MintMintQuote`]s
    async fn get_mint_quote_by_request(
        &self,
        request: &str,
    ) -> Result<Option<MintMintQuote>, Self::Err>;
    /// Get all [`MintMintQuote`]s
    async fn get_mint_quote_by_request_lookup_id(
        &self,
        request_lookup_id: &PaymentIdentifier,
    ) -> Result<Option<MintMintQuote>, Self::Err>;
    /// Get Mint Quotes
    async fn get_mint_quotes(&self) -> Result<Vec<MintMintQuote>, Self::Err>;
    /// Get [`mint::MeltQuote`]
    async fn get_melt_quote(
        &self,
        quote_id: &QuoteId,
    ) -> Result<Option<mint::MeltQuote>, Self::Err>;
    /// Get all [`mint::MeltQuote`]s
    async fn get_melt_quotes(&self) -> Result<Vec<mint::MeltQuote>, Self::Err>;

    /// The mint quotes that received no payment and expired before `expired_before`,
    /// ordered by expiry and then id, strictly after the `after` position.
    ///
    /// A quote without an expiry (stored as 0) is never returned. The caller
    /// pages with the last returned (expiry, id) pair.
    async fn get_unpaid_mint_quotes_expired_before(
        &self,
        expired_before: u64,
        after: Option<(u64, QuoteId)>,
        limit: u64,
    ) -> Result<Vec<MintMintQuote>, Self::Err>;

    /// Count the mint quotes of `methods` that received no payment and
    /// expire after `now`.
    async fn count_unexpired_unpaid_mint_quotes(
        &self,
        now: u64,
        methods: MintQuoteMethods<'_>,
    ) -> Result<u64, Self::Err>;

    /// The melt outflow of `unit`: the amount plus the fee reserve of each
    /// pending or unknown melt quote, and of each melt quote paid at or after
    /// `since`.
    async fn melt_outflow_since(&self, unit: &CurrencyUnit, since: u64) -> Result<u64, Self::Err>;
}

/// Mint Proof Transaction trait
#[async_trait]
pub trait ProofsTransaction {
    /// Mint Proof Database Error
    type Err: Into<Error> + From<Error>;

    /// Add  [`Proofs`]
    ///
    /// Adds proofs to the database. The database should error if the proof already exits, with a
    /// `AttemptUpdateSpentProof` if the proof is already spent or a `Duplicate` error otherwise.
    async fn add_proofs(
        &mut self,
        proof: Proofs,
        quote_id: Option<QuoteId>,
        operation: &Operation,
    ) -> Result<Acquired<ProofsWithState>, Self::Err>;

    /// Updates the proofs to the given state in the database.
    ///
    /// Also updates the `state` field on the [`ProofsWithState`] wrapper to reflect
    /// the new state after the database update succeeds.
    async fn update_proofs_state(
        &mut self,
        proofs: &mut Acquired<ProofsWithState>,
        new_state: State,
    ) -> Result<(), Self::Err>;

    /// get proofs states
    async fn get_proofs(
        &mut self,
        ys: &[PublicKey],
    ) -> Result<Acquired<ProofsWithState>, Self::Err>;

    /// Remove [`Proofs`]
    async fn remove_proofs(
        &mut self,
        ys: &[PublicKey],
        quote_id: Option<QuoteId>,
    ) -> Result<(), Self::Err>;

    /// Get ys by quote id
    async fn get_proof_ys_by_quote_id(
        &mut self,
        quote_id: &QuoteId,
    ) -> Result<Vec<PublicKey>, Self::Err>;

    /// Get proof ys by operation id
    async fn get_proof_ys_by_operation_id(
        &mut self,
        operation_id: &uuid::Uuid,
    ) -> Result<Vec<PublicKey>, Self::Err>;
}

/// Mint Proof Database trait
#[async_trait]
pub trait ProofsDatabase {
    /// Mint Proof Database Error
    type Err: Into<Error> + From<Error>;

    /// Get [`Proofs`] by ys
    async fn get_proofs_by_ys(&self, ys: &[PublicKey]) -> Result<Vec<Option<Proof>>, Self::Err>;
    /// Get ys by quote id
    async fn get_proof_ys_by_quote_id(
        &self,
        quote_id: &QuoteId,
    ) -> Result<Vec<PublicKey>, Self::Err>;
    /// Get [`Proofs`] state
    async fn get_proofs_states(&self, ys: &[PublicKey]) -> Result<Vec<Option<State>>, Self::Err>;

    /// Get [`Proofs`] by state
    async fn get_proofs_by_keyset_id(
        &self,
        keyset_id: &Id,
    ) -> Result<(Proofs, Vec<Option<State>>), Self::Err>;

    /// Get total proofs redeemed by keyset id
    async fn get_total_redeemed(&self) -> Result<HashMap<Id, Amount>, Self::Err>;

    /// Get proof ys by operation id
    async fn get_proof_ys_by_operation_id(
        &self,
        operation_id: &uuid::Uuid,
    ) -> Result<Vec<PublicKey>, Self::Err>;
}

#[async_trait]
/// Mint Signatures Transaction trait
pub trait SignaturesTransaction {
    /// Mint Signature Database Error
    type Err: Into<Error> + From<Error>;

    /// Add [`BlindSignature`]
    async fn add_blind_signatures(
        &mut self,
        blinded_messages: &[PublicKey],
        blind_signatures: &[BlindSignature],
        quote_id: Option<QuoteId>,
    ) -> Result<(), Self::Err>;

    /// Get [`BlindSignature`]s
    async fn get_blind_signatures(
        &mut self,
        blinded_messages: &[PublicKey],
    ) -> Result<Vec<Option<BlindSignature>>, Self::Err>;
}

/// The payment methods of the mint quotes that a count includes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MintQuoteMethods<'a> {
    /// Only the quotes of this method
    Only(&'a PaymentMethod),
    /// The quotes of every method except this one
    Except(&'a PaymentMethod),
}

/// The issued and redeemed totals of one keyset, with the condition that it
/// pays out on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeysetTotals {
    /// Keyset [`Id`]
    pub keyset_id: Id,
    /// Total amount issued
    pub issued: Amount,
    /// Total amount redeemed
    pub redeemed: Amount,
    /// The condition of a conditional keyset
    pub condition: Option<KeysetCondition>,
}

/// The condition that a conditional keyset pays out on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeysetCondition {
    /// Condition identifier
    pub condition_id: String,
    /// The outcomes that the keyset covers
    pub outcome_collection: String,
    /// The winning outcome of an attested enum condition. A numeric condition
    /// has none: its result is a value.
    pub winning_outcome: Option<String>,
}

#[async_trait]
/// Mint Signatures Database trait
pub trait SignaturesDatabase {
    /// Mint Signature Database Error
    type Err: Into<Error> + From<Error>;

    /// Get [`BlindSignature`]s
    async fn get_blind_signatures(
        &self,
        blinded_messages: &[PublicKey],
    ) -> Result<Vec<Option<BlindSignature>>, Self::Err>;

    /// Get [`BlindSignature`]s for keyset_id
    async fn get_blind_signatures_for_keyset(
        &self,
        keyset_id: &Id,
    ) -> Result<Vec<BlindSignature>, Self::Err>;

    /// Get [`BlindSignature`]s for quote
    async fn get_blind_signatures_for_quote(
        &self,
        quote_id: &QuoteId,
    ) -> Result<Vec<BlindSignature>, Self::Err>;

    /// Get total amount issued by keyset id
    async fn get_total_issued(&self) -> Result<HashMap<Id, Amount>, Self::Err>;

    /// Get the totals of every keyset with tokens, in one read.
    async fn get_keyset_totals(&self) -> Result<Vec<KeysetTotals>, Self::Err>;

    /// Get blinded secrets (B values) by operation id
    async fn get_blinded_secrets_by_operation_id(
        &self,
        operation_id: &uuid::Uuid,
    ) -> Result<Vec<PublicKey>, Self::Err>;
}

#[async_trait]
/// Saga Transaction trait
pub trait SagaTransaction {
    /// Saga Database Error
    type Err: Into<Error> + From<Error>;

    /// Get saga by operation_id
    async fn get_saga(
        &mut self,
        operation_id: &uuid::Uuid,
    ) -> Result<Option<mint::Saga>, Self::Err>;

    /// Get a saga by operation ID and mark it as acquired for mutation.
    ///
    /// Implementations must lock the returned row for the lifetime of the
    /// transaction. Saga mutation methods require this marker so callers
    /// cannot update a stale snapshot loaded outside the transaction.
    async fn get_saga_for_update(
        &mut self,
        operation_id: &uuid::Uuid,
    ) -> Result<Option<Acquired<mint::Saga>>, Self::Err>;

    /// Add saga
    async fn add_saga(&mut self, saga: &mint::Saga) -> Result<(), Self::Err>;

    /// Update the state of an acquired saga.
    async fn update_acquired_saga(
        &mut self,
        saga: &mut Acquired<mint::Saga>,
        new_state: mint::SagaStateEnum,
    ) -> Result<(), Self::Err>;

    /// Update an acquired saga state and optional finalization metadata.
    async fn update_acquired_saga_with_finalization_data(
        &mut self,
        saga: &mut Acquired<mint::Saga>,
        new_state: mint::SagaStateEnum,
        finalization_data: Option<&mint::MeltFinalizationData>,
    ) -> Result<(), Self::Err>;

    /// Delete saga
    async fn delete_saga(&mut self, operation_id: &uuid::Uuid) -> Result<(), Self::Err>;
}

#[async_trait]
/// Saga Database trait
pub trait SagaDatabase {
    /// Saga Database Error
    type Err: Into<Error> + From<Error>;

    /// Get the melt saga associated with a melt quote id
    async fn get_melt_saga_by_quote_id(
        &self,
        quote_id: &QuoteId,
    ) -> Result<Option<mint::Saga>, Self::Err>;

    /// Get all incomplete sagas for a given operation kind
    async fn get_incomplete_sagas(
        &self,
        operation_kind: mint::OperationKind,
    ) -> Result<Vec<mint::Saga>, Self::Err>;
}

#[async_trait]
/// Completed Operations Transaction trait
pub trait CompletedOperationsTransaction {
    /// Completed Operations Database Error
    type Err: Into<Error> + From<Error>;

    /// Add completed operation
    async fn add_completed_operation(
        &mut self,
        operation: &mint::Operation,
        fee_by_keyset: &std::collections::HashMap<crate::nuts::Id, crate::Amount>,
    ) -> Result<(), Self::Err>;
}

#[async_trait]
/// Completed Operations Database trait
pub trait CompletedOperationsDatabase {
    /// Completed Operations Database Error
    type Err: Into<Error> + From<Error>;

    /// Get completed operation by operation_id
    async fn get_completed_operation(
        &self,
        operation_id: &uuid::Uuid,
    ) -> Result<Option<mint::Operation>, Self::Err>;

    /// Get completed operations by operation kind
    async fn get_completed_operations_by_kind(
        &self,
        operation_kind: mint::OperationKind,
    ) -> Result<Vec<mint::Operation>, Self::Err>;

    /// Get all completed operations
    async fn get_completed_operations(&self) -> Result<Vec<mint::Operation>, Self::Err>;
}

/// Conditions Database trait (NUT-CTF)
#[cfg(feature = "conditional-tokens")]
#[async_trait]
pub trait ConditionsTransaction {
    /// Conditions transaction error
    type Err: Into<Error> + From<Error>;

    /// Acquire the shared keyset writer lock before other registration writes.
    async fn acquire_conditional_keyset_write_lock(&mut self) -> Result<(), Self::Err>;

    /// Get a condition and lock it for update for the lifetime of this transaction.
    async fn get_condition_for_update(
        &mut self,
        condition_id: &str,
    ) -> Result<Option<Acquired<StoredCondition>>, Self::Err>;

    /// Record a validated first oracle result while holding the condition lock.
    async fn record_condition_attestation(
        &mut self,
        condition: &Acquired<StoredCondition>,
        winning_outcome: &str,
        attested_at: u64,
        oracle_sigs: &[cashu::nuts::nut_ctf::OracleSig],
    ) -> Result<bool, Self::Err>;

    /// Add a stored condition in the current transaction.
    async fn add_condition(&mut self, condition: StoredCondition) -> Result<(), Self::Err>;

    /// Add or update a root conditional keyset row in the current transaction.
    /// It fails, and changes nothing, when the ID belongs to a nested keyset; it
    /// never changes the depth of a row.
    async fn add_conditional_keyset(
        &mut self,
        keyset_info: MintKeySetInfo,
        created_at: u64,
    ) -> Result<(), Self::Err>;

    /// Get the active conditional keyset, root or nested, of an outcome
    /// collection ID, as [`ConditionsDatabase::get_conditional_keyset_by_collection_id`]
    /// does, inside the current transaction.
    async fn get_conditional_keyset_by_collection_id(
        &mut self,
        outcome_collection_id: &str,
    ) -> Result<Option<StoredConditionalKeyset>, Self::Err>;

    /// Add a nested conditional keyset and its components in the current
    /// transaction. The row takes `nested_collection_id` as its
    /// `outcome_collection_id` and the first component as its condition and
    /// outcome collection. Rejects fewer than two components, a condition ID,
    /// component collection ID or `nested_collection_id` that is not 64
    /// lowercase hexadecimal characters, components not in strictly ascending
    /// condition ID order, unregistered conditions, and a keyset ID that
    /// exists: the row is inserted, never updated.
    ///
    /// The caller MUST roll back the transaction on any error. A failed
    /// statement aborts a PostgreSQL transaction but not a SQLite one, so a
    /// commit after an error could keep a partial write.
    async fn add_nested_conditional_keyset(
        &mut self,
        keyset_info: MintKeySetInfo,
        nested_collection_id: &str,
        components: &[NestedComponent],
        created_at: u64,
    ) -> Result<(), Self::Err>;
}

/// Conditions Database trait (NUT-CTF)
#[cfg(feature = "conditional-tokens")]
#[async_trait]
pub trait ConditionsDatabase {
    /// Conditions Database Error
    type Err: Into<Error> + From<Error>;

    /// Whether this backend applies condition filters before keyset paging.
    /// Custom backends stay fail closed until they implement scoped paging.
    fn supports_condition_keyset_filter(&self) -> bool {
        false
    }

    /// Add a stored condition
    async fn add_condition(&self, condition: StoredCondition) -> Result<(), Self::Err>;

    /// Get a condition by condition_id
    async fn get_condition(&self, condition_id: &str)
        -> Result<Option<StoredCondition>, Self::Err>;

    /// Get all conditions, with optional cursor-based pagination and status filter
    async fn get_conditions(
        &self,
        since: Option<u64>,
        limit: Option<u64>,
        status: &[String],
    ) -> Result<Vec<StoredCondition>, Self::Err>;

    /// Read conditions strictly after a registration timestamp and identifier.
    async fn get_conditions_page(
        &self,
        since: Option<u64>,
        limit: Option<u64>,
        status: &[String],
        after: Option<&(u64, String)>,
    ) -> Result<Vec<StoredCondition>, Self::Err>;

    /// Get active outcome keysets for a bounded set of conditions in one read.
    async fn get_conditional_keysets_for_conditions(
        &self,
        condition_ids: &[String],
    ) -> Result<HashMap<String, HashMap<String, Id>>, Self::Err>;

    /// Read conditional keysets strictly after a registration timestamp and identifier.
    /// A nested keyset has its `components` and no `condition_id` or
    /// `outcome_collection`.
    async fn get_conditional_keyset_infos_page(
        &self,
        since: Option<u64>,
        limit: Option<u64>,
        active: Option<bool>,
        after: Option<&(u64, String)>,
    ) -> Result<Vec<cashu::nuts::nut_ctf::ConditionalKeySetInfo>, Self::Err>;

    /// Read conditional keysets with an optional exact condition filter. The
    /// filter selects a nested keyset for each of its conditions.
    /// Backends that do not implement condition-scoped paging keep supporting
    /// legacy unscoped requests and fail closed for scoped requests.
    async fn get_conditional_keyset_infos_page_with_condition(
        &self,
        since: Option<u64>,
        limit: Option<u64>,
        active: Option<bool>,
        condition_id: Option<&str>,
        after: Option<&(u64, String)>,
    ) -> Result<Vec<cashu::nuts::nut_ctf::ConditionalKeySetInfo>, Self::Err> {
        if condition_id.is_some() {
            return Err(Error::Internal(
                "Condition-scoped keyset paging is not supported by this backend".to_string(),
            )
            .into());
        }
        self.get_conditional_keyset_infos_page(since, limit, active, after)
            .await
    }

    /// Update condition attestation state.
    /// Only succeeds if current status is 'pending' (first-write-wins).
    /// Returns true if the update was applied, false if already attested.
    async fn update_condition_attestation(
        &self,
        condition_id: &str,
        status: &str,
        winning_outcome: Option<&str>,
        attested_at: Option<u64>,
        oracle_sigs: &[cashu::nuts::nut_ctf::OracleSig],
    ) -> Result<bool, Self::Err>;

    /// Get active conditional keysets for a condition (mapping outcome_collection → keyset id).
    async fn get_conditional_keysets_for_condition(
        &self,
        condition_id: &str,
    ) -> Result<HashMap<String, Id>, Self::Err>;

    /// Get every conditional keyset registered for one condition.
    ///
    /// Unlike the outcome-to-active-keyset map, this preserves rotated
    /// historical rows needed for lifecycle-bound calculations.
    async fn get_conditional_keyset_infos_for_condition(
        &self,
        condition_id: &str,
    ) -> Result<Vec<MintKeySetInfo>, Self::Err>;

    /// Get all conditional keyset infos (for GET /v1/conditional_keysets)
    async fn get_all_conditional_keyset_infos(
        &self,
        since: Option<u64>,
        limit: Option<u64>,
        active: Option<bool>,
    ) -> Result<Vec<cashu::nuts::nut_ctf::ConditionalKeySetInfo>, Self::Err>;

    /// Get condition info for a specific keyset ID
    /// Returns (condition_id, outcome_collection, outcome_collection_id) if this is a conditional keyset
    ///
    /// For a nested keyset it returns the condition and outcome collection of
    /// its first component with the nested collection ID. That is not "the
    /// condition" of the keyset: a nested keyset belongs to no single condition.
    /// Use [`Self::get_conditional_keyset_components`] to read its components.
    async fn get_condition_for_keyset(
        &self,
        keyset_id: &Id,
    ) -> Result<Option<(String, String, String)>, Self::Err>;

    /// Get the components of a conditional keyset in ascending condition ID
    /// order: one for a root keyset, `None` for a keyset that is not conditional.
    async fn get_conditional_keyset_components(
        &self,
        keyset_id: &Id,
    ) -> Result<Option<Vec<NestedComponent>>, Self::Err>;

    /// Get the active conditional keyset, root or nested, of an outcome
    /// collection ID.
    async fn get_conditional_keyset_by_collection_id(
        &self,
        outcome_collection_id: &str,
    ) -> Result<Option<StoredConditionalKeyset>, Self::Err>;
}

/// Durable terminal outcomes for multi-party CTF settlement.
#[cfg(feature = "conditional-tokens")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtfSettlementReplay {
    /// The settlement committed with this exact response.
    Committed(CtfSettlementResponse),
    /// The mint rejected the first commit after this authorization cutoff.
    RejectedAfterCutoff {
        /// The earliest authorization expiry in the request.
        cutoff: u64,
    },
    /// The mint refused the request because outputs are signed or pending in
    /// another operation. The request can never commit.
    RejectedOutputConflict {
        /// The state of every request output, in request order.
        record: OutputConflictRecord,
        /// The earliest `PAY_TO_UNLOCK` expiry in the request. Only a request
        /// with such an input gets a record, so the record always ends.
        cutoff: u64,
    },
}

/// Atomic idempotency records for multi-party CTF settlement.
#[cfg(feature = "conditional-tokens")]
#[async_trait]
pub trait CtfSettlementReplayTransaction {
    /// Database error.
    type Err: Into<Error> + From<Error>;

    /// Read a terminal settlement outcome inside the current transaction.
    async fn get_ctf_settlement_replay(
        &mut self,
        request_digest: CanonicalHash,
    ) -> Result<Option<CtfSettlementReplay>, Self::Err>;

    /// Persist the exact response after its swap operation has completed.
    async fn add_ctf_settlement_replay(
        &mut self,
        request_digest: CanonicalHash,
        operation_id: &uuid::Uuid,
        response: &CtfSettlementResponse,
    ) -> Result<(), Self::Err>;

    /// Persist a terminal cutoff rejection without settlement mutations.
    async fn add_ctf_settlement_rejection(
        &mut self,
        request_digest: CanonicalHash,
        cutoff: u64,
    ) -> Result<(), Self::Err>;

    /// Read whether each output is signed, pending, or unknown to the mint.
    ///
    /// The result has one entry for each blinded secret, in the same order.
    async fn get_ctf_output_states(
        &mut self,
        blinded_secrets: &[PublicKey],
    ) -> Result<Vec<Option<OutputConflictState>>, Self::Err>;

    /// Persist that a request can never commit because of output conflicts.
    async fn add_ctf_settlement_output_conflict(
        &mut self,
        request_digest: CanonicalHash,
        record: &OutputConflictRecord,
        cutoff: u64,
    ) -> Result<(), Self::Err>;

    /// Count the output conflict records whose cutoff is after `expired_at`.
    ///
    /// The count takes no lock, so it does not see a record that another
    /// open transaction adds.
    async fn count_ctf_settlement_output_conflicts(
        &mut self,
        expired_at: u64,
    ) -> Result<u64, Self::Err>;

    /// Delete at most `limit` output conflict records whose cutoff is at or
    /// before `expired_at`, oldest first, and return the number deleted.
    async fn delete_expired_ctf_settlement_output_conflicts(
        &mut self,
        expired_at: u64,
        limit: u64,
    ) -> Result<u64, Self::Err>;

    /// Count the cutoff rejections whose cutoff is after `expired_at`.
    ///
    /// The count takes no lock, so it does not see a rejection that another
    /// open transaction adds.
    async fn count_ctf_settlement_rejections(&mut self, expired_at: u64) -> Result<u64, Self::Err>;

    /// Delete at most `limit` cutoff rejections whose cutoff is at or before
    /// `expired_at`, oldest first, and return the number deleted.
    ///
    /// A committed outcome is never deleted. Without it, its identical request
    /// would get the expiry refusal after the cutoff, as if it did not commit.
    async fn delete_expired_ctf_settlement_rejections(
        &mut self,
        expired_at: u64,
        limit: u64,
    ) -> Result<u64, Self::Err>;
}

/// Read-only idempotency lookup for multi-party CTF settlement.
#[cfg(feature = "conditional-tokens")]
#[async_trait]
pub trait CtfSettlementReplayDatabase {
    /// Database error.
    type Err: Into<Error> + From<Error>;

    /// Read the terminal settlement outcome for a request digest.
    async fn get_ctf_settlement_replay(
        &self,
        request_digest: CanonicalHash,
    ) -> Result<Option<CtfSettlementReplay>, Self::Err>;
}

/// Base database writer
///
/// Quote advisory locks coordinate transactional quote updates. Callers must
/// acquire all quote locks before taking row locks, and implementations must
/// acquire a batch in stable order. Locks are held until the transaction
/// commits or rolls back.
#[async_trait]
#[cfg(not(feature = "conditional-tokens"))]
pub trait Transaction<Error>:
    DbTransactionFinalizer<Err = Error>
    + QuotesTransaction<Err = Error>
    + SignaturesTransaction<Err = Error>
    + ProofsTransaction<Err = Error>
    + KVStoreTransaction<Error>
    + SagaTransaction<Err = Error>
    + CompletedOperationsTransaction<Err = Error>
{
    /// Lock quote identifiers before row locks.
    async fn lock_quotes(&mut self, _quote_ids: &[QuoteId]) -> Result<bool, Error> {
        Ok(false)
    }
}

/// Base database writer with NUT-CTF condition registration writes.
#[cfg(feature = "conditional-tokens")]
#[async_trait]
pub trait Transaction<Error>:
    DbTransactionFinalizer<Err = Error>
    + QuotesTransaction<Err = Error>
    + SignaturesTransaction<Err = Error>
    + ProofsTransaction<Err = Error>
    + KVStoreTransaction<Error>
    + SagaTransaction<Err = Error>
    + CompletedOperationsTransaction<Err = Error>
    + ConditionsTransaction<Err = Error>
    + CtfSettlementReplayTransaction<Err = Error>
{
    /// Lock a set of quote identifiers for this transaction.
    ///
    /// Returns `true` when the backend acquired a cross-process lock. Backends
    /// without quote advisory locks return `false`.
    async fn lock_quotes(&mut self, _quote_ids: &[QuoteId]) -> Result<bool, Error> {
        Ok(false)
    }
}

/// Mint Database trait
#[cfg(not(feature = "conditional-tokens"))]
#[async_trait]
pub trait Database<Error>:
    KVStoreDatabase<Err = Error>
    + QuotesDatabase<Err = Error>
    + ProofsDatabase<Err = Error>
    + SignaturesDatabase<Err = Error>
    + SagaDatabase<Err = Error>
    + CompletedOperationsDatabase<Err = Error>
{
    /// Begins a transaction
    async fn begin_transaction(&self) -> Result<Box<dyn Transaction<Error> + Send + Sync>, Error>;
}

/// Mint Database trait (with conditional tokens support)
#[cfg(feature = "conditional-tokens")]
#[async_trait]
pub trait Database<Error>:
    KVStoreDatabase<Err = Error>
    + QuotesDatabase<Err = Error>
    + ProofsDatabase<Err = Error>
    + SignaturesDatabase<Err = Error>
    + SagaDatabase<Err = Error>
    + CompletedOperationsDatabase<Err = Error>
    + ConditionsDatabase<Err = Error>
    + CtfSettlementReplayDatabase<Err = Error>
{
    /// Begins a transaction
    async fn begin_transaction(&self) -> Result<Box<dyn Transaction<Error> + Send + Sync>, Error>;
}

/// Type alias for Mint Database
pub type DynMintDatabase = std::sync::Arc<dyn Database<Error> + Send + Sync>;

/// Type alias for Mint Transaction
pub type DynMintTransaction = Box<dyn Transaction<Error> + Send + Sync>;

#[cfg(all(test, feature = "conditional-tokens"))]
mod condition_filter_capability_tests {
    use super::{ConditionsDatabase, Error};
    use crate::mint::{MintKeySetInfo, StoredCondition, StoredConditionalKeyset};
    use crate::nuts::nut_ctf::{ConditionalKeySetInfo, NestedComponent};
    use crate::nuts::Id;
    use std::collections::HashMap;

    struct LegacyConditionsBackend;

    #[async_trait::async_trait]
    impl ConditionsDatabase for LegacyConditionsBackend {
        type Err = Error;

        async fn add_condition(&self, _: StoredCondition) -> Result<(), Self::Err> {
            unreachable!()
        }

        async fn get_condition(&self, _: &str) -> Result<Option<StoredCondition>, Self::Err> {
            unreachable!()
        }

        async fn get_conditions(
            &self,
            _: Option<u64>,
            _: Option<u64>,
            _: &[String],
        ) -> Result<Vec<StoredCondition>, Self::Err> {
            unreachable!()
        }

        async fn get_conditions_page(
            &self,
            _: Option<u64>,
            _: Option<u64>,
            _: &[String],
            _: Option<&(u64, String)>,
        ) -> Result<Vec<StoredCondition>, Self::Err> {
            unreachable!()
        }

        async fn get_conditional_keysets_for_conditions(
            &self,
            _: &[String],
        ) -> Result<HashMap<String, HashMap<String, Id>>, Self::Err> {
            unreachable!()
        }

        async fn get_conditional_keyset_infos_page(
            &self,
            _: Option<u64>,
            _: Option<u64>,
            _: Option<bool>,
            _: Option<&(u64, String)>,
        ) -> Result<Vec<ConditionalKeySetInfo>, Self::Err> {
            unreachable!()
        }

        async fn update_condition_attestation(
            &self,
            _: &str,
            _: &str,
            _: Option<&str>,
            _: Option<u64>,
            _: &[crate::nuts::nut_ctf::OracleSig],
        ) -> Result<bool, Self::Err> {
            unreachable!()
        }

        async fn get_conditional_keysets_for_condition(
            &self,
            _: &str,
        ) -> Result<HashMap<String, Id>, Self::Err> {
            unreachable!()
        }

        async fn get_conditional_keyset_infos_for_condition(
            &self,
            _: &str,
        ) -> Result<Vec<MintKeySetInfo>, Self::Err> {
            unreachable!()
        }

        async fn get_all_conditional_keyset_infos(
            &self,
            _: Option<u64>,
            _: Option<u64>,
            _: Option<bool>,
        ) -> Result<Vec<ConditionalKeySetInfo>, Self::Err> {
            unreachable!()
        }

        async fn get_condition_for_keyset(
            &self,
            _: &Id,
        ) -> Result<Option<(String, String, String)>, Self::Err> {
            unreachable!()
        }

        async fn get_conditional_keyset_components(
            &self,
            _: &Id,
        ) -> Result<Option<Vec<NestedComponent>>, Self::Err> {
            unreachable!()
        }

        async fn get_conditional_keyset_by_collection_id(
            &self,
            _: &str,
        ) -> Result<Option<StoredConditionalKeyset>, Self::Err> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn legacy_backend_does_not_advertise_or_emulate_scoped_paging() {
        let backend = LegacyConditionsBackend;
        assert!(!backend.supports_condition_keyset_filter());
        let error = backend
            .get_conditional_keyset_infos_page_with_condition(
                None,
                Some(1),
                None,
                Some(&"ab".repeat(32)),
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Internal(_)));
    }
}
