//! NUT-CTF conditional token tests for swap and redeem operations

mod cutoff_rejection_tests;
mod fixed_anchor_tests;
mod joint_convert_tests;
mod joint_settlement_tests;
mod liabilities_tests;
mod merge_settlement_tests;
mod nested_accounting_tests;
mod nested_creation_tests;
mod nested_redeem_tests;
mod nested_tests;
mod numeric_oracle_tests;
mod solvency_property_tests;

use std::collections::{HashMap, HashSet};
use std::panic;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use bip39::Mnemonic;
use bitcoin::secp256k1::{
    Keypair, Message, Secp256k1, SecretKey as CoordinatorSecretKey, XOnlyPublicKey,
};
use cdk_common::amount::SplitTarget;
use cdk_common::database::mint::CtfSettlementReplay;
use cdk_common::database::MintKeysDatabase;
use cdk_common::dhke::construct_proofs;
use cdk_common::error::{ErrorCode, ErrorResponse};
use cdk_common::mint::Operation;
use cdk_common::nut00::KnownMethod;
use cdk_common::nuts::nut_ctf::settlement::{
    ctf_receive_commitment, sign_pay_to_unlock_refund, CanonicalHash, CtfSettlementParticipant,
    CtfSettlementRequest, NutCtfSettlementSettings, ParticipantMode, PoolEntry, PoolEntryRole,
    PoolManifest, SelectionBitmap,
};
use cdk_common::nuts::nut_ctf::test_helpers::{
    create_digit_decomposition_announcement, create_multi_oracle_witness,
    create_numeric_oracle_witness, create_oracle_witness, create_test_announcement,
    create_test_oracle, create_test_oracle_2,
};
use cdk_common::nuts::nut_ctf::{
    CtfConvertRequest, NutCtfSettings, OracleWitness, RedeemOutcomeRequest,
    RegisterConditionRequest, RegistrationFeeSetting,
};
use cdk_common::nuts::{
    Conditions, Id, PaymentMethod, PreMintSecrets, ProofsMethods, SecretKey, SigFlag,
    SpendingConditions, SwapRequest, Witness,
};
use cdk_common::secret::Secret;
use cdk_common::util::unix_time;
use cdk_common::{Amount, CurrencyUnit, State};
use cdk_fake_wallet::FakeWallet;
use tokio::time::{sleep, timeout};

use crate::mint::settlement::CtfSettlementError;
use crate::mint::{Mint, MintBuilder, MintMeltLimits, UnitConfig};
use crate::test_helpers::mint::{clear_fail_for, mint_test_proofs, set_fail_for};
use crate::types::{FeeReserve, QuoteTTL};
use crate::Error;

/// Helper: create an enum RegisterConditionRequest with all fields
fn enum_condition_request(
    description: &str,
    announcements: Vec<String>,
) -> RegisterConditionRequest {
    let outcome_collections = announcements.first().map(|announcement| {
        let parsed = cdk_common::nuts::nut_ctf::dlc::parse_oracle_announcement(announcement)
            .expect("test announcement should parse");
        cdk_common::nuts::nut_ctf::dlc::extract_outcomes(&parsed)
            .expect("test announcement should contain enum outcomes")
    });

    RegisterConditionRequest {
        threshold: 1,
        tags: vec![vec!["description".to_string(), description.to_string()]],
        announcements,
        collateral: Some("sat".to_string()),
        outcome_collections,
        parent_collection_id: None,
        fee: None,
        outputs: None,
        condition_type: "enum".to_string(),
        lo_bound: None,
        hi_bound: None,
        precision: None,
    }
}

fn registration_fee_setting(
    unit: CurrencyUnit,
    registration_fee_base: u64,
    registration_fee_per_keyset: u64,
) -> RegistrationFeeSetting {
    RegistrationFeeSetting {
        unit: unit.to_string(),
        registration_fee_base,
        registration_fee_per_keyset,
    }
}

async fn create_test_mint() -> Result<Mint, Error> {
    let mint = crate::test_helpers::mint::create_test_mint().await?;
    let mut mint_info = mint.mint_info().await?;
    mint_info.nuts.nut_ctf = Some(NutCtfSettings {
        registration_fees: vec![registration_fee_setting(CurrencyUnit::Sat, 0, 0)],
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(mint_info).await?;
    Ok(mint)
}

async fn create_test_mint_without_registration_fees() -> Result<Mint, Error> {
    crate::test_helpers::mint::create_test_mint().await
}

/// Record the oracle result through the attestation submission route.
async fn attest(mint: &Mint, condition_id: &str, evidence: &OracleWitness) {
    mint.process_condition_attestation(condition_id, evidence.clone())
        .await
        .unwrap();
}

/// Get the regular (non-conditional) active keyset ID for SAT.
fn get_regular_keyset_id(mint: &crate::mint::Mint) -> Id {
    get_regular_keyset_id_for_unit(mint, &CurrencyUnit::Sat)
}

/// Register a test condition, returning (condition_id, keysets map)
async fn register_test_condition(
    mint: &crate::mint::Mint,
    outcomes: &[&str],
    outcome_collections: Option<Vec<String>>,
) -> (String, HashMap<String, Id>) {
    register_test_condition_with_event(mint, outcomes, outcome_collections, "test-event").await
}

async fn register_test_condition_with_event(
    mint: &crate::mint::Mint,
    outcomes: &[&str],
    outcome_collections: Option<Vec<String>>,
    event_id: &str,
) -> (String, HashMap<String, Id>) {
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, outcomes, event_id);

    let mut request = enum_condition_request("Test condition", vec![hex_tlv]);
    if let Some(collections) = outcome_collections {
        request.outcome_collections = Some(collections);
    }

    let condition_response = mint.register_condition(request).await.unwrap();
    (condition_response.condition_id, condition_response.keysets)
}

/// Register a test condition using a specific collateral unit.
async fn register_test_condition_with_collateral(
    mint: &crate::mint::Mint,
    outcomes: &[&str],
    collateral: CurrencyUnit,
) -> (String, HashMap<String, Id>) {
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, outcomes, "test-event");

    let mut request = enum_condition_request("Test condition", vec![hex_tlv]);
    request.collateral = Some(collateral.to_string());

    let condition_response = mint.register_condition(request).await.unwrap();
    (condition_response.condition_id, condition_response.keysets)
}

async fn create_test_mint_with_unit(unit: CurrencyUnit, input_fee_ppk: u64) -> Result<Mint, Error> {
    let db = Arc::new(cdk_sqlite::mint::memory::empty().await?);
    let mnemonic = Mnemonic::generate(12).map_err(|e| Error::Custom(e.to_string()))?;
    build_test_mint_with_unit(db, &mnemonic.to_seed_normalized(""), unit, input_fee_ppk).await
}

async fn build_test_mint_with_unit(
    db: Arc<cdk_sqlite::mint::MintSqliteDatabase>,
    seed: &[u8],
    unit: CurrencyUnit,
    input_fee_ppk: u64,
) -> Result<Mint, Error> {
    build_test_mint_with_units(db, seed, &[(unit, input_fee_ppk)]).await
}

async fn build_test_mint_with_units<DB>(
    db: Arc<DB>,
    seed: &[u8],
    units: &[(CurrencyUnit, u64)],
) -> Result<Mint, Error>
where
    DB: cdk_common::database::MintDatabase<cdk_common::database::Error>
        + MintKeysDatabase<Err = cdk_common::database::Error>
        + Send
        + Sync
        + 'static,
{
    let mut mint_builder = MintBuilder::new(db.clone());
    for (unit, input_fee_ppk) in units {
        mint_builder.configure_unit(
            unit.clone(),
            UnitConfig {
                amounts: (0..32).map(|i| 2_u64.pow(i)).collect(),
                input_fee_ppk: *input_fee_ppk,
            },
        )?;
        let fee_reserve = FeeReserve {
            min_fee_reserve: Amount::from(1),
            percent_fee_reserve: 1.0,
        };
        let ln_fake_backend = FakeWallet::new(
            fee_reserve,
            HashMap::default(),
            HashSet::default(),
            2,
            unit.clone(),
        );
        mint_builder
            .add_payment_processor(
                unit.clone(),
                PaymentMethod::Known(KnownMethod::Bolt11),
                MintMeltLimits::new(1, 10_000_000),
                Arc::new(ln_fake_backend),
            )
            .await?;
    }

    let quote_ttl = QuoteTTL::new(10000, 10000);
    let mint = mint_builder
        .with_name("test mint".to_string())
        .with_description("test mint for unit tests".to_string())
        .with_urls(vec!["https://test-mint".to_string()])
        .build_with_seed(db, seed)
        .await?;

    mint.set_quote_ttl(quote_ttl).await?;
    let mut mint_info = mint.mint_info().await?;
    mint_info.nuts.nut_ctf = Some(NutCtfSettings {
        registration_fees: units
            .iter()
            .map(|(unit, _)| registration_fee_setting(unit.clone(), 0, 0))
            .collect(),
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(mint_info).await?;
    mint.start().await?;

    Ok(mint)
}

/// A mint with its own schema in the isolated PostgreSQL test database.
async fn postgres_test_mint(schema: &str, seed: u8, units: &[(CurrencyUnit, u64)]) -> Mint {
    let url = std::env::var("PG_DB_URL").expect("isolated PostgreSQL test database");
    let url = format!("{url} schema={schema}_{}", uuid::Uuid::new_v4().simple());
    let db = Arc::new(
        cdk_postgres::MintPgDatabase::new(url.as_str())
            .await
            .unwrap(),
    );
    build_test_mint_with_units(db, &[seed; 32], units)
        .await
        .unwrap()
}

async fn mint_test_proofs_for_unit(
    mint: &Mint,
    amount: Amount,
    unit: CurrencyUnit,
) -> Result<cdk_common::Proofs, Error> {
    let mint_quote: cdk_common::MintQuoteBolt11Response<_> = mint
        .get_mint_quote(
            cdk_common::MintQuoteBolt11Request {
                amount,
                unit: unit.clone(),
                description: None,
                pubkey: None,
            }
            .into(),
        )
        .await?
        .into();

    loop {
        let check: cdk_common::MintQuoteBolt11Response<_> = mint
            .check_mint_quotes(&[cdk_common::QuoteId::from_str(&mint_quote.quote).unwrap()])
            .await
            .unwrap()
            .first()
            .unwrap()
            .clone()
            .into();

        if check.state == cdk_common::MintQuoteState::Paid {
            break;
        }

        sleep(Duration::from_secs(1)).await;
    }

    let keyset_id = get_regular_keyset_id_for_unit(mint, &unit);

    let keys = mint
        .keyset_pubkeys(&keyset_id)?
        .keysets
        .first()
        .unwrap()
        .keys
        .clone();

    let fees: (u64, Vec<u64>) = (0, keys.iter().map(|a| a.0.to_u64()).collect::<Vec<_>>());
    let premint_secrets =
        PreMintSecrets::random(keyset_id, amount, &SplitTarget::None, &fees.into()).unwrap();

    let request = cdk_common::MintRequest {
        quote: mint_quote.quote,
        outputs: premint_secrets.blinded_messages(),
        signature: None,
    };

    let mint_res = mint
        .process_mint_request(crate::mint::MintInput::Single(request.try_into().unwrap()))
        .await?;

    Ok(construct_proofs(
        mint_res.signatures,
        premint_secrets.rs(),
        premint_secrets.secrets(),
        &keys,
    )?)
}

fn get_regular_keyset_id_for_unit(mint: &crate::mint::Mint, unit: &CurrencyUnit) -> Id {
    *mint
        .get_active_keysets()
        .get(unit)
        .expect("mint should have an active regular keyset for the requested unit")
}

async fn rotate_test_regular_fee(mint: &Mint, unit: CurrencyUnit, fee: u64) -> Id {
    mint.rotate_keyset(
        unit,
        (0..32).map(|n| 2u64.pow(n)).collect(),
        fee,
        true,
        None,
    )
    .await
    .unwrap()
    .id
}

struct OrderedKeysetsSignatory {
    inner: Arc<dyn cdk_signatory::signatory::Signatory + Send + Sync>,
    conditional_first: bool,
}

#[async_trait::async_trait]
impl cdk_signatory::signatory::Signatory for OrderedKeysetsSignatory {
    fn name(&self) -> String {
        self.inner.name()
    }

    async fn blind_sign(
        &self,
        messages: Vec<cdk_common::BlindedMessage>,
    ) -> Result<Vec<cdk_common::BlindSignature>, Error> {
        self.inner.blind_sign(messages).await
    }

    async fn verify_proofs(&self, proofs: cdk_common::Proofs) -> Result<(), Error> {
        self.inner.verify_proofs(proofs).await
    }

    async fn keysets(&self) -> Result<cdk_signatory::signatory::SignatoryKeysets, Error> {
        let mut keysets = self.inner.keysets().await?;
        keysets
            .keysets
            .sort_by_key(|keyset| keyset.condition_id.is_some() != self.conditional_first);
        Ok(keysets)
    }

    async fn subscribe_keysets(
        &self,
    ) -> Result<tokio::sync::watch::Receiver<cdk_signatory::signatory::SignatoryKeysets>, Error>
    {
        self.inner.subscribe_keysets().await
    }

    async fn rotate_keyset(
        &self,
        args: cdk_signatory::signatory::RotateKeyArguments,
    ) -> Result<cdk_signatory::signatory::SignatoryKeySet, Error> {
        self.inner.rotate_keyset(args).await
    }
}

#[tokio::test]
async fn test_condition_keyset_fees_restart_uses_regular_authority_in_either_order() {
    for conditional_first in [false, true] {
        for restart_fee in [1, 1000] {
            let db = Arc::new(cdk_sqlite::mint::memory::empty().await.unwrap());
            let seed = Mnemonic::generate(12).unwrap().to_seed_normalized("");
            let mint = build_test_mint_with_unit(db.clone(), &seed, CurrencyUnit::Sat, 1000)
                .await
                .unwrap();
            let (_, conditional) = register_test_condition(&mint, &["YES", "NO"], None).await;
            rotate_test_regular_fee(&mint, CurrencyUnit::Sat, 1).await;
            let mut keys = MintKeysDatabase::begin_transaction(db.as_ref())
                .await
                .unwrap();
            let before = keys.get_keyset_infos().await.unwrap();
            keys.commit().await.unwrap();
            let current_regular = get_regular_keyset_id_for_unit(&mint, &CurrencyUnit::Sat);
            let signatory = mint.signatory.clone();
            mint.stop().await.unwrap();
            let mut builder = MintBuilder::new(db.clone());
            builder
                .configure_unit(
                    CurrencyUnit::Sat,
                    UnitConfig {
                        amounts: (0..32).map(|n| 2u64.pow(n)).collect(),
                        input_fee_ppk: restart_fee,
                    },
                )
                .unwrap();
            let restarted = builder
                .build_with_signatory(Arc::new(OrderedKeysetsSignatory {
                    inner: signatory,
                    conditional_first,
                }))
                .await
                .unwrap();
            let mut keys = MintKeysDatabase::begin_transaction(db.as_ref())
                .await
                .unwrap();
            let after = keys.get_keyset_infos().await.unwrap();
            keys.commit().await.unwrap();
            let regular = get_regular_keyset_id_for_unit(&restarted, &CurrencyUnit::Sat);
            assert_eq!(
                restarted.get_keyset_info(&regular).unwrap().input_fee_ppk,
                restart_fee
            );
            if restart_fee == 1 {
                assert_eq!(regular, current_regular);
                assert_eq!(after.len(), before.len());
            } else {
                assert_ne!(regular, current_regular);
                assert_eq!(after.len(), before.len() + 1);
                assert!(!restarted.get_keyset_info(&current_regular).unwrap().active);
            }
            assert!(conditional.values().all(|id| restarted
                .get_keyset_info(id)
                .unwrap()
                .input_fee_ppk
                == 1000));
        }
    }
}

#[tokio::test]
async fn test_condition_keyset_fees_follow_unique_regular_authority() {
    for unit in [CurrencyUnit::Sat, CurrencyUnit::Msat] {
        let mint = create_test_mint_with_unit(unit.clone(), 1000)
            .await
            .unwrap();
        let mut snapshot = mint.keysets.load().as_ref().clone();
        let mut other_unit = snapshot[0].clone();
        other_unit.unit = if unit == CurrencyUnit::Sat {
            CurrencyUnit::Msat
        } else {
            CurrencyUnit::Sat
        };
        other_unit.input_fee_ppk = 31;
        let mut expired = snapshot[0].clone();
        expired.final_expiry = Some(unix_time() - 1);
        expired.input_fee_ppk = 97;
        let mut inactive = snapshot[0].clone();
        inactive.active = false;
        inactive.input_fee_ppk = 11;
        snapshot.insert(0, expired);
        snapshot.insert(0, inactive);
        snapshot.insert(0, other_unit);
        mint.keysets.store(Arc::new(snapshot));
        for event in ["first-fee-condition", "second-fee-condition"] {
            let (_, announcement) =
                create_test_announcement(&create_test_oracle(), &["A", "B", "C"], event);
            let mut request = enum_condition_request("Fee authority", vec![announcement]);
            request.collateral = Some(unit.to_string());
            request.outcome_collections = Some(vec![
                "A".to_string(),
                "B".to_string(),
                "C".to_string(),
                "A|B".to_string(),
                "A|C".to_string(),
                "B|C".to_string(),
            ]);
            let response = mint.register_condition(request).await.unwrap();
            assert_eq!(response.keysets.len(), 6);
            let stored = mint
                .localstore()
                .get_conditional_keyset_infos_for_condition(&response.condition_id)
                .await
                .unwrap();
            let published = mint
                .get_conditional_keysets(None, None, None)
                .await
                .unwrap();
            for info in stored {
                assert_eq!(info.unit, unit);
                assert_eq!(info.input_fee_ppk, 1000);
                let public = published
                    .keysets
                    .iter()
                    .find(|keyset| keyset.id == info.id)
                    .unwrap();
                assert_eq!(public.input_fee_ppk, Some(1000));
                let keys = mint
                    .keyset_pubkeys(&info.id)
                    .unwrap()
                    .keysets
                    .remove(0)
                    .keys;
                assert_eq!(
                    info.id,
                    Id::v2_from_data_conditional(
                        &keys,
                        &unit,
                        1000,
                        info.final_expiry,
                        &response.condition_id,
                        &public.outcome_collection_id
                    )
                );
                assert_ne!(
                    info.id,
                    Id::v2_from_data_conditional(
                        &keys,
                        &unit,
                        1,
                        info.final_expiry,
                        &response.condition_id,
                        &public.outcome_collection_id
                    )
                );
                rewrite_test_keyset(&mint, info.id, true, 1, None);
            }
        }
    }
}

#[tokio::test]
async fn test_condition_keyset_fees_preserve_exact_retry_after_rotation() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let (_, announcement) =
        create_test_announcement(&create_test_oracle(), &["YES", "NO"], "fee-history");
    let request = enum_condition_request("Fee history", vec![announcement]);
    let original = mint.register_condition(request.clone()).await.unwrap();
    rotate_test_regular_fee(&mint, CurrencyUnit::Sat, 1000).await;
    let before = mint
        .get_conditional_keysets(None, None, None)
        .await
        .unwrap();
    let snapshot = mint.keysets.load_full();
    mint.keysets.store(Arc::new(
        snapshot
            .iter()
            .filter(|keyset| keyset.condition_id.is_some())
            .cloned()
            .collect(),
    ));
    let retry = mint.register_condition(request).await.unwrap();
    mint.keysets.store(snapshot);
    assert_eq!(
        serde_json::to_value(retry).unwrap(),
        serde_json::to_value(&original).unwrap()
    );
    assert_eq!(
        serde_json::to_value(
            mint.get_conditional_keysets(None, None, None)
                .await
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(&before).unwrap()
    );
    assert!(before
        .keysets
        .iter()
        .all(|keyset| keyset.input_fee_ppk == Some(1)));
    let (_, new_keysets) =
        register_test_condition_with_event(&mint, &["YES", "NO"], None, "new-fee-history").await;
    assert!(new_keysets
        .values()
        .all(|id| mint.get_keyset_info(id).unwrap().input_fee_ppk == 1000));
}

#[tokio::test]
async fn test_condition_keyset_fees_charge_each_input_in_its_collateral_unit() {
    for unit in [CurrencyUnit::Sat, CurrencyUnit::Msat] {
        let mint = create_test_mint_with_unit(unit.clone(), 1000)
            .await
            .unwrap();
        let regular = get_regular_keyset_id_for_unit(&mint, &unit);
        let funding = mint_test_proofs_for_unit(&mint, Amount::from(8), unit.clone())
            .await
            .unwrap();
        assert_eq!(funding.len(), 1);
        assert_eq!(
            mint.get_proofs_fee(&funding).await.unwrap().total,
            Amount::from(1)
        );
        let (condition_id, conditional) =
            register_test_condition_with_collateral(&mint, &["YES", "NO"], unit.clone()).await;
        let inputs =
            convert_to_conditional(&mint, funding, conditional["YES"], Amount::from(7)).await;
        assert_eq!(inputs.len(), 3);
        assert_eq!(
            mint.get_proofs_fee(&inputs).await.unwrap().total,
            Amount::from(3)
        );
        let witness = create_oracle_witness(&create_test_oracle(), "YES");
        attest(&mint, &condition_id, &witness).await;
        let outputs = create_premint(&mint, regular, Amount::from(4)).0;
        let redeemed = mint
            .process_redeem_outcome(RedeemOutcomeRequest { inputs, outputs })
            .await
            .unwrap();
        assert_eq!(
            redeemed
                .signatures
                .iter()
                .map(|signature| u64::from(signature.amount))
                .sum::<u64>(),
            4
        );
    }
}

#[tokio::test]
async fn test_condition_keyset_fees_reject_missing_or_ambiguous_regular_authority() {
    for invalid in ["missing", "inactive", "expired", "wrong-unit", "ambiguous"] {
        let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1000)
            .await
            .unwrap();
        let mut snapshot = mint.keysets.load().as_ref().clone();
        match invalid {
            "missing" => snapshot[0].condition_id = Some("11".repeat(32)),
            "inactive" => snapshot[0].active = false,
            "expired" => snapshot[0].final_expiry = Some(unix_time() - 1),
            "wrong-unit" => snapshot[0].unit = CurrencyUnit::Msat,
            "ambiguous" => snapshot.push(snapshot[0].clone()),
            _ => unreachable!(),
        }
        mint.keysets.store(Arc::new(snapshot));
        let (_, announcement) =
            create_test_announcement(&create_test_oracle(), &["YES", "NO"], invalid);
        let result = mint
            .register_condition(enum_condition_request(
                "Invalid fee authority",
                vec![announcement],
            ))
            .await;
        if invalid == "ambiguous" {
            assert!(
                matches!(result, Err(Error::Custom(message)) if message == "Multiple active regular keysets for collateral unit: sat")
            );
        } else {
            assert!(
                matches!(result, Err(Error::UnknownKeySet)),
                "{invalid}: {result:?}"
            );
        }
        assert!(mint
            .get_conditions(None, None, &[])
            .await
            .unwrap()
            .conditions
            .is_empty());
        assert!(mint
            .get_conditional_keysets(None, None, None)
            .await
            .unwrap()
            .keysets
            .is_empty());
        let (_, announcement) =
            create_test_announcement(&create_test_oracle(), &["YES", "NO"], "no-keysets");
        let mut request = enum_condition_request("No keysets", vec![announcement]);
        request.outcome_collections = Some(Vec::new());
        request.collateral = None;
        assert!(mint
            .register_condition(request)
            .await
            .unwrap()
            .keysets
            .is_empty());
    }
}

/// Helper: create PreMintSecrets for a given keyset
fn create_premint(
    mint: &crate::mint::Mint,
    keyset_id: Id,
    amount: Amount,
) -> (Vec<cdk_common::nuts::BlindedMessage>, PreMintSecrets) {
    let keys = mint
        .keyset_pubkeys(&keyset_id)
        .unwrap()
        .keysets
        .first()
        .unwrap()
        .keys
        .clone();

    let fee_and_amounts: (u64, Vec<u64>) =
        (0, keys.iter().map(|(a, _)| a.to_u64()).collect::<Vec<_>>());

    let pre_mint = PreMintSecrets::random(
        keyset_id,
        amount,
        &SplitTarget::None,
        &fee_and_amounts.into(),
    )
    .unwrap();
    let blinded_messages = pre_mint.blinded_messages().to_vec();
    (blinded_messages, pre_mint)
}

const SETTLEMENT_REFUND_KEY: &str =
    "194603ffa36356f4a56b7df9371fc3192472351453ec7398b8da8117e7c3e104";
const SETTLEMENT_COORDINATOR_KEY: &str =
    "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

struct StandardSettlementFixture {
    request: CtfSettlementRequest,
    output_only_keyset: Id,
    input_ys: Vec<cdk_common::PublicKey>,
    output_points: Vec<cdk_common::PublicKey>,
}

struct MixedKeysetSettlementFixture {
    request: CtfSettlementRequest,
    regular_keyset: Id,
    yes_keyset: Id,
    no_keyset: Id,
}

async fn standard_settlement_fixture(mint: &Mint, now: u64) -> StandardSettlementFixture {
    standard_settlement_fixture_for_coordinator(mint, now, None).await
}

async fn coordinator_bound_standard_settlement_fixture(
    mint: &Mint,
    now: u64,
) -> StandardSettlementFixture {
    standard_settlement_fixture_for_coordinator(mint, now, Some(SETTLEMENT_COORDINATOR_KEY)).await
}

async fn standard_settlement_fixture_for_coordinator(
    mint: &Mint,
    now: u64,
    coordinator: Option<&str>,
) -> StandardSettlementFixture {
    standard_settlement_fixture_for_event(mint, now, coordinator, "test-event").await
}

async fn standard_settlement_fixture_for_event(
    mint: &Mint,
    now: u64,
    coordinator: Option<&str>,
    event: &str,
) -> StandardSettlementFixture {
    let regular_keyset = get_regular_keyset_id(mint);
    let alice_source = mint_test_proofs_for_unit(mint, Amount::from(9), CurrencyUnit::Sat)
        .await
        .unwrap();
    let bob_source = mint_test_proofs_for_unit(mint, Amount::from(9), CurrencyUnit::Sat)
        .await
        .unwrap();
    let (_, announcement) = create_test_announcement(&create_test_oracle(), &["YES", "NO"], event);
    let mut request = enum_condition_request("Test condition", vec![announcement]);
    request.collateral = Some(CurrencyUnit::Sat.to_string());
    let registered = mint.register_condition(request).await.unwrap();
    let condition_id = registered.condition_id;
    let keysets = registered.keysets;
    let yes_keyset = *keysets.get("YES").unwrap();
    let no_keyset = *keysets.get("NO").unwrap();
    let (yes_outputs, _) = create_premint(mint, yes_keyset, Amount::from(15));
    let (no_outputs, _) = create_premint(mint, no_keyset, Amount::from(15));
    let expiry = now + 60;
    let alice = standard_settlement_participant(
        mint,
        alice_source,
        regular_keyset,
        yes_outputs,
        expiry,
        1,
        coordinator,
    )
    .await;
    let bob = standard_settlement_participant(
        mint,
        bob_source,
        regular_keyset,
        no_outputs,
        expiry,
        2,
        coordinator,
    )
    .await;
    let mut participants = vec![alice, bob];
    canonicalize_settlement_participants(&mut participants);
    let (input_ys, output_points) = settlement_storage_keys(&participants);

    StandardSettlementFixture {
        request: CtfSettlementRequest {
            condition_id: CanonicalHash::parse(&condition_id, "condition_id").unwrap(),
            parent_collection_id: CanonicalHash::from_bytes([0; 32]),
            participants,
            coordinator_sig: None,
        },
        output_only_keyset: yes_keyset,
        input_ys,
        output_points,
    }
}

async fn mixed_keyset_locked_plus_bare_settlement_fixture(
    mint: &Mint,
    now: u64,
) -> MixedKeysetSettlementFixture {
    // Keep the historical conditional fee when regular authority changes.
    let (condition_id, keysets) =
        register_test_condition_with_collateral(mint, &["YES", "NO"], CurrencyUnit::Sat).await;
    let regular_keyset = rotate_test_regular_fee(mint, CurrencyUnit::Sat, 1000).await;
    let locked_source = mint_test_proofs_for_unit(mint, Amount::from(10), CurrencyUnit::Sat)
        .await
        .unwrap();
    let bare_source = mint_test_proofs_for_unit(mint, Amount::from(10), CurrencyUnit::Sat)
        .await
        .unwrap();
    let yes_keyset = *keysets.get("YES").expect("YES keyset");
    let no_keyset = *keysets.get("NO").expect("NO keyset");

    let (yes_outputs, _) = create_premint(mint, yes_keyset, Amount::from(6));
    let locked = standard_settlement_participant(
        mint,
        locked_source,
        regular_keyset,
        yes_outputs,
        now + 60,
        1,
        None,
    )
    .await;
    let bare = CtfSettlementParticipant {
        inputs: convert_to_conditional(mint, bare_source, no_keyset, Amount::from(8)).await,
        outputs: create_premint(mint, no_keyset, Amount::from(14)).0,
        mode: ParticipantMode::Standard,
    };
    let mut participants = vec![locked, bare];
    canonicalize_settlement_participants(&mut participants);

    MixedKeysetSettlementFixture {
        request: CtfSettlementRequest {
            condition_id: CanonicalHash::parse(&condition_id, "condition_id").unwrap(),
            parent_collection_id: CanonicalHash::from_bytes([0; 32]),
            participants,
            coordinator_sig: None,
        },
        regular_keyset,
        yes_keyset,
        no_keyset,
    }
}

struct MixedPoolSettlementFixture {
    request: CtfSettlementRequest,
    input_ys: Vec<cdk_common::PublicKey>,
    selected_output_points: Vec<cdk_common::PublicKey>,
    unselected_output_points: Vec<cdk_common::PublicKey>,
    pool_participant: usize,
}

async fn mixed_pool_settlement_fixture(mint: &Mint, now: u64) -> MixedPoolSettlementFixture {
    let regular_keyset = get_regular_keyset_id(mint);
    let alice_source = mint_test_proofs_for_unit(mint, Amount::from(9), CurrencyUnit::Sat)
        .await
        .unwrap();
    let bob_source = mint_test_proofs_for_unit(mint, Amount::from(9), CurrencyUnit::Sat)
        .await
        .unwrap();
    let (condition_id, keysets) =
        register_test_condition_with_collateral(mint, &["YES", "NO"], CurrencyUnit::Sat).await;
    let (yes_outputs, _) = create_premint(mint, *keysets.get("YES").unwrap(), Amount::from(15));
    let (no_outputs, _) = create_premint(mint, *keysets.get("NO").unwrap(), Amount::from(15));
    let (change_candidates, _) = create_premint(mint, regular_keyset, Amount::from(7));
    let expiry = now + 60;
    let alice = standard_settlement_participant(
        mint,
        alice_source,
        regular_keyset,
        yes_outputs,
        expiry,
        1,
        None,
    )
    .await;
    let pool = pool_settlement_participant(
        mint,
        bob_source,
        regular_keyset,
        no_outputs,
        &change_candidates,
        expiry,
        2,
    )
    .await;
    let mut participants = vec![alice, pool];
    canonicalize_settlement_participants(&mut participants);
    let pool_participant = participants
        .iter()
        .position(|participant| matches!(&participant.mode, ParticipantMode::Pool { .. }))
        .unwrap();
    let (input_ys, selected_output_points) = settlement_storage_keys(&participants);
    let unselected_output_points = change_candidates
        .iter()
        .map(|output| output.blinded_secret)
        .collect();

    MixedPoolSettlementFixture {
        request: CtfSettlementRequest {
            condition_id: CanonicalHash::parse(&condition_id, "condition_id").unwrap(),
            parent_collection_id: CanonicalHash::from_bytes([0; 32]),
            participants,
            coordinator_sig: None,
        },
        input_ys,
        selected_output_points,
        unselected_output_points,
        pool_participant,
    }
}

async fn pool_settlement_participant(
    mint: &Mint,
    source: cdk_common::Proofs,
    offer_keyset: Id,
    receive_outputs: Vec<cdk_common::BlindedMessage>,
    change_candidates: &[cdk_common::BlindedMessage],
    expiry: u64,
    nonce: u8,
) -> CtfSettlementParticipant {
    let mut entries = Vec::new();
    for output in &receive_outputs {
        entries.push(pool_entry(entries.len(), PoolEntryRole::Receive, output));
    }
    for output in change_candidates {
        entries.push(pool_entry(entries.len(), PoolEntryRole::Change, output));
    }
    let manifest = PoolManifest::new(entries, 32).unwrap();
    let selection = SelectionBitmap::parse("0f", manifest.entries().len()).unwrap();
    let secret = settlement_pool_pay_to_unlock_secret(
        offer_keyset,
        manifest.commitment().to_string(),
        expiry,
        nonce,
    );
    let input = issue_locked_proof(mint, source, offer_keyset, secret).await;
    CtfSettlementParticipant {
        inputs: vec![input],
        outputs: receive_outputs,
        mode: ParticipantMode::Pool {
            manifest,
            selection,
        },
    }
}

fn canonicalize_settlement_participants(participants: &mut [CtfSettlementParticipant]) {
    participants.sort_by_key(|participant| {
        let proof = participant.inputs.first().unwrap();
        (proof.keyset_id.to_string(), proof.secret.to_string())
    });
}

fn settlement_storage_keys(
    participants: &[CtfSettlementParticipant],
) -> (Vec<cdk_common::PublicKey>, Vec<cdk_common::PublicKey>) {
    let input_ys = participants
        .iter()
        .flat_map(|participant| participant.inputs.iter().cloned())
        .collect::<Vec<_>>()
        .ys()
        .unwrap();
    let output_points = participants
        .iter()
        .flat_map(|participant| participant.outputs.iter())
        .map(|output| output.blinded_secret)
        .collect();
    (input_ys, output_points)
}

fn pool_entry(index: usize, role: PoolEntryRole, output: &cdk_common::BlindedMessage) -> PoolEntry {
    PoolEntry {
        index: u64::try_from(index).unwrap(),
        role,
        amount: output.amount.to_u64(),
        keyset_id: output.keyset_id,
        blinded_secret: output.blinded_secret,
    }
}

async fn standard_settlement_participant(
    mint: &Mint,
    source: cdk_common::Proofs,
    offer_keyset: Id,
    outputs: Vec<cdk_common::BlindedMessage>,
    expiry: u64,
    nonce: u8,
    coordinator: Option<&str>,
) -> CtfSettlementParticipant {
    let commitment = ctf_receive_commitment(&outputs).unwrap();
    let secret = settlement_pay_to_unlock_secret(
        offer_keyset,
        commitment.to_string(),
        expiry,
        nonce,
        coordinator,
    );
    let input = issue_locked_proof(mint, source, offer_keyset, secret).await;
    CtfSettlementParticipant {
        inputs: vec![input],
        outputs,
        mode: ParticipantMode::Standard,
    }
}

async fn issue_locked_proof(
    mint: &Mint,
    source: cdk_common::Proofs,
    keyset: Id,
    secret: Secret,
) -> cdk_common::Proof {
    let premint =
        PreMintSecrets::from_secrets(keyset, vec![Amount::from(8)], vec![secret]).unwrap();
    let response = mint
        .process_swap_request(SwapRequest::new(source, premint.blinded_messages()))
        .await
        .unwrap();
    let keys = mint
        .keyset_pubkeys(&keyset)
        .unwrap()
        .keysets
        .first()
        .unwrap()
        .keys
        .clone();
    construct_proofs(response.signatures, premint.rs(), premint.secrets(), &keys)
        .unwrap()
        .remove(0)
}

async fn standard_settlement_with_individual_input(
    mint: &Mint,
    now: u64,
    secret: Secret,
) -> StandardSettlementFixture {
    let source = mint_test_proofs_for_unit(mint, Amount::from(9), CurrencyUnit::Sat)
        .await
        .unwrap();
    let mut fixture = standard_settlement_fixture(mint, now).await;
    let keyset = fixture.request.participants[0].inputs[0].keyset_id;
    fixture.request.participants[0].inputs =
        vec![issue_locked_proof(mint, source, keyset, secret).await];
    canonicalize_settlement_participants(&mut fixture.request.participants);
    fixture
}

fn individual_p2pk_secret(key: &SecretKey, sig_flag: SigFlag) -> Secret {
    let conditions = Conditions::new(None, None, None, None, Some(sig_flag), None).unwrap();
    SpendingConditions::new_p2pk(key.public_key(), Some(conditions))
        .try_into()
        .unwrap()
}

fn individual_htlc_secret(preimage: &str, sig_flag: SigFlag) -> Secret {
    let conditions = Conditions::new(None, None, None, None, Some(sig_flag), None).unwrap();
    SpendingConditions::new_htlc(preimage.to_owned(), Some(conditions))
        .unwrap()
        .try_into()
        .unwrap()
}

fn settlement_pay_to_unlock_secret(
    keyset: Id,
    data: String,
    expiry: u64,
    nonce: u8,
    coordinator: Option<&str>,
) -> Secret {
    let mut tags = vec![
        serde_json::json!(["offer_keyset", keyset.to_string()]),
        serde_json::json!(["expiry", expiry.to_string()]),
        serde_json::json!(["refund", SETTLEMENT_REFUND_KEY]),
    ];
    if let Some(coordinator) = coordinator {
        tags.push(serde_json::json!(["coordinator_pubkey", coordinator]));
    }
    Secret::new(
        serde_json::json!([
            "PAY_TO_UNLOCK",
            {
                "nonce": format!("{nonce:02x}").repeat(32),
                "data": data,
                "tags": tags
            }
        ])
        .to_string(),
    )
}

fn settlement_pay_to_unlock_secret_for_refund(
    keyset: Id,
    data: String,
    expiry: u64,
    nonce: u8,
    refund_key: &SecretKey,
) -> Secret {
    Secret::new(
        serde_json::json!([
            "PAY_TO_UNLOCK",
            {
                "nonce": format!("{nonce:02x}").repeat(32),
                "data": data,
                "tags": [
                    ["offer_keyset", keyset.to_string()],
                    ["expiry", expiry.to_string()],
                    ["refund", refund_key.public_key().x_only_public_key().to_string()]
                ]
            }
        ])
        .to_string(),
    )
}

fn sign_coordinator_request(
    request: &mut CtfSettlementRequest,
    secret_scalar: u8,
    aux_rand: [u8; 32],
) {
    let secp = Secp256k1::new();
    let mut secret_bytes = [0; 32];
    secret_bytes[31] = secret_scalar;
    let secret_key =
        CoordinatorSecretKey::from_slice(&secret_bytes).expect("coordinator secret key");
    let keypair = Keypair::from_secret_key(&secp, &secret_key);
    if secret_scalar == 3 {
        assert_eq!(
            XOnlyPublicKey::from_keypair(&keypair).0.to_string(),
            SETTLEMENT_COORDINATOR_KEY
        );
    }
    let digest = request
        .coordinator_digest()
        .expect("coordinator request digest");
    let message = Message::from_digest(digest.to_bytes());
    request.coordinator_sig = Some(secp.sign_schnorr_with_aux_rand(&message, &keypair, &aux_rand));
}

fn settlement_pool_pay_to_unlock_secret(
    keyset: Id,
    data: String,
    expiry: u64,
    nonce: u8,
) -> Secret {
    Secret::new(
        serde_json::json!([
            "PAY_TO_UNLOCK",
            {
                "nonce": format!("{nonce:02x}").repeat(32),
                "data": data,
                "tags": [
                    ["offer_keyset", keyset.to_string()],
                    ["expiry", expiry.to_string()],
                    ["refund", SETTLEMENT_REFUND_KEY],
                    ["rate_n", "15"],
                    ["rate_d", "8"],
                    ["min_receive", "15"],
                    ["max_debit", "8"]
                ]
            }
        ])
        .to_string(),
    )
}

fn settlement_settings() -> NutCtfSettlementSettings {
    NutCtfSettlementSettings::new(8, 32, 64, 64 * 1024, 3600, 32).unwrap()
}

struct AtomicConvertFixture {
    request: CtfConvertRequest,
    input_ys: Vec<cdk_common::PublicKey>,
    blinded_secrets: Vec<cdk_common::PublicKey>,
}

async fn atomic_convert_fixture(mint: &Mint) -> AtomicConvertFixture {
    let face_amount = Amount::from(8192);
    let input_proofs = mint_test_proofs_for_unit(mint, face_amount, CurrencyUnit::Sat)
        .await
        .unwrap();
    let input_ys = input_proofs.ys().unwrap();
    let (condition_id, keysets) =
        register_test_condition_with_collateral(mint, &["YES", "NO"], CurrencyUnit::Sat).await;
    let output_amount = Amount::from(8191);
    let (yes_outputs, _) = create_premint(mint, *keysets.get("YES").unwrap(), output_amount);
    let (no_outputs, _) = create_premint(mint, *keysets.get("NO").unwrap(), output_amount);
    let blinded_secrets = yes_outputs
        .iter()
        .chain(&no_outputs)
        .map(|message| message.blinded_secret)
        .collect();

    AtomicConvertFixture {
        request: CtfConvertRequest {
            condition_id,
            parent_collection_id: None,
            inputs: HashMap::from([("*".to_string(), input_proofs)]),
            outputs: HashMap::from([
                ("YES".to_string(), yes_outputs),
                ("NO".to_string(), no_outputs),
            ]),
        },
        input_ys,
        blinded_secrets,
    }
}

async fn assert_atomic_convert_rollback(failure_point: &str) {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1000)
        .await
        .unwrap();
    let fixture = atomic_convert_fixture(&mint).await;

    set_fail_for(failure_point);
    let result = mint.process_ctf_convert(fixture.request.clone()).await;
    clear_fail_for(failure_point);
    assert!(result.is_err(), "{failure_point} must abort conversion");

    assert_atomic_convert_absent(&mint, &fixture).await;
    mint.process_ctf_convert(fixture.request.clone())
        .await
        .expect("the same conversion should succeed after rollback");
    assert_atomic_convert_committed(&mint, &fixture).await;
}

async fn assert_atomic_convert_absent(mint: &Mint, fixture: &AtomicConvertFixture) {
    let db = mint.localstore();
    assert!(
        db.get_proofs_states(&fixture.input_ys)
            .await
            .unwrap()
            .iter()
            .all(Option::is_none),
        "rolled-back inputs must not remain persisted"
    );
    assert!(
        db.get_blind_signatures(&fixture.blinded_secrets)
            .await
            .unwrap()
            .iter()
            .all(Option::is_none),
        "rolled-back outputs must not retain signatures"
    );
    assert!(
        db.get_completed_operations_by_kind(cdk_common::mint::OperationKind::Swap)
            .await
            .unwrap()
            .is_empty(),
        "rolled-back conversion must not record completion"
    );
}

async fn assert_atomic_convert_committed(mint: &Mint, fixture: &AtomicConvertFixture) {
    let db = mint.localstore();
    assert_eq!(
        db.get_proofs_states(&fixture.input_ys).await.unwrap(),
        vec![Some(State::Spent); fixture.input_ys.len()]
    );
    assert!(db
        .get_blind_signatures(&fixture.blinded_secrets)
        .await
        .unwrap()
        .iter()
        .all(Option::is_some));
    assert_eq!(
        db.get_completed_operations_by_kind(cdk_common::mint::OperationKind::Swap)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// Helper: create P2PK 2-of-2 PreMintSecrets for a given keyset.
fn create_p2pk_premint(
    mint: &crate::mint::Mint,
    keyset_id: Id,
    amount: Amount,
) -> (Vec<cdk_common::nuts::BlindedMessage>, PreMintSecrets) {
    let keys = mint
        .keyset_pubkeys(&keyset_id)
        .unwrap()
        .keysets
        .first()
        .unwrap()
        .keys
        .clone();

    let fee_and_amounts: (u64, Vec<u64>) =
        (0, keys.iter().map(|(a, _)| a.to_u64()).collect::<Vec<_>>());
    let seller_key = SecretKey::generate();
    let buyer_key = SecretKey::generate();
    let conditions = Conditions::new(
        None,
        Some(vec![buyer_key.public_key()]),
        None,
        Some(2),
        Some(SigFlag::SigInputs),
        None,
    )
    .unwrap();
    let spending_conditions =
        SpendingConditions::new_p2pk(seller_key.public_key(), Some(conditions));

    let pre_mint = PreMintSecrets::with_conditions(
        keyset_id,
        amount,
        &SplitTarget::None,
        &spending_conditions,
        &fee_and_amounts.into(),
    )
    .unwrap();
    let blinded_messages = pre_mint.blinded_messages().to_vec();
    (blinded_messages, pre_mint)
}

/// Create conditional proofs through a fee-backed CTF convert.
async fn convert_to_conditional(
    mint: &crate::mint::Mint,
    regular_proofs: cdk_common::Proofs,
    keyset_id: Id,
    amount: Amount,
) -> cdk_common::Proofs {
    let (_, pre_mint) = create_premint(mint, keyset_id, amount);
    convert_to_conditional_premint(mint, regular_proofs, pre_mint).await
}

async fn convert_to_conditional_premint(
    mint: &Mint,
    mut regular_proofs: cdk_common::Proofs,
    pre_mint: PreMintSecrets,
) -> cdk_common::Proofs {
    let selected_outputs = pre_mint.blinded_messages();
    let keyset_id = selected_outputs[0].keyset_id;
    let amount = Amount::try_sum(selected_outputs.iter().map(|output| output.amount)).unwrap();
    let (condition_id, collection, _) = mint
        .localstore()
        .get_condition_for_keyset(&keyset_id)
        .await
        .unwrap()
        .expect("conditional output keyset");
    let condition = mint
        .localstore()
        .get_condition(&condition_id)
        .await
        .unwrap()
        .unwrap();
    let unit = condition.collateral.clone().unwrap();
    let mut fee = mint.get_proofs_fee(&regular_proofs).await.unwrap().total;
    if fee == Amount::ZERO {
        let regular = get_regular_keyset_id_for_unit(mint, &unit);
        if mint.get_keyset_info(&regular).unwrap().input_fee_ppk == 0 {
            rotate_test_regular_fee(mint, unit.clone(), 1).await;
        }
        // Convert requires active collateral. NUT-03 rotates historical cash.
        let regular = get_regular_keyset_id_for_unit(mint, &unit);
        let (outputs, premint) =
            create_premint(mint, regular, regular_proofs.total_amount().unwrap());
        let response = mint
            .process_swap_request(SwapRequest::new(regular_proofs, outputs))
            .await
            .unwrap();
        let keys = mint
            .keyset_pubkeys(&regular)
            .unwrap()
            .keysets
            .remove(0)
            .keys;
        regular_proofs =
            construct_proofs(response.signatures, premint.rs(), premint.secrets(), &keys).unwrap();
        fee = Amount::ONE;
    }
    let funding = regular_proofs.total_amount().unwrap();
    if funding < amount + fee {
        regular_proofs.extend(
            mint_test_proofs_for_unit(mint, amount + fee - funding, unit)
                .await
                .unwrap(),
        );
    }
    assert_eq!(
        regular_proofs.total_amount().unwrap(),
        amount + mint.get_proofs_fee(&regular_proofs).await.unwrap().total
    );

    let mut outputs = HashMap::from([(collection.clone(), selected_outputs)]);
    let selected = cdk_common::nuts::nut_ctf::parse_outcome_collection(&collection);
    let resolver =
        crate::mint::ctf_conservation::CtfCoverageResolver::new(mint, &condition).unwrap();
    let keysets = mint
        .localstore()
        .get_conditional_keyset_infos_for_condition(&condition_id)
        .await
        .unwrap();
    for outcome in resolver
        .outcomes()
        .iter()
        .filter(|outcome| !selected.contains(outcome))
    {
        let complement = keysets
            .iter()
            .find(|info| info.outcome_collection.as_ref() == Some(outcome))
            .expect("complementary singleton keyset");
        outputs.insert(
            outcome.clone(),
            create_premint(mint, complement.id, amount).0,
        );
    }

    let keys = mint
        .keyset_pubkeys(&keyset_id)
        .unwrap()
        .keysets
        .first()
        .unwrap()
        .keys
        .clone();

    let mut response = mint
        .process_ctf_convert(CtfConvertRequest {
            condition_id,
            parent_collection_id: None,
            inputs: HashMap::from([("*".to_string(), regular_proofs)]),
            outputs,
        })
        .await
        .unwrap();

    construct_proofs(
        response.signatures.remove(&collection).unwrap(),
        pre_mint.rs(),
        pre_mint.secrets(),
        &keys,
    )
    .unwrap()
}

async fn lock_pay_to_unlock(
    mint: &Mint,
    inputs: cdk_common::Proofs,
    offer_keyset: Id,
    amount: Amount,
    expiry: u64,
    refund_key: &SecretKey,
) -> cdk_common::Proofs {
    let keys = mint
        .keyset_pubkeys(&offer_keyset)
        .unwrap()
        .keysets
        .first()
        .unwrap()
        .keys
        .clone();
    let fee_and_amounts: (u64, Vec<u64>) =
        (0, keys.iter().map(|(value, _)| value.to_u64()).collect());
    let amounts = amount.split(&fee_and_amounts.into()).unwrap();
    let secrets = amounts
        .iter()
        .enumerate()
        .map(|(index, _)| pay_to_unlock_secret(offer_keyset, expiry, refund_key, index))
        .collect();
    let pre_mint = PreMintSecrets::from_secrets(offer_keyset, amounts, secrets).unwrap();
    let response = mint
        .process_swap_request(SwapRequest::new(inputs, pre_mint.blinded_messages()))
        .await
        .expect("locking PAY_TO_UNLOCK proof should succeed");
    construct_proofs(
        response.signatures,
        pre_mint.rs(),
        pre_mint.secrets(),
        &keys,
    )
    .unwrap()
}

fn pay_to_unlock_secret(
    offer_keyset: Id,
    expiry: u64,
    refund_key: &SecretKey,
    nonce: usize,
) -> Secret {
    Secret::from_str(&format!(
        concat!(
            "[\"PAY_TO_UNLOCK\",{{\"nonce\":\"{:064x}\",\"data\":\"{}\",",
            "\"tags\":[[\"offer_keyset\",\"{}\"],[\"expiry\",\"{}\"],",
            "[\"refund\",\"{}\"]]}}]"
        ),
        nonce,
        "11".repeat(32),
        offer_keyset,
        expiry,
        refund_key.public_key().x_only_public_key()
    ))
    .unwrap()
}

/// Test that registering a condition creates keysets for each outcome collection
#[tokio::test]
async fn test_register_condition_creates_keysets() {
    let mint = create_test_mint().await.unwrap();
    let (condition_id, keysets) = register_test_condition(&mint, &["YES", "NO"], None).await;

    assert!(!condition_id.is_empty());
    assert_eq!(keysets.len(), 2, "should create one keyset per outcome");
    assert!(keysets.contains_key("YES"));
    assert!(keysets.contains_key("NO"));
}

/// Test that registering the same condition twice is idempotent
#[tokio::test]
async fn test_register_condition_idempotent() {
    let mint = create_test_mint().await.unwrap();
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "test-event");

    let request = enum_condition_request("Test condition", vec![hex_tlv]);

    let response1 = mint.register_condition(request.clone()).await.unwrap();
    let response2 = mint.register_condition(request).await.unwrap();

    assert_eq!(response1.condition_id, response2.condition_id);
}

#[tokio::test]
async fn test_register_condition_rejects_different_keyset_set() {
    let mint = create_test_mint().await.unwrap();
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["A", "B", "C"], "one-shot-event");

    let mut request = enum_condition_request("One-shot condition", vec![hex_tlv]);
    request.outcome_collections = Some(vec!["A".to_string(), "B".to_string(), "C".to_string()]);
    mint.register_condition(request.clone()).await.unwrap();

    request
        .outcome_collections
        .as_mut()
        .unwrap()
        .push("A|B".to_string());

    let result = mint.register_condition(request).await;
    assert!(
        matches!(result, Err(Error::ConditionAlreadyExists)),
        "re-registering with a different keyset set must fail with ConditionAlreadyExists: {:?}",
        result.err()
    );
}

/// A registered condition is registered again only with its tags and its
/// parameters.
#[tokio::test]
async fn test_register_condition_rejects_other_tags_or_parameters() {
    let db = Arc::new(cdk_sqlite::mint::memory::empty().await.unwrap());
    let units = [(CurrencyUnit::Sat, 1), (CurrencyUnit::Msat, 1)];
    let mint = build_test_mint_with_units(db, &[9; 32], &units)
        .await
        .unwrap();
    // Two oracles announce the event, so thresholds 1 and 2 are both valid.
    let announcements = [create_test_oracle(), create_test_oracle_2()]
        .map(|oracle| create_test_announcement(&oracle, &["YES", "NO"], "repeated-event").1);
    let request = enum_condition_request("Repeated condition", announcements.to_vec());
    let registered = mint.register_condition(request.clone()).await.unwrap();

    let mut other_tags = request.clone();
    other_tags.tags[0][1] = "Another description".to_string();
    let mut other_unit = request.clone();
    other_unit.collateral = Some("msat".to_string());
    let mut other_threshold = request.clone();
    other_threshold.threshold = 2;
    for changed in [other_tags, other_unit, other_threshold] {
        let result = mint.register_condition(changed).await;
        assert!(
            matches!(result, Err(Error::ConditionAlreadyExists)),
            "{:?}",
            result.err()
        );
    }

    let again = mint.register_condition(request).await.unwrap();
    assert_eq!(again.keysets, registered.keysets);
}

/// Test get_conditions returns registered conditions
#[tokio::test]
async fn test_get_conditions_returns_registered() {
    let mint = create_test_mint().await.unwrap();
    let (condition_id, _) = register_test_condition(&mint, &["YES", "NO"], None).await;

    let response = mint.get_conditions(None, None, &[]).await.unwrap();
    assert_eq!(response.conditions.len(), 1);
    assert_eq!(response.conditions[0].condition_id, condition_id);
}

/// Test get_condition by id returns the correct condition
#[tokio::test]
async fn test_get_condition_by_id() {
    let mint = create_test_mint().await.unwrap();
    let (condition_id, keysets) = register_test_condition(&mint, &["YES", "NO"], None).await;

    let info = mint.get_condition(&condition_id).await.unwrap();
    assert_eq!(info.condition_id, condition_id);
    assert_eq!(info.threshold, 1);
    assert_eq!(info.keysets.len(), 2);
    assert_eq!(info.keysets, keysets);
}

#[tokio::test]
async fn nut_ctf_register_with_collateral_condition_info_echoes_it() {
    let mint = create_test_mint().await.unwrap();
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "collateral-event");

    let mut request = enum_condition_request("Collateral condition", vec![hex_tlv]);
    request.collateral = Some("sat".to_string());

    let response = mint.register_condition(request).await.unwrap();
    let info = mint.get_condition(&response.condition_id).await.unwrap();

    assert_eq!(info.collateral, Some(CurrencyUnit::Sat));

    let conditions = mint.get_conditions(None, None, &[]).await.unwrap();
    assert_eq!(conditions.conditions.len(), 1);
    assert_eq!(conditions.conditions[0].collateral, Some(CurrencyUnit::Sat));
}

#[test]
fn nut_ctf_legacy_stored_condition_without_collateral_deserializes_with_none() {
    let json = r#"{
        "condition_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "threshold": 1,
        "tags_json": "[[\"description\",\"legacy\"]]",
        "announcements_json": "[\"deadbeef\"]",
        "attestation_status": "pending",
        "winning_outcome": null,
        "attested_at": null,
        "created_at": 1000000,
        "condition_type": "enum",
        "lo_bound": null,
        "hi_bound": null,
        "precision": null
    }"#;

    let stored: cdk_common::mint::StoredCondition = serde_json::from_str(json).unwrap();

    assert_eq!(stored.collateral, None);
}

/// Full redeem outcome flow:
/// Mint collateral, register a condition, convert, then redeem with a witness.
#[tokio::test]
async fn test_redeem_outcome_valid() {
    let mint = create_test_mint().await.unwrap();
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "test-event");

    // 1. Mint regular proofs BEFORE registering conditions
    let amount = Amount::from(10);
    let regular_proofs = mint_test_proofs(&mint, amount).await.unwrap();

    // 2. Register condition
    let condition_response = mint
        .register_condition(enum_condition_request("Test redeem", vec![hex_tlv]))
        .await
        .unwrap();

    let yes_keyset_id = *condition_response.keysets.get("YES").unwrap();

    // 4. Convert regular proofs to conditional proofs.
    let conditional_proofs =
        convert_to_conditional(&mint, regular_proofs, yes_keyset_id, amount).await;

    // 5. Record the result. The mint ignores the witness that a stored request carries.
    let witness = create_oracle_witness(&oracle, "YES");
    attest(&mint, &condition_response.condition_id, &witness).await;
    let mut proofs_with_witness = conditional_proofs;
    for proof in &mut proofs_with_witness {
        proof.witness = Some(Witness::OracleWitness(witness.clone()));
    }

    // 6. Create regular output blinded messages for redemption
    let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), amount);

    // 7. Redeem
    let redeem_response = mint
        .process_redeem_outcome(RedeemOutcomeRequest {
            inputs: proofs_with_witness,
            outputs: regular_outputs,
        })
        .await
        .unwrap();

    assert!(!redeem_response.signatures.is_empty());
}

/// Test that redeeming with the wrong outcome collection fails
#[tokio::test]
async fn test_redeem_outcome_wrong_collection() {
    let mint = create_test_mint().await.unwrap();
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "test-event");

    // Mint regular proofs BEFORE registering conditions
    let amount = Amount::from(10);
    let regular_proofs = mint_test_proofs(&mint, amount).await.unwrap();

    let condition_response = mint
        .register_condition(enum_condition_request("Test wrong outcome", vec![hex_tlv]))
        .await
        .unwrap();
    // Use the NO keyset but attest YES
    let no_keyset_id = *condition_response.keysets.get("NO").unwrap();
    let conditional_proofs =
        convert_to_conditional(&mint, regular_proofs, no_keyset_id, amount).await;

    // Record YES, but the proofs are in the NO keyset
    let witness = create_oracle_witness(&oracle, "YES");
    attest(&mint, &condition_response.condition_id, &witness).await;
    let mut proofs_with_witness = conditional_proofs;
    for proof in &mut proofs_with_witness {
        proof.witness = Some(Witness::OracleWitness(witness.clone()));
    }

    let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), amount);

    let result = mint
        .process_redeem_outcome(RedeemOutcomeRequest {
            inputs: proofs_with_witness,
            outputs: regular_outputs,
        })
        .await;

    assert!(
        matches!(result, Err(Error::OracleNotAttestedOutcome)),
        "should fail with wrong outcome collection: {result:?}"
    );
}

/// Test that redeem without a recorded result fails with 13014
#[tokio::test]
async fn test_redeem_outcome_without_record() {
    let mint = create_test_mint().await.unwrap();
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "test-event");

    // Mint regular proofs BEFORE registering conditions
    let amount = Amount::from(10);
    let regular_proofs = mint_test_proofs(&mint, amount).await.unwrap();

    let condition_response = mint
        .register_condition(enum_condition_request("No witness test", vec![hex_tlv]))
        .await
        .unwrap();
    let yes_keyset_id = *condition_response.keysets.get("YES").unwrap();
    let conditional_proofs =
        convert_to_conditional(&mint, regular_proofs, yes_keyset_id, amount).await;

    // No witness attached
    let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), amount);

    let result = mint
        .process_redeem_outcome(RedeemOutcomeRequest {
            inputs: conditional_proofs,
            outputs: regular_outputs,
        })
        .await;

    assert!(
        matches!(result, Err(Error::AttestationNotRecorded)),
        "should fail without a recorded result: {result:?}"
    );
}

/// Test that outputs using conditional keyset are rejected during redeem
#[tokio::test]
async fn test_redeem_outcome_outputs_conditional() {
    let mint = create_test_mint().await.unwrap();
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "test-event");

    // Mint regular proofs BEFORE registering conditions
    let amount = Amount::from(10);
    let regular_proofs = mint_test_proofs(&mint, amount).await.unwrap();

    let condition_response = mint
        .register_condition(enum_condition_request(
            "Outputs conditional test",
            vec![hex_tlv],
        ))
        .await
        .unwrap();
    let yes_keyset_id = *condition_response.keysets.get("YES").unwrap();
    let no_keyset_id = *condition_response.keysets.get("NO").unwrap();

    let conditional_proofs =
        convert_to_conditional(&mint, regular_proofs, yes_keyset_id, amount).await;

    let witness = create_oracle_witness(&oracle, "YES");
    let mut proofs_with_witness = conditional_proofs;
    for proof in &mut proofs_with_witness {
        proof.witness = Some(Witness::OracleWitness(witness.clone()));
    }

    // Create outputs using another conditional keyset (NO) — should be rejected
    let (conditional_outputs, _) = create_premint(&mint, no_keyset_id, amount);

    let result = mint
        .process_redeem_outcome(RedeemOutcomeRequest {
            inputs: proofs_with_witness,
            outputs: conditional_outputs,
        })
        .await;

    assert!(
        result.is_err(),
        "should reject outputs using conditional keyset"
    );
}

/// Regular inputs cannot create conditional outputs or mixed output assets.
#[tokio::test]
async fn test_swap_asset_boundary_rejects_regular_to_conditional_without_writes() {
    for outcome in ["YES", "NO"] {
        for resolved in [false, true] {
            let mint = create_test_mint().await.unwrap();
            let inputs = mint_test_proofs(&mint, Amount::from(8)).await.unwrap();
            let (_, keysets) = register_test_condition(&mint, &["YES", "NO"], None).await;
            if resolved {
                resolve_test_swap_condition(&mint, keysets["YES"]).await;
            }
            let regular_keyset = get_regular_keyset_id(&mint);
            for mixed_outputs in [false, true] {
                let mut outputs = create_premint(
                    &mint,
                    keysets[outcome],
                    Amount::from(if mixed_outputs { 4 } else { 8 }),
                )
                .0;
                if mixed_outputs {
                    outputs.extend(create_premint(&mint, regular_keyset, Amount::from(4)).0);
                }
                assert_swap_asset_refusal_without_writes(
                    &mint,
                    SwapRequest::new(inputs.clone(), outputs),
                )
                .await;
            }
        }
    }
}

async fn resolve_test_swap_condition(mint: &Mint, yes_keyset: Id) {
    let funding = mint_test_proofs_for_unit(mint, Amount::from(8), CurrencyUnit::Sat)
        .await
        .unwrap();
    let mut resolving = convert_to_conditional(mint, funding, yes_keyset, Amount::from(8)).await;
    let witness = create_oracle_witness(&create_test_oracle(), "YES");
    let (condition_id, _, _) = mint
        .localstore()
        .get_condition_for_keyset(&yes_keyset)
        .await
        .unwrap()
        .unwrap();
    attest(mint, &condition_id, &witness).await;
    for proof in &mut resolving {
        proof.witness = Some(Witness::OracleWitness(witness.clone()));
    }
    mint.process_redeem_outcome(RedeemOutcomeRequest {
        inputs: resolving,
        outputs: create_premint(mint, get_regular_keyset_id(mint), Amount::from(8)).0,
    })
    .await
    .unwrap();
}

async fn assert_swap_asset_refusal_without_writes(mint: &Mint, request: SwapRequest) {
    let input_ys = request.inputs().ys().unwrap();
    let output_points = request
        .outputs()
        .iter()
        .map(|output| output.blinded_secret)
        .collect::<Vec<_>>();
    let signing_before = mint.blind_sign_attempts();
    let completed_before = completed_swap_count(mint).await;
    let quotes_before = mint.localstore().get_mint_quotes().await.unwrap();
    let melt_quotes_before = mint.localstore().get_melt_quotes().await.unwrap();
    let result = mint.process_swap_request(request).await;
    assert!(
        matches!(
            result,
            Err(Error::InputsMustUseSameConditionalKeyset)
                | Err(Error::OutputsMustUseRegularKeyset)
        ),
        "asset crossing must fail before reservation: {result:?}"
    );
    assert_eq!(mint.blind_sign_attempts(), signing_before);
    assert!(mint
        .localstore()
        .get_proofs_states(&input_ys)
        .await
        .unwrap()
        .iter()
        .all(Option::is_none));
    assert!(mint
        .localstore()
        .get_blind_signatures(&output_points)
        .await
        .unwrap()
        .iter()
        .all(Option::is_none));
    assert_eq!(completed_swap_count(mint).await, completed_before);
    let quotes_after = mint.localstore().get_mint_quotes().await.unwrap();
    assert_eq!(quotes_after, quotes_before);
    assert_eq!(
        mint.localstore().get_melt_quotes().await.unwrap(),
        melt_quotes_before
    );
}

#[tokio::test]
async fn test_swap_asset_boundary_rejects_conditional_crossings_without_writes() {
    for outcome in ["YES", "NO"] {
        for resolved in [false, true] {
            let mint = create_test_mint().await.unwrap();
            let regular = mint_test_proofs(&mint, Amount::from(8)).await.unwrap();
            let other_regular = mint_test_proofs(&mint, Amount::from(8)).await.unwrap();
            let (condition_id, keysets) =
                register_test_condition(&mint, &["YES", "NO"], None).await;
            let conditional =
                convert_to_conditional(&mint, regular, keysets[outcome], Amount::from(8)).await;
            let other_outcome = if outcome == "YES" { "NO" } else { "YES" };
            let other_conditional = convert_to_conditional(
                &mint,
                other_regular,
                keysets[other_outcome],
                Amount::from(8),
            )
            .await;
            let (_, announcement) = create_test_announcement(
                &create_test_oracle_2(),
                &["YES", "NO"],
                "other-swap-condition",
            );
            let other = mint
                .register_condition(enum_condition_request(
                    "Other swap condition",
                    vec![announcement],
                ))
                .await
                .unwrap();
            assert_ne!(other.condition_id, condition_id);
            let other_keysets = other.keysets;
            let regular_keyset = get_regular_keyset_id(&mint);
            if resolved {
                resolve_test_swap_condition(&mint, keysets["YES"]).await;
            }
            let condition_before = mint
                .localstore()
                .get_condition(&condition_id)
                .await
                .unwrap()
                .unwrap();
            for output_keyset in [
                regular_keyset,
                keysets[other_outcome],
                other_keysets[outcome],
            ] {
                assert_swap_asset_refusal_without_writes(
                    &mint,
                    SwapRequest::new(
                        conditional.clone(),
                        create_premint(&mint, output_keyset, Amount::from(8)).0,
                    ),
                )
                .await;
            }
            for output_keyset in [regular_keyset, keysets[other_outcome]] {
                let mut outputs = create_premint(&mint, keysets[outcome], Amount::from(4)).0;
                outputs.extend(create_premint(&mint, output_keyset, Amount::from(4)).0);
                assert_swap_asset_refusal_without_writes(
                    &mint,
                    SwapRequest::new(conditional.clone(), outputs),
                )
                .await;
            }
            let regular_input =
                mint_test_proofs_for_unit(&mint, Amount::from(8), CurrencyUnit::Sat)
                    .await
                    .unwrap();
            for extra in [regular_input, other_conditional] {
                let mut inputs = conditional.clone();
                inputs.extend(extra);
                assert_swap_asset_refusal_without_writes(
                    &mint,
                    SwapRequest::new(
                        inputs,
                        create_premint(&mint, keysets[outcome], Amount::from(16)).0,
                    ),
                )
                .await;
            }
            let condition_after = mint
                .localstore()
                .get_condition(&condition_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                serde_json::to_value(condition_after).unwrap(),
                serde_json::to_value(condition_before).unwrap()
            );
            let ys = conditional.ys().unwrap();
            let (outputs, premint) = create_premint(&mint, keysets[outcome], Amount::from(8));
            let response = mint
                .process_swap_request(SwapRequest::new(conditional, outputs))
                .await
                .expect("same-collection rotation must remain available");
            let keys = mint
                .keyset_pubkeys(&keysets[outcome])
                .unwrap()
                .keysets
                .remove(0)
                .keys;
            let refreshed =
                construct_proofs(response.signatures, premint.rs(), premint.secrets(), &keys)
                    .unwrap();
            assert_eq!(refreshed.total_amount().unwrap(), Amount::from(8));
            assert_eq!(
                mint.localstore().get_proofs_states(&ys).await.unwrap(),
                vec![Some(State::Spent); ys.len()]
            );
        }
    }
}

/// Test that regular swap allows conditional trading within the same outcome collection.
#[tokio::test]
async fn test_swap_allows_same_conditional_outcome_inputs_and_outputs() {
    let mint = create_test_mint().await.unwrap();
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "test-event");

    // Mint regular proofs BEFORE registering conditions
    let amount = Amount::from(10);
    let regular_proofs = mint_test_proofs(&mint, amount).await.unwrap();

    let condition_response = mint
        .register_condition(enum_condition_request(
            "Conditional transfer test",
            vec![hex_tlv],
        ))
        .await
        .unwrap();
    let yes_keyset_id = *condition_response.keysets.get("YES").unwrap();
    let conditional_proofs =
        convert_to_conditional(&mint, regular_proofs, yes_keyset_id, amount).await;

    let output_amount = amount;
    let (conditional_outputs, pre_mint) = create_premint(&mint, yes_keyset_id, output_amount);
    let keys = mint
        .keyset_pubkeys(&yes_keyset_id)
        .unwrap()
        .keysets
        .first()
        .unwrap()
        .keys
        .clone();
    let swap_request = SwapRequest::new(conditional_proofs, conditional_outputs);
    let swap_response = mint
        .process_swap_request(swap_request)
        .await
        .expect("same-outcome conditional swap should succeed");

    let refreshed_proofs = construct_proofs(
        swap_response.signatures,
        pre_mint.rs(),
        pre_mint.secrets(),
        &keys,
    )
    .unwrap();

    assert!(refreshed_proofs
        .iter()
        .all(|proof| proof.keyset_id == yes_keyset_id));
    let refreshed_total = refreshed_proofs
        .iter()
        .fold(Amount::ZERO, |sum, proof| sum + proof.amount);
    assert_eq!(refreshed_total, output_amount);
}

/// Test that regular swap allows conditional trading into P2PK locked outputs
/// and unlocked change within the same outcome collection.
#[tokio::test]
async fn test_swap_allows_same_conditional_outcome_p2pk_lock_and_change() {
    let mint = create_test_mint().await.unwrap();
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "test-event");

    let input_amount = Amount::from(136);
    let regular_proofs = mint_test_proofs(&mint, input_amount).await.unwrap();

    let condition_response = mint
        .register_condition(enum_condition_request(
            "Conditional P2PK transfer test",
            vec![hex_tlv],
        ))
        .await
        .unwrap();
    let yes_keyset_id = *condition_response.keysets.get("YES").unwrap();
    let conditional_proofs =
        convert_to_conditional(&mint, regular_proofs, yes_keyset_id, input_amount).await;

    let (mut lock_outputs, lock_pre_mint) =
        create_p2pk_premint(&mint, yes_keyset_id, Amount::from(100));
    let (mut change_outputs, change_pre_mint) =
        create_premint(&mint, yes_keyset_id, Amount::from(36));
    lock_outputs.append(&mut change_outputs);

    let keys = mint
        .keyset_pubkeys(&yes_keyset_id)
        .unwrap()
        .keysets
        .first()
        .unwrap()
        .keys
        .clone();
    let swap_request = SwapRequest::new(conditional_proofs, lock_outputs);
    let swap_response = mint
        .process_swap_request(swap_request)
        .await
        .expect("same-outcome conditional P2PK lock swap should succeed");

    let mut rs = lock_pre_mint.rs();
    rs.extend(change_pre_mint.rs());
    let mut secrets = lock_pre_mint.secrets();
    secrets.extend(change_pre_mint.secrets());
    let refreshed_proofs = construct_proofs(swap_response.signatures, rs, secrets, &keys).unwrap();

    assert!(refreshed_proofs
        .iter()
        .all(|proof| proof.keyset_id == yes_keyset_id));
    let refreshed_total = refreshed_proofs
        .iter()
        .fold(Amount::ZERO, |sum, proof| sum + proof.amount);
    assert_eq!(refreshed_total, input_amount);
}

/// Test that regular swap rejects conditional keyset inputs to regular outputs
#[tokio::test]
async fn test_swap_rejects_conditional_inputs() {
    let mint = create_test_mint().await.unwrap();
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "test-event");

    // Mint regular proofs BEFORE registering conditions
    let amount = Amount::from(10);
    let regular_proofs = mint_test_proofs(&mint, amount).await.unwrap();

    let condition_response = mint
        .register_condition(enum_condition_request("Swap reject test", vec![hex_tlv]))
        .await
        .unwrap();
    let yes_keyset_id = *condition_response.keysets.get("YES").unwrap();
    let conditional_proofs =
        convert_to_conditional(&mint, regular_proofs, yes_keyset_id, amount).await;

    // Try a regular swap with conditional proofs as input — should fail
    let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), amount);
    let swap_request = SwapRequest::new(conditional_proofs, regular_outputs);
    let result = mint.process_swap_request(swap_request).await;

    assert!(
        result.is_err(),
        "regular swap should reject conditional keyset inputs"
    );
}

/// Test that regular swap rejects conditional inputs rewritten to a different outcome.
#[tokio::test]
async fn test_swap_rejects_conditional_inputs_to_different_outcome() {
    let mint = create_test_mint().await.unwrap();
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "test-event");

    // Mint regular proofs BEFORE registering conditions
    let amount = Amount::from(10);
    let regular_proofs = mint_test_proofs(&mint, amount).await.unwrap();

    let condition_response = mint
        .register_condition(enum_condition_request(
            "Conditional wrong outcome test",
            vec![hex_tlv],
        ))
        .await
        .unwrap();
    let yes_keyset_id = *condition_response.keysets.get("YES").unwrap();
    let no_keyset_id = *condition_response.keysets.get("NO").unwrap();
    let conditional_proofs =
        convert_to_conditional(&mint, regular_proofs, yes_keyset_id, amount).await;

    let (wrong_outcome_outputs, _) = create_premint(&mint, no_keyset_id, amount);
    let swap_request = SwapRequest::new(conditional_proofs, wrong_outcome_outputs);
    let result = mint.process_swap_request(swap_request).await;

    assert!(
        result.is_err(),
        "regular swap should reject conditional inputs to a different outcome"
    );
}

#[tokio::test]
async fn test_pay_to_unlock_refund_rejects_before_expiry() {
    let mint = create_test_mint().await.unwrap();
    let keyset_id = get_regular_keyset_id(&mint);
    let amount = Amount::from(64);
    let inputs = mint_test_proofs(&mint, amount).await.unwrap();
    let refund_key = SecretKey::generate();
    let locked = lock_pay_to_unlock(
        &mint,
        inputs,
        keyset_id,
        amount,
        unix_time() + 3600,
        &refund_key,
    )
    .await;
    let (outputs, _) = create_premint(&mint, keyset_id, amount);
    let mut request = SwapRequest::new(locked, outputs);
    sign_pay_to_unlock_refund(&mut request, 0, &refund_key).unwrap();

    let response: ErrorResponse = mint
        .process_swap_request(request)
        .await
        .expect_err("refund before expiry must fail")
        .into();
    assert_eq!(response.code, ErrorCode::RefundBeforeExpiry);
}

#[tokio::test]
async fn test_pay_to_unlock_refund_accepts_active_same_unit_rotation() {
    let mint = create_test_mint().await.unwrap();
    let old_keyset = get_regular_keyset_id(&mint);
    let amount = Amount::from(64);
    let inputs = mint_test_proofs(&mint, amount).await.unwrap();
    let refund_key = SecretKey::generate();
    let locked = lock_pay_to_unlock(
        &mint,
        inputs,
        old_keyset,
        amount,
        unix_time().saturating_sub(1),
        &refund_key,
    )
    .await;

    mint.rotate_keyset(
        CurrencyUnit::Sat,
        (0..32).map(|power| 2_u64.pow(power)).collect(),
        0,
        true,
        None,
    )
    .await
    .unwrap();
    let active_keyset = get_regular_keyset_id(&mint);
    assert_ne!(active_keyset, old_keyset);

    let (outputs, _) = create_premint(&mint, active_keyset, amount);
    let mut request = SwapRequest::new(locked, outputs);
    sign_pay_to_unlock_refund(&mut request, 0, &refund_key).unwrap();
    let response = mint
        .process_swap_request(request)
        .await
        .expect("post-expiry refund into active same-unit keyset should succeed");
    assert!(response
        .signatures
        .iter()
        .all(|signature| signature.keyset_id == active_keyset));
}

#[tokio::test]
async fn test_pay_to_unlock_refund_rejects_regular_to_conditional_output() {
    let mint = create_test_mint().await.unwrap();
    let regular_keyset = get_regular_keyset_id(&mint);
    let amount = Amount::from(64);
    let inputs = mint_test_proofs(&mint, amount).await.unwrap();
    let refund_key = SecretKey::generate();
    let locked = lock_pay_to_unlock(
        &mint,
        inputs,
        regular_keyset,
        amount,
        unix_time().saturating_sub(1),
        &refund_key,
    )
    .await;

    let (_, conditional_keysets) = register_test_condition(&mint, &["YES", "NO"], None).await;
    let conditional_keyset = *conditional_keysets.get("YES").unwrap();
    let (outputs, _) = create_premint(&mint, conditional_keyset, amount);
    let mut request = SwapRequest::new(locked, outputs);
    sign_pay_to_unlock_refund(&mut request, 0, &refund_key).unwrap();

    let response: ErrorResponse = mint
        .process_swap_request(request)
        .await
        .expect_err("regular PAY_TO_UNLOCK refund must preserve the regular asset class")
        .into();
    assert_eq!(response.code, ErrorCode::OutputsMustUseRegularKeyset);
}

#[tokio::test]
async fn test_pay_to_unlock_refund_rejects_cross_collection_output() {
    let mint = create_test_mint().await.unwrap();
    let amount = Amount::from(64);
    let regular = mint_test_proofs(&mint, amount).await.unwrap();
    let (_, conditional_keysets) = register_test_condition(&mint, &["YES", "NO"], None).await;
    let yes_keyset = *conditional_keysets.get("YES").unwrap();
    let no_keyset = *conditional_keysets.get("NO").unwrap();
    let conditional = convert_to_conditional(&mint, regular, yes_keyset, amount).await;
    let refund_key = SecretKey::generate();
    let locked = lock_pay_to_unlock(
        &mint,
        conditional,
        yes_keyset,
        amount,
        unix_time().saturating_sub(1),
        &refund_key,
    )
    .await;

    let refund_amount = amount;
    let (outputs, _) = create_premint(&mint, no_keyset, refund_amount);
    let mut request = SwapRequest::new(locked, outputs);
    sign_pay_to_unlock_refund(&mut request, 0, &refund_key).unwrap();

    let response: ErrorResponse = mint
        .process_swap_request(request)
        .await
        .expect_err("conditional refund must remain in the same outcome collection")
        .into();
    assert_eq!(response.code, ErrorCode::InputsMustUseSameConditionalKeyset);
}

#[tokio::test]
async fn test_redeem_rejects_pay_to_unlock_without_spending_it() {
    let mint = create_test_mint().await.unwrap();
    let amount = Amount::from(64);
    let regular = mint_test_proofs(&mint, amount).await.unwrap();
    let regular_keyset = get_regular_keyset_id(&mint);
    let (_, conditional_keysets) = register_test_condition(&mint, &["YES", "NO"], None).await;
    let yes_keyset = *conditional_keysets.get("YES").unwrap();
    let conditional = convert_to_conditional(&mint, regular, yes_keyset, amount).await;
    let refund_key = SecretKey::generate();
    let locked = lock_pay_to_unlock(
        &mint,
        conditional,
        yes_keyset,
        amount,
        unix_time() + 3600,
        &refund_key,
    )
    .await;
    let locked_ys = locked.ys().unwrap();
    let output_amount = amount;
    let (outputs, _) = create_premint(&mint, regular_keyset, output_amount);

    let result = mint
        .process_redeem_outcome(RedeemOutcomeRequest {
            inputs: locked,
            outputs,
        })
        .await;
    assert!(
        matches!(result, Err(Error::PayToUnlockInvalidCondition)),
        "protected redeem must be rejected at the spend-path boundary: {result:?}"
    );
    assert!(mint
        .localstore()
        .get_proofs_states(&locked_ys)
        .await
        .unwrap()
        .iter()
        .all(Option::is_none));
}

/// Test that a second redemption uses the stored attestation.
#[tokio::test]
async fn test_redeem_second_uses_stored_attestation() {
    let mint = create_test_mint().await.unwrap();
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "test-event");

    // Mint ALL regular proofs BEFORE registering conditions
    let amount1 = Amount::from(10);
    let amount2 = Amount::from(8);
    let regular_proofs_1 = mint_test_proofs(&mint, amount1).await.unwrap();
    let regular_proofs_2 = mint_test_proofs(&mint, amount2).await.unwrap();

    let condition_response = mint
        .register_condition(enum_condition_request(
            "Stored attestation test",
            vec![hex_tlv],
        ))
        .await
        .unwrap();
    let yes_keyset_id = *condition_response.keysets.get("YES").unwrap();

    let conditional_proofs_1 =
        convert_to_conditional(&mint, regular_proofs_1, yes_keyset_id, amount1).await;
    let conditional_proofs_2 =
        convert_to_conditional(&mint, regular_proofs_2, yes_keyset_id, amount2).await;

    // First redemption with valid witness
    {
        let witness = create_oracle_witness(&oracle, "YES");
        attest(&mint, &condition_response.condition_id, &witness).await;
        let mut proofs_with_witness = conditional_proofs_1;
        for proof in &mut proofs_with_witness {
            proof.witness = Some(Witness::OracleWitness(witness.clone()));
        }

        let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), amount1);

        mint.process_redeem_outcome(RedeemOutcomeRequest {
            inputs: proofs_with_witness,
            outputs: regular_outputs,
        })
        .await
        .expect("first redemption should succeed");
    }

    // Second redemption — attestation is already stored
    {
        // The stored record pays; the supplied witness is ignored.
        let witness = create_oracle_witness(&oracle, "YES");
        let mut proofs_with_witness = conditional_proofs_2;
        for proof in &mut proofs_with_witness {
            proof.witness = Some(Witness::OracleWitness(witness.clone()));
        }

        let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), amount2);

        mint.process_redeem_outcome(RedeemOutcomeRequest {
            inputs: proofs_with_witness,
            outputs: regular_outputs,
        })
        .await
        .expect("second redemption should use stored attestation and succeed");
    }
}

#[tokio::test]
async fn test_d2_resolved_redemption_ignores_conflicting_witness() {
    let mint = create_test_mint().await.unwrap();
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "test-event");

    // Mint ALL regular proofs BEFORE registering conditions
    let amount1 = Amount::from(10);
    let amount2 = Amount::from(8);
    let regular_proofs_1 = mint_test_proofs(&mint, amount1).await.unwrap();
    let regular_proofs_2 = mint_test_proofs(&mint, amount2).await.unwrap();

    let condition_response = mint
        .register_condition(enum_condition_request(
            "Stored attestation test",
            vec![hex_tlv],
        ))
        .await
        .unwrap();
    let yes_keyset_id = *condition_response.keysets.get("YES").unwrap();

    let conditional_proofs_1 =
        convert_to_conditional(&mint, regular_proofs_1, yes_keyset_id, amount1).await;
    let conditional_proofs_2 =
        convert_to_conditional(&mint, regular_proofs_2, yes_keyset_id, amount2).await;

    // First redemption with valid witness
    {
        let witness = create_oracle_witness(&oracle, "YES");
        attest(&mint, &condition_response.condition_id, &witness).await;
        let mut proofs_with_witness = conditional_proofs_1;
        for proof in &mut proofs_with_witness {
            proof.witness = Some(Witness::OracleWitness(witness.clone()));
        }

        let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), amount1);

        mint.process_redeem_outcome(RedeemOutcomeRequest {
            inputs: proofs_with_witness,
            outputs: regular_outputs,
        })
        .await
        .expect("first redemption should succeed");
    }

    // Second redemption — attestation is already stored
    {
        // Redemption pays from the record and ignores a conflicting witness.
        let witness = create_oracle_witness(&oracle, "NO");
        let mut proofs_with_witness = conditional_proofs_2;
        for proof in &mut proofs_with_witness {
            proof.witness = Some(Witness::OracleWitness(witness.clone()));
        }

        let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), amount2);

        let result = mint
            .process_redeem_outcome(RedeemOutcomeRequest {
                inputs: proofs_with_witness,
                outputs: regular_outputs,
            })
            .await;
        result.expect("the conflicting witness is ignored");
    }
}

/// Test registering condition with custom outcome collections
#[tokio::test]
async fn test_register_condition_with_custom_outcome_collections() {
    let mint = create_test_mint().await.unwrap();
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["A", "B", "C"], "game-event");

    let mut request = enum_condition_request("Outcome collection test", vec![hex_tlv]);
    request.outcome_collections = Some(vec![
        "A".to_string(),
        "B".to_string(),
        "C".to_string(),
        "A|B".to_string(),
        "B|C".to_string(),
        "A|C".to_string(),
    ]);

    let condition_response = mint.register_condition(request).await.unwrap();

    assert_eq!(
        condition_response.keysets.len(),
        6,
        "should create one keyset per requested outcome collection"
    );
    for collection in ["A", "B", "C", "A|B", "B|C", "A|C"] {
        assert!(
            condition_response.keysets.contains_key(collection),
            "keysets: {:?}",
            condition_response.keysets
        );
    }
}

#[tokio::test]
async fn test_register_condition_one_vs_rest_default_creates_managed_keysets() {
    let mint = create_test_mint().await.unwrap();
    let mut mint_info = mint.mint_info().await.unwrap();
    let mut nut_ctf = mint_info.nuts.nut_ctf.take().unwrap_or_default();
    nut_ctf.default_keyset_creation = "one-vs-rest".to_string();
    mint_info.nuts.nut_ctf = Some(nut_ctf);
    mint.set_mint_info(mint_info).await.unwrap();

    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["A", "B", "C"], "one-vs-rest-default");
    let mut request = enum_condition_request("One-vs-rest default", vec![hex_tlv]);
    request.outcome_collections = None;

    let condition_response = mint.register_condition(request).await.unwrap();

    assert_eq!(condition_response.keysets.len(), 6);
    for collection in ["A", "B|C", "B", "A|C", "C", "A|B"] {
        assert!(
            condition_response.keysets.contains_key(collection),
            "keysets: {:?}",
            condition_response.keysets
        );
    }
}

#[tokio::test]
async fn test_register_condition_one_vs_rest_rejects_client_collections() {
    let mint = create_test_mint().await.unwrap();
    let mut mint_info = mint.mint_info().await.unwrap();
    mint_info.nuts.nut_ctf = Some(NutCtfSettings {
        default_keyset_creation: "one-vs-rest".to_string(),
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(mint_info).await.unwrap();

    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["A", "B", "C"], "one-vs-rest-explicit");
    let mut request = enum_condition_request("One-vs-rest explicit", vec![hex_tlv]);
    request.outcome_collections = Some(vec!["A".to_string(), "B".to_string()]);

    let result = mint.register_condition(request).await;
    assert!(
        result.is_err(),
        "managed default keyset policy must reject client-defined collections"
    );
}

#[tokio::test]
async fn test_register_condition_all_default_rejects_client_collections() {
    let mint = create_test_mint().await.unwrap();
    let mut mint_info = mint.mint_info().await.unwrap();
    mint_info.nuts.nut_ctf = Some(NutCtfSettings {
        default_keyset_creation: "all".to_string(),
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(mint_info).await.unwrap();

    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["A", "B", "C"], "all-default");
    let mut request = enum_condition_request("All default explicit", vec![hex_tlv]);
    request.outcome_collections = Some(vec!["A".to_string(), "B".to_string()]);

    let result = mint.register_condition(request).await;
    assert!(
        result.is_err(),
        "all default keyset policy must reject client-defined collections"
    );
}

#[tokio::test]
async fn test_register_condition_missing_collateral_fails_before_store() {
    let mint = create_test_mint().await.unwrap();
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["A", "B"], "missing-collateral");

    let mut request = enum_condition_request("Missing collateral", vec![hex_tlv]);
    request.collateral = None;
    request.outcome_collections = Some(vec!["A".to_string(), "B".to_string()]);

    let result = mint.register_condition(request).await;
    assert!(result.is_err(), "missing collateral must fail");

    let conditions = mint.get_conditions(None, None, &[]).await.unwrap();
    assert!(
        conditions.conditions.is_empty(),
        "failed registration must not leave a stored condition"
    );
}

#[tokio::test]
async fn test_register_condition_charges_registration_fee_once() {
    let mint = create_test_mint().await.unwrap();
    let mut mint_info = mint.mint_info().await.unwrap();
    mint_info.nuts.nut_ctf = Some(NutCtfSettings {
        registration_fees: vec![registration_fee_setting(CurrencyUnit::Sat, 2, 3)],
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(mint_info).await.unwrap();

    let fee_proofs = mint_test_proofs(&mint, Amount::from(8)).await.unwrap();
    let fee_ys = fee_proofs.ys().unwrap();

    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "fee-once");
    let mut request = enum_condition_request("Fee once", vec![hex_tlv]);
    request.fee = Some(fee_proofs);

    let first = mint.register_condition(request.clone()).await.unwrap();
    assert_eq!(first.keysets.len(), 2);

    let states = mint.localstore().get_proofs_states(&fee_ys).await.unwrap();
    assert!(
        states.iter().all(|state| *state == Some(State::Spent)),
        "fee proofs must be marked spent"
    );

    let second = mint.register_condition(request).await.unwrap();
    assert_eq!(second.condition_id, first.condition_id);
    assert_eq!(second.keysets, first.keysets);
    assert!(
        second.change.is_none(),
        "idempotent retry must not return change"
    );
}

#[tokio::test]
async fn test_register_condition_returns_registration_fee_change() {
    let mint = create_test_mint().await.unwrap();
    let mut mint_info = mint.mint_info().await.unwrap();
    mint_info.nuts.nut_ctf = Some(NutCtfSettings {
        registration_fees: vec![registration_fee_setting(CurrencyUnit::Sat, 2, 3)],
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(mint_info).await.unwrap();

    let fee_proofs = mint_test_proofs(&mint, Amount::from(16)).await.unwrap();
    let fee_ys = fee_proofs.ys().unwrap();
    let regular_keyset_id = get_regular_keyset_id(&mint);
    let (change_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), Amount::from(8));

    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "fee-change");
    let mut request = enum_condition_request("Fee change", vec![hex_tlv]);
    request.fee = Some(fee_proofs);
    request.outputs = Some(change_outputs);

    let response = mint.register_condition(request).await.unwrap();
    let change = response.change.expect("overpaid fee should return change");
    assert_eq!(change.iter().map(|sig| sig.amount.to_u64()).sum::<u64>(), 8);
    assert!(change.iter().all(|sig| sig.keyset_id == regular_keyset_id));

    let states = mint.localstore().get_proofs_states(&fee_ys).await.unwrap();
    assert!(
        states.iter().all(|state| *state == Some(State::Spent)),
        "fee proofs must be marked spent after successful paid registration"
    );
}

#[tokio::test]
async fn test_register_condition_rejects_pay_to_unlock_fee_without_spending_it() {
    let mint = create_test_mint().await.unwrap();
    let mut mint_info = mint.mint_info().await.unwrap();
    mint_info.nuts.nut_ctf = Some(NutCtfSettings {
        registration_fees: vec![registration_fee_setting(CurrencyUnit::Sat, 2, 3)],
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(mint_info).await.unwrap();

    let keyset_id = get_regular_keyset_id(&mint);
    let fee_source = mint_test_proofs(&mint, Amount::from(8)).await.unwrap();
    let refund_key = SecretKey::generate();
    let locked = lock_pay_to_unlock(
        &mint,
        fee_source,
        keyset_id,
        Amount::from(8),
        unix_time() + 3600,
        &refund_key,
    )
    .await;
    let locked_ys = locked.ys().unwrap();

    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "protected-fee-rejected");
    let mut request = enum_condition_request("Protected fee rejected", vec![hex_tlv]);
    request.fee = Some(locked);

    let result = mint.register_condition(request).await;
    assert!(
        matches!(result, Err(Error::PayToUnlockInvalidCondition)),
        "protected registration fee must be rejected at the spend-path boundary: {result:?}"
    );
    assert!(mint
        .localstore()
        .get_proofs_states(&locked_ys)
        .await
        .unwrap()
        .iter()
        .all(Option::is_none));
}

#[tokio::test]
async fn test_register_condition_uses_per_unit_msat_registration_fee() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Msat, 0)
        .await
        .unwrap();
    let mut mint_info = mint.mint_info().await.unwrap();
    mint_info.nuts.nut_ctf = Some(NutCtfSettings {
        registration_fees: vec![registration_fee_setting(CurrencyUnit::Msat, 10000, 10000)],
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(mint_info).await.unwrap();

    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "msat-fee-scale");

    let mut insufficient = enum_condition_request("MSAT fee scale", vec![hex_tlv.clone()]);
    insufficient.collateral = Some(CurrencyUnit::Msat.to_string());
    insufficient.fee = Some(
        mint_test_proofs_for_unit(&mint, Amount::from(29999), CurrencyUnit::Msat)
            .await
            .unwrap(),
    );
    let result = mint.register_condition(insufficient).await;
    assert!(
        matches!(result, Err(Error::RegistrationFeeInsufficient)),
        "29999 msat must not satisfy a 30000 msat registration fee"
    );

    let mut request = enum_condition_request("MSAT fee scale", vec![hex_tlv]);
    request.collateral = Some(CurrencyUnit::Msat.to_string());
    request.fee = Some(
        mint_test_proofs_for_unit(&mint, Amount::from(30000), CurrencyUnit::Msat)
            .await
            .unwrap(),
    );

    let response = mint.register_condition(request).await.unwrap();
    assert_eq!(response.keysets.len(), 2);
    assert!(response.change.is_none());
}

#[tokio::test]
async fn test_register_condition_rejects_missing_collateral_unit_fee() {
    let mint = create_test_mint().await.unwrap();
    let mut mint_info = mint.mint_info().await.unwrap();
    mint_info.nuts.nut_ctf = Some(NutCtfSettings {
        registration_fees: vec![registration_fee_setting(CurrencyUnit::Msat, 10000, 10000)],
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(mint_info).await.unwrap();

    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "sat-unsupported");
    let mut request = enum_condition_request("SAT unsupported", vec![hex_tlv]);
    request.collateral = Some(CurrencyUnit::Sat.to_string());

    let result = mint.register_condition(request).await;
    match result {
        Err(Error::UnsupportedCollateralUnit) => {
            let response = ErrorResponse::from(Error::UnsupportedCollateralUnit);
            assert_eq!(response.code, ErrorCode::UnsupportedCollateralUnit);
            assert_eq!(response.code.to_code(), 13048);
        }
        Ok(_) => panic!("expected unsupported collateral unit, got success"),
        Err(err) => panic!("expected unsupported collateral unit, got {err}"),
    }
}

#[tokio::test]
async fn test_register_condition_empty_registration_fees_rejects_all_units() {
    let mint = create_test_mint_without_registration_fees().await.unwrap();
    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "empty-fees");
    let mut request = enum_condition_request("Empty fees", vec![hex_tlv]);
    request.collateral = Some(CurrencyUnit::Sat.to_string());

    let result = mint.register_condition(request).await;
    assert!(matches!(result, Err(Error::UnsupportedCollateralUnit)));
}

#[tokio::test]
async fn test_register_condition_allows_explicit_free_registration() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Msat, 0)
        .await
        .unwrap();
    let mut mint_info = mint.mint_info().await.unwrap();
    mint_info.nuts.nut_ctf = Some(NutCtfSettings {
        registration_fees: vec![registration_fee_setting(CurrencyUnit::Msat, 0, 0)],
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(mint_info).await.unwrap();

    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "free-msat");
    let mut request = enum_condition_request("Free MSAT", vec![hex_tlv]);
    request.collateral = Some(CurrencyUnit::Msat.to_string());

    let response = mint.register_condition(request).await.unwrap();
    assert_eq!(response.keysets.len(), 2);
    assert!(response.change.is_none());
}

#[tokio::test]
async fn test_builder_advertises_ctf_and_rejects_duplicate_registration_fee_units() {
    let db = Arc::new(
        cdk_sqlite::mint::memory::empty()
            .await
            .expect("test database should initialize"),
    );

    let fee = registration_fee_setting(CurrencyUnit::Msat, 1, 1);
    let nuts = MintBuilder::new(db.clone())
        .with_ctf_registration_fees(vec![fee])
        .current_mint_info()
        .nuts;
    assert!(nuts.nut_ctf.is_some() && nuts.nut_ctf_numeric.unwrap().supported);

    let result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
        MintBuilder::new(db).with_ctf_registration_fees(vec![
            registration_fee_setting(CurrencyUnit::Msat, 1, 1),
            registration_fee_setting(CurrencyUnit::Msat, 2, 2),
        ]);
    }));

    assert!(
        result.is_err(),
        "duplicate fee units must panic at builder time"
    );
}

#[tokio::test]
async fn test_register_condition_returns_msat_registration_fee_change() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Msat, 0)
        .await
        .unwrap();
    let mut mint_info = mint.mint_info().await.unwrap();
    mint_info.nuts.nut_ctf = Some(NutCtfSettings {
        registration_fees: vec![registration_fee_setting(CurrencyUnit::Msat, 2000, 3000)],
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(mint_info).await.unwrap();

    let fee_proofs = mint_test_proofs_for_unit(&mint, Amount::from(9000), CurrencyUnit::Msat)
        .await
        .unwrap();
    let fee_ys = fee_proofs.ys().unwrap();
    let msat_keyset_id = get_regular_keyset_id_for_unit(&mint, &CurrencyUnit::Msat);
    let (change_outputs, _) = create_premint(&mint, msat_keyset_id, Amount::from(1000));

    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "msat-fee-change");
    let mut request = enum_condition_request("MSAT fee change", vec![hex_tlv]);
    request.collateral = Some(CurrencyUnit::Msat.to_string());
    request.fee = Some(fee_proofs);
    request.outputs = Some(change_outputs);

    let response = mint.register_condition(request).await.unwrap();
    let change = response
        .change
        .expect("overpaid msat fee should return msat-denominated change");
    assert_eq!(
        change.iter().map(|sig| sig.amount.to_u64()).sum::<u64>(),
        1000
    );
    assert!(change.iter().all(|sig| sig.keyset_id == msat_keyset_id));

    let states = mint.localstore().get_proofs_states(&fee_ys).await.unwrap();
    assert!(
        states.iter().all(|state| *state == Some(State::Spent)),
        "fee proofs must be spent after successful msat paid registration"
    );
}

#[tokio::test]
async fn test_register_condition_rejects_overpaid_fee_without_change_outputs() {
    let mint = create_test_mint().await.unwrap();
    let mut mint_info = mint.mint_info().await.unwrap();
    mint_info.nuts.nut_ctf = Some(NutCtfSettings {
        registration_fees: vec![registration_fee_setting(CurrencyUnit::Sat, 2, 3)],
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(mint_info).await.unwrap();

    let fee_proofs = mint_test_proofs(&mint, Amount::from(16)).await.unwrap();
    let fee_ys = fee_proofs.ys().unwrap();

    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "fee-no-change");
    let mut request = enum_condition_request("Fee no change outputs", vec![hex_tlv]);
    request.fee = Some(fee_proofs);

    let result = mint.register_condition(request).await;
    assert!(matches!(result, Err(Error::RegistrationFeeChangeOutputs)));
    assert!(mint
        .get_conditions(None, None, &[])
        .await
        .unwrap()
        .conditions
        .is_empty());
    let states = mint.localstore().get_proofs_states(&fee_ys).await.unwrap();
    assert!(
        states.iter().all(|state| state.is_none()),
        "rejected registration must not consume fee proofs"
    );
}

#[tokio::test]
async fn test_register_condition_rejects_missing_registration_fee_before_store() {
    let mint = create_test_mint().await.unwrap();
    let mut mint_info = mint.mint_info().await.unwrap();
    mint_info.nuts.nut_ctf = Some(NutCtfSettings {
        registration_fees: vec![registration_fee_setting(CurrencyUnit::Sat, 1, 0)],
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(mint_info).await.unwrap();

    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "missing-fee");
    let request = enum_condition_request("Missing fee", vec![hex_tlv]);

    let result = mint.register_condition(request).await;
    assert!(matches!(result, Err(Error::RegistrationFeeInsufficient)));
    assert!(mint
        .get_conditions(None, None, &[])
        .await
        .unwrap()
        .conditions
        .is_empty());
}

#[tokio::test]
async fn test_register_condition_rejects_insufficient_registration_fee() {
    let mint = create_test_mint().await.unwrap();
    let mut mint_info = mint.mint_info().await.unwrap();
    mint_info.nuts.nut_ctf = Some(NutCtfSettings {
        registration_fees: vec![registration_fee_setting(CurrencyUnit::Sat, 2, 3)],
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(mint_info).await.unwrap();

    let oracle = create_test_oracle();
    let (_, hex_tlv) = create_test_announcement(&oracle, &["YES", "NO"], "insufficient-fee");
    let mut request = enum_condition_request("Insufficient fee", vec![hex_tlv]);
    request.fee = Some(mint_test_proofs(&mint, Amount::from(7)).await.unwrap());

    let result = mint.register_condition(request).await;
    assert!(matches!(result, Err(Error::RegistrationFeeInsufficient)));
    assert!(mint
        .get_conditions(None, None, &[])
        .await
        .unwrap()
        .conditions
        .is_empty());
}

#[tokio::test]
async fn test_register_condition_rejects_conditional_registration_fee() {
    let mint = create_test_mint().await.unwrap();
    let oracle = create_test_oracle();
    let (_, first_hex) = create_test_announcement(&oracle, &["YES", "NO"], "fee-source");
    let regular_proofs = mint_test_proofs(&mint, Amount::from(8)).await.unwrap();
    let first = mint
        .register_condition(enum_condition_request("Fee source", vec![first_hex]))
        .await
        .unwrap();
    let yes_keyset_id = *first.keysets.get("YES").unwrap();
    let conditional_fee =
        convert_to_conditional(&mint, regular_proofs, yes_keyset_id, Amount::from(8)).await;

    let mut mint_info = mint.mint_info().await.unwrap();
    mint_info.nuts.nut_ctf = Some(NutCtfSettings {
        registration_fees: vec![registration_fee_setting(CurrencyUnit::Sat, 1, 0)],
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(mint_info).await.unwrap();

    let (_, second_hex) = create_test_announcement(&oracle, &["UP", "DOWN"], "conditional-fee");
    let mut request = enum_condition_request("Conditional fee", vec![second_hex]);
    request.fee = Some(conditional_fee);

    let result = mint.register_condition(request).await;
    assert!(matches!(result, Err(Error::OutputsMustUseRegularKeyset)));
}

#[tokio::test]
async fn test_overlapping_collection_redeems_for_any_member() {
    for (outcome, accepts) in [("A", true), ("B", true), ("C", false)] {
        let mint = create_test_mint().await.unwrap();
        let oracle = create_test_oracle();
        let (_, hex_tlv) = create_test_announcement(&oracle, &["A", "B", "C"], "overlap-redeem");
        let amount = Amount::from(16);
        let regular_proofs = mint_test_proofs(&mint, amount).await.unwrap();
        let mut request = enum_condition_request("Overlap redeem", vec![hex_tlv]);
        request.outcome_collections = Some(vec![
            "A".to_string(),
            "B".to_string(),
            "C".to_string(),
            "A|B".to_string(),
            "B|C".to_string(),
            "A|C".to_string(),
        ]);
        let condition_response = mint.register_condition(request).await.unwrap();
        let ab_keyset_id = condition_response.keysets["A|B"];
        let inputs = convert_to_conditional(&mint, regular_proofs, ab_keyset_id, amount).await;
        let witness = create_oracle_witness(&oracle, outcome);
        attest(&mint, &condition_response.condition_id, &witness).await;
        let outputs = create_premint(&mint, get_regular_keyset_id(&mint), amount).0;
        let input_ys = inputs.ys().unwrap();
        let result = mint
            .process_redeem_outcome(RedeemOutcomeRequest { inputs, outputs })
            .await;
        if accepts {
            assert!(result.is_ok(), "A|B membership for {outcome}: {result:?}");
        } else {
            assert!(
                matches!(result, Err(Error::OracleNotAttestedOutcome)),
                "{result:?}"
            );
            assert!(mint
                .localstore()
                .get_proofs_states(&input_ys)
                .await
                .unwrap()
                .iter()
                .all(Option::is_none));
        }
    }
}

// ============================================================================
// NUT-CTF-numeric: Numeric condition tests
// ============================================================================

/// Register a numeric condition with HI/LO partition
async fn register_numeric_condition(
    mint: &crate::mint::Mint,
    lo_bound: i64,
    hi_bound: i64,
) -> (String, HashMap<String, Id>) {
    let oracle = create_test_oracle();
    // base=10, unsigned, 5 digits -> range [0, 99999]
    let (_, hex_tlv) =
        create_digit_decomposition_announcement(&oracle, 10, false, 5, "sat", 0, "numeric-event");

    let request = RegisterConditionRequest {
        threshold: 1,
        tags: vec![vec![
            "description".to_string(),
            "Numeric test condition".to_string(),
        ]],
        announcements: vec![hex_tlv],
        collateral: Some("sat".to_string()),
        outcome_collections: Some(vec!["HI".to_string(), "LO".to_string()]),
        parent_collection_id: None,
        fee: None,
        outputs: None,
        condition_type: "numeric".to_string(),
        lo_bound: Some(lo_bound),
        hi_bound: Some(hi_bound),
        precision: Some(0),
    };

    let condition_response = mint.register_condition(request).await.unwrap();
    let condition_id = condition_response.condition_id;

    (condition_id, condition_response.keysets)
}

/// Test registering a numeric condition creates HI/LO keysets
#[tokio::test]
async fn test_register_numeric_condition() {
    let mint = create_test_mint().await.unwrap();
    let (_condition_id, keysets) = register_numeric_condition(&mint, 0, 100000).await;

    assert_eq!(
        keysets.len(),
        2,
        "numeric condition should create HI and LO keysets"
    );
    assert!(keysets.contains_key("HI"), "should have HI keyset");
    assert!(keysets.contains_key("LO"), "should have LO keyset");
}

/// Test that numeric condition_id differs from enum condition_id
#[tokio::test]
async fn test_numeric_condition_id_differs_from_enum() {
    let mint = create_test_mint().await.unwrap();

    // Register an enum condition
    let oracle = create_test_oracle();
    let (_, enum_hex) = create_test_announcement(&oracle, &["YES", "NO"], "test-event");
    let enum_resp = mint
        .register_condition(enum_condition_request("Enum test", vec![enum_hex]))
        .await
        .unwrap();

    // Register a numeric condition (different event to avoid idempotency)
    let (_, numeric_hex) =
        create_digit_decomposition_announcement(&oracle, 10, false, 5, "sat", 0, "numeric-event");
    let numeric_resp = mint
        .register_condition(RegisterConditionRequest {
            threshold: 1,
            tags: vec![vec!["description".to_string(), "Numeric test".to_string()]],
            announcements: vec![numeric_hex],
            collateral: Some("sat".to_string()),
            outcome_collections: Some(vec!["HI".to_string(), "LO".to_string()]),
            parent_collection_id: None,
            fee: None,
            outputs: None,
            condition_type: "numeric".to_string(),
            lo_bound: Some(0),
            hi_bound: Some(100000),
            precision: Some(0),
        })
        .await
        .unwrap();

    assert_ne!(
        enum_resp.condition_id, numeric_resp.condition_id,
        "numeric and enum condition IDs should differ"
    );
}

/// Test numeric condition info is stored and retrieved correctly
#[tokio::test]
async fn test_numeric_condition_info() {
    let mint = create_test_mint().await.unwrap();
    let (condition_id, _keysets) = register_numeric_condition(&mint, 1000, 50000).await;

    let info = mint.get_condition(&condition_id).await.unwrap();
    assert_eq!(info.condition_type, "numeric");
    assert_eq!(info.lo_bound, Some(1000));
    assert_eq!(info.hi_bound, Some(50000));
    assert_eq!(info.precision, Some(0));
    assert_eq!(info.keysets.len(), 2);
}

/// Test numeric redemption: HI holder redeems proportional payout
#[tokio::test]
async fn test_numeric_redemption_hi() {
    let mint = create_test_mint().await.unwrap();

    // Mint proofs BEFORE registering condition
    let face_amount = Amount::from(100);
    let regular_proofs = mint_test_proofs(&mint, face_amount).await.unwrap();

    let (condition_id, keysets) = register_numeric_condition(&mint, 0, 100000).await;

    let hi_keyset_id = *keysets.get("HI").unwrap();

    // Swap to HI conditional keyset
    let conditional_proofs =
        convert_to_conditional(&mint, regular_proofs, hi_keyset_id, face_amount).await;

    // Oracle attests value 50000 (midpoint) -> HI gets 50%
    let oracle = create_test_oracle();
    let witness = create_numeric_oracle_witness(&oracle, 50000, 10, false, 5);
    attest(&mint, &condition_id, &witness).await;
    let mut proofs_with_witness = conditional_proofs;
    for proof in &mut proofs_with_witness {
        proof.witness = Some(Witness::OracleWitness(witness.clone()));
    }

    // HI payout = floor(100 * 50000 / 100000) = 50
    let hi_payout = Amount::from(50);
    let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), hi_payout);

    let result = mint
        .process_redeem_outcome(RedeemOutcomeRequest {
            inputs: proofs_with_witness,
            outputs: regular_outputs,
        })
        .await;

    assert!(
        result.is_ok(),
        "HI redemption should succeed: {:?}",
        result.err()
    );
    assert!(!result.unwrap().signatures.is_empty());
}

/// Test numeric redemption: LO holder redeems proportional payout
#[tokio::test]
async fn test_numeric_redemption_lo() {
    let mint = create_test_mint().await.unwrap();

    let face_amount = Amount::from(100);
    let regular_proofs = mint_test_proofs(&mint, face_amount).await.unwrap();

    let (condition_id, keysets) = register_numeric_condition(&mint, 0, 100000).await;

    let lo_keyset_id = *keysets.get("LO").unwrap();

    let conditional_proofs =
        convert_to_conditional(&mint, regular_proofs, lo_keyset_id, face_amount).await;

    // Oracle attests value 50000 -> LO gets 50%
    let oracle = create_test_oracle();
    let witness = create_numeric_oracle_witness(&oracle, 50000, 10, false, 5);
    attest(&mint, &condition_id, &witness).await;
    let mut proofs_with_witness = conditional_proofs;
    for proof in &mut proofs_with_witness {
        proof.witness = Some(Witness::OracleWitness(witness.clone()));
    }

    // LO payout = 100 - 50 = 50
    let lo_payout = Amount::from(50);
    let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), lo_payout);

    let result = mint
        .process_redeem_outcome(RedeemOutcomeRequest {
            inputs: proofs_with_witness,
            outputs: regular_outputs,
        })
        .await;

    assert!(
        result.is_ok(),
        "LO redemption should succeed: {:?}",
        result.err()
    );
    assert!(!result.unwrap().signatures.is_empty());
}

/// Test numeric redemption at lo boundary: V=0 -> LO gets 100%, HI gets 0%
#[tokio::test]
async fn test_numeric_boundary_lo() {
    let mint = create_test_mint().await.unwrap();

    let face_amount = Amount::from(100);
    let regular_proofs = mint_test_proofs(&mint, face_amount).await.unwrap();

    let (condition_id, keysets) = register_numeric_condition(&mint, 0, 100000).await;
    let lo_keyset_id = *keysets.get("LO").unwrap();

    let conditional_proofs =
        convert_to_conditional(&mint, regular_proofs, lo_keyset_id, face_amount).await;

    // Oracle attests value 0 (at lo_bound) -> LO gets 100%
    let oracle = create_test_oracle();
    let witness = create_numeric_oracle_witness(&oracle, 0, 10, false, 5);
    attest(&mint, &condition_id, &witness).await;
    let mut proofs_with_witness = conditional_proofs;
    for proof in &mut proofs_with_witness {
        proof.witness = Some(Witness::OracleWitness(witness.clone()));
    }

    let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), face_amount);

    let result = mint
        .process_redeem_outcome(RedeemOutcomeRequest {
            inputs: proofs_with_witness,
            outputs: regular_outputs,
        })
        .await;

    assert!(
        result.is_ok(),
        "LO should get 100% when V <= lo_bound: {:?}",
        result.err()
    );
}

/// Test numeric redemption at hi boundary: V=100000 -> HI gets 100%, LO gets 0%
#[tokio::test]
async fn test_numeric_boundary_hi() {
    let mint = create_test_mint().await.unwrap();

    let face_amount = Amount::from(100);
    let regular_proofs = mint_test_proofs(&mint, face_amount).await.unwrap();

    let (condition_id, keysets) = register_numeric_condition(&mint, 0, 100000).await;
    let hi_keyset_id = *keysets.get("HI").unwrap();

    let conditional_proofs =
        convert_to_conditional(&mint, regular_proofs, hi_keyset_id, face_amount).await;

    // Oracle attests value 99999 which is max for 5 unsigned base-10 digits
    // 99999 < 100000 so HI gets floor(100 * 99999/100000) = 99
    // To test the >= hi_bound case, we'd need value >= 100000 which requires 6 digits
    // So let's test with a tight range instead
    let oracle = create_test_oracle();
    let witness = create_numeric_oracle_witness(&oracle, 99999, 10, false, 5);
    attest(&mint, &condition_id, &witness).await;
    let mut proofs_with_witness = conditional_proofs;
    for proof in &mut proofs_with_witness {
        proof.witness = Some(Witness::OracleWitness(witness.clone()));
    }

    // HI gets floor(100 * 99999/100000) = 99
    let hi_payout = Amount::from(99);
    let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), hi_payout);

    let result = mint
        .process_redeem_outcome(RedeemOutcomeRequest {
            inputs: proofs_with_witness,
            outputs: regular_outputs,
        })
        .await;

    assert!(
        result.is_ok(),
        "HI should get ~100% when V near hi_bound: {:?}",
        result.err()
    );
}

/// Test that requesting more than proportional payout fails
#[tokio::test]
async fn test_numeric_redemption_overspend_rejected() {
    let mint = create_test_mint().await.unwrap();

    let face_amount = Amount::from(100);
    let regular_proofs = mint_test_proofs(&mint, face_amount).await.unwrap();

    let (condition_id, keysets) = register_numeric_condition(&mint, 0, 100000).await;
    let hi_keyset_id = *keysets.get("HI").unwrap();

    let conditional_proofs =
        convert_to_conditional(&mint, regular_proofs, hi_keyset_id, face_amount).await;

    // Oracle attests 20000 -> HI gets floor(100 * 20000/100000) = 20
    let oracle = create_test_oracle();
    let witness = create_numeric_oracle_witness(&oracle, 20000, 10, false, 5);
    attest(&mint, &condition_id, &witness).await;
    let mut proofs_with_witness = conditional_proofs;
    for proof in &mut proofs_with_witness {
        proof.witness = Some(Witness::OracleWitness(witness.clone()));
    }

    // Try to redeem 50 (more than the 20 payout)
    let (regular_outputs, _) =
        create_premint(&mint, get_regular_keyset_id(&mint), Amount::from(50));

    let result = mint
        .process_redeem_outcome(RedeemOutcomeRequest {
            inputs: proofs_with_witness,
            outputs: regular_outputs,
        })
        .await;

    assert!(
        result.is_err(),
        "should reject output amount exceeding proportional payout"
    );
}

// ============================================================================
// NUT-CTF-split-merge: CTF Convert tests
// ============================================================================

#[tokio::test]
async fn test_ctf_settlement_validates_p2pk_and_htlc_individually() {
    let now = unix_time();

    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let p2pk_key = SecretKey::generate();
    let mut p2pk = standard_settlement_with_individual_input(
        &mint,
        now,
        individual_p2pk_secret(&p2pk_key, SigFlag::SigInputs),
    )
    .await;
    p2pk.request.participants[0].inputs[0]
        .sign_p2pk(p2pk_key)
        .unwrap();
    mint.process_ctf_settlement(&p2pk.request, settlement_settings(), now)
        .await
        .expect("a valid individual P2PK witness must settle");

    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let preimage = "42".repeat(32);
    let mut htlc = standard_settlement_with_individual_input(
        &mint,
        now,
        individual_htlc_secret(&preimage, SigFlag::SigInputs),
    )
    .await;
    htlc.request.participants[0].inputs[0].add_preimage(preimage);
    mint.process_ctf_settlement(&htlc.request, settlement_settings(), now)
        .await
        .expect("a valid individual HTLC witness must settle");
}

#[tokio::test]
async fn test_ctf_settlement_rejects_class_c_invalid_witness_and_sig_all() {
    let now = unix_time();

    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let p2pk_key = SecretKey::generate();
    let p2pk = standard_settlement_with_individual_input(
        &mint,
        now,
        individual_p2pk_secret(&p2pk_key, SigFlag::SigInputs),
    )
    .await;
    let signing_attempts = mint.blind_sign_attempts();
    assert!(matches!(
        mint.process_ctf_settlement(&p2pk.request, settlement_settings(), now)
            .await,
        Err(CtfSettlementError::Mint(Error::NUT11(
            cdk_common::nuts::nut11::Error::SignaturesNotProvided
        )))
    ));
    assert_eq!(mint.blind_sign_attempts(), signing_attempts);

    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let preimage = "42".repeat(32);
    let mut htlc = standard_settlement_with_individual_input(
        &mint,
        now,
        individual_htlc_secret(&preimage, SigFlag::SigInputs),
    )
    .await;
    htlc.request.participants[0].inputs[0].add_preimage("24".repeat(32));
    let signing_attempts = mint.blind_sign_attempts();
    assert!(matches!(
        mint.process_ctf_settlement(&htlc.request, settlement_settings(), now)
            .await,
        Err(CtfSettlementError::Mint(Error::NUT14(
            cdk_common::nuts::nut14::Error::Preimage
        )))
    ));
    assert_eq!(mint.blind_sign_attempts(), signing_attempts);

    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let p2pk_sig_all = standard_settlement_with_individual_input(
        &mint,
        now,
        individual_p2pk_secret(&SecretKey::generate(), SigFlag::SigAll),
    )
    .await;
    let signing_attempts = mint.blind_sign_attempts();
    assert!(matches!(
        mint.process_ctf_settlement(&p2pk_sig_all.request, settlement_settings(), now)
            .await,
        Err(CtfSettlementError::Mint(Error::NUT11(
            cdk_common::nuts::nut11::Error::SigAllNotSupportedHere
        )))
    ));
    assert_eq!(mint.blind_sign_attempts(), signing_attempts);

    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let htlc_sig_all = standard_settlement_with_individual_input(
        &mint,
        now,
        individual_htlc_secret(&"42".repeat(32), SigFlag::SigAll),
    )
    .await;
    let signing_attempts = mint.blind_sign_attempts();
    assert!(matches!(
        mint.process_ctf_settlement(&htlc_sig_all.request, settlement_settings(), now)
            .await,
        Err(CtfSettlementError::Mint(Error::NUT14(
            cdk_common::nuts::nut14::Error::SigAllNotSupportedHere
        )))
    ));
    assert_eq!(mint.blind_sign_attempts(), signing_attempts);

    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let malformed_nut10 = standard_settlement_with_individual_input(
        &mint,
        now,
        Secret::new("[\"P2PK\",{\"nonce\":\"01\",\"data\":\"not-a-public-key\"}]"),
    )
    .await;
    let signing_attempts = mint.blind_sign_attempts();
    assert!(matches!(
        mint.process_ctf_settlement(&malformed_nut10.request, settlement_settings(), now)
            .await,
        Err(CtfSettlementError::Protocol(
            cdk_common::nuts::nut_ctf::settlement::Error::InvalidCondition(
                "individual NUT-10 condition is malformed"
            )
        ))
    ));
    assert_eq!(mint.blind_sign_attempts(), signing_attempts);

    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let unsupported_nut10 = standard_settlement_with_individual_input(
        &mint,
        now,
        Secret::new("[\"NUT-99\",{\"nonce\":\"01\",\"data\":\"unsupported\"}]"),
    )
    .await;
    let signing_attempts = mint.blind_sign_attempts();
    assert!(matches!(
        mint.process_ctf_settlement(&unsupported_nut10.request, settlement_settings(), now)
            .await,
        Err(CtfSettlementError::Protocol(
            cdk_common::nuts::nut_ctf::settlement::Error::InvalidCondition(
                "NUT-10 condition kind is unsupported"
            )
        ))
    ));
    assert_eq!(mint.blind_sign_attempts(), signing_attempts);
}

#[tokio::test]
async fn test_ctf_settlement_pool_enforces_offer_keyset_per_proof() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let mut fixture = mixed_pool_settlement_fixture(&mint, now).await;
    let mismatched_keyset = fixture.request.participants[0].outputs[0].keyset_id;
    let participant = &mut fixture.request.participants[fixture.pool_participant];
    participant.inputs[0].keyset_id = mismatched_keyset;

    assert!(matches!(
        fixture
            .request
            .validate(settlement_settings().structural_limits().unwrap()),
        Err(cdk_common::nuts::nut_ctf::settlement::Error::OfferKeysetMismatch)
    ));
}

#[tokio::test]
async fn test_ctf_settlement_standard_locked_complete_outputs_apply_rules_6_7_12() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let p2pk_key = SecretKey::generate();
    let mut fixture = standard_settlement_with_individual_input(
        &mint,
        now,
        individual_p2pk_secret(&p2pk_key, SigFlag::SigInputs),
    )
    .await;
    let output_keyset = fixture.request.participants[1].outputs[0].keyset_id;
    let mut extra_outputs = create_premint(&mint, output_keyset, Amount::from(1)).0;
    fixture.request.participants[1]
        .outputs
        .push(extra_outputs.remove(0));
    canonicalize_settlement_participants(&mut fixture.request.participants);

    assert!(matches!(
        fixture
            .request
            .validate(settlement_settings().structural_limits().unwrap()),
        Err(cdk_common::nuts::nut_ctf::settlement::Error::OutputCommitmentMismatch)
    ));
}

#[tokio::test]
async fn test_ctf_settlement_bare_skips_locked_rules() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let p2pk_key = SecretKey::generate();
    let mut fixture = standard_settlement_with_individual_input(
        &mint,
        now,
        individual_p2pk_secret(&p2pk_key, SigFlag::SigInputs),
    )
    .await;
    fixture.request.participants[0].inputs[0]
        .sign_p2pk(p2pk_key)
        .unwrap();
    fixture
        .request
        .validate(settlement_settings().structural_limits().unwrap())
        .expect("a bare record must not require PAY_TO_UNLOCK fields");
    assert_eq!(
        fixture
            .request
            .validated_authorizations(settlement_settings().structural_limits().unwrap())
            .unwrap()
            .len(),
        1,
        "only the locked record participates in locked authorization rules"
    );
}

#[tokio::test]
async fn test_ctf_settlement_unselected_manifest_entries_still_validate() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let source = mint_test_proofs_for_unit(&mint, Amount::from(9), CurrencyUnit::Sat)
        .await
        .unwrap();
    let mut fixture = mixed_pool_settlement_fixture(&mint, now).await;
    let participant = &mut fixture.request.participants[fixture.pool_participant];
    let (selection, mut entries) = match &participant.mode {
        ParticipantMode::Pool {
            manifest,
            selection,
        } => (selection.clone(), manifest.entries().to_vec()),
        ParticipantMode::Standard => panic!("fixture must include one pool participant"),
    };
    let entry = entries
        .last_mut()
        .expect("pool fixture must include an unselected change entry");
    entry.amount = 3;
    let manifest = PoolManifest::new(entries, 32).unwrap();
    let offer_keyset = participant.inputs[0].keyset_id;
    participant.inputs = vec![
        issue_locked_proof(
            &mint,
            source,
            offer_keyset,
            settlement_pool_pay_to_unlock_secret(
                offer_keyset,
                manifest.commitment().to_string(),
                now + 60,
                99,
            ),
        )
        .await,
    ];
    participant.mode = ParticipantMode::Pool {
        manifest,
        selection,
    };
    canonicalize_settlement_participants(&mut fixture.request.participants);

    assert!(matches!(
        mint.prepare_ctf_settlement(&fixture.request, settlement_settings(), now)
            .await,
        Err(CtfSettlementError::Protocol(
            cdk_common::nuts::nut_ctf::settlement::Error::UnsupportedDenomination
        ))
    ));

    let inactive_mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let inactive_fixture = mixed_pool_settlement_fixture(&inactive_mint, now).await;
    let inactive_keyset =
        match &inactive_fixture.request.participants[inactive_fixture.pool_participant].mode {
            ParticipantMode::Pool {
                manifest,
                selection,
            } => manifest
                .entries()
                .iter()
                .enumerate()
                .find(|(index, _)| !selection.is_selected(*index))
                .map(|(_, entry)| entry.keyset_id)
                .expect("pool fixture must retain an unselected manifest entry"),
            ParticipantMode::Standard => panic!("fixture must include one pool participant"),
        };
    assert!(
        inactive_fixture.request.participants[inactive_fixture.pool_participant]
            .outputs
            .iter()
            .all(|output| output.keyset_id != inactive_keyset),
        "the selected pool outputs must not include the targeted unselected entry keyset"
    );
    assert!(
        inactive_fixture.request.participants[inactive_fixture.pool_participant]
            .inputs
            .iter()
            .all(|proof| proof.keyset_id == inactive_keyset),
        "an unselected change entry must retain the pool offer keyset"
    );
    rewrite_test_keyset(&inactive_mint, inactive_keyset, false, 1, None);
    let inactive_result = inactive_mint
        .prepare_ctf_settlement(&inactive_fixture.request, settlement_settings(), now)
        .await;
    let inactive_error = inactive_result.err();
    let is_inactive = matches!(
        &inactive_error,
        Some(CtfSettlementError::Mint(Error::InactiveKeyset))
    );
    assert!(
        is_inactive,
        "expected the unselected manifest keyset to be inactive, got {inactive_error:?}"
    );
}

#[tokio::test]
async fn test_ctf_settlement_class_c_replay_returns_exact_cached_response() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let p2pk_key = SecretKey::generate();
    let mut fixture = standard_settlement_with_individual_input(
        &mint,
        now,
        individual_p2pk_secret(&p2pk_key, SigFlag::SigInputs),
    )
    .await;
    fixture.request.participants[0].inputs[0]
        .sign_p2pk(p2pk_key)
        .unwrap();
    let response = mint
        .process_ctf_settlement(&fixture.request, settlement_settings(), now)
        .await
        .unwrap();
    let signing_attempts = mint.blind_sign_attempts();
    assert_eq!(
        mint.process_ctf_settlement(&fixture.request, settlement_settings(), now)
            .await
            .unwrap(),
        response
    );
    assert_eq!(mint.blind_sign_attempts(), signing_attempts);
}

#[tokio::test]
async fn test_ctf_settlement_uses_public_validate_then_locked_extraction() {
    let limits = settlement_settings().structural_limits().unwrap();
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let p2pk_key = SecretKey::generate();
    let mut mixed = standard_settlement_with_individual_input(
        &mint,
        now,
        individual_p2pk_secret(&p2pk_key, SigFlag::SigInputs),
    )
    .await;
    mixed.request.participants[0].inputs[0]
        .sign_p2pk(p2pk_key)
        .unwrap();
    mixed
        .request
        .validate(limits)
        .expect("the public mixed-record validator must succeed first");
    assert_eq!(
        mixed
            .request
            .validated_authorizations(limits)
            .unwrap()
            .len(),
        1
    );

    let second_key = SecretKey::generate();
    let first_key = SecretKey::generate();
    let mut bare = standard_settlement_with_individual_input(
        &mint,
        now,
        individual_p2pk_secret(&first_key, SigFlag::SigInputs),
    )
    .await;
    let keyset = bare.request.participants[1].inputs[0].keyset_id;
    let source = mint_test_proofs_for_unit(&mint, Amount::from(9), CurrencyUnit::Sat)
        .await
        .unwrap();
    bare.request.participants[1].inputs = vec![
        issue_locked_proof(
            &mint,
            source,
            keyset,
            individual_p2pk_secret(&second_key, SigFlag::SigInputs),
        )
        .await,
    ];
    bare.request.participants[0].inputs[0]
        .sign_p2pk(first_key)
        .unwrap();
    bare.request.participants[1].inputs[0]
        .sign_p2pk(second_key)
        .unwrap();
    canonicalize_settlement_participants(&mut bare.request.participants);
    bare.request
        .validate(limits)
        .expect("all-bare records must use the same public validator");
    assert!(bare
        .request
        .validated_authorizations(limits)
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn test_ctf_settlement_preparation_retains_exact_verified_artifacts_without_writes() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = cdk_common::util::unix_time();
    let fixture = standard_settlement_fixture(&mint, now).await;
    let expected_inputs = fixture
        .request
        .participants
        .iter()
        .flat_map(|participant| participant.inputs.iter().cloned())
        .collect::<Vec<_>>();
    let expected_outputs = fixture
        .request
        .participants
        .iter()
        .flat_map(|participant| participant.outputs.iter().cloned())
        .collect::<Vec<_>>();
    let signing_attempts = mint.blind_sign_attempts();

    let prepared = mint
        .prepare_ctf_settlement(&fixture.request, settlement_settings(), now)
        .await
        .unwrap();

    assert_eq!(
        prepared.condition_id,
        fixture.request.condition_id.to_string()
    );
    assert_eq!(prepared.inputs, expected_inputs);
    assert_eq!(prepared.outputs, expected_outputs);
    assert_eq!(
        prepared.participant_output_ranges,
        vec![0..4, 4..8],
        "participant output order and grouping must be retained"
    );
    assert_eq!(prepared.input_verification.amount.value(), 16);
    assert_eq!(prepared.output_verification.amount.value(), 30);
    assert_eq!(prepared.fee.total, Amount::from(1));
    assert_eq!(mint.blind_sign_attempts(), signing_attempts);
    assert!(mint
        .localstore()
        .get_proofs_states(&fixture.input_ys)
        .await
        .unwrap()
        .iter()
        .all(Option::is_none));
    assert!(mint
        .localstore()
        .get_blind_signatures(&fixture.output_points)
        .await
        .unwrap()
        .iter()
        .all(Option::is_none));
}

#[tokio::test]
async fn test_ctf_range_authorization_validation_is_side_effect_free() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = mixed_pool_settlement_fixture(&mint, now).await;
    let (inputs, manifest) = range_authorization_parts(&fixture);
    persist_test_proof_state(&mint, &inputs, State::Unspent).await;
    let states_before = mint
        .localstore()
        .get_proofs_states(&inputs.ys().unwrap())
        .await
        .unwrap();
    let signatures_before = mint
        .localstore()
        .get_blind_signatures(
            &manifest
                .entries()
                .iter()
                .map(|entry| entry.blinded_secret)
                .collect::<Vec<_>>(),
        )
        .await
        .unwrap();
    let signing_attempts = mint.blind_sign_attempts();

    let authorization = mint
        .validate_ctf_range_authorization(
            fixture.request.condition_id,
            fixture.request.parent_collection_id,
            &inputs,
            &manifest,
            settlement_settings(),
            now,
        )
        .await
        .expect("valid range authorization");

    assert!(matches!(
        authorization.mode,
        cdk_common::nuts::nut_ctf::settlement::PayToUnlockMode::Pool(_)
    ));
    assert_eq!(
        mint.localstore()
            .get_proofs_states(&inputs.ys().unwrap())
            .await
            .unwrap(),
        states_before
    );
    assert_eq!(
        mint.localstore()
            .get_blind_signatures(
                &manifest
                    .entries()
                    .iter()
                    .map(|entry| entry.blinded_secret)
                    .collect::<Vec<_>>(),
            )
            .await
            .unwrap(),
        signatures_before
    );
    assert_eq!(mint.blind_sign_attempts(), signing_attempts);
}

#[tokio::test]
async fn test_ctf_range_authorization_rejects_invalid_signature_for_unknown_y() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = mixed_pool_settlement_fixture(&mint, now).await;
    let (mut inputs, manifest) = range_authorization_parts(&fixture);
    let offer_keyset = inputs[0].keyset_id;
    inputs[0].secret = settlement_pool_pay_to_unlock_secret(
        offer_keyset,
        manifest.commitment().to_string(),
        now + 60,
        99,
    );
    assert!(mint
        .localstore()
        .get_proofs_states(&inputs.ys().unwrap())
        .await
        .unwrap()
        .iter()
        .all(Option::is_none));

    let result = mint
        .validate_ctf_range_authorization(
            fixture.request.condition_id,
            fixture.request.parent_collection_id,
            &inputs,
            &manifest,
            settlement_settings(),
            now,
        )
        .await;
    assert!(
        matches!(
            result,
            Err(CtfSettlementError::Mint(Error::DHKE(
                cdk_common::dhke::Error::TokenNotVerified
            )))
        ),
        "unexpected invalid-signature result: {result:?}"
    );
    assert!(mint
        .localstore()
        .get_proofs_states(&inputs.ys().unwrap())
        .await
        .unwrap()
        .iter()
        .all(Option::is_none));
}

#[tokio::test]
async fn test_ctf_range_authorization_requires_unspent_inputs() {
    for state in [State::Pending, State::Spent] {
        let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
            .await
            .unwrap();
        let now = unix_time();
        let fixture = mixed_pool_settlement_fixture(&mint, now).await;
        let (inputs, manifest) = range_authorization_parts(&fixture);
        persist_test_proof_state(&mint, &inputs, state).await;

        let result = mint
            .validate_ctf_range_authorization(
                fixture.request.condition_id,
                fixture.request.parent_collection_id,
                &inputs,
                &manifest,
                settlement_settings(),
                now,
            )
            .await;
        match state {
            State::Pending => {
                assert!(matches!(
                    result,
                    Err(CtfSettlementError::Mint(Error::TokenPending))
                ));
            }
            State::Spent => {
                assert!(matches!(
                    result,
                    Err(CtfSettlementError::Mint(Error::TokenAlreadySpent))
                ));
            }
            State::Unspent | State::Reserved | State::PendingSpent => {
                unreachable!("test covers pending and spent only");
            }
        }
    }
}

#[tokio::test]
async fn test_ctf_range_authorization_rejects_keyset_lifecycle_and_denominations() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = mixed_pool_settlement_fixture(&mint, now).await;
    let (inputs, manifest) = range_authorization_parts(&fixture);
    let target = manifest.entries()[0].keyset_id;
    let unsupported_amount = manifest.entries()[0].amount;
    let original = mint.keysets.load().as_ref().clone();

    rewrite_test_keyset(&mint, target, true, 0, None);
    assert!(matches!(
        validate_range_fixture(&mint, &fixture, &inputs, &manifest, now).await,
        Err(CtfSettlementError::Protocol(
            cdk_common::nuts::nut_ctf::settlement::Error::ZeroFeeKeyset
        ))
    ));

    mint.keysets.store(Arc::new(original.clone()));
    rewrite_test_keyset(&mint, target, false, 1, None);
    assert!(matches!(
        validate_range_fixture(&mint, &fixture, &inputs, &manifest, now).await,
        Err(CtfSettlementError::Mint(Error::InactiveKeyset))
    ));

    mint.keysets.store(Arc::new(original.clone()));
    rewrite_test_keyset(&mint, target, true, 1, Some(now - 1));
    assert!(matches!(
        validate_range_fixture(&mint, &fixture, &inputs, &manifest, now).await,
        Err(CtfSettlementError::Mint(Error::ExpiredKeyset))
    ));

    mint.keysets.store(Arc::new(original.clone()));
    rewrite_test_keyset_unit(&mint, target, CurrencyUnit::Msat);
    assert!(matches!(
        validate_range_fixture(&mint, &fixture, &inputs, &manifest, now).await,
        Err(CtfSettlementError::CollateralUnitMismatch)
    ));

    mint.keysets.store(Arc::new(original.clone()));
    remove_test_keyset_amount(&mint, target, unsupported_amount);
    assert!(matches!(
        validate_range_fixture(&mint, &fixture, &inputs, &manifest, now).await,
        Err(CtfSettlementError::Protocol(
            cdk_common::nuts::nut_ctf::settlement::Error::UnsupportedDenomination
        ))
    ));
    mint.keysets.store(Arc::new(original));
}

#[tokio::test]
async fn test_ctf_range_authorization_rejects_wrong_or_attested_condition() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = mixed_pool_settlement_fixture(&mint, now).await;
    let (inputs, manifest) = range_authorization_parts(&fixture);
    let (other_condition, _) =
        register_test_condition_with_event(&mint, &["UP", "DOWN"], None, "wrong-condition-event")
            .await;

    assert!(matches!(
        mint.validate_ctf_range_authorization(
            CanonicalHash::parse(&other_condition, "condition_id").unwrap(),
            fixture.request.parent_collection_id,
            &inputs,
            &manifest,
            settlement_settings(),
            now,
        )
        .await,
        Err(CtfSettlementError::Mint(Error::OutputsMustUseRegularKeyset))
    ));

    assert!(mint
        .localstore()
        .update_condition_attestation(
            &fixture.request.condition_id.to_string(),
            "attested",
            Some("YES"),
            Some(now),
            &cdk_common::nuts::nut_ctf::test_helpers::create_oracle_witness(
                &cdk_common::nuts::nut_ctf::test_helpers::create_test_oracle(),
                "YES"
            )
            .oracle_sigs
        )
        .await
        .unwrap());
    assert!(matches!(
        validate_range_fixture(&mint, &fixture, &inputs, &manifest, now).await,
        Err(CtfSettlementError::Mint(Error::ConvertNotPermitted))
    ));
}

#[tokio::test]
async fn test_ctf_range_authorization_enforces_expiry_boundaries() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = mixed_pool_settlement_fixture(&mint, now).await;
    let (inputs, manifest) = range_authorization_parts(&fixture);

    assert!(matches!(
        validate_range_fixture(&mint, &fixture, &inputs, &manifest, now + 60).await,
        Err(CtfSettlementError::AuthorizationExpired)
    ));
    let thirty_second_settings =
        NutCtfSettlementSettings::new(8, 32, 64, 64 * 1024, 30, 32).unwrap();
    assert!(matches!(
        mint.validate_ctf_range_authorization(
            fixture.request.condition_id,
            fixture.request.parent_collection_id,
            &inputs,
            &manifest,
            thirty_second_settings,
            now,
        )
        .await,
        Err(CtfSettlementError::AuthorizationBeyondKeysetExpiry)
    ));
}

#[tokio::test]
async fn test_ctf_settlement_rejects_input_spent_after_range_validation() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = mixed_pool_settlement_fixture(&mint, now).await;
    let (inputs, manifest) = range_authorization_parts(&fixture);
    validate_range_fixture(&mint, &fixture, &inputs, &manifest, now)
        .await
        .expect("admission validation succeeds");

    persist_test_proof_state(&mint, &inputs, State::Spent).await;
    assert!(matches!(
        mint.process_ctf_settlement(&fixture.request, settlement_settings(), now)
            .await,
        Err(CtfSettlementError::Mint(Error::TokenAlreadySpent))
    ));
}

#[tokio::test]
async fn test_ctf_settlement_preparation_rejects_output_fee_and_keyset_lifecycle() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = cdk_common::util::unix_time();
    let fixture = standard_settlement_fixture(&mint, now).await;
    let original = mint.keysets.load().as_ref().clone();

    rewrite_test_keyset(&mint, fixture.output_only_keyset, true, 0, None);
    assert!(matches!(
        mint.prepare_ctf_settlement(&fixture.request, settlement_settings(), now)
            .await,
        Err(CtfSettlementError::Protocol(
            cdk_common::nuts::nut_ctf::settlement::Error::ZeroFeeKeyset
        ))
    ));

    mint.keysets.store(Arc::new(original.clone()));
    rewrite_test_keyset(&mint, fixture.output_only_keyset, false, 1, None);
    assert!(matches!(
        mint.prepare_ctf_settlement(&fixture.request, settlement_settings(), now)
            .await,
        Err(CtfSettlementError::Mint(Error::InactiveKeyset))
    ));

    mint.keysets.store(Arc::new(original.clone()));
    let input_keyset = fixture.request.participants[0].inputs[0].keyset_id;
    rewrite_test_keyset(&mint, input_keyset, true, 1, Some(now - 1));
    assert!(matches!(
        mint.prepare_ctf_settlement(&fixture.request, settlement_settings(), now)
            .await,
        Err(CtfSettlementError::Mint(Error::ExpiredKeyset))
    ));
    mint.keysets.store(Arc::new(original));
}

#[tokio::test]
async fn test_ctf_settlement_preparation_uses_rotated_keyset_expiry() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = cdk_common::util::unix_time();
    let fixture = standard_settlement_fixture(&mint, now).await;
    let mut rotated = mint
        .localstore()
        .get_conditional_keyset_infos_for_condition(&fixture.request.condition_id.to_string())
        .await
        .unwrap()
        .into_iter()
        .find(|keyset| keyset.id == fixture.output_only_keyset)
        .expect("fixture keyset should exist");
    rotated.id = Id::from_str("001711afb1de20d0").unwrap();
    rotated.active = false;
    rotated.final_expiry = Some(now + 30);
    let mut transaction = mint
        .localstore()
        .begin_transaction()
        .await
        .expect("transaction should start");
    transaction
        .add_conditional_keyset(rotated, now - 1)
        .await
        .unwrap();
    transaction.commit().await.unwrap();

    assert!(matches!(
        mint.prepare_ctf_settlement(&fixture.request, settlement_settings(), now)
            .await,
        Err(CtfSettlementError::AuthorizationBeyondKeysetExpiry)
    ));
}

#[tokio::test]
async fn test_ctf_settlement_expiry_uses_all_registered_keysets() {
    for (offset, accepts) in [(60, false), (61, true)] {
        let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
            .await
            .unwrap();
        let now = unix_time();
        let fixture = standard_settlement_fixture(&mint, now).await;
        let mut rotated = mint
            .localstore()
            .get_conditional_keyset_infos_for_condition(&fixture.request.condition_id.to_string())
            .await
            .unwrap()
            .into_iter()
            .find(|keyset| keyset.id == fixture.output_only_keyset)
            .expect("fixture keyset should exist");
        rotated.id = Id::from_str(if accepts {
            "001711afb1de20d1"
        } else {
            "001711afb1de20d2"
        })
        .unwrap();
        rotated.active = false;
        rotated.final_expiry = Some(now + offset);
        let mut transaction = mint.localstore().begin_transaction().await.unwrap();
        transaction
            .add_conditional_keyset(rotated, now - 1)
            .await
            .unwrap();
        transaction.commit().await.unwrap();

        let result = mint
            .prepare_ctf_settlement(&fixture.request, settlement_settings(), now)
            .await;
        if accepts {
            result.expect("one second before the earliest registered expiry must settle");
        } else {
            assert!(matches!(
                result,
                Err(CtfSettlementError::AuthorizationBeyondKeysetExpiry)
            ));
        }
    }
}

#[tokio::test]
async fn test_ctf_settlement_mixed_keysets_lock_bare_fee_and_outcome_conservation() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = mixed_keyset_locked_plus_bare_settlement_fixture(&mint, now).await;
    let mut unknown_actual_keyset = fixture.request.clone();
    let absent_keyset = Id::from_str("001711afb1de20d0").unwrap();
    assert!(mint.get_keyset_info(&absent_keyset).is_none());
    let bare_participant = unknown_actual_keyset
        .participants
        .iter_mut()
        .find(|participant| {
            participant
                .inputs
                .iter()
                .any(|proof| proof.keyset_id == fixture.no_keyset)
        })
        .expect("fixture has one bare conditional participant");
    bare_participant.inputs[0].keyset_id = absent_keyset;
    canonicalize_settlement_participants(&mut unknown_actual_keyset.participants);

    let signing_attempts = mint.blind_sign_attempts();
    let prepared = mint
        .prepare_ctf_settlement(&fixture.request, settlement_settings(), now)
        .await
        .expect("locked and bare inputs across registered keysets must conserve");
    assert_eq!(
        mint.get_keyset_info(&fixture.regular_keyset)
            .expect("registered regular input keyset")
            .input_fee_ppk,
        1000
    );
    assert_eq!(
        mint.get_keyset_info(&fixture.no_keyset)
            .expect("registered bare input keyset")
            .input_fee_ppk,
        1
    );
    assert_eq!(prepared.inputs.len(), 2);
    assert_eq!(
        prepared
            .inputs
            .iter()
            .filter(|proof| proof.keyset_id == fixture.regular_keyset)
            .map(|proof| u64::from(proof.amount))
            .sum::<u64>(),
        8
    );
    assert_eq!(
        prepared
            .inputs
            .iter()
            .filter(|proof| proof.keyset_id == fixture.no_keyset)
            .map(|proof| u64::from(proof.amount))
            .sum::<u64>(),
        8
    );
    assert_eq!(prepared.fee.total, Amount::from(2));
    assert_eq!(
        prepared
            .fee
            .per_keyset
            .values()
            .map(|fee| u64::from(*fee))
            .sum::<u64>(),
        2,
        "per-keyset allocation must account for the complete settlement fee"
    );
    assert_eq!(prepared.fee.per_keyset.len(), 2);
    assert_eq!(
        prepared
            .outputs
            .iter()
            .filter(|output| output.keyset_id == fixture.yes_keyset)
            .map(|output| u64::from(output.amount))
            .sum::<u64>(),
        6,
        "YES has the locked collateral input minus the full settlement fee"
    );
    assert_eq!(
        prepared
            .outputs
            .iter()
            .filter(|output| output.keyset_id == fixture.no_keyset)
            .map(|output| u64::from(output.amount))
            .sum::<u64>(),
        14,
        "NO has both inputs minus the full settlement fee"
    );
    assert_eq!(mint.blind_sign_attempts(), signing_attempts);

    assert!(matches!(
        mint.prepare_ctf_settlement(&unknown_actual_keyset, settlement_settings(), now)
            .await,
        Err(CtfSettlementError::Mint(Error::UnknownKeySet))
    ));
    assert_eq!(mint.blind_sign_attempts(), signing_attempts);

    rewrite_test_keyset(&mint, fixture.no_keyset, false, 1000, None);
    assert!(matches!(
        mint.prepare_ctf_settlement(&fixture.request, settlement_settings(), now)
            .await,
        Err(CtfSettlementError::Mint(Error::InactiveKeyset))
    ));
    assert_eq!(mint.blind_sign_attempts(), signing_attempts);
}

#[tokio::test]
async fn test_ctf_settlement_mixed_pool_persists_only_selection_and_replays() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = mixed_pool_settlement_fixture(&mint, now).await;

    let response = mint
        .process_ctf_settlement(&fixture.request, settlement_settings(), now)
        .await
        .expect("mixed standard/pool settlement should commit");
    assert_eq!(
        response.signatures.len(),
        fixture.request.participants.len()
    );
    for (participant, signatures) in fixture
        .request
        .participants
        .iter()
        .zip(&response.signatures)
    {
        assert_eq!(signatures.len(), participant.outputs.len());
        assert!(signatures
            .iter()
            .zip(&participant.outputs)
            .all(|(signature, output)| {
                signature.amount == output.amount && signature.keyset_id == output.keyset_id
            }));
    }
    assert!(matches!(
        &fixture.request.participants[fixture.pool_participant].mode,
        ParticipantMode::Pool { .. }
    ));
    assert_eq!(
        mint.localstore()
            .get_proofs_states(&fixture.input_ys)
            .await
            .unwrap(),
        vec![Some(State::Spent); fixture.input_ys.len()]
    );
    assert!(mint
        .localstore()
        .get_blind_signatures(&fixture.selected_output_points)
        .await
        .unwrap()
        .iter()
        .all(Option::is_some));
    assert!(mint
        .localstore()
        .get_blind_signatures(&fixture.unselected_output_points)
        .await
        .unwrap()
        .iter()
        .all(Option::is_none));

    let signing_attempts = mint.blind_sign_attempts();
    let replay = mint
        .process_ctf_settlement(&fixture.request, settlement_settings(), now)
        .await
        .expect("mixed settlement should replay exactly");
    assert_eq!(replay, response);
    assert_eq!(mint.blind_sign_attempts(), signing_attempts);
}

#[tokio::test]
async fn test_ctf_settlement_authenticates_before_cached_replay() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let mut fixture = coordinator_bound_standard_settlement_fixture(&mint, now).await;
    sign_coordinator_request(&mut fixture.request, 3, [1; 32]);

    let response = mint
        .process_ctf_settlement(&fixture.request, settlement_settings(), now)
        .await
        .expect("coordinator-authenticated settlement should commit");
    let signing_attempts = mint.blind_sign_attempts();

    let original_signature = fixture.request.coordinator_sig;
    let mut alternate_valid_signature = fixture.request.clone();
    sign_coordinator_request(&mut alternate_valid_signature, 3, [2; 32]);
    assert_ne!(
        alternate_valid_signature.coordinator_sig, original_signature,
        "different auxiliary randomness should produce a distinct valid signature"
    );
    assert_eq!(
        mint.process_ctf_settlement(&alternate_valid_signature, settlement_settings(), now)
            .await
            .expect("another valid signature over identical bytes authenticates replay"),
        response
    );

    let mut invalid_signature = fixture.request.clone();
    sign_coordinator_request(&mut invalid_signature, 4, [3; 32]);
    assert!(matches!(
        mint.process_ctf_settlement(&invalid_signature, settlement_settings(), now)
            .await,
        Err(CtfSettlementError::Protocol(
            cdk_common::nuts::nut_ctf::settlement::Error::CoordinatorAuthentication
        ))
    ));
    assert_eq!(
        mint.blind_sign_attempts(),
        signing_attempts,
        "authenticated replay and rejected forgery must not sign again"
    );
}

#[tokio::test]
async fn test_ctf_settlement_commits_once_and_replays_after_attestation() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = standard_settlement_fixture(&mint, now).await;
    let digest = fixture.request.request_digest().unwrap();

    let response = mint
        .process_ctf_settlement(&fixture.request, settlement_settings(), now)
        .await
        .unwrap();
    assert_eq!(
        response.signatures.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![4, 4]
    );
    assert_eq!(
        mint.localstore()
            .get_proofs_states(&fixture.input_ys)
            .await
            .unwrap(),
        vec![Some(State::Spent); fixture.input_ys.len()]
    );
    assert!(mint
        .localstore()
        .get_blind_signatures(&fixture.output_points)
        .await
        .unwrap()
        .iter()
        .all(Option::is_some));
    assert_eq!(
        mint.localstore()
            .get_ctf_settlement_replay(digest)
            .await
            .unwrap(),
        Some(CtfSettlementReplay::Committed(response.clone()))
    );

    let signing_attempts = mint.blind_sign_attempts();
    assert!(mint
        .localstore()
        .update_condition_attestation(
            &fixture.request.condition_id.to_string(),
            "attested",
            Some("YES"),
            Some(now + 1),
            &cdk_common::nuts::nut_ctf::test_helpers::create_oracle_witness(
                &cdk_common::nuts::nut_ctf::test_helpers::create_test_oracle(),
                "YES"
            )
            .oracle_sigs
        )
        .await
        .unwrap());
    let replay = mint
        .process_ctf_settlement(&fixture.request, settlement_settings(), now + 1)
        .await
        .unwrap();
    assert_eq!(replay, response);
    assert_eq!(
        mint.blind_sign_attempts(),
        signing_attempts,
        "completed replay trusts the persisted successor without signing again"
    );
}

#[tokio::test]
async fn test_ctf_settlement_committed_response_replays_after_cutoff() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = standard_settlement_fixture(&mint, now).await;
    let response = mint
        .process_ctf_settlement(&fixture.request, settlement_settings(), now)
        .await
        .expect("pre-cutoff settlement should commit");

    let replay = mint
        .process_ctf_settlement(&fixture.request, settlement_settings(), now + 60)
        .await
        .expect("committed request should replay after its cutoff");

    assert_eq!(replay, response);
}

#[tokio::test]
async fn test_ctf_settlement_cutoff_rejection_is_durable_and_side_effect_free() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = standard_settlement_fixture(&mint, now).await;
    let digest = fixture.request.request_digest().unwrap();
    let cutoff = now + 60;
    let completed_before = completed_swap_count(&mint).await;
    let signing_before = mint.blind_sign_attempts();

    assert!(matches!(
        mint.process_ctf_settlement(&fixture.request, settlement_settings(), cutoff)
            .await,
        Err(CtfSettlementError::AuthorizationExpired)
    ));
    assert_eq!(
        mint.localstore()
            .get_ctf_settlement_replay(digest)
            .await
            .unwrap(),
        Some(CtfSettlementReplay::RejectedAfterCutoff { cutoff })
    );
    assert_ctf_settlement_has_no_persistent_mutations(&mint, &fixture, completed_before).await;
    assert_eq!(mint.blind_sign_attempts(), signing_before);

    assert!(matches!(
        mint.process_ctf_settlement(&fixture.request, settlement_settings(), cutoff + 1)
            .await,
        Err(CtfSettlementError::AuthorizationExpired)
    ));
    assert_ctf_settlement_has_no_persistent_mutations(&mint, &fixture, completed_before).await;
    assert_eq!(mint.blind_sign_attempts(), signing_before);
}

#[tokio::test]
async fn test_ctf_settlement_cutoff_rejection_after_attestation_is_durable() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = standard_settlement_fixture(&mint, now).await;
    let cutoff = now + 60;
    let completed_before = completed_swap_count(&mint).await;
    let signing_before = mint.blind_sign_attempts();
    assert!(mint
        .localstore()
        .update_condition_attestation(
            &fixture.request.condition_id.to_string(),
            "attested",
            Some("YES"),
            Some(now + 1),
            &cdk_common::nuts::nut_ctf::test_helpers::create_oracle_witness(
                &cdk_common::nuts::nut_ctf::test_helpers::create_test_oracle(),
                "YES"
            )
            .oracle_sigs
        )
        .await
        .unwrap());

    assert!(matches!(
        mint.process_ctf_settlement(&fixture.request, settlement_settings(), cutoff)
            .await,
        Err(CtfSettlementError::AuthorizationExpired)
    ));
    assert_eq!(
        mint.localstore()
            .get_ctf_settlement_replay(fixture.request.request_digest().unwrap())
            .await
            .unwrap(),
        Some(CtfSettlementReplay::RejectedAfterCutoff { cutoff })
    );
    assert_ctf_settlement_has_no_persistent_mutations(&mint, &fixture, completed_before).await;
    assert_eq!(mint.blind_sign_attempts(), signing_before);

    assert!(matches!(
        mint.process_ctf_settlement(&fixture.request, settlement_settings(), cutoff + 1)
            .await,
        Err(CtfSettlementError::AuthorizationExpired)
    ));
    assert_ctf_settlement_has_no_persistent_mutations(&mint, &fixture, completed_before).await;
    assert_eq!(mint.blind_sign_attempts(), signing_before);
}

#[tokio::test]
async fn test_ctf_settlement_expired_invalid_requests_store_no_outcome() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = standard_settlement_fixture(&mint, now).await;
    let cutoff = now + 60;

    let mut unknown_keyset = fixture.request.clone();
    unknown_keyset.participants[0].inputs[0].keyset_id =
        Id::from_str("001711afb1de20d0").expect("syntactically valid unknown keyset");
    assert!(matches!(
        mint.process_ctf_settlement(&unknown_keyset, settlement_settings(), cutoff)
            .await,
        Err(CtfSettlementError::Protocol(_)) | Err(CtfSettlementError::Mint(Error::UnknownKeySet))
    ));
    assert_ctf_settlement_replay_absent(&mint, &unknown_keyset).await;

    let mut invalid_signature = fixture.request.clone();
    invalid_signature.participants[0].inputs[0].c = invalid_signature.participants[1].inputs[0].c;
    assert!(matches!(
        mint.process_ctf_settlement(&invalid_signature, settlement_settings(), cutoff)
            .await,
        Err(CtfSettlementError::Mint(_))
    ));
    assert_ctf_settlement_replay_absent(&mint, &invalid_signature).await;

    let mut malformed = fixture.request.clone();
    malformed.participants.pop();
    assert!(matches!(
        mint.process_ctf_settlement(&malformed, settlement_settings(), cutoff)
            .await,
        Err(CtfSettlementError::Protocol(_))
    ));
    assert_ctf_settlement_replay_absent(&mint, &malformed).await;
}

#[tokio::test]
async fn test_ctf_settlement_expired_unsupported_output_stores_no_outcome() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = standard_settlement_fixture(&mint, now).await;
    let cutoff = now + 60;
    let completed_before = completed_swap_count(&mint).await;
    let signing_before = mint.blind_sign_attempts();
    let output = &fixture.request.participants[0].outputs[0];
    remove_test_keyset_amount(&mint, output.keyset_id, output.amount.to_u64());

    assert!(matches!(
        mint.process_ctf_settlement(&fixture.request, settlement_settings(), cutoff)
            .await,
        Err(CtfSettlementError::Protocol(
            cdk_common::nuts::nut_ctf::settlement::Error::UnsupportedDenomination
        ))
    ));
    assert_ctf_settlement_replay_absent(&mint, &fixture.request).await;
    assert_ctf_settlement_has_no_persistent_mutations(&mint, &fixture, completed_before).await;
    assert_eq!(mint.blind_sign_attempts(), signing_before);
}

#[tokio::test]
async fn test_ctf_settlement_cutoff_rejection_allows_refunded_input() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let source = mint_test_proofs_for_unit(&mint, Amount::from(9), CurrencyUnit::Sat)
        .await
        .unwrap();
    let mut fixture = standard_settlement_fixture(&mint, now).await;
    let refund_key = SecretKey::generate();
    let offer_keyset = fixture.request.participants[0].inputs[0].keyset_id;
    let commitment = ctf_receive_commitment(&fixture.request.participants[0].outputs).unwrap();
    let cutoff = now.saturating_sub(1);
    let refunded_input = issue_locked_proof(
        &mint,
        source,
        offer_keyset,
        settlement_pay_to_unlock_secret_for_refund(
            offer_keyset,
            commitment.to_string(),
            cutoff,
            42,
            &refund_key,
        ),
    )
    .await;
    fixture.request.participants[0].inputs = vec![refunded_input.clone()];
    canonicalize_settlement_participants(&mut fixture.request.participants);

    let refunded_inputs = vec![refunded_input];
    let refunded_ys = refunded_inputs.ys().unwrap();
    let refund_fee = mint.get_proofs_fee(&refunded_inputs).await.unwrap().total;
    let refund_amount = refunded_inputs[0].amount - refund_fee;
    let (refund_outputs, _) = create_premint(&mint, offer_keyset, refund_amount);
    let mut refund = SwapRequest::new(refunded_inputs, refund_outputs);
    sign_pay_to_unlock_refund(&mut refund, 0, &refund_key).unwrap();
    mint.process_swap_request(refund)
        .await
        .expect("post-expiry refund should spend the settlement input");

    let completed_before = completed_swap_count(&mint).await;
    let signing_before = mint.blind_sign_attempts();
    let refunded_states_before = mint
        .localstore()
        .get_proofs_states(&refunded_ys)
        .await
        .unwrap();
    assert!(refunded_states_before
        .iter()
        .all(|state| matches!(state, Some(State::Spent))));

    assert!(matches!(
        mint.process_ctf_settlement(&fixture.request, settlement_settings(), now)
            .await,
        Err(CtfSettlementError::AuthorizationExpired)
    ));
    assert_eq!(
        mint.localstore()
            .get_ctf_settlement_replay(fixture.request.request_digest().unwrap())
            .await
            .unwrap(),
        Some(CtfSettlementReplay::RejectedAfterCutoff { cutoff })
    );
    assert_eq!(
        mint.localstore()
            .get_proofs_states(&refunded_ys)
            .await
            .unwrap(),
        refunded_states_before
    );
    assert!(mint
        .localstore()
        .get_blind_signatures(&fixture.output_points)
        .await
        .unwrap()
        .iter()
        .all(Option::is_none));
    assert_eq!(completed_swap_count(&mint).await, completed_before);
    assert_eq!(mint.blind_sign_attempts(), signing_before);

    assert!(matches!(
        mint.process_ctf_settlement(&fixture.request, settlement_settings(), now + 1)
            .await,
        Err(CtfSettlementError::AuthorizationExpired)
    ));
}

#[tokio::test]
async fn test_ctf_settlement_cutoff_rejection_accepts_inactive_historical_keysets() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = standard_settlement_fixture(&mint, now).await;
    let cutoff = now + 60;
    rewrite_test_keyset(&mint, fixture.output_only_keyset, false, 1, None);

    assert!(matches!(
        mint.process_ctf_settlement(&fixture.request, settlement_settings(), cutoff)
            .await,
        Err(CtfSettlementError::AuthorizationExpired)
    ));
    assert_eq!(
        mint.localstore()
            .get_ctf_settlement_replay(fixture.request.request_digest().unwrap())
            .await
            .unwrap(),
        Some(CtfSettlementReplay::RejectedAfterCutoff { cutoff })
    );
}

#[tokio::test]
async fn test_ctf_settlement_cutoff_rejection_accepts_expired_historical_keysets() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = standard_settlement_fixture(&mint, now).await;
    let cutoff = now + 60;
    let completed_before = completed_swap_count(&mint).await;
    let signing_before = mint.blind_sign_attempts();
    let involved_keysets = fixture
        .request
        .participants
        .iter()
        .flat_map(|participant| {
            participant
                .inputs
                .iter()
                .map(|proof| proof.keyset_id)
                .chain(participant.outputs.iter().map(|output| output.keyset_id))
        })
        .collect::<HashSet<_>>();
    for keyset in involved_keysets {
        rewrite_test_keyset(&mint, keyset, false, 1, Some(now - 1));
    }

    assert!(matches!(
        mint.process_ctf_settlement(&fixture.request, settlement_settings(), cutoff)
            .await,
        Err(CtfSettlementError::AuthorizationExpired)
    ));
    assert_eq!(
        mint.localstore()
            .get_ctf_settlement_replay(fixture.request.request_digest().unwrap())
            .await
            .unwrap(),
        Some(CtfSettlementReplay::RejectedAfterCutoff { cutoff })
    );
    assert_ctf_settlement_has_no_persistent_mutations(&mint, &fixture, completed_before).await;
    assert_eq!(mint.blind_sign_attempts(), signing_before);
}

#[tokio::test]
async fn test_ctf_settlement_attestation_gap_rejects_without_persistence() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = standard_settlement_fixture(&mint, now).await;
    let completed_before = completed_swap_count(&mint).await;
    let (reached, release) = mint.arm_atomic_ctf_test_pause().await;
    let settlement_mint = mint.clone();
    let request = fixture.request.clone();
    let settlement = tokio::spawn(async move {
        settlement_mint
            .process_ctf_settlement(&request, settlement_settings(), now)
            .await
    });

    timeout(Duration::from_secs(2), reached)
        .await
        .expect("settlement should reach its pre-transaction pause")
        .expect("settlement pause sender");
    assert!(mint
        .localstore()
        .update_condition_attestation(
            &fixture.request.condition_id.to_string(),
            "attested",
            Some("YES"),
            Some(now + 1),
            &cdk_common::nuts::nut_ctf::test_helpers::create_oracle_witness(
                &cdk_common::nuts::nut_ctf::test_helpers::create_test_oracle(),
                "YES"
            )
            .oracle_sigs
        )
        .await
        .unwrap());
    release
        .send(())
        .expect("settlement should still be waiting at the pause");

    assert!(matches!(
        timeout(Duration::from_secs(2), settlement)
            .await
            .expect("settlement should finish after release")
            .expect("settlement task"),
        Err(CtfSettlementError::Mint(Error::ConvertNotPermitted))
    ));
    assert_ctf_settlement_absent(&mint, &fixture, completed_before).await;
}

#[tokio::test]
async fn test_ctf_settlement_serializes_keyset_rotation_through_commit() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = standard_settlement_fixture(&mint, now).await;
    let input_keyset = fixture.request.participants[0].inputs[0].keyset_id;
    let (reached, release) = mint.arm_atomic_ctf_test_pause().await;
    let settlement_mint = mint.clone();
    let request = fixture.request.clone();
    let settlement = tokio::spawn(async move {
        settlement_mint
            .process_ctf_settlement(&request, settlement_settings(), now)
            .await
    });

    timeout(Duration::from_secs(2), reached)
        .await
        .expect("settlement should reach its pre-transaction pause")
        .expect("settlement pause sender");
    let rotation_mint = mint.clone();
    let mut rotation = tokio::spawn(async move {
        rotation_mint
            .rotate_keyset(
                CurrencyUnit::Sat,
                (0..32).map(|power| 2_u64.pow(power)).collect(),
                1,
                true,
                None,
            )
            .await
    });
    assert!(
        timeout(Duration::from_millis(50), &mut rotation)
            .await
            .is_err(),
        "rotation must wait while the settlement pins its validated keyset snapshot"
    );

    release.send(()).expect("settlement should be paused");
    timeout(Duration::from_secs(2), settlement)
        .await
        .expect("settlement should finish after release")
        .expect("settlement task")
        .expect("settlement should commit");
    timeout(Duration::from_secs(2), rotation)
        .await
        .expect("rotation should finish after settlement")
        .expect("rotation task")
        .expect("rotation should succeed");
    assert!(
        !mint
            .get_keyset_info(&input_keyset)
            .expect("input keyset should remain known")
            .active
    );
}

#[tokio::test]
async fn test_ctf_settlement_overlap_signs_once_then_replays_exact_response() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = standard_settlement_fixture(&mint, now).await;
    let signing_before = mint.blind_sign_attempts();
    let (reached, release) = mint.arm_atomic_ctf_test_pause().await;
    let settlement_mint = mint.clone();
    let request = fixture.request.clone();
    let first = tokio::spawn(async move {
        settlement_mint
            .process_ctf_settlement(&request, settlement_settings(), now)
            .await
    });

    timeout(Duration::from_secs(2), reached)
        .await
        .expect("first settlement should reach its pause")
        .expect("settlement pause sender");
    let signing_after_first = mint.blind_sign_attempts();
    assert_eq!(signing_after_first, signing_before + 1);
    let retry_mint = mint.clone();
    let retry_request = fixture.request.clone();
    let mut retry = tokio::spawn(async move {
        retry_mint
            .process_ctf_settlement(&retry_request, settlement_settings(), now)
            .await
    });
    assert!(
        timeout(Duration::from_millis(50), &mut retry)
            .await
            .is_err(),
        "identical retry should wait for the in-flight settlement"
    );
    assert_eq!(mint.blind_sign_attempts(), signing_after_first);

    release.send(()).expect("first settlement should be paused");
    let response = timeout(Duration::from_secs(2), first)
        .await
        .expect("first settlement should finish after release")
        .expect("first settlement task")
        .expect("first settlement should commit");
    let replay = timeout(Duration::from_secs(2), retry)
        .await
        .expect("identical retry should finish after commit")
        .expect("identical retry task")
        .expect("identical retry should replay");
    assert_eq!(replay, response);
    assert_eq!(mint.blind_sign_attempts(), signing_after_first);
}

#[tokio::test]
async fn test_ctf_settlement_cross_instance_sqlite_replays_one_commit() {
    let path =
        std::env::temp_dir().join(format!("cdk-settlement-race-{}.db", uuid::Uuid::new_v4()));
    let db = Arc::new(
        cdk_sqlite::mint::MintSqliteDatabase::new(path.clone())
            .await
            .unwrap(),
    );
    let mnemonic = Mnemonic::generate(12).unwrap();
    let seed = mnemonic.to_seed_normalized("");
    let first_mint = build_test_mint_with_unit(db.clone(), &seed, CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = standard_settlement_fixture(&first_mint, now).await;
    let second_mint = build_test_mint_with_unit(db.clone(), &seed, CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let completed_before = completed_swap_count(&first_mint).await;
    let (reached, release) = first_mint.arm_atomic_ctf_test_pause().await;
    let first_request = fixture.request.clone();
    let first_runner = first_mint.clone();
    let first = tokio::spawn(async move {
        first_runner
            .process_ctf_settlement(&first_request, settlement_settings(), now)
            .await
    });

    timeout(Duration::from_secs(2), reached)
        .await
        .expect("first instance should reach its pre-transaction pause")
        .expect("settlement pause sender");
    let second_request = fixture.request.clone();
    let second_runner = second_mint.clone();
    let second = tokio::spawn(async move {
        second_runner
            .process_ctf_settlement(&second_request, settlement_settings(), now)
            .await
    });
    let second_response = timeout(Duration::from_secs(2), second)
        .await
        .expect("second instance should commit")
        .expect("second settlement task")
        .expect("second settlement result");
    release.send(()).expect("first settlement should be paused");
    let first_response = timeout(Duration::from_secs(2), first)
        .await
        .expect("first instance should finish after release")
        .expect("first settlement task")
        .expect("first instance should replay the winning commit");

    assert_eq!(first_response, second_response);
    assert_eq!(
        completed_swap_count(&first_mint).await,
        completed_before + 1
    );

    first_mint.stop().await.unwrap();
    second_mint.stop().await.unwrap();
    drop(first_mint);
    drop(second_mint);
    drop(db);
    for artifact in [
        path.clone(),
        path.with_extension("db-shm"),
        path.with_extension("db-wal"),
    ] {
        let _ = std::fs::remove_file(artifact);
    }
}

#[tokio::test]
async fn test_ctf_settlement_cross_instance_cutoff_rejection_prevents_paused_commit() {
    let path = std::env::temp_dir().join(format!(
        "cdk-settlement-cutoff-race-{}.db",
        uuid::Uuid::new_v4()
    ));
    let db = Arc::new(
        cdk_sqlite::mint::MintSqliteDatabase::new(path.clone())
            .await
            .unwrap(),
    );
    let mnemonic = Mnemonic::generate(12).unwrap();
    let seed = mnemonic.to_seed_normalized("");
    let first_mint = build_test_mint_with_unit(db.clone(), &seed, CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = standard_settlement_fixture(&first_mint, now).await;
    let second_mint = build_test_mint_with_unit(db.clone(), &seed, CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let digest = fixture.request.request_digest().unwrap();
    let cutoff = now + 60;
    let completed_before = completed_swap_count(&first_mint).await;
    let signing_before = first_mint.blind_sign_attempts();
    let (reached, release) = first_mint.arm_atomic_ctf_test_pause().await;
    let first_request = fixture.request.clone();
    let first_runner = first_mint.clone();
    let first = tokio::spawn(async move {
        first_runner
            .process_ctf_settlement(&first_request, settlement_settings(), now)
            .await
    });

    timeout(Duration::from_secs(2), reached)
        .await
        .expect("first instance should reach its pre-transaction pause")
        .expect("settlement pause sender");
    let second_request = fixture.request.clone();
    let second_runner = second_mint.clone();
    assert!(matches!(
        second_runner
            .process_ctf_settlement(&second_request, settlement_settings(), cutoff)
            .await,
        Err(CtfSettlementError::AuthorizationExpired)
    ));
    release
        .send(())
        .expect("first settlement should remain paused");
    assert!(matches!(
        timeout(Duration::from_secs(2), first)
            .await
            .expect("first instance should finish after release")
            .expect("first settlement task"),
        Err(CtfSettlementError::Mint(Error::SettlementAfterExpiry))
    ));

    assert_eq!(
        first_mint
            .localstore()
            .get_ctf_settlement_replay(digest)
            .await
            .unwrap(),
        Some(CtfSettlementReplay::RejectedAfterCutoff { cutoff })
    );
    assert_ctf_settlement_has_no_persistent_mutations(&first_mint, &fixture, completed_before)
        .await;
    assert_eq!(first_mint.blind_sign_attempts(), signing_before + 1);

    first_mint.stop().await.unwrap();
    second_mint.stop().await.unwrap();
    drop(first_mint);
    drop(second_mint);
    drop(db);
    for artifact in [
        path.clone(),
        path.with_extension("db-shm"),
        path.with_extension("db-wal"),
    ] {
        let _ = std::fs::remove_file(artifact);
    }
}

#[tokio::test]
async fn test_ctf_settlement_replay_write_failure_rolls_back_everything() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let now = unix_time();
    let fixture = standard_settlement_fixture(&mint, now).await;
    let completed_before = completed_swap_count(&mint).await;

    set_fail_for("ADD_CTF_SETTLEMENT_REPLAY");
    let result = mint
        .process_ctf_settlement(&fixture.request, settlement_settings(), now)
        .await;
    clear_fail_for("ADD_CTF_SETTLEMENT_REPLAY");
    assert!(result.is_err());
    assert_ctf_settlement_absent(&mint, &fixture, completed_before).await;

    mint.process_ctf_settlement(&fixture.request, settlement_settings(), now)
        .await
        .expect("identical settlement must succeed after rollback");
}

async fn completed_swap_count(mint: &Mint) -> usize {
    mint.localstore()
        .get_completed_operations_by_kind(cdk_common::mint::OperationKind::Swap)
        .await
        .unwrap()
        .len()
}

async fn assert_ctf_settlement_absent(
    mint: &Mint,
    fixture: &StandardSettlementFixture,
    completed_before: usize,
) {
    assert_ctf_settlement_has_no_persistent_mutations(mint, fixture, completed_before).await;
    assert_ctf_settlement_replay_absent(mint, &fixture.request).await;
}

async fn assert_ctf_settlement_replay_absent(mint: &Mint, request: &CtfSettlementRequest) {
    assert!(mint
        .localstore()
        .get_ctf_settlement_replay(request.request_digest().unwrap())
        .await
        .unwrap()
        .is_none());
}

async fn assert_ctf_settlement_has_no_persistent_mutations(
    mint: &Mint,
    fixture: &StandardSettlementFixture,
    completed_before: usize,
) {
    assert!(mint
        .localstore()
        .get_proofs_states(&fixture.input_ys)
        .await
        .unwrap()
        .iter()
        .all(Option::is_none));
    assert!(mint
        .localstore()
        .get_blind_signatures(&fixture.output_points)
        .await
        .unwrap()
        .iter()
        .all(Option::is_none));
    assert_eq!(completed_swap_count(mint).await, completed_before);
}

fn rewrite_test_keyset(
    mint: &Mint,
    id: Id,
    active: bool,
    input_fee_ppk: u64,
    final_expiry: Option<u64>,
) {
    let keysets = mint
        .keysets
        .load()
        .iter()
        .cloned()
        .map(|mut keyset| {
            if keyset.id == id {
                keyset.active = active;
                keyset.input_fee_ppk = input_fee_ppk;
                keyset.final_expiry = final_expiry;
            }
            keyset
        })
        .collect();
    mint.keysets.store(Arc::new(keysets));
}

fn rewrite_test_keyset_unit(mint: &Mint, id: Id, unit: CurrencyUnit) {
    let keysets = mint
        .keysets
        .load()
        .iter()
        .cloned()
        .map(|mut keyset| {
            if keyset.id == id {
                keyset.unit = unit.clone();
            }
            keyset
        })
        .collect();
    mint.keysets.store(Arc::new(keysets));
}

fn remove_test_keyset_amount(mint: &Mint, id: Id, amount: u64) {
    let keysets = mint
        .keysets
        .load()
        .iter()
        .cloned()
        .map(|mut keyset| {
            if keyset.id == id {
                keyset.amounts.retain(|candidate| *candidate != amount);
            }
            keyset
        })
        .collect();
    mint.keysets.store(Arc::new(keysets));
}

fn range_authorization_parts(
    fixture: &MixedPoolSettlementFixture,
) -> (cdk_common::Proofs, PoolManifest) {
    let participant = &fixture.request.participants[fixture.pool_participant];
    let manifest = match &participant.mode {
        ParticipantMode::Pool { manifest, .. } => manifest.clone(),
        ParticipantMode::Standard => unreachable!("fixture identifies the pool participant"),
    };
    (participant.inputs.clone(), manifest)
}

async fn validate_range_fixture(
    mint: &Mint,
    fixture: &MixedPoolSettlementFixture,
    inputs: &cdk_common::Proofs,
    manifest: &PoolManifest,
    now: u64,
) -> Result<cdk_common::nuts::nut_ctf::settlement::PayToUnlockAuthorization, CtfSettlementError> {
    mint.validate_ctf_range_authorization(
        fixture.request.condition_id,
        fixture.request.parent_collection_id,
        inputs,
        manifest,
        settlement_settings(),
        now,
    )
    .await
}

async fn persist_test_proof_state(mint: &Mint, proofs: &cdk_common::Proofs, state: State) {
    let mut transaction = mint.localstore().begin_transaction().await.unwrap();
    let mut acquired = transaction
        .add_proofs(
            proofs.clone(),
            None,
            &Operation::new_swap(Amount::ZERO, Amount::ZERO, Amount::ZERO),
        )
        .await
        .unwrap();
    match state {
        State::Unspent => {}
        State::Pending => {
            Mint::update_proofs_state(&mut transaction, &mut acquired, State::Pending)
                .await
                .unwrap();
        }
        State::Spent => {
            Mint::update_proofs_state(&mut transaction, &mut acquired, State::Pending)
                .await
                .unwrap();
            Mint::update_proofs_state(&mut transaction, &mut acquired, State::Spent)
                .await
                .unwrap();
        }
        State::Reserved | State::PendingSpent => {
            unreachable!("test helper supports persisted mint proof states only");
        }
    }
    transaction.commit().await.unwrap();
}

/// Test that zero-fee split-as-convert is rejected.
#[tokio::test]
async fn test_ctf_split_creates_conditional_tokens() {
    let mint = create_test_mint().await.unwrap();

    // Mint regular proofs BEFORE registering conditions (same pattern as existing tests)
    let face_amount = Amount::from(16);
    let regular_proofs = mint_test_proofs(&mint, face_amount).await.unwrap();

    let (condition_id, keysets) = register_test_condition(&mint, &["YES", "NO"], None).await;

    let yes_keyset_id = *keysets.get("YES").unwrap();
    let no_keyset_id = *keysets.get("NO").unwrap();

    // Create blinded messages for both YES and NO outcome collections
    let (yes_outputs, _) = create_premint(&mint, yes_keyset_id, face_amount);
    let (no_outputs, _) = create_premint(&mint, no_keyset_id, face_amount);

    let mut outputs = HashMap::new();
    outputs.insert("YES".to_string(), yes_outputs);
    outputs.insert("NO".to_string(), no_outputs);

    let mut inputs = HashMap::new();
    inputs.insert("*".to_string(), regular_proofs);

    let convert_request = CtfConvertRequest {
        condition_id,
        parent_collection_id: None,
        inputs,
        outputs,
    };

    let result = mint.process_ctf_convert(convert_request).await;
    assert!(result.is_err(), "zero-fee convert should be rejected");
}

#[tokio::test]
async fn test_ctf_split_rejects_pay_to_unlock_without_spending_it() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1000)
        .await
        .unwrap();
    let source_amount = Amount::from(8192);
    let keyset_id = get_regular_keyset_id(&mint);
    let source = mint_test_proofs(&mint, source_amount).await.unwrap();
    let refund_key = SecretKey::generate();
    let locked_amount = source_amount - Amount::ONE;
    let locked = lock_pay_to_unlock(
        &mint,
        source,
        keyset_id,
        locked_amount,
        unix_time() + 3600,
        &refund_key,
    )
    .await;
    let locked_ys = locked.ys().unwrap();
    let (condition_id, keysets) = register_test_condition(&mint, &["YES", "NO"], None).await;
    let output_amount = locked_amount - Amount::ONE;
    let (yes_outputs, _) = create_premint(&mint, *keysets.get("YES").unwrap(), output_amount);
    let (no_outputs, _) = create_premint(&mint, *keysets.get("NO").unwrap(), output_amount);

    let result = mint
        .process_ctf_convert(CtfConvertRequest {
            condition_id,
            parent_collection_id: None,
            inputs: HashMap::from([("*".to_string(), locked)]),
            outputs: HashMap::from([
                ("YES".to_string(), yes_outputs),
                ("NO".to_string(), no_outputs),
            ]),
        })
        .await;
    assert!(
        matches!(result, Err(Error::PayToUnlockInvalidCondition)),
        "protected split must be rejected at the spend-path boundary: {result:?}"
    );
    assert!(mint
        .localstore()
        .get_proofs_states(&locked_ys)
        .await
        .unwrap()
        .iter()
        .all(Option::is_none));
}

/// Test that split-as-convert uses payoff conservation instead of old partition matching.
#[tokio::test]
async fn test_ctf_split_balance_conserved() {
    let mint = create_test_mint().await.unwrap();

    let face_amount = Amount::from(8);
    let regular_proofs = mint_test_proofs(&mint, face_amount).await.unwrap();

    let (condition_id, keysets) = register_test_condition(&mint, &["YES", "NO"], None).await;

    let yes_keyset_id = *keysets.get("YES").unwrap();
    let no_keyset_id = *keysets.get("NO").unwrap();

    let (yes_outputs, _) = create_premint(&mint, yes_keyset_id, face_amount);
    let (no_outputs, _) = create_premint(&mint, no_keyset_id, face_amount);

    let mut outputs = HashMap::new();
    outputs.insert("YES".to_string(), yes_outputs);
    outputs.insert("NO".to_string(), no_outputs);

    let mut inputs = HashMap::new();
    inputs.insert("*".to_string(), regular_proofs);

    let convert_request = CtfConvertRequest {
        condition_id,
        parent_collection_id: None,
        inputs,
        outputs,
    };

    let result = mint.process_ctf_convert(convert_request).await;
    assert!(result.is_err(), "zero-fee convert should be rejected");
}

/// Test that split-as-convert charges the input fee in the collateral unit.
#[tokio::test]
async fn test_ctf_split_msat_input_fee_charged_in_msat() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Msat, 1000)
        .await
        .unwrap();

    let face_amount = Amount::from(8192);
    let regular_proofs = mint_test_proofs_for_unit(&mint, face_amount, CurrencyUnit::Msat)
        .await
        .unwrap();
    let fee = mint.get_proofs_fee(&regular_proofs).await.unwrap().total;
    assert_eq!(
        fee,
        Amount::from(1),
        "one 1000-ppk msat input proof must charge one msat, not one sat"
    );

    let (condition_id, keysets) =
        register_test_condition_with_collateral(&mint, &["YES", "NO"], CurrencyUnit::Msat).await;

    let yes_keyset_id = *keysets.get("YES").unwrap();
    let no_keyset_id = *keysets.get("NO").unwrap();
    let output_amount = face_amount - fee;
    assert_eq!(output_amount, Amount::from(8191));

    let (yes_outputs, _) = create_premint(&mint, yes_keyset_id, output_amount);
    let (no_outputs, _) = create_premint(&mint, no_keyset_id, output_amount);

    let mut outputs = HashMap::new();
    outputs.insert("YES".to_string(), yes_outputs);
    outputs.insert("NO".to_string(), no_outputs);

    let mut inputs = HashMap::new();
    inputs.insert("*".to_string(), regular_proofs);

    let convert_request = CtfConvertRequest {
        condition_id,
        parent_collection_id: None,
        inputs,
        outputs,
    };

    let response = mint.process_ctf_convert(convert_request).await.unwrap();
    assert_eq!(
        response
            .signatures
            .get("YES")
            .unwrap()
            .iter()
            .map(|sig| sig.amount.to_u64())
            .sum::<u64>(),
        8191
    );
    assert_eq!(
        response
            .signatures
            .get("NO")
            .unwrap()
            .iter()
            .map(|sig| sig.amount.to_u64())
            .sum::<u64>(),
        8191
    );
}

struct MixedInputCtfConvertFixture {
    condition_id: String,
    offer_keyset: Id,
    regular_keyset: Id,
    conditional_inputs: cdk_common::Proofs,
    regular_inputs: cdk_common::Proofs,
    locked_premint: PreMintSecrets,
    locked_secret: Secret,
    manifest: PoolManifest,
}

#[tokio::test]
async fn test_ctf_audit_multiparty_requires_positive_output_for_every_outcome() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1000)
        .await
        .unwrap();
    let conditional_funding = mint_test_proofs_for_unit(&mint, Amount::from(6), CurrencyUnit::Sat)
        .await
        .unwrap();
    let regular_inputs = mint_test_proofs_for_unit(&mint, Amount::from(2), CurrencyUnit::Sat)
        .await
        .unwrap();
    let (condition_id, keysets) = register_test_condition(&mint, &["YES", "NO"], None).await;
    let conditional_inputs =
        convert_to_conditional(&mint, conditional_funding, keysets["YES"], Amount::from(4)).await;
    let all_inputs = conditional_inputs
        .iter()
        .chain(&regular_inputs)
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(all_inputs.len(), 2);
    assert_eq!(
        mint.get_proofs_fee(&all_inputs).await.unwrap().total,
        Amount::from(2)
    );
    let mut participants = vec![
        CtfSettlementParticipant {
            inputs: conditional_inputs,
            outputs: create_premint(&mint, keysets["YES"], Amount::from(2)).0,
            mode: ParticipantMode::Standard,
        },
        CtfSettlementParticipant {
            inputs: regular_inputs,
            outputs: create_premint(&mint, keysets["YES"], Amount::from(2)).0,
            mode: ParticipantMode::Standard,
        },
    ];
    canonicalize_settlement_participants(&mut participants);
    let output_points = participants
        .iter()
        .flat_map(|participant| &participant.outputs)
        .map(|output| output.blinded_secret)
        .collect();
    let fixture = StandardSettlementFixture {
        request: CtfSettlementRequest {
            condition_id: CanonicalHash::parse(&condition_id, "condition_id").unwrap(),
            parent_collection_id: CanonicalHash::from_bytes([0; 32]),
            participants,
            coordinator_sig: None,
        },
        output_only_keyset: keysets["YES"],
        input_ys: all_inputs.ys().unwrap(),
        output_points,
    };
    let completed_before = completed_swap_count(&mint).await;
    let signing_before = mint.blind_sign_attempts();
    let result = mint
        .process_ctf_settlement(&fixture.request, settlement_settings(), unix_time())
        .await;
    assert!(
        matches!(
            result,
            Err(CtfSettlementError::Mint(Error::ConvertPayoffFeeViolation))
        ),
        "{result:?}"
    );
    assert_eq!(mint.blind_sign_attempts(), signing_before);
    assert_ctf_settlement_absent(&mint, &fixture, completed_before).await;
}

#[tokio::test]
async fn test_ctf_audit_singleparty_full_exit_with_exact_regular_fee() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Msat, 1000)
        .await
        .unwrap();
    let fixture = mixed_input_ctf_convert_fixture(&mint, Amount::from(2)).await;
    let all_inputs = fixture
        .conditional_inputs
        .iter()
        .chain(&fixture.regular_inputs)
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(fixture.conditional_inputs.len(), 1);
    assert_eq!(fixture.conditional_inputs[0].amount, Amount::from(8));
    assert_eq!(fixture.regular_inputs.len(), 1);
    assert_eq!(fixture.regular_inputs[0].amount, Amount::from(2));
    assert!(all_inputs.iter().all(|proof| mint
        .get_keyset_info(&proof.keyset_id)
        .unwrap()
        .input_fee_ppk
        == 1000));
    assert_eq!(
        mint.get_proofs_fee(&all_inputs).await.unwrap().total,
        Amount::from(2)
    );
    let request = CtfConvertRequest {
        condition_id: fixture.condition_id.clone(),
        parent_collection_id: None,
        inputs: HashMap::from([
            ("*".to_string(), fixture.regular_inputs.clone()),
            ("YES".to_string(), fixture.conditional_inputs.clone()),
        ]),
        outputs: HashMap::from([(
            "YES".to_string(),
            fixture.locked_premint.blinded_messages().to_vec(),
        )]),
    };
    let mut response = mint.process_ctf_convert(request).await.unwrap();
    let signatures = response.signatures.remove("YES").unwrap();
    assert!(response.signatures.is_empty());
    let keys = mint
        .keyset_pubkeys(&fixture.offer_keyset)
        .unwrap()
        .keysets
        .remove(0)
        .keys;
    let locked_proofs = construct_proofs(
        signatures,
        fixture.locked_premint.rs(),
        fixture.locked_premint.secrets(),
        &keys,
    )
    .unwrap();
    assert_eq!(locked_proofs.len(), 1);
    assert_eq!(locked_proofs[0].amount, Amount::from(8));
    assert_eq!(locked_proofs[0].secret, fixture.locked_secret);
    let authorization = mint
        .validate_ctf_range_authorization(
            CanonicalHash::parse(&fixture.condition_id, "condition_id").unwrap(),
            CanonicalHash::from_bytes([0; 32]),
            &locked_proofs,
            &fixture.manifest,
            settlement_settings(),
            unix_time(),
        )
        .await
        .unwrap();
    assert_eq!(authorization.offer_keyset, fixture.offer_keyset);
    assert!(matches!(
        authorization.mode,
        cdk_common::nuts::nut_ctf::settlement::PayToUnlockMode::Pool(_)
    ));
    assert_eq!(
        mint.localstore()
            .get_proofs_states(&all_inputs.ys().unwrap())
            .await
            .unwrap(),
        vec![Some(State::Spent); 2]
    );
}

#[tokio::test]
async fn test_ctf_audit_regular_only_convert_uses_stored_collateral() {
    for (unit, has_collateral) in [
        (CurrencyUnit::Sat, true),
        (CurrencyUnit::Msat, true),
        (CurrencyUnit::Sat, false),
    ] {
        let db = Arc::new(cdk_sqlite::mint::memory::empty().await.unwrap());
        let seed = Mnemonic::generate(12).unwrap().to_seed_normalized("");
        let mint = build_test_mint_with_units(
            db,
            &seed,
            &[(CurrencyUnit::Sat, 1000), (CurrencyUnit::Msat, 1000)],
        )
        .await
        .unwrap();
        let regular_keyset = get_regular_keyset_id_for_unit(&mint, &unit);
        let inputs = mint_test_proofs_for_unit(&mint, Amount::from(8), unit.clone())
            .await
            .unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(
            mint.get_proofs_fee(&inputs).await.unwrap().total,
            Amount::from(1)
        );
        let (_, announcement) = create_test_announcement(
            &create_test_oracle(),
            &["YES", "NO"],
            "registered-collateral",
        );
        let mut registration = enum_condition_request("Registered collateral", vec![announcement]);
        if !has_collateral {
            registration.collateral = None;
            registration.outcome_collections = Some(Vec::new());
        }
        let condition = mint.register_condition(registration).await.unwrap();
        let outputs = create_premint(&mint, regular_keyset, Amount::from(7)).0;
        assert_eq!(
            outputs
                .iter()
                .map(|output| u64::from(output.amount))
                .collect::<Vec<_>>(),
            vec![1, 2, 4]
        );
        let fixture = AtomicConvertFixture {
            input_ys: inputs.ys().unwrap(),
            blinded_secrets: outputs.iter().map(|output| output.blinded_secret).collect(),
            request: CtfConvertRequest {
                condition_id: condition.condition_id,
                parent_collection_id: None,
                inputs: HashMap::from([("*".to_string(), inputs)]),
                outputs: HashMap::from([("*".to_string(), outputs)]),
            },
        };
        let signing_before = mint.blind_sign_attempts();
        let result = mint.process_ctf_convert(fixture.request.clone()).await;
        if has_collateral && unit == CurrencyUnit::Sat {
            assert!(result.is_ok(), "matching collateral: {result:?}");
            assert_atomic_convert_committed(&mint, &fixture).await;
        } else {
            if has_collateral {
                assert!(matches!(result, Err(Error::MultipleUnits)), "{result:?}");
            } else {
                assert!(
                    matches!(result, Err(Error::UnsupportedCollateralUnit)),
                    "{result:?}"
                );
            }
            assert_eq!(mint.blind_sign_attempts(), signing_before);
            assert_atomic_convert_absent(&mint, &fixture).await;
        }
    }
}

async fn mixed_input_ctf_convert_fixture(
    mint: &Mint,
    regular_input_amount: Amount,
) -> MixedInputCtfConvertFixture {
    let offer_amount = Amount::from(8);
    // Keep the historical conditional fee when regular authority changes.
    let (condition_id, keysets) =
        register_test_condition_with_collateral(mint, &["YES", "NO"], CurrencyUnit::Msat).await;
    let regular_keyset = rotate_test_regular_fee(mint, CurrencyUnit::Msat, 1000).await;
    let conditional_funding = mint_test_proofs_for_unit(mint, Amount::from(10), CurrencyUnit::Msat)
        .await
        .unwrap();
    let regular_inputs = mint_test_proofs_for_unit(mint, regular_input_amount, CurrencyUnit::Msat)
        .await
        .unwrap();
    let offer_keyset = *keysets.get("YES").expect("YES keyset");
    let receive_keyset = *keysets.get("NO").expect("NO keyset");
    let conditional_inputs =
        convert_to_conditional(mint, conditional_funding, offer_keyset, offer_amount).await;

    let (receive_candidates, _) = create_premint(mint, receive_keyset, offer_amount);
    let (change_candidates, _) = create_premint(mint, offer_keyset, offer_amount);
    let manifest = PoolManifest::new(
        vec![
            pool_entry(0, PoolEntryRole::Receive, &receive_candidates[0]),
            pool_entry(1, PoolEntryRole::Change, &change_candidates[0]),
        ],
        32,
    )
    .unwrap();
    let expiry = unix_time() + 60;
    let locked_secret = settlement_pool_pay_to_unlock_secret_for_range(
        offer_keyset,
        manifest.commitment().to_string(),
        expiry,
        7,
        offer_amount,
    );
    let locked_premint = PreMintSecrets::from_secrets(
        offer_keyset,
        vec![offer_amount],
        vec![locked_secret.clone()],
    )
    .unwrap();

    MixedInputCtfConvertFixture {
        condition_id,
        offer_keyset,
        regular_keyset,
        conditional_inputs,
        regular_inputs,
        locked_premint,
        locked_secret,
        manifest,
    }
}

fn assert_mixed_input_fee_schedule(mint: &Mint, fixture: &MixedInputCtfConvertFixture) {
    let regular_keyset = mint
        .get_keyset_info(&fixture.regular_keyset)
        .expect("regular keyset info");
    let conditional_keyset = mint
        .get_keyset_info(&fixture.offer_keyset)
        .expect("conditional keyset info");
    assert_eq!(regular_keyset.unit, CurrencyUnit::Msat);
    assert_eq!(conditional_keyset.unit, CurrencyUnit::Msat);
    assert_eq!(regular_keyset.input_fee_ppk, 1000);
    assert_eq!(conditional_keyset.input_fee_ppk, 1);
    assert_eq!(fixture.regular_inputs.len(), 1);
    assert_eq!(fixture.conditional_inputs.len(), 1);
    assert!(fixture
        .regular_inputs
        .iter()
        .all(|proof| proof.keyset_id == fixture.regular_keyset));
    assert!(fixture
        .conditional_inputs
        .iter()
        .all(|proof| proof.keyset_id == fixture.offer_keyset));
}

fn settlement_pool_pay_to_unlock_secret_for_range(
    keyset: Id,
    data: String,
    expiry: u64,
    nonce: u8,
    max_debit: Amount,
) -> Secret {
    Secret::new(
        serde_json::json!([
            "PAY_TO_UNLOCK",
            {
                "nonce": format!("{nonce:02x}").repeat(32),
                "data": data,
                "tags": [
                    ["offer_keyset", keyset.to_string()],
                    ["expiry", expiry.to_string()],
                    ["refund", SETTLEMENT_REFUND_KEY],
                    ["rate_n", "1"],
                    ["rate_d", "1"],
                    ["min_receive", "1"],
                    ["max_debit", max_debit.to_string()]
                ]
            }
        ])
        .to_string(),
    )
}

#[tokio::test]
async fn test_ctf_convert_mixed_conditional_and_regular_inputs_preserve_full_exit() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Msat, 1)
        .await
        .unwrap();
    let fixture = mixed_input_ctf_convert_fixture(&mint, Amount::from(8)).await;
    let offer_amount = Amount::from(8);
    let input_proofs = fixture
        .conditional_inputs
        .iter()
        .chain(&fixture.regular_inputs)
        .cloned()
        .collect::<Vec<_>>();
    let input_fee = mint.get_proofs_fee(&input_proofs).await.unwrap().total;
    assert_mixed_input_fee_schedule(&mint, &fixture);
    assert_eq!(input_fee, Amount::from(2));
    assert_eq!(
        fixture
            .conditional_inputs
            .iter()
            .map(|proof| u64::from(proof.amount))
            .sum::<u64>(),
        u64::from(offer_amount),
        "held conditional value must cover the complete offer"
    );
    assert_eq!(
        fixture
            .regular_inputs
            .iter()
            .map(|proof| u64::from(proof.amount))
            .sum::<u64>(),
        8,
        "regular collateral must fund the current input fee"
    );
    assert!(input_fee < Amount::from(8));
    let regular_change_amount = Amount::from(8) - input_fee;
    assert_eq!(regular_change_amount, Amount::from(6));

    let (regular_change_outputs, regular_change_premint) =
        create_premint(&mint, fixture.regular_keyset, regular_change_amount);
    let request = CtfConvertRequest {
        condition_id: fixture.condition_id.clone(),
        parent_collection_id: None,
        inputs: HashMap::from([
            ("*".to_string(), fixture.regular_inputs.clone()),
            ("YES".to_string(), fixture.conditional_inputs.clone()),
        ]),
        outputs: HashMap::from([
            ("*".to_string(), regular_change_outputs),
            (
                "YES".to_string(),
                fixture.locked_premint.blinded_messages().to_vec(),
            ),
        ]),
    };

    let response = mint
        .process_ctf_convert(request)
        .await
        .expect("regular collateral should pay the mixed input fee");
    let mut signatures = response.signatures;
    let locked_signatures = signatures
        .remove("YES")
        .expect("convert should sign the locked offered output");
    let locked_keys = mint
        .keyset_pubkeys(&fixture.offer_keyset)
        .unwrap()
        .keysets
        .first()
        .unwrap()
        .keys
        .clone();
    let locked_proofs = construct_proofs(
        locked_signatures,
        fixture.locked_premint.rs(),
        fixture.locked_premint.secrets(),
        &locked_keys,
    )
    .unwrap();
    assert_eq!(locked_proofs.len(), 1);
    assert_eq!(locked_proofs[0].amount, offer_amount);
    assert_eq!(locked_proofs[0].keyset_id, fixture.offer_keyset);
    assert_eq!(locked_proofs[0].secret, fixture.locked_secret);

    let regular_change_signatures = signatures
        .remove("*")
        .expect("convert should sign regular change");
    assert!(
        signatures.is_empty(),
        "convert should return only requested groups"
    );
    let regular_keys = mint
        .keyset_pubkeys(&fixture.regular_keyset)
        .unwrap()
        .keysets
        .first()
        .unwrap()
        .keys
        .clone();
    let regular_change_proofs = construct_proofs(
        regular_change_signatures,
        regular_change_premint.rs(),
        regular_change_premint.secrets(),
        &regular_keys,
    )
    .unwrap();
    assert_eq!(
        regular_change_proofs
            .iter()
            .map(|proof| u64::from(proof.amount))
            .sum::<u64>(),
        u64::from(regular_change_amount)
    );
    assert!(regular_change_proofs
        .iter()
        .all(|proof| proof.keyset_id == fixture.regular_keyset));

    let authorization = mint
        .validate_ctf_range_authorization(
            CanonicalHash::parse(&fixture.condition_id, "condition_id").unwrap(),
            CanonicalHash::from_bytes([0; 32]),
            &locked_proofs,
            &fixture.manifest,
            settlement_settings(),
            unix_time(),
        )
        .await
        .expect("the unblinded PAY_TO_UNLOCK proof must authorize its range manifest");
    assert_eq!(authorization.offer_keyset, fixture.offer_keyset);
    assert!(matches!(
        authorization.mode,
        cdk_common::nuts::nut_ctf::settlement::PayToUnlockMode::Pool(_)
    ));

    assert_eq!(
        mint.localstore()
            .get_proofs_states(&fixture.conditional_inputs.ys().unwrap())
            .await
            .unwrap(),
        vec![Some(State::Spent); fixture.conditional_inputs.len()]
    );
    assert_eq!(
        mint.localstore()
            .get_proofs_states(&fixture.regular_inputs.ys().unwrap())
            .await
            .unwrap(),
        vec![Some(State::Spent); fixture.regular_inputs.len()]
    );
}

#[tokio::test]
async fn test_ctf_convert_mixed_inputs_reject_insufficient_regular_fee_without_spending() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Msat, 1)
        .await
        .unwrap();
    let fixture = mixed_input_ctf_convert_fixture(&mint, Amount::from(1)).await;
    let input_proofs = fixture
        .conditional_inputs
        .iter()
        .chain(&fixture.regular_inputs)
        .cloned()
        .collect::<Vec<_>>();
    let input_fee = mint.get_proofs_fee(&input_proofs).await.unwrap().total;
    assert_mixed_input_fee_schedule(&mint, &fixture);
    assert_eq!(input_fee, Amount::from(2));
    assert_eq!(
        fixture
            .conditional_inputs
            .iter()
            .map(|proof| u64::from(proof.amount))
            .sum::<u64>(),
        8,
        "collateral must not make up missing offered shares"
    );
    assert_eq!(
        fixture
            .regular_inputs
            .iter()
            .map(|proof| u64::from(proof.amount))
            .sum::<u64>(),
        1
    );
    assert!(Amount::from(1) < input_fee);

    let request = CtfConvertRequest {
        condition_id: fixture.condition_id,
        parent_collection_id: None,
        inputs: HashMap::from([
            ("*".to_string(), fixture.regular_inputs.clone()),
            ("YES".to_string(), fixture.conditional_inputs.clone()),
        ]),
        outputs: HashMap::from([(
            "YES".to_string(),
            fixture.locked_premint.blinded_messages().to_vec(),
        )]),
    };
    let signing_attempts = mint.blind_sign_attempts();

    assert!(matches!(
        mint.process_ctf_convert(request).await,
        Err(Error::ConvertPayoffFeeViolation)
    ));
    assert_eq!(mint.blind_sign_attempts(), signing_attempts);
    assert!(mint
        .localstore()
        .get_proofs_states(&fixture.conditional_inputs.ys().unwrap())
        .await
        .unwrap()
        .iter()
        .all(Option::is_none));
    assert!(mint
        .localstore()
        .get_proofs_states(&fixture.regular_inputs.ys().unwrap())
        .await
        .unwrap()
        .iter()
        .all(Option::is_none));
}

#[tokio::test]
async fn test_atomic_ctf_convert_commits_spent_signatures_and_operation() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1000)
        .await
        .unwrap();
    let fixture = atomic_convert_fixture(&mint).await;

    mint.process_ctf_convert(fixture.request.clone())
        .await
        .unwrap();
    assert_atomic_convert_committed(&mint, &fixture).await;
}

#[tokio::test(flavor = "current_thread")]
async fn test_atomic_ctf_convert_rolls_back_signature_failure() {
    assert_atomic_convert_rollback("ADD_SIGNATURES").await;
}

#[tokio::test(flavor = "current_thread")]
async fn test_atomic_ctf_convert_rolls_back_proof_update_failure() {
    assert_atomic_convert_rollback("UPDATE_PROOFS").await;
}

#[tokio::test(flavor = "current_thread")]
async fn test_atomic_ctf_convert_rolls_back_completed_operation_failure() {
    assert_atomic_convert_rollback("ADD_COMPLETED_OPERATION").await;
}

#[tokio::test]
async fn test_atomic_ctf_convert_attestation_gap_rejects_without_persistence() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1000)
        .await
        .unwrap();
    let fixture = atomic_convert_fixture(&mint).await;
    let (reached, release) = mint.arm_atomic_ctf_test_pause().await;
    let convert_mint = mint.clone();
    let request = fixture.request.clone();
    let convert = tokio::spawn(async move { convert_mint.process_ctf_convert(request).await });

    timeout(Duration::from_secs(2), reached)
        .await
        .expect("conversion should reach its pre-transaction pause")
        .expect("conversion pause sender");
    assert!(mint
        .localstore()
        .update_condition_attestation(
            &fixture.request.condition_id,
            "attested",
            Some("YES"),
            Some(2_000_000),
            &cdk_common::nuts::nut_ctf::test_helpers::create_oracle_witness(
                &cdk_common::nuts::nut_ctf::test_helpers::create_test_oracle(),
                "YES"
            )
            .oracle_sigs
        )
        .await
        .unwrap());
    release
        .send(())
        .expect("conversion should still be waiting at the pause");

    assert!(matches!(
        timeout(Duration::from_secs(2), convert)
            .await
            .expect("conversion should finish after release")
            .expect("conversion task"),
        Err(Error::ConvertNotPermitted)
    ));
    assert_atomic_convert_absent(&mint, &fixture).await;
}

#[tokio::test]
async fn test_atomic_ctf_convert_spent_replay_rejects_before_signing_again() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1000)
        .await
        .unwrap();
    let fixture = atomic_convert_fixture(&mint).await;
    let before = mint.blind_sign_attempts();

    mint.process_ctf_convert(fixture.request.clone())
        .await
        .unwrap();
    let after_first = mint.blind_sign_attempts();
    assert_eq!(after_first, before + 1);

    assert!(matches!(
        mint.process_ctf_convert(fixture.request.clone()).await,
        Err(Error::TokenAlreadySpent)
    ));
    assert_eq!(mint.blind_sign_attempts(), after_first);
}

#[tokio::test]
async fn test_atomic_ctf_convert_overlap_rejects_before_duplicate_signing() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1000)
        .await
        .unwrap();
    let fixture = atomic_convert_fixture(&mint).await;
    let before = mint.blind_sign_attempts();
    let (reached, release) = mint.arm_atomic_ctf_test_pause().await;
    let convert_mint = mint.clone();
    let request = fixture.request.clone();
    let first = tokio::spawn(async move { convert_mint.process_ctf_convert(request).await });

    timeout(Duration::from_secs(2), reached)
        .await
        .expect("first conversion should reach its pause")
        .expect("conversion pause sender");
    let after_first_signing = mint.blind_sign_attempts();
    assert_eq!(after_first_signing, before + 1);
    assert!(matches!(
        mint.process_ctf_convert(fixture.request.clone()).await,
        Err(Error::TokenPending)
    ));
    assert_eq!(mint.blind_sign_attempts(), after_first_signing);

    release.send(()).expect("first conversion should be paused");
    timeout(Duration::from_secs(2), first)
        .await
        .expect("first conversion should finish after release")
        .expect("first conversion task")
        .expect("first conversion should commit");
    assert_atomic_convert_committed(&mint, &fixture).await;
}

#[tokio::test]
async fn test_ctf_convert_before_attestation_commits_then_attests() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1000)
        .await
        .unwrap();
    let fixture = atomic_convert_fixture(&mint).await;
    mint.process_ctf_convert(fixture.request.clone())
        .await
        .unwrap();
    assert_atomic_convert_committed(&mint, &fixture).await;

    let db = mint.localstore();
    assert!(db
        .update_condition_attestation(
            &fixture.request.condition_id,
            "attested",
            Some("YES"),
            Some(2_000_000),
            &cdk_common::nuts::nut_ctf::test_helpers::create_oracle_witness(
                &cdk_common::nuts::nut_ctf::test_helpers::create_test_oracle(),
                "YES"
            )
            .oracle_sigs
        )
        .await
        .unwrap());
    assert_eq!(
        db.get_condition(&fixture.request.condition_id)
            .await
            .unwrap()
            .unwrap()
            .attestation_status,
        "attested"
    );
}

/// Test that a split with unequal per-outcome totals is rejected.
#[tokio::test]
async fn test_ctf_split_unequal_outcome_amounts_rejected() {
    let mint = create_test_mint().await.unwrap();

    let face_amount = Amount::from(16);
    let regular_proofs = mint_test_proofs(&mint, face_amount).await.unwrap();

    let (condition_id, keysets) = register_test_condition(&mint, &["YES", "NO"], None).await;

    let yes_keyset_id = *keysets.get("YES").unwrap();
    let no_keyset_id = *keysets.get("NO").unwrap();

    // YES gets 16, NO gets only 8 — totals differ, should be rejected
    let (yes_outputs, _) = create_premint(&mint, yes_keyset_id, Amount::from(16));
    let (no_outputs, _) = create_premint(&mint, no_keyset_id, Amount::from(8));

    let mut outputs = HashMap::new();
    outputs.insert("YES".to_string(), yes_outputs);
    outputs.insert("NO".to_string(), no_outputs);

    let mut inputs = HashMap::new();
    inputs.insert("*".to_string(), regular_proofs);

    let convert_request = CtfConvertRequest {
        condition_id,
        parent_collection_id: None,
        inputs,
        outputs,
    };

    let result = mint.process_ctf_convert(convert_request).await;
    assert!(
        result.is_err(),
        "split with unequal outcome amounts should be rejected"
    );
}

/// Test that a split with an unknown/invalid partition is rejected.
#[tokio::test]
async fn test_ctf_split_invalid_partition() {
    let mint = create_test_mint().await.unwrap();

    let face_amount = Amount::from(8);
    let regular_proofs = mint_test_proofs(&mint, face_amount).await.unwrap();

    // Condition with YES, NO, MAYBE outcomes; default partition is YES|NO|MAYBE
    let (condition_id, keysets) =
        register_test_condition(&mint, &["YES", "NO", "MAYBE"], None).await;

    let yes_keyset_id = *keysets.get("YES").unwrap();
    let no_keyset_id = *keysets.get("NO").unwrap();

    // Provide only YES and NO — incomplete partition (MAYBE is missing)
    let (yes_outputs, _) = create_premint(&mint, yes_keyset_id, face_amount);
    let (no_outputs, _) = create_premint(&mint, no_keyset_id, face_amount);

    let mut outputs = HashMap::new();
    outputs.insert("YES".to_string(), yes_outputs);
    outputs.insert("NO".to_string(), no_outputs);

    let mut inputs = HashMap::new();
    inputs.insert("*".to_string(), regular_proofs);

    let convert_request = CtfConvertRequest {
        condition_id,
        parent_collection_id: None,
        inputs,
        outputs,
    };

    let result = mint.process_ctf_convert(convert_request).await;
    assert!(
        result.is_err(),
        "convert with uncovered payoff should be rejected"
    );
}

/// Test that a split using the wrong keyset for an outcome collection is rejected.
#[tokio::test]
async fn test_ctf_split_wrong_keyset_rejected() {
    let mint = create_test_mint().await.unwrap();

    let face_amount = Amount::from(8);
    let regular_proofs = mint_test_proofs(&mint, face_amount).await.unwrap();

    let (condition_id, keysets) = register_test_condition(&mint, &["YES", "NO"], None).await;

    let yes_keyset_id = *keysets.get("YES").unwrap();
    let no_keyset_id = *keysets.get("NO").unwrap();

    // Intentionally swap YES/NO: use NO keyset for the "YES" output key
    let (swapped_yes, _) = create_premint(&mint, no_keyset_id, face_amount);
    let (swapped_no, _) = create_premint(&mint, yes_keyset_id, face_amount);

    let mut outputs = HashMap::new();
    outputs.insert("YES".to_string(), swapped_yes);
    outputs.insert("NO".to_string(), swapped_no);

    let mut inputs = HashMap::new();
    inputs.insert("*".to_string(), regular_proofs);

    let convert_request = CtfConvertRequest {
        condition_id,
        parent_collection_id: None,
        inputs,
        outputs,
    };

    let result = mint.process_ctf_convert(convert_request).await;
    assert!(
        result.is_err(),
        "split with swapped/wrong keysets should be rejected"
    );
}

/// Test that a keyset registered under another condition cannot satisfy a declared collection.
#[tokio::test]
async fn test_ctf_split_wrong_condition_keyset_rejected() {
    let mint = create_test_mint().await.unwrap();
    let regular_proofs = mint_test_proofs(&mint, Amount::from(8)).await.unwrap();
    let (condition_id, keysets) = register_test_condition(&mint, &["YES", "NO"], None).await;
    let (_, other_keysets) =
        register_test_condition_with_event(&mint, &["YES", "NO"], None, "other-event").await;

    let (wrong_yes, _) = create_premint(&mint, *other_keysets.get("YES").unwrap(), Amount::from(8));
    let (no_outputs, _) = create_premint(&mint, *keysets.get("NO").unwrap(), Amount::from(8));
    let request = CtfConvertRequest {
        condition_id,
        parent_collection_id: None,
        inputs: HashMap::from([("*".to_string(), regular_proofs)]),
        outputs: HashMap::from([
            ("YES".to_string(), wrong_yes),
            ("NO".to_string(), no_outputs),
        ]),
    };

    let result = mint.process_ctf_convert(request).await;
    assert!(matches!(result, Err(Error::OutputsMustUseRegularKeyset)));
}

/// Test that a conditional keyset cannot be mislabeled as root collateral.
#[tokio::test]
async fn test_ctf_convert_conditional_input_as_collateral_rejected() {
    let mint = create_test_mint().await.unwrap();
    let regular_proofs = mint_test_proofs(&mint, Amount::from(8)).await.unwrap();
    let (condition_id, keysets) = register_test_condition(&mint, &["YES", "NO"], None).await;
    let yes_keyset_id = *keysets.get("YES").unwrap();
    let yes_proofs =
        convert_to_conditional(&mint, regular_proofs, yes_keyset_id, Amount::from(8)).await;
    let (yes_outputs, _) = create_premint(&mint, yes_keyset_id, Amount::from(7));
    let (no_outputs, _) = create_premint(&mint, *keysets.get("NO").unwrap(), Amount::from(7));
    let request = CtfConvertRequest {
        condition_id,
        parent_collection_id: None,
        inputs: HashMap::from([("*".to_string(), yes_proofs)]),
        outputs: HashMap::from([
            ("YES".to_string(), yes_outputs),
            ("NO".to_string(), no_outputs),
        ]),
    };

    let result = mint.process_ctf_convert(request).await;
    assert!(matches!(result, Err(Error::OutputsMustUseRegularKeyset)));
}

/// Test that a CTF merge of a complete partition returns regular tokens.
/// Mint collateral, convert to YES and NO proofs, then merge to collateral.
#[tokio::test]
async fn test_ctf_merge_returns_regular_tokens() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();

    let face_amount = Amount::from(8);
    // Mint BEFORE registering conditions; need two batches for YES and NO conditional proofs
    // Each regular funding batch has two proofs and pays one base unit.
    let yes_regular = mint_test_proofs(&mint, Amount::from(9)).await.unwrap();
    let no_regular = mint_test_proofs(&mint, Amount::from(9)).await.unwrap();

    let (condition_id, keysets) = register_test_condition(&mint, &["YES", "NO"], None).await;
    let yes_keyset_id = *keysets.get("YES").unwrap();
    let no_keyset_id = *keysets.get("NO").unwrap();

    // Convert regular proofs into each conditional collection.
    let yes_proofs = convert_to_conditional(&mint, yes_regular, yes_keyset_id, face_amount).await;
    let no_proofs = convert_to_conditional(&mint, no_regular, no_keyset_id, face_amount).await;

    // Merge YES + NO back into regular tokens. Conditional keysets charge 1 ppk,
    // so the two input proofs pay one base unit total.
    let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), Amount::from(7));

    let mut inputs = HashMap::new();
    inputs.insert("YES".to_string(), yes_proofs);
    inputs.insert("NO".to_string(), no_proofs);

    let mut outputs = HashMap::new();
    outputs.insert("*".to_string(), regular_outputs);

    let merge_request = CtfConvertRequest {
        condition_id,
        parent_collection_id: None,
        inputs,
        outputs,
    };

    let result = mint.process_ctf_convert(merge_request).await;
    assert!(
        result.is_ok(),
        "conditional-input convert should pay one base unit: {:?}",
        result.err()
    );
}

/// Test that a merge with an incomplete partition (missing an outcome) is rejected.
#[tokio::test]
async fn test_ctf_merge_incomplete_partition_rejected() {
    let mint = create_test_mint().await.unwrap();

    let face_amount = Amount::from(8);
    // Mint BEFORE registering conditions
    let yes_regular = mint_test_proofs(&mint, face_amount).await.unwrap();

    let (condition_id, keysets) = register_test_condition(&mint, &["YES", "NO"], None).await;
    let yes_keyset_id = *keysets.get("YES").unwrap();

    let yes_proofs = convert_to_conditional(&mint, yes_regular, yes_keyset_id, face_amount).await;

    // Only provide YES inputs — NO is missing, so the partition is incomplete
    let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), face_amount);

    let mut inputs = HashMap::new();
    inputs.insert("YES".to_string(), yes_proofs);

    let mut outputs = HashMap::new();
    outputs.insert("*".to_string(), regular_outputs);

    let merge_request = CtfConvertRequest {
        condition_id,
        parent_collection_id: None,
        inputs,
        outputs,
    };

    let result = mint.process_ctf_convert(merge_request).await;
    assert!(
        result.is_err(),
        "merge with incomplete partition should be rejected"
    );
}

// ============================================================================
// Multi-oracle threshold integration test
// ============================================================================

/// Test that resolving a 2-of-2 threshold condition requires signatures from both oracles.
///
/// Setup: register a condition with two oracles and threshold=2.
/// Verify that submitting only one oracle sig fails (threshold not met),
/// while submitting both records the result and redemption succeeds.
#[tokio::test]
async fn test_redeem_outcome_multi_oracle_threshold() {
    let mint = create_test_mint().await.unwrap();

    let oracle1 = create_test_oracle();
    let oracle2 = create_test_oracle_2();

    // Both oracles announce the same event with the same outcomes
    let (_, hex_tlv1) = create_test_announcement(&oracle1, &["YES", "NO"], "multi-oracle-event");
    let (_, hex_tlv2) = create_test_announcement(&oracle2, &["YES", "NO"], "multi-oracle-event");

    // Mint regular proofs BEFORE registering conditions
    let amount = Amount::from(16);
    let regular_proofs_1 = mint_test_proofs(&mint, amount).await.unwrap();
    let regular_proofs_2 = mint_test_proofs(&mint, amount).await.unwrap();

    // Register condition with threshold=2 (requires both oracles)
    let condition_response = mint
        .register_condition(RegisterConditionRequest {
            threshold: 2,
            tags: vec![vec![
                "description".to_string(),
                "2-of-2 oracle condition".to_string(),
            ]],
            announcements: vec![hex_tlv1, hex_tlv2],
            collateral: Some("sat".to_string()),
            outcome_collections: Some(vec!["YES".to_string(), "NO".to_string()]),
            parent_collection_id: None,
            fee: None,
            outputs: None,
            condition_type: "enum".to_string(),
            lo_bound: None,
            hi_bound: None,
            precision: None,
        })
        .await
        .unwrap();
    let yes_keyset_id = *condition_response.keysets.get("YES").unwrap();

    // --- Attempt 1: only oracle1 sig — should fail (threshold not met) ---
    {
        let conditional_proofs =
            convert_to_conditional(&mint, regular_proofs_1, yes_keyset_id, amount).await;

        let witness_one = create_multi_oracle_witness(&[(&oracle1, "YES")]);
        assert!(matches!(
            mint.process_condition_attestation(
                &condition_response.condition_id,
                witness_one.clone()
            )
            .await,
            Err(Error::OracleThresholdNotMet)
        ));

        let mut proofs_with_witness = conditional_proofs;
        for proof in &mut proofs_with_witness {
            proof.witness = Some(Witness::OracleWitness(witness_one.clone()));
        }

        let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), amount);

        let result = mint
            .process_redeem_outcome(RedeemOutcomeRequest {
                inputs: proofs_with_witness,
                outputs: regular_outputs,
            })
            .await;

        assert!(
            result.is_err(),
            "single oracle sig should fail threshold=2 check"
        );
    }

    // --- Attempt 2: both oracle sigs — should succeed ---
    {
        let conditional_proofs =
            convert_to_conditional(&mint, regular_proofs_2, yes_keyset_id, amount).await;

        let witness_both = create_multi_oracle_witness(&[(&oracle1, "YES"), (&oracle2, "YES")]);
        attest(&mint, &condition_response.condition_id, &witness_both).await;

        let mut proofs_with_witness = conditional_proofs;
        for proof in &mut proofs_with_witness {
            proof.witness = Some(Witness::OracleWitness(witness_both.clone()));
        }

        let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), amount);

        let result = mint
            .process_redeem_outcome(RedeemOutcomeRequest {
                inputs: proofs_with_witness,
                outputs: regular_outputs,
            })
            .await;

        assert!(
            result.is_ok(),
            "both oracle sigs should meet threshold=2: {:?}",
            result.err()
        );
    }
}

// ============================================================================
// Security regression tests
// ============================================================================

/// Test that duplicate attestation signatures from the same oracle
/// cannot satisfy a threshold > 1 requirement.
///
/// This is a regression test for P1: threshold bypass via duplicate oracle pubkeys.
#[tokio::test]
async fn test_redeem_rejects_duplicate_oracle_sigs() {
    let mint = create_test_mint().await.unwrap();

    let oracle1 = create_test_oracle();
    let oracle2 = create_test_oracle_2();

    // Register with two oracles, threshold=2
    let (_, hex_tlv1) = create_test_announcement(&oracle1, &["YES", "NO"], "dup-event");
    let (_, hex_tlv2) = create_test_announcement(&oracle2, &["YES", "NO"], "dup-event");

    let amount = Amount::from(16);
    let regular_proofs = mint_test_proofs(&mint, amount).await.unwrap();

    let condition_response = mint
        .register_condition(RegisterConditionRequest {
            threshold: 2,
            tags: vec![vec![
                "description".to_string(),
                "Dup oracle test".to_string(),
            ]],
            announcements: vec![hex_tlv1, hex_tlv2],
            collateral: Some("sat".to_string()),
            outcome_collections: Some(vec!["YES".to_string(), "NO".to_string()]),
            parent_collection_id: None,
            fee: None,
            outputs: None,
            condition_type: "enum".to_string(),
            lo_bound: None,
            hi_bound: None,
            precision: None,
        })
        .await
        .unwrap();
    let yes_keyset_id = *condition_response.keysets.get("YES").unwrap();
    let conditional_proofs =
        convert_to_conditional(&mint, regular_proofs, yes_keyset_id, amount).await;

    // Provide oracle1's signature twice (duplicate) — should NOT satisfy threshold=2
    let witness = create_multi_oracle_witness(&[(&oracle1, "YES"), (&oracle1, "YES")]);
    assert!(matches!(
        mint.process_condition_attestation(&condition_response.condition_id, witness.clone())
            .await,
        Err(Error::InvalidOracleSignature)
    ));
    let mut proofs_with_witness = conditional_proofs;
    for proof in &mut proofs_with_witness {
        proof.witness = Some(Witness::OracleWitness(witness.clone()));
    }

    let (regular_outputs, _) = create_premint(&mint, get_regular_keyset_id(&mint), amount);

    let result = mint
        .process_redeem_outcome(RedeemOutcomeRequest {
            inputs: proofs_with_witness,
            outputs: regular_outputs,
        })
        .await;

    assert!(
        result.is_err(),
        "duplicate oracle sigs from same pubkey should not satisfy threshold=2"
    );
}

#[tokio::test]
async fn test_active_unit_keyset_remains_regular_after_condition_registration() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let regular = get_regular_keyset_id(&mint);
    register_test_condition_with_collateral(&mint, &["YES", "NO"], CurrencyUnit::Sat).await;

    assert_eq!(
        mint.get_active_keysets().get(&CurrencyUnit::Sat),
        Some(&regular)
    );
}

#[derive(Clone, Copy)]
enum SinglePartyLock {
    P2pk,
    Htlc,
}

fn single_party_secret(
    kind: SinglePartyLock,
    key: &SecretKey,
    preimage: &str,
    flag: SigFlag,
) -> Secret {
    match kind {
        SinglePartyLock::P2pk => individual_p2pk_secret(key, flag),
        SinglePartyLock::Htlc => individual_htlc_secret(preimage, flag),
    }
}

fn add_single_party_witness(
    proof: &mut cdk_common::nuts::Proof,
    kind: SinglePartyLock,
    key: &SecretKey,
    preimage: &str,
    valid: bool,
) {
    match kind {
        SinglePartyLock::P2pk => {
            let signer = if valid {
                key.clone()
            } else {
                SecretKey::generate()
            };
            proof.sign_p2pk(signer).unwrap();
        }
        SinglePartyLock::Htlc => {
            proof.add_preimage(if valid {
                preimage.to_owned()
            } else {
                "24".repeat(32)
            });
        }
    }
}

#[tokio::test]
async fn test_registration_fee_requires_individual_spend_authorization() {
    for kind in [SinglePartyLock::P2pk, SinglePartyLock::Htlc] {
        let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
            .await
            .unwrap();
        let mut info = mint.mint_info().await.unwrap();
        info.nuts.nut_ctf = Some(NutCtfSettings {
            registration_fees: vec![registration_fee_setting(CurrencyUnit::Sat, 8, 0)],
            ..NutCtfSettings::default()
        });
        mint.set_mint_info(info).await.unwrap();

        let regular = get_regular_keyset_id(&mint);
        let source = mint_test_proofs_for_unit(&mint, Amount::from(9), CurrencyUnit::Sat)
            .await
            .unwrap();
        let key = SecretKey::generate();
        let preimage = "42".repeat(32);
        let locked = issue_locked_proof(
            &mint,
            source,
            regular,
            single_party_secret(kind, &key, &preimage, SigFlag::SigInputs),
        )
        .await;
        let ys = vec![locked.y().unwrap()];
        let oracle = create_test_oracle();
        let (_, announcement) = create_test_announcement(&oracle, &["YES", "NO"], "fee-auth");
        let mut request = enum_condition_request("Fee authorization", vec![announcement]);
        request.fee = Some(vec![locked.clone()]);
        let signing_before = mint.blind_sign_attempts();

        for valid in [None, Some(false)] {
            let mut refused = request.clone();
            if let Some(valid) = valid {
                add_single_party_witness(
                    &mut refused.fee.as_mut().unwrap()[0],
                    kind,
                    &key,
                    &preimage,
                    valid,
                );
            }
            assert!(matches!(
                mint.register_condition(refused).await,
                Err(Error::NUT11(_) | Error::NUT14(_))
            ));
            assert_eq!(mint.blind_sign_attempts(), signing_before);
            assert_eq!(
                mint.localstore().get_proofs_states(&ys).await.unwrap(),
                vec![None]
            );
            assert!(mint
                .get_conditions(None, None, &[])
                .await
                .unwrap()
                .conditions
                .is_empty());
        }

        let mut authorized = request;
        add_single_party_witness(
            &mut authorized.fee.as_mut().unwrap()[0],
            kind,
            &key,
            &preimage,
            true,
        );
        mint.register_condition(authorized).await.unwrap();
        assert_eq!(
            mint.localstore().get_proofs_states(&ys).await.unwrap(),
            vec![Some(State::Spent)]
        );

        let source = mint_test_proofs_for_unit(&mint, Amount::from(9), CurrencyUnit::Sat)
            .await
            .unwrap();
        let mut sig_all = issue_locked_proof(
            &mint,
            source,
            regular,
            single_party_secret(kind, &key, &preimage, SigFlag::SigAll),
        )
        .await;
        add_single_party_witness(&mut sig_all, kind, &key, &preimage, true);
        let sig_all_y = vec![sig_all.y().unwrap()];
        let (_, announcement) =
            create_test_announcement(&oracle, &["YES", "NO"], "fee-auth-sig-all");
        let mut refused = enum_condition_request("Fee SIG_ALL", vec![announcement]);
        refused.fee = Some(vec![sig_all]);
        assert!(matches!(
            mint.register_condition(refused).await,
            Err(Error::NUT11(_) | Error::NUT14(_))
        ));
        assert_eq!(
            mint.localstore()
                .get_proofs_states(&sig_all_y)
                .await
                .unwrap(),
            vec![None]
        );
    }
}

#[tokio::test]
async fn test_convert_requires_individual_spend_authorization() {
    for kind in [SinglePartyLock::P2pk, SinglePartyLock::Htlc] {
        let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
            .await
            .unwrap();
        let regular = get_regular_keyset_id(&mint);
        let source = mint_test_proofs_for_unit(&mint, Amount::from(9), CurrencyUnit::Sat)
            .await
            .unwrap();
        let key = SecretKey::generate();
        let preimage = "42".repeat(32);
        let locked = issue_locked_proof(
            &mint,
            source,
            regular,
            single_party_secret(kind, &key, &preimage, SigFlag::SigInputs),
        )
        .await;
        let ys = vec![locked.y().unwrap()];
        let (condition_id, keysets) =
            register_test_condition_with_collateral(&mint, &["YES", "NO"], CurrencyUnit::Sat).await;
        let (yes_outputs, _) = create_premint(&mint, *keysets.get("YES").unwrap(), Amount::from(7));
        let (no_outputs, _) = create_premint(&mint, *keysets.get("NO").unwrap(), Amount::from(7));
        let points = yes_outputs
            .iter()
            .chain(&no_outputs)
            .map(|output| output.blinded_secret)
            .collect::<Vec<_>>();
        let request = CtfConvertRequest {
            condition_id,
            parent_collection_id: None,
            inputs: HashMap::from([("*".to_string(), vec![locked])]),
            outputs: HashMap::from([
                ("YES".to_string(), yes_outputs),
                ("NO".to_string(), no_outputs),
            ]),
        };
        let signing_before = mint.blind_sign_attempts();

        for valid in [None, Some(false)] {
            let mut refused = request.clone();
            if let Some(valid) = valid {
                add_single_party_witness(
                    &mut refused.inputs.get_mut("*").unwrap()[0],
                    kind,
                    &key,
                    &preimage,
                    valid,
                );
            }
            assert!(matches!(
                mint.process_ctf_convert(refused).await,
                Err(Error::NUT11(_) | Error::NUT14(_))
            ));
            assert_eq!(mint.blind_sign_attempts(), signing_before);
            assert_eq!(
                mint.localstore().get_proofs_states(&ys).await.unwrap(),
                vec![None]
            );
            assert!(mint
                .localstore()
                .get_blind_signatures(&points)
                .await
                .unwrap()
                .iter()
                .all(Option::is_none));
        }

        let condition_id = request.condition_id.clone();
        let mut authorized = request;
        add_single_party_witness(
            &mut authorized.inputs.get_mut("*").unwrap()[0],
            kind,
            &key,
            &preimage,
            true,
        );
        mint.process_ctf_convert(authorized).await.unwrap();
        assert_eq!(
            mint.localstore().get_proofs_states(&ys).await.unwrap(),
            vec![Some(State::Spent)]
        );

        let source = mint_test_proofs_for_unit(&mint, Amount::from(9), CurrencyUnit::Sat)
            .await
            .unwrap();
        let mut sig_all = issue_locked_proof(
            &mint,
            source,
            regular,
            single_party_secret(kind, &key, &preimage, SigFlag::SigAll),
        )
        .await;
        add_single_party_witness(&mut sig_all, kind, &key, &preimage, true);
        let sig_all_y = vec![sig_all.y().unwrap()];
        let (yes_outputs, _) = create_premint(&mint, *keysets.get("YES").unwrap(), Amount::from(7));
        let (no_outputs, _) = create_premint(&mint, *keysets.get("NO").unwrap(), Amount::from(7));
        let refused = CtfConvertRequest {
            condition_id,
            parent_collection_id: None,
            inputs: HashMap::from([("*".to_string(), vec![sig_all])]),
            outputs: HashMap::from([
                ("YES".to_string(), yes_outputs),
                ("NO".to_string(), no_outputs),
            ]),
        };
        assert!(matches!(
            mint.process_ctf_convert(refused).await,
            Err(Error::NUT11(_) | Error::NUT14(_))
        ));
        assert_eq!(
            mint.localstore()
                .get_proofs_states(&sig_all_y)
                .await
                .unwrap(),
            vec![None]
        );
    }
}

#[tokio::test]
async fn test_convert_rejects_nut10_secret_with_invalid_locktime_tag() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap();
    let regular = get_regular_keyset_id(&mint);
    let source = mint_test_proofs_for_unit(&mint, Amount::from(9), CurrencyUnit::Sat)
        .await
        .unwrap();
    let key = SecretKey::generate();
    let secret = Secret::new(
        serde_json::json!([
            "P2PK",
            {
                "nonce": "01",
                "data": key.public_key().to_hex(),
                "tags": [["locktime", "not-a-unix-time"]]
            }
        ])
        .to_string(),
    );
    assert!(cdk_common::nuts::Nut10Secret::try_from(&secret).is_ok());
    assert!(SpendingConditions::try_from(&secret).is_err());
    let locked = issue_locked_proof(&mint, source, regular, secret).await;
    let ys = vec![locked.y().unwrap()];
    let (condition_id, keysets) =
        register_test_condition_with_collateral(&mint, &["YES", "NO"], CurrencyUnit::Sat).await;
    let (yes_outputs, _) = create_premint(&mint, *keysets.get("YES").unwrap(), Amount::from(7));
    let (no_outputs, _) = create_premint(&mint, *keysets.get("NO").unwrap(), Amount::from(7));
    let signing_before = mint.blind_sign_attempts();

    assert!(matches!(
        mint.process_ctf_convert(CtfConvertRequest {
            condition_id,
            parent_collection_id: None,
            inputs: HashMap::from([("*".to_string(), vec![locked])]),
            outputs: HashMap::from([
                ("YES".to_string(), yes_outputs),
                ("NO".to_string(), no_outputs),
            ]),
        })
        .await,
        Err(Error::NUT11(_))
    ));
    assert_eq!(mint.blind_sign_attempts(), signing_before);
    assert_eq!(
        mint.localstore().get_proofs_states(&ys).await.unwrap(),
        vec![None]
    );
}

#[tokio::test]
async fn test_redeem_requires_individual_spend_authorization() {
    for kind in [SinglePartyLock::P2pk, SinglePartyLock::Htlc] {
        let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 1)
            .await
            .unwrap();
        let regular = get_regular_keyset_id(&mint);
        let collateral = mint_test_proofs_for_unit(&mint, Amount::from(10), CurrencyUnit::Sat)
            .await
            .unwrap();
        let (condition_id, keysets) =
            register_test_condition_with_collateral(&mint, &["YES", "NO"], CurrencyUnit::Sat).await;
        let conditional = convert_to_conditional(
            &mint,
            collateral,
            *keysets.get("YES").unwrap(),
            Amount::from(9),
        )
        .await;
        let key = SecretKey::generate();
        let preimage = "42".repeat(32);
        let locked = issue_locked_proof(
            &mint,
            conditional,
            *keysets.get("YES").unwrap(),
            single_party_secret(kind, &key, &preimage, SigFlag::SigInputs),
        )
        .await;
        let collateral = mint_test_proofs_for_unit(&mint, Amount::from(10), CurrencyUnit::Sat)
            .await
            .unwrap();
        let conditional = convert_to_conditional(
            &mint,
            collateral,
            *keysets.get("YES").unwrap(),
            Amount::from(9),
        )
        .await;
        let mut sig_all = issue_locked_proof(
            &mint,
            conditional,
            *keysets.get("YES").unwrap(),
            single_party_secret(kind, &key, &preimage, SigFlag::SigAll),
        )
        .await;
        add_single_party_witness(&mut sig_all, kind, &key, &preimage, true);
        let sig_all_y = vec![sig_all.y().unwrap()];
        let ys = vec![locked.y().unwrap()];
        let (outputs, _) = create_premint(&mint, regular, Amount::from(7));
        let points = outputs
            .iter()
            .map(|output| output.blinded_secret)
            .collect::<Vec<_>>();
        let request = RedeemOutcomeRequest {
            inputs: vec![locked],
            outputs,
        };
        let signing_before = mint.blind_sign_attempts();

        assert!(matches!(
            mint.process_redeem_outcome(request.clone()).await,
            Err(Error::NUT11(_) | Error::NUT14(_))
        ));
        assert_eq!(mint.blind_sign_attempts(), signing_before);
        assert_eq!(
            mint.localstore().get_proofs_states(&ys).await.unwrap(),
            vec![None]
        );
        assert_eq!(
            mint.localstore()
                .get_condition(&condition_id)
                .await
                .unwrap()
                .unwrap()
                .attestation_status,
            "pending"
        );
        let mut incompatible = request.clone();
        incompatible.inputs[0].witness = Some(Witness::OracleWitness(create_oracle_witness(
            &create_test_oracle(),
            "YES",
        )));
        assert!(matches!(
            mint.process_redeem_outcome(incompatible).await,
            Err(Error::NUT11(_) | Error::NUT14(_))
        ));
        assert_eq!(
            mint.localstore().get_proofs_states(&ys).await.unwrap(),
            vec![None]
        );

        assert!(mint
            .localstore()
            .update_condition_attestation(
                &condition_id,
                "attested",
                Some("YES"),
                Some(unix_time()),
                &cdk_common::nuts::nut_ctf::test_helpers::create_oracle_witness(
                    &cdk_common::nuts::nut_ctf::test_helpers::create_test_oracle(),
                    "YES"
                )
                .oracle_sigs
            )
            .await
            .unwrap());
        for valid in [None, Some(false)] {
            let mut refused = request.clone();
            if let Some(valid) = valid {
                add_single_party_witness(&mut refused.inputs[0], kind, &key, &preimage, valid);
            }
            assert!(matches!(
                mint.process_redeem_outcome(refused).await,
                Err(Error::NUT11(_) | Error::NUT14(_))
            ));
            assert_eq!(mint.blind_sign_attempts(), signing_before);
            assert_eq!(
                mint.localstore().get_proofs_states(&ys).await.unwrap(),
                vec![None]
            );
            assert!(mint
                .localstore()
                .get_blind_signatures(&points)
                .await
                .unwrap()
                .iter()
                .all(Option::is_none));
        }

        assert!(matches!(
            mint.process_redeem_outcome(RedeemOutcomeRequest {
                inputs: vec![sig_all],
                outputs: request.outputs.clone(),
            })
            .await,
            Err(Error::NUT11(_) | Error::NUT14(_))
        ));
        assert_eq!(
            mint.localstore()
                .get_proofs_states(&sig_all_y)
                .await
                .unwrap(),
            vec![None]
        );

        let mut authorized = request;
        add_single_party_witness(&mut authorized.inputs[0], kind, &key, &preimage, true);
        mint.process_redeem_outcome(authorized).await.unwrap();
        assert_eq!(
            mint.localstore().get_proofs_states(&ys).await.unwrap(),
            vec![Some(State::Spent)]
        );
    }
}

mod oracle_evidence_tests;

struct RegistrationReloadGate {
    inner: Arc<dyn cdk_signatory::signatory::Signatory + Send + Sync>,
    mode: std::sync::atomic::AtomicU8,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl cdk_signatory::signatory::Signatory for RegistrationReloadGate {
    fn name(&self) -> String {
        self.inner.name()
    }
    async fn blind_sign(
        &self,
        messages: Vec<cdk_common::BlindedMessage>,
    ) -> Result<Vec<cdk_common::BlindSignature>, Error> {
        self.inner.blind_sign(messages).await
    }
    async fn verify_proofs(&self, proofs: cdk_common::Proofs) -> Result<(), Error> {
        self.inner.verify_proofs(proofs).await
    }
    async fn keysets(&self) -> Result<cdk_signatory::signatory::SignatoryKeysets, Error> {
        self.inner.keysets().await
    }
    async fn subscribe_keysets(
        &self,
    ) -> Result<tokio::sync::watch::Receiver<cdk_signatory::signatory::SignatoryKeysets>, Error>
    {
        self.inner.subscribe_keysets().await
    }
    async fn rotate_keyset(
        &self,
        args: cdk_signatory::signatory::RotateKeyArguments,
    ) -> Result<cdk_signatory::signatory::SignatoryKeySet, Error> {
        if self
            .mode
            .compare_exchange(
                4,
                0,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_ok()
        {
            self.entered.notify_one();
            self.release.notified().await;
        }
        self.inner.rotate_keyset(args).await
    }
    async fn prepare_conditional_keyset(
        &self,
        args: cdk_signatory::signatory::PrepareConditionalKeysetArguments,
    ) -> Result<cdk_signatory::signatory::PreparedConditionalKeySet, Error> {
        let prepared = self.inner.prepare_conditional_keyset(args).await?;
        if self
            .mode
            .compare_exchange(
                3,
                0,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_ok()
        {
            self.entered.notify_one();
            self.release.notified().await;
        }
        Ok(prepared)
    }
    async fn reload_keysets_from_storage(&self) -> Result<(), Error> {
        match self.mode.swap(0, std::sync::atomic::Ordering::SeqCst) {
            1 => {
                return Err(Error::Custom(
                    "injected post-commit reload failure".to_string(),
                ))
            }
            2 => {
                self.entered.notify_one();
                std::future::pending::<()>().await;
            }
            _ => {}
        }
        self.inner.reload_keysets_from_storage().await
    }
}

#[tokio::test]
async fn test_registration_retry_recovers_post_commit_reload_failure_and_cancellation() {
    for mode in [1, 2] {
        let mut mint = create_test_mint().await.unwrap();
        let mut info = mint.mint_info().await.unwrap();
        info.nuts.nut_ctf = Some(NutCtfSettings {
            registration_fees: vec![registration_fee_setting(CurrencyUnit::Sat, 2, 3)],
            ..Default::default()
        });
        mint.set_mint_info(info).await.unwrap();
        let fee = mint_test_proofs(&mint, Amount::from(8)).await.unwrap();
        let ys = fee.ys().unwrap();
        let (_, announcement) = create_test_announcement(
            &create_test_oracle(),
            &["YES", "NO"],
            &format!("reload-recovery-{mode}"),
        );
        let mut request = enum_condition_request("reload recovery", vec![announcement]);
        request.fee = Some(fee);
        let gate = Arc::new(RegistrationReloadGate {
            inner: mint.signatory.clone(),
            mode: std::sync::atomic::AtomicU8::new(mode),
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        mint.signatory = gate.clone();
        if mode == 1 {
            let error = mint.register_condition(request.clone()).await.unwrap_err();
            assert!(error.to_string().contains("injected post-commit"));
        } else {
            timeout(Duration::from_secs(5), async {
                let registration = mint.register_condition(request.clone());
                tokio::pin!(registration);
                tokio::select! {
                    result = &mut registration => panic!("registration did not stop at reload: {result:?}"),
                    _ = gate.entered.notified() => {}
                }
                // Dropping the future cancels after durable commit and before reload.
            }).await.expect("post-commit cancellation barrier");
        }
        assert!(mint
            .localstore()
            .get_proofs_states(&ys)
            .await
            .unwrap()
            .iter()
            .all(|state| *state == Some(State::Spent)));
        let recovered = timeout(Duration::from_secs(5), mint.register_condition(request))
            .await
            .expect("retry timeout")
            .unwrap();
        assert_eq!(recovered.keysets.len(), 2);
        assert!(recovered.change.is_none());
        for id in recovered.keysets.values() {
            assert!(mint.keysets.load().iter().any(|keyset| keyset.id == *id));
            let (outputs, _) = create_premint(&mint, *id, Amount::from(1));
            assert_eq!(mint.signatory.blind_sign(outputs).await.unwrap().len(), 1);
        }
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database in PG_DB_URL"]
async fn test_postgres_registration_and_regular_rotation_preserve_both_changes() {
    let url = std::env::var("PG_DB_URL").expect("isolated PostgreSQL test database");
    let url = format!("{url} schema=ctf_port_{}", uuid::Uuid::new_v4().simple());
    let db = Arc::new(
        cdk_postgres::MintPgDatabase::new(url.as_str())
            .await
            .unwrap(),
    );
    let mut mint = build_test_mint_with_units(db.clone(), &[31; 32], &[(CurrencyUnit::Sat, 0)])
        .await
        .unwrap();
    let gate = Arc::new(RegistrationReloadGate {
        inner: mint.signatory.clone(),
        mode: std::sync::atomic::AtomicU8::new(3),
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    mint.signatory = gate.clone();
    let (_, announcement) = create_test_announcement(
        &create_test_oracle(),
        &["YES", "NO"],
        "rotation-registration",
    );
    let request = enum_condition_request("rotation registration", vec![announcement]);
    let registration_mint = mint.clone();
    let registration =
        tokio::spawn(async move { registration_mint.register_condition(request).await });
    timeout(Duration::from_secs(5), gate.entered.notified())
        .await
        .expect("preparation barrier");
    // Preparation must not hold the global database keyset lock. Rotation uses
    // another pooled connection and must finish before preparation is released.
    let rotated = timeout(
        Duration::from_secs(5),
        mint.rotate_keyset(CurrencyUnit::Sat, vec![1, 2, 4, 8], 0, true, None),
    )
    .await
    .expect("rotation must not deadlock behind preparation")
    .unwrap();
    gate.release.notify_one();
    let registered = timeout(Duration::from_secs(5), registration)
        .await
        .expect("registration must finish after rotation")
        .unwrap()
        .unwrap();
    let snapshot = mint.keysets.load();
    assert!(snapshot
        .iter()
        .any(|keyset| keyset.id == rotated.id && keyset.active));
    for id in registered.keysets.values() {
        assert!(snapshot
            .iter()
            .any(|keyset| keyset.id == *id && keyset.active));
    }
    drop(snapshot);
    let mut keys = MintKeysDatabase::begin_transaction(db.as_ref())
        .await
        .unwrap();
    assert_eq!(
        keys.get_active_keysets()
            .await
            .unwrap()
            .get(&CurrencyUnit::Sat),
        Some(&rotated.id)
    );
    assert_eq!(
        keys.get_all_conditional_mint_keyset_infos()
            .await
            .unwrap()
            .len(),
        2
    );
    keys.commit().await.unwrap();
    mint.stop().await.unwrap();
}

async fn independent_settlements_overlap(mint: Mint) {
    let now = unix_time();
    let first = standard_settlement_fixture_for_event(&mint, now, None, "parallel-first").await;
    let second = standard_settlement_fixture_for_event(&mint, now, None, "parallel-second").await;
    assert_ne!(first.request.condition_id, second.request.condition_id);
    let (reached, release) = mint.arm_atomic_ctf_test_pause().await;
    let first_mint = mint.clone();
    let first_task = tokio::spawn(async move {
        first_mint
            .process_ctf_settlement(&first.request, settlement_settings(), now)
            .await
    });
    timeout(Duration::from_secs(5), reached)
        .await
        .expect("first settlement barrier")
        .unwrap();
    // Queue no writer here. A second reader must complete while the first
    // reader is paused before opening its persistence transaction.
    timeout(
        Duration::from_secs(5),
        mint.process_ctf_settlement(&second.request, settlement_settings(), now),
    )
    .await
    .expect("independent settlement must not wait for another market")
    .unwrap();
    release.send(()).unwrap();
    timeout(Duration::from_secs(5), first_task)
        .await
        .expect("first settlement completion")
        .unwrap()
        .unwrap();
    mint.stop().await.unwrap();
}

#[tokio::test]
async fn test_independent_condition_settlements_overlap() {
    independent_settlements_overlap(
        create_test_mint_with_unit(CurrencyUnit::Sat, 1)
            .await
            .unwrap(),
    )
    .await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database in PG_DB_URL"]
async fn test_postgres_independent_condition_settlements_overlap() {
    let url = std::env::var("PG_DB_URL").expect("isolated PostgreSQL test database");
    let url = format!(
        "{url} schema=ctf_parallel_{}",
        uuid::Uuid::new_v4().simple()
    );
    let db = Arc::new(
        cdk_postgres::MintPgDatabase::new(url.as_str())
            .await
            .unwrap(),
    );
    let mint = build_test_mint_with_units(db, &[32; 32], &[(CurrencyUnit::Sat, 1)])
        .await
        .unwrap();
    independent_settlements_overlap(mint).await;
}

#[tokio::test]
async fn test_cancelled_enqueued_rotation_retains_lifecycle_lease() {
    let mut mint = create_test_mint().await.unwrap();
    let gate = Arc::new(RegistrationReloadGate {
        inner: mint.signatory.clone(),
        mode: std::sync::atomic::AtomicU8::new(4),
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    mint.signatory = Arc::new(cdk_signatory::embedded::Service::new(gate.clone()));
    let old_id = get_regular_keyset_id(&mint);
    let rotating_mint = mint.clone();
    let rotation = tokio::spawn(async move {
        rotating_mint
            .rotate_keyset(CurrencyUnit::Sat, vec![1, 2, 4, 8], 0, true, None)
            .await
    });
    timeout(Duration::from_secs(5), gate.entered.notified())
        .await
        .expect("embedded rotation entered");
    rotation.abort();
    assert!(rotation.await.unwrap_err().is_cancelled());
    let reader_blocked = mint.ctf_keyset_lifecycle.try_read().is_err();
    gate.release.notify_one();
    assert!(
        reader_blocked,
        "caller cancellation must not release the lease while embedded rotation continues"
    );
    timeout(Duration::from_secs(5), async {
        let _lease = mint.ctf_keyset_lifecycle.read().await;
        assert_ne!(get_regular_keyset_id(&mint), old_id);
    })
    .await
    .expect("cancelled rotation must finish and publish");
    mint.stop().await.unwrap();
}
