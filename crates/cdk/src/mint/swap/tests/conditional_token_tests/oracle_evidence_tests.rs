//! Real mint regressions for the attestation submission route, redemption from
//! its record, and independent numeric floors.

use super::*;
use cdk_common::nuts::nut_ctf::test_helpers::TestOracle;
use cdk_common::nuts::nut_ctf::{
    AttestationStatus, ConditionInfo, OracleWitness, MAX_ATTESTATION_SUBMISSION_BYTES,
};

/// A third oracle with its own key and nonce.
fn create_test_oracle_3() -> TestOracle {
    let secp = Secp256k1::new();
    let secret_key = CoordinatorSecretKey::from_slice(&[0x66; 32]).unwrap();
    let nonce_secret = CoordinatorSecretKey::from_slice(&[0x77; 32]).unwrap();
    TestOracle {
        public_key: secret_key.x_only_public_key(&secp).0,
        secret_key,
        nonce_public: nonce_secret.x_only_public_key(&secp).0,
        nonce_secret,
    }
}

struct EvidenceFixture {
    condition_id: String,
    keysets: HashMap<String, Id>,
    yes: cdk_common::Proofs,
    no: cdk_common::Proofs,
    first: OracleWitness,
    second: OracleWitness,
}

/// A convert that splits 16 fee-backed sats into 15 YES and 15 NO.
async fn split_request(
    mint: &Mint,
    condition_id: &str,
    keysets: &HashMap<String, Id>,
) -> (CtfConvertRequest, HashMap<String, PreMintSecrets>) {
    let funding = mint_test_proofs(mint, Amount::from(16)).await.unwrap();
    let mut premints = HashMap::new();
    for collection in ["YES", "NO"] {
        premints.insert(
            collection.to_string(),
            create_premint(mint, keysets[collection], Amount::from(15)).1,
        );
    }
    let request = CtfConvertRequest {
        condition_id: condition_id.to_string(),
        parent_collection_id: None,
        inputs: HashMap::from([("*".to_string(), funding)]),
        outputs: premints
            .iter()
            .map(|(collection, premint)| (collection.clone(), premint.blinded_messages()))
            .collect(),
    };
    (request, premints)
}

async fn evidence_fixture(mint: &Mint, event: &str) -> EvidenceFixture {
    rotate_test_regular_fee(mint, CurrencyUnit::Sat, 0).await;
    let oracle = create_test_oracle();
    let other = create_test_oracle_2();
    let (_, announcement) = create_test_announcement(&oracle, &["YES", "NO"], event);
    let (_, other_announcement) = create_test_announcement(&other, &["YES", "NO"], event);
    let response = mint
        .register_condition(enum_condition_request(
            event,
            vec![announcement, other_announcement],
        ))
        .await
        .unwrap();
    // The conditional keysets retain zero fees. Convert requires a fee-backed input.
    rotate_test_regular_fee(mint, CurrencyUnit::Sat, 1).await;
    let (request, premints) = split_request(mint, &response.condition_id, &response.keysets).await;
    let converted = mint.process_ctf_convert(request).await.unwrap();
    let mut proofs = HashMap::new();
    for (collection, premint) in premints {
        let keys = mint
            .keyset_pubkeys(&response.keysets[&collection])
            .unwrap()
            .keysets
            .remove(0)
            .keys;
        proofs.insert(
            collection.clone(),
            construct_proofs(
                converted.signatures[&collection].clone(),
                premint.rs(),
                premint.secrets(),
                &keys,
            )
            .unwrap(),
        );
    }
    EvidenceFixture {
        condition_id: response.condition_id,
        keysets: response.keysets,
        yes: proofs.remove("YES").unwrap(),
        no: proofs.remove("NO").unwrap(),
        first: create_oracle_witness(&oracle, "YES"),
        second: create_oracle_witness(&other, "YES"),
    }
}

fn redemption(
    mint: &Mint,
    mut inputs: cdk_common::Proofs,
    witness: Option<&OracleWitness>,
) -> RedeemOutcomeRequest {
    for proof in &mut inputs {
        proof.witness = witness.cloned().map(Witness::OracleWitness);
    }
    let amount = inputs.total_amount().unwrap();
    // Conditional keysets in this fixture have zero input fees.
    let outputs = create_premint(mint, get_regular_keyset_id(mint), amount).0;
    RedeemOutcomeRequest { inputs, outputs }
}

pub(super) async fn submit(
    mint: &Mint,
    condition_id: &str,
    evidence: &OracleWitness,
) -> Result<ConditionInfo, Error> {
    mint.process_condition_attestation(condition_id, evidence.clone())
        .await
}

/// The NUT error code of a refusal.
pub(super) fn code<T: std::fmt::Debug>(result: Result<T, Error>) -> u16 {
    ErrorResponse::from(result.expect_err("the mint must refuse"))
        .code
        .to_code()
}

async fn assert_pending_and_unspent(mint: &Mint, fixture: &EvidenceFixture) {
    let stored = mint
        .localstore()
        .get_condition(&fixture.condition_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.attestation_status, "pending");
    assert!(stored.winning_outcome.is_none());
    assert!(stored.attested_at.is_none());
    assert!(stored.oracle_sigs.is_none());
    let ys = [fixture.yes.ys().unwrap(), fixture.no.ys().unwrap()].concat();
    assert!(mint
        .localstore()
        .get_proofs_states(&ys)
        .await
        .unwrap()
        .iter()
        .all(Option::is_none));
}

/// Evidence that every submission refuses, with its NUT error code.
fn invalid_evidence(fixture: &EvidenceFixture) -> Vec<(u16, OracleWitness)> {
    let mut cases = Vec::new();
    // A valid signature using an unregistered nonce must fail.
    let mut wrong_nonce = create_test_oracle();
    wrong_nonce.nonce_secret = CoordinatorSecretKey::from_slice(&[43; 32]).unwrap();
    wrong_nonce.nonce_public = wrong_nonce
        .nonce_secret
        .x_only_public_key(&Secp256k1::new())
        .0;
    cases.push((13010, create_oracle_witness(&wrong_nonce, "YES")));
    let mut witness = fixture.first.clone();
    witness.oracle_sigs[0].oracle_pubkey = "44".repeat(32);
    cases.push((13010, witness));
    // A correct signature on an outcome that is not registered.
    cases.push((13010, create_oracle_witness(&create_test_oracle(), "MAYBE")));
    let mut witness = fixture.first.clone();
    witness.oracle_sigs.push(witness.oracle_sigs[0].clone());
    cases.push((13010, witness));
    // Three entries for two registered oracles.
    let mut witness = fixture.first.clone();
    witness
        .oracle_sigs
        .extend(fixture.second.oracle_sigs.clone());
    witness
        .oracle_sigs
        .extend(fixture.first.oracle_sigs.clone());
    cases.push((13010, witness));
    let mut witness = fixture.first.clone();
    witness.oracle_sigs[0].digit_sigs = Some(vec!["55".repeat(64)]);
    cases.push((13010, witness));
    let mut witness = fixture.first.clone();
    witness.oracle_sigs[0].outcome = None;
    cases.push((13010, witness));
    let mut witness = fixture.first.clone();
    witness.oracle_sigs[0].oracle_sig = Some("00".repeat(64));
    cases.push((13010, witness));
    // Uppercase hex is refused although its bytes verify.
    let mut witness = fixture.first.clone();
    witness.oracle_sigs[0].oracle_pubkey = witness.oracle_sigs[0].oracle_pubkey.to_uppercase();
    cases.push((13010, witness));
    let mut witness = fixture.first.clone();
    witness.oracle_sigs[0].oracle_sig = witness.oracle_sigs[0]
        .oracle_sig
        .as_deref()
        .map(str::to_uppercase);
    cases.push((13010, witness));
    cases.push((
        13027,
        OracleWitness {
            oracle_sigs: Vec::new(),
        },
    ));
    let mut witness = fixture.first.clone();
    witness
        .oracle_sigs
        .extend(create_oracle_witness(&create_test_oracle_2(), "NO").oracle_sigs);
    cases.push((13049, witness));
    cases
}

async fn assert_refusals_before_record(mint: &Mint, fixture: &EvidenceFixture) {
    // Redemption takes the result only from the record, never from a witness,
    // and a missing record is never reported as a losing collection.
    for (inputs, witness) in [
        (&fixture.yes, Some(&fixture.first)),
        (&fixture.no, Some(&fixture.first)),
        (&fixture.no, None),
    ] {
        let request = redemption(mint, inputs.clone(), witness);
        assert_eq!(code(mint.process_redeem_outcome(request).await), 13014);
    }
    for (index, (expected, evidence)) in invalid_evidence(fixture).iter().enumerate() {
        let result = submit(mint, &fixture.condition_id, evidence).await;
        assert_eq!(code(result), *expected, "invalid evidence case {index}");
    }
    let upper = fixture.condition_id.to_uppercase();
    let unknown = "00".repeat(32);
    for (expected, condition_id) in [(13020, upper.as_str()), (13020, "ab"), (13021, &unknown)] {
        assert_eq!(
            code(submit(mint, condition_id, &fixture.first).await),
            expected
        );
    }
    assert_pending_and_unspent(mint, fixture).await;
}

async fn assert_threshold_and_closed_condition(mint: &Mint, name: &str) {
    let oracles = [
        create_test_oracle(),
        create_test_oracle_2(),
        create_test_oracle_3(),
    ];
    let [oracle, other, third] = &oracles;
    let event = format!("threshold-{name}");
    let announcements = oracles
        .iter()
        .map(|oracle| create_test_announcement(oracle, &["YES", "NO"], &event).1)
        .collect();
    let mut request = enum_condition_request(&event, announcements);
    request.threshold = 2;
    let condition_id = mint.register_condition(request).await.unwrap().condition_id;
    let single = create_oracle_witness(oracle, "YES");
    assert_eq!(code(submit(mint, &condition_id, &single).await), 13027);
    // Every entry is verified before outcomes are compared.
    let mut mixed = create_multi_oracle_witness(&[(oracle, "YES"), (other, "NO"), (third, "YES")]);
    mixed.oracle_sigs[2].oracle_sig = Some("00".repeat(64));
    assert_eq!(code(submit(mint, &condition_id, &mixed).await), 13010);
    let mut closed = mint
        .localstore()
        .get_condition(&condition_id)
        .await
        .unwrap()
        .unwrap();
    assert!(closed.oracle_sigs.is_none());
    let both = create_multi_oracle_witness(&[(oracle, "YES"), (other, "YES")]);
    let info = submit(mint, &condition_id, &both).await.unwrap();
    assert_eq!(
        info.attestation.unwrap().oracle_sigs.as_ref(),
        Some(&both.oracle_sigs)
    );
    // A different outcome conflicts with the record before the threshold applies.
    let single = create_oracle_witness(third, "NO");
    assert_eq!(code(submit(mint, &condition_id, &single).await), 13049);

    // A condition that is not pending and has no record accepts no result.
    closed.condition_id = "ab".repeat(32);
    closed.attestation_status = "expired".to_string();
    mint.localstore()
        .add_condition(closed.clone())
        .await
        .unwrap();
    assert_eq!(code(submit(mint, &closed.condition_id, &both).await), 13050);
    let stored = mint
        .localstore()
        .get_condition(&closed.condition_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.attestation_status, "expired");
    assert!(stored.winning_outcome.is_none() && stored.oracle_sigs.is_none());
}

/// Record the result while a convert waits before its transaction.
async fn record_during_paused_convert(mint: &Mint, fixture: &EvidenceFixture) -> ConditionInfo {
    let (request, _) = split_request(mint, &fixture.condition_id, &fixture.keysets).await;
    let (reached, release) = mint.arm_atomic_ctf_test_pause().await;
    let convert_mint = mint.clone();
    let convert = tokio::spawn(async move { convert_mint.process_ctf_convert(request).await });
    timeout(Duration::from_secs(10), reached)
        .await
        .expect("the convert reaches its pause")
        .expect("convert pause sender");
    let (a, b) = tokio::join!(
        submit(mint, &fixture.condition_id, &fixture.first),
        submit(mint, &fixture.condition_id, &fixture.second)
    );
    release.send(()).expect("the convert waits at its pause");
    let (a, b) = (a.unwrap(), b.unwrap());
    // Concurrent submissions of one outcome keep the first record.
    assert_eq!(a, b);
    let attestation = a.attestation.clone().unwrap();
    assert_eq!(attestation.status, AttestationStatus::Attested);
    assert_eq!(attestation.winning_outcome.as_deref(), Some("YES"));
    assert!(
        attestation.oracle_sigs.as_ref() == Some(&fixture.first.oracle_sigs)
            || attestation.oracle_sigs.as_ref() == Some(&fixture.second.oracle_sigs)
    );
    let converted = timeout(Duration::from_secs(10), convert)
        .await
        .expect("the convert finishes after release")
        .expect("convert task");
    assert_eq!(code(converted), 13042);
    a
}

async fn assert_record_is_final(mint: &Mint, fixture: &EvidenceFixture, record: &ConditionInfo) {
    let mut cases = invalid_evidence(fixture);
    cases.push((13049, create_oracle_witness(&create_test_oracle(), "NO")));
    for (index, (expected, evidence)) in cases.iter().enumerate() {
        let result = submit(mint, &fixture.condition_id, evidence).await;
        assert_eq!(code(result), *expected, "case {index} after the record");
    }
    // An equal outcome is a no-op that returns the first record.
    for evidence in [&fixture.first, &fixture.second] {
        let repeated = submit(mint, &fixture.condition_id, evidence).await;
        assert_eq!(&repeated.unwrap(), record);
    }
    let stored = mint
        .get_condition_with_oracle_sigs(&fixture.condition_id, true)
        .await
        .unwrap();
    assert_eq!(&stored, record);
}

async fn assert_redemption_uses_record(mint: &Mint, fixture: &EvidenceFixture) {
    // A stored request keeps the witness that it carried before the submission
    // route existed. The mint parses it and redeems from the record.
    let request = redemption(mint, vec![fixture.yes[0].clone()], Some(&fixture.first));
    let stored = serde_json::to_string(&request).unwrap();
    mint.process_redeem_outcome(serde_json::from_str(&stored).unwrap())
        .await
        .unwrap();
    // The witness is ignored: a valid signature for another outcome changes nothing.
    let other = create_oracle_witness(&create_test_oracle_2(), "NO");
    let request = redemption(mint, vec![fixture.yes[1].clone()], Some(&other));
    mint.process_redeem_outcome(request).await.unwrap();
    let losing = redemption(mint, fixture.no.clone(), Some(&other));
    assert_eq!(code(mint.process_redeem_outcome(losing).await), 13015);
}

async fn assert_conflicting_race_keeps_one_result(mint: &Mint, name: &str) {
    let conflict = evidence_fixture(mint, &format!("conflict-{name}")).await;
    let no = create_oracle_witness(&create_test_oracle_2(), "NO");
    let (yes, no) = tokio::join!(
        submit(mint, &conflict.condition_id, &conflict.first),
        submit(mint, &conflict.condition_id, &no)
    );
    let (winner, refused) = match (yes, no) {
        (Ok(winner), refused @ Err(_)) | (refused @ Err(_), Ok(winner)) => (winner, refused),
        other => panic!("exactly one result wins: {other:?}"),
    };
    assert_eq!(code(refused), 13049);
    let stored = mint
        .get_condition_with_oracle_sigs(&conflict.condition_id, true)
        .await
        .unwrap();
    assert_eq!(stored, winner);
}

/// The record and the unspent winning proofs, read again after a restart.
struct Restart {
    condition_id: String,
    record: ConditionInfo,
    unspent: cdk_common::Proofs,
}

async fn provider_submission_and_redemption<DB>(db: Arc<DB>, name: &str) -> Restart
where
    DB: cdk_common::database::MintDatabase<cdk_common::database::Error>
        + MintKeysDatabase<Err = cdk_common::database::Error>
        + Send
        + Sync
        + 'static,
{
    let mint = build_test_mint_with_units(db, &[7; 64], &[(CurrencyUnit::Sat, 0)])
        .await
        .unwrap();
    let fixture = evidence_fixture(&mint, &format!("evidence-{name}")).await;
    assert_refusals_before_record(&mint, &fixture).await;
    assert_threshold_and_closed_condition(&mint, name).await;
    let record = record_during_paused_convert(&mint, &fixture).await;
    assert_record_is_final(&mint, &fixture, &record).await;
    assert_redemption_uses_record(&mint, &fixture).await;
    assert_conflicting_race_keeps_one_result(&mint, name).await;
    mint.stop().await.unwrap();
    Restart {
        condition_id: fixture.condition_id,
        record,
        unspent: fixture.yes[2..].to_vec(),
    }
}

async fn assert_record_survives_restart<DB>(db: Arc<DB>, restart: Restart)
where
    DB: cdk_common::database::MintDatabase<cdk_common::database::Error>
        + MintKeysDatabase<Err = cdk_common::database::Error>
        + Send
        + Sync
        + 'static,
{
    let mint = build_test_mint_with_units(db, &[7; 64], &[(CurrencyUnit::Sat, 0)])
        .await
        .unwrap();
    let stored = mint
        .get_condition_with_oracle_sigs(&restart.condition_id, true)
        .await
        .unwrap();
    assert_eq!(stored, restart.record);
    mint.process_redeem_outcome(redemption(&mint, restart.unspent, None))
        .await
        .unwrap();
    mint.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_attestation_submission_sqlite_real_mint_and_restart() {
    let path = std::env::temp_dir().join(format!("cdk-attestation-{}.db", uuid::Uuid::new_v4()));
    let open = || async {
        Arc::new(
            cdk_sqlite::mint::MintSqliteDatabase::new(path.clone())
                .await
                .unwrap(),
        )
    };
    let restart = provider_submission_and_redemption(open().await, "sqlite").await;
    assert_record_survives_restart(open().await, restart).await;
    std::fs::remove_file(path).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the disposable PostgreSQL fixture in PG_DB_URL"]
async fn test_attestation_submission_postgres_real_mint_and_restart() {
    let url = std::env::var("PG_DB_URL").expect("PG_DB_URL is required for the real provider");
    let url = format!("{url} schema=attestation_{}", uuid::Uuid::new_v4().simple());
    let open = || async {
        Arc::new(
            cdk_postgres::MintPgDatabase::new(url.as_str())
                .await
                .unwrap(),
        )
    };
    let restart = provider_submission_and_redemption(open().await, "postgres").await;
    assert_record_survives_restart(open().await, restart).await;
}

#[tokio::test]
async fn test_unparsable_redemption_witness_is_refused() {
    let mint = create_test_mint().await.unwrap();
    let fixture = evidence_fixture(&mint, "unparsable-witness").await;
    let request = redemption(&mint, fixture.yes.clone(), Some(&fixture.first));
    let mut body = serde_json::to_value(&request).unwrap();
    body["inputs"][0]["witness"] = serde_json::json!(r#"{"oracle_sigs":"YES"}"#);
    assert!(serde_json::from_value::<RedeemOutcomeRequest>(body).is_err());
}

/// Registration refuses a condition exactly when its smallest valid submission,
/// signed by `threshold` oracles, is larger than the submission body cap.
#[tokio::test]
async fn test_registration_refuses_a_result_that_cannot_be_submitted() {
    let mint = create_test_mint().await.unwrap();
    let oracles = [create_test_oracle(), create_test_oracle_2()];
    let mut accepted = Vec::new();
    for digits in 58..=64u16 {
        let event = format!("submission-limit-{digits}");
        let announcements = oracles
            .iter()
            .map(|oracle| {
                create_digit_decomposition_announcement(oracle, 10, false, digits, "sat", 0, &event)
                    .1
            })
            .collect();
        let request = RegisterConditionRequest {
            threshold: 2,
            tags: Vec::new(),
            announcements,
            collateral: Some("sat".to_string()),
            outcome_collections: Some(vec!["HI".to_string(), "LO".to_string()]),
            parent_collection_id: None,
            fee: None,
            outputs: None,
            condition_type: "numeric".to_string(),
            lo_bound: Some(0),
            hi_bound: Some(100),
            precision: Some(0),
        };
        let evidence = OracleWitness {
            oracle_sigs: oracles
                .iter()
                .flat_map(|oracle| {
                    create_numeric_oracle_witness(oracle, 0, 10, false, digits).oracle_sigs
                })
                .collect(),
        };
        let size = serde_json::to_vec(&evidence).unwrap().len();
        match mint.register_condition(request).await {
            Ok(response) => {
                assert!(size <= MAX_ATTESTATION_SUBMISSION_BYTES, "{digits}: {size}");
                submit(&mint, &response.condition_id, &evidence)
                    .await
                    .unwrap();
                accepted.push(digits);
            }
            refused => {
                assert!(size > MAX_ATTESTATION_SUBMISSION_BYTES, "{digits}: {size}");
                assert_eq!(code(refused), 13011, "{digits}");
            }
        }
    }
    // The range crosses the limit: the largest accepted condition is followed by a refusal.
    assert!(!accepted.is_empty() && accepted.len() < 7, "{accepted:?}");
}

#[tokio::test]
async fn test_d2_numeric_shape_digit_positions_and_conflict() {
    let mint = create_test_mint().await.unwrap();
    let funding = mint_test_proofs(&mint, Amount::from(16)).await.unwrap();
    let (condition, keysets) = register_numeric_condition(&mint, 0, 100000).await;
    let inputs = convert_to_conditional(&mint, funding, keysets["HI"], Amount::from(16)).await;
    let oracle = create_test_oracle();
    let witness = create_numeric_oracle_witness(&oracle, 50000, 10, false, 5);
    assert!(witness.oracle_sigs[0].outcome.is_none());
    let json = serde_json::to_value(&witness).unwrap();
    assert!(json["oracle_sigs"][0].get("outcome").is_none());
    assert!(json["oracle_sigs"][0].get("oracle_sig").is_none());
    let decoded: OracleWitness = serde_json::from_value(json).unwrap();
    assert_eq!(decoded, witness);
    let mut cases = Vec::new();
    let mut bad = witness.clone();
    bad.oracle_sigs[0].outcome = Some("50000".to_string());
    cases.push((13010, bad));
    let mut bad = witness.clone();
    bad.oracle_sigs[0].oracle_sig = Some("00".repeat(64));
    cases.push((13010, bad));
    let mut bad = witness.clone();
    bad.oracle_sigs[0].digit_sigs.as_mut().unwrap().swap(0, 1);
    cases.push((13031, bad));
    let mut bad = witness.clone();
    bad.oracle_sigs[0].digit_sigs.as_mut().unwrap().pop();
    cases.push((13031, bad));
    let mut bad = witness.clone();
    bad.oracle_sigs.push(bad.oracle_sigs[0].clone());
    cases.push((13010, bad));
    let mut bad = witness.clone();
    bad.oracle_sigs[0].digit_sigs.as_mut().unwrap()[0].make_ascii_uppercase();
    cases.push((13010, bad));
    for (index, (expected, bad)) in cases.iter().enumerate() {
        assert_eq!(
            code(submit(&mint, &condition, bad).await),
            *expected,
            "case {index}"
        );
        assert!(mint
            .localstore()
            .get_condition(&condition)
            .await
            .unwrap()
            .unwrap()
            .oracle_sigs
            .is_none());
    }
    // Before the record, a numeric redemption is never reported as a loss.
    for evidence in [Some(&witness), None] {
        let request = redemption(&mint, inputs.clone(), evidence);
        assert_eq!(code(mint.process_redeem_outcome(request).await), 13014);
    }
    let original = submit(&mint, &condition, &witness).await.unwrap();
    let mut request = redemption(&mint, inputs, None);
    request.outputs = create_premint(&mint, get_regular_keyset_id(&mint), Amount::from(8)).0;
    mint.process_redeem_outcome(request).await.unwrap();
    let conflicting = create_numeric_oracle_witness(&oracle, 60000, 10, false, 5);
    assert_eq!(code(submit(&mint, &condition, &conflicting).await), 13049);
    let preserved = mint
        .get_condition_with_oracle_sigs(&condition, true)
        .await
        .unwrap();
    assert_eq!(preserved, original);
}

#[tokio::test]
async fn test_d2_numeric_request_aggregation_and_separate_floors() {
    // One face-6 request pays 3 units. Two face-3 requests pay 1 unit each.
    for (collection, aggregate) in [("HI", true), ("LO", true), ("HI", false), ("LO", false)] {
        let mint = create_test_mint().await.unwrap();
        let funding = mint_test_proofs(&mint, Amount::from(7)).await.unwrap();
        let (condition, keysets) = register_numeric_condition(&mint, 0, 100000).await;
        let keyset = keysets[collection];
        let keys = mint.keyset_pubkeys(&keyset).unwrap().keysets.remove(0).keys;
        let fees = (
            0,
            keys.iter()
                .map(|(amount, _)| amount.to_u64())
                .collect::<Vec<_>>(),
        );
        let premint = PreMintSecrets::random(
            keyset,
            Amount::from(7),
            &SplitTarget::Value(Amount::ONE),
            &fees.into(),
        )
        .unwrap();
        let mut inputs = convert_to_conditional_premint(&mint, funding, premint).await;
        assert_eq!(inputs.len(), 7);
        assert!(inputs.iter().all(|proof| proof.amount == Amount::ONE));
        let witness = create_numeric_oracle_witness(&create_test_oracle(), 50000, 10, false, 5);
        submit(&mint, &condition, &witness).await.unwrap();
        let single = inputs.pop().unwrap();
        let single_y = single.y().unwrap();
        assert!(matches!(
            mint.process_redeem_outcome(redemption(&mint, vec![single], Some(&witness)))
                .await,
            Err(Error::TransactionUnbalanced(0, 1, 0))
        ));
        assert_eq!(
            mint.localstore()
                .get_proofs_states(&[single_y])
                .await
                .unwrap(),
            vec![None]
        );
        let group_size = if aggregate { 6 } else { 3 };
        let payout = if aggregate { 3 } else { 1 };
        let mut received = 0u64;
        for group in inputs.chunks(group_size) {
            assert_eq!(
                mint.get_proofs_fee(&group.to_vec()).await.unwrap().total,
                Amount::ZERO
            );
            let ys = group.to_vec().ys().unwrap();
            // One unit more than the payout is refused, and also one unit
            // less. For a payout of 1, one unit less is a request without
            // outputs, which another check refuses.
            let refused: &[u64] = if aggregate { &[4, 2] } else { &[2] };
            for amount in refused.iter().copied() {
                let mut request = redemption(&mint, group.to_vec(), Some(&witness));
                request.outputs =
                    create_premint(&mint, get_regular_keyset_id(&mint), Amount::from(amount)).0;
                assert!(matches!(
                    mint.process_redeem_outcome(request).await,
                    Err(Error::TransactionUnbalanced(p, o, 0)) if (p, o) == (payout, amount)
                ));
                assert!(mint
                    .localstore()
                    .get_proofs_states(&ys)
                    .await
                    .unwrap()
                    .iter()
                    .all(Option::is_none));
            }
            let mut request = redemption(&mint, group.to_vec(), Some(&witness));
            request.outputs =
                create_premint(&mint, get_regular_keyset_id(&mint), Amount::from(payout)).0;
            let result = mint.process_redeem_outcome(request).await.unwrap();
            assert!(mint
                .localstore()
                .get_proofs_states(&ys)
                .await
                .unwrap()
                .iter()
                .all(|state| *state == Some(State::Spent)));
            received += result
                .signatures
                .iter()
                .map(|signature| u64::from(signature.amount))
                .sum::<u64>();
        }
        assert_eq!(received, if aggregate { 3 } else { 2 });
    }
}
