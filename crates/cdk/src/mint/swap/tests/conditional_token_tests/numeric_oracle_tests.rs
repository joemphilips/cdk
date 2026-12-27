//! Binary price attestations and msat redemption on a real mint.

use cdk_common::nuts::nut_ctf::test_helpers::create_digit_decomposition_announcement_with_maturity;
use cdk_common::nuts::nut_ctf::{AttestationStatus, ConditionInfo};
use cdk_common::{BlindSignature, Proofs};

use super::merge_settlement_tests::{
    assert_request_absent, keyset_keys, settlement_record, settlement_request,
};
use super::oracle_evidence_tests::{code, submit};
use super::*;

const FACE: u64 = 1_000_000;
const PPK: u64 = 100;
const INDEX: i64 = 2_220_000;
const INSIDE: i64 = INDEX + 1;
const SIDES: [&str; 2] = ["HI", "LO"];

async fn price_mint() -> Mint {
    create_test_mint_with_unit(CurrencyUnit::Msat, PPK)
        .await
        .unwrap()
}

fn narrow(index: i64) -> (i64, i64) {
    (index * 9 / 10, (index * 11 + 9) / 10)
}

fn digits(upper: i64) -> u16 {
    (upper.ilog2() + 1) as u16
}

fn registration((lo, hi): (i64, i64), count: u16, maturity: u32) -> RegisterConditionRequest {
    let (_, announcement) = create_digit_decomposition_announcement_with_maturity(
        &create_test_oracle(),
        2,
        false,
        count,
        "msats/USD",
        0,
        &uuid::Uuid::new_v4().to_string(),
        maturity,
    );
    RegisterConditionRequest {
        threshold: 1,
        tags: vec![vec!["description".to_string(), "Price".to_string()]],
        announcements: vec![announcement],
        collateral: Some("msat".to_string()),
        outcome_collections: Some(SIDES.map(str::to_string).to_vec()),
        parent_collection_id: None,
        fee: None,
        outputs: None,
        condition_type: "numeric".to_string(),
        lo_bound: Some(lo),
        hi_bound: Some(hi),
        precision: Some(0),
    }
}

struct Market {
    id: String,
    sides: [Id; 2],
    bounds: (i64, i64),
    maturity: u32,
}

async fn register(mint: &Mint, bounds: (i64, i64)) -> Market {
    let maturity = (unix_time() + 86_400).try_into().unwrap();
    let request = registration(bounds, digits(bounds.1), maturity);
    let response = mint.register_condition(request).await.unwrap();
    Market {
        id: response.condition_id,
        sides: SIDES.map(|name| response.keysets[name]),
        bounds,
        maturity,
    }
}

fn evidence(market: &Market, value: i64) -> OracleWitness {
    let count = digits(market.bounds.1);
    assert!((0..1_i64 << count).contains(&value));
    let witness = create_numeric_oracle_witness(&create_test_oracle(), value, 2, false, count);
    let sig = &witness.oracle_sigs[0];
    assert!(sig.outcome.is_none() && sig.oracle_sig.is_none());
    assert_eq!(sig.digit_sigs.as_ref().unwrap().len(), usize::from(count));
    witness
}

async fn check_record(mint: &Mint, market: &Market, value: i64, record: &ConditionInfo) {
    let stored = mint
        .get_condition_with_oracle_sigs(&market.id, true)
        .await
        .unwrap();
    assert_eq!(&stored, record);
    let state = stored.attestation.unwrap();
    assert_eq!(state.status, AttestationStatus::Attested);
    assert_eq!(state.winning_outcome, Some(value.to_string()));
    assert!(state.attested_at.unwrap() < u64::from(market.maturity));
    assert_eq!(state.oracle_sigs, Some(evidence(market, value).oracle_sigs));
}

async fn funding(mint: &Mint) -> Proofs {
    mint_test_proofs_for_unit(mint, Amount::from(FACE + 1), CurrencyUnit::Msat)
        .await
        .unwrap()
}

fn unblind(mint: &Mint, premint: PreMintSecrets, sigs: Vec<BlindSignature>) -> Proofs {
    let keys = keyset_keys(mint, premint.keyset_id);
    construct_proofs(sigs, premint.rs(), premint.secrets(), &keys).unwrap()
}

// Keep both sides of a single split.
async fn split(mint: &Mint, market: &Market) -> [Proofs; 2] {
    let [hi, lo] = market
        .sides
        .map(|id| create_premint(mint, id, Amount::from(FACE)).1);
    let mut result = mint
        .process_ctf_convert(CtfConvertRequest {
            condition_id: market.id.clone(),
            parent_collection_id: None,
            inputs: HashMap::from([("*".to_string(), funding(mint).await)]),
            outputs: HashMap::from([
                ("HI".to_string(), hi.blinded_messages()),
                ("LO".to_string(), lo.blinded_messages()),
            ]),
        })
        .await
        .unwrap();
    [
        unblind(mint, hi, result.signatures.remove("HI").unwrap()),
        unblind(mint, lo, result.signatures.remove("LO").unwrap()),
    ]
}

async fn check_state(mint: &Mint, inputs: &Proofs, state: Option<State>) {
    let ys = inputs.ys().unwrap();
    assert_eq!(
        mint.localstore().get_proofs_states(&ys).await.unwrap(),
        vec![state; ys.len()]
    );
}

async fn redeem(mint: &Mint, inputs: &Proofs, payout: u64) -> u64 {
    let regular = get_regular_keyset_id_for_unit(mint, &CurrencyUnit::Msat);
    let fee = (inputs.len() as u64 * PPK).div_ceil(1000);
    let net = payout.saturating_sub(fee);
    let request = |amount: u64| RedeemOutcomeRequest {
        inputs: inputs.clone(),
        outputs: create_premint(mint, regular, Amount::from(amount)).0,
    };
    let refused = if net == 0 { [0, 1] } else { [net - 1, net + 1] };
    for amount in refused {
        let result = mint.process_redeem_outcome(request(amount)).await;
        assert_eq!(code(result), 11005, "{payout} {amount}");
        check_state(mint, inputs, None).await;
    }
    if net == 0 {
        return 0;
    }

    let response = mint.process_redeem_outcome(request(net)).await.unwrap();
    assert!(response
        .signatures
        .iter()
        .all(|sig| sig.keyset_id == regular));
    assert_eq!(
        response
            .signatures
            .iter()
            .map(|s| s.amount.to_u64())
            .sum::<u64>(),
        net
    );
    check_state(mint, inputs, Some(State::Spent)).await;
    net
}

async fn redeem_pair(mint: &Mint, market: &Market, value: i64, inputs: [Proofs; 2]) -> u64 {
    let (lo, hi) = market.bounds;
    let clamped = value.clamp(lo, hi);
    let width = (hi - lo) as u128;
    // At 2,220,001 in [1,998,000, 2,442,000], HI floors 222,001,000,000 / 444,000
    // to 500,002 and LO floors 221,999,000,000 / 444,000 to 499,997.
    // Seven proofs cost 1 msat per side, leaving 500,001 and 499,996.
    let mut gross = 0;
    let mut paid = 0;
    for (proofs, distance) in inputs.iter().zip([clamped - lo, hi - clamped]) {
        let face = proofs.total_amount().unwrap().to_u64();
        assert_eq!(face, FACE);
        let payout = (u128::from(face) * distance as u128 / width) as u64;
        gross += payout;
        paid += redeem(mint, proofs, payout).await;
    }
    let interior = lo < value && value < hi;
    assert_eq!(gross, if interior { FACE - 1 } else { FACE });
    if !interior {
        let loser = usize::from(clamped == hi);
        check_state(mint, &inputs[loser], None).await;
    }
    paid
}

#[tokio::test]
async fn early_knockouts_and_interior_prices() {
    let mint = price_mint().await;
    for index in [INDEX, 9_800_000] {
        for (lo, hi) in [narrow(index), (0, 2 * index)] {
            for value in [lo, hi, index + 1].into_iter().filter(|v| *v != 0) {
                let market = register(&mint, (lo, hi)).await;
                let inputs = split(&mint, &market).await;
                let record = submit(&mint, &market.id, &evidence(&market, value))
                    .await
                    .unwrap();
                redeem_pair(&mint, &market, value, inputs).await;
                check_record(&mint, &market, value, &record).await;
            }
        }
    }
}

#[tokio::test]
async fn a_payout_must_be_larger_than_the_input_fee() {
    let mint = price_mint().await;
    for (value, paid) in [(1, 0), (2, 1)] {
        let market = register(&mint, (0, FACE as i64)).await;
        let [hi, _] = split(&mint, &market).await;
        submit(&mint, &market.id, &evidence(&market, value))
            .await
            .unwrap();
        assert_eq!(redeem(&mint, &hi, value as u64).await, paid);
    }
}

#[tokio::test]
async fn payout_clamps_but_condition_info_keeps_the_signed_price() {
    let mint = price_mint().await;
    let (lo, hi) = narrow(INDEX);
    for value in [lo - 1, hi + 1] {
        let market = register(&mint, (lo, hi)).await;
        let inputs = split(&mint, &market).await;
        let record = submit(&mint, &market.id, &evidence(&market, value))
            .await
            .unwrap();
        let info = mint.get_condition(&market.id).await.unwrap();
        assert_eq!(
            info.attestation.unwrap().winning_outcome,
            Some(value.to_string())
        );
        assert_eq!(redeem_pair(&mint, &market, value, inputs).await, FACE - 1);
        check_record(&mint, &market, value, &record).await;
    }
}

#[tokio::test]
async fn retries_keep_first_evidence_and_time() {
    let mint = price_mint().await;
    let market = register(&mint, narrow(INDEX)).await;
    let inputs = convert_to_conditional(
        &mint,
        funding(&mint).await,
        market.sides[0],
        Amount::from(FACE),
    )
    .await;
    let first = evidence(&market, INSIDE);
    let record = submit(&mint, &market.id, &first).await.unwrap();
    sleep(Duration::from_secs(1)).await;
    assert_eq!(submit(&mint, &market.id, &first).await.unwrap(), record);

    // Sign the same digits with the same key but a different first nonce.
    let mut oracle = create_test_oracle();
    let other = create_test_oracle_2();
    oracle.nonce_secret = other.nonce_secret;
    oracle.nonce_public = other.nonce_public;
    let changed = create_numeric_oracle_witness(&oracle, INSIDE, 2, false, digits(market.bounds.1));
    assert_ne!(first, changed);
    for (witness, expected) in [(evidence(&market, INDEX), 13049), (changed, 13031)] {
        assert_eq!(code(submit(&mint, &market.id, &witness).await), expected);
        check_record(&mint, &market, INSIDE, &record).await;
        check_state(&mint, &inputs, None).await;
    }
}

#[tokio::test]
async fn registration_accepts_short_descriptor_but_rejects_unordered_bounds() {
    let mint = price_mint().await;
    let maturity = (unix_time() + 86_400).try_into().unwrap();
    let (lo, hi) = narrow(INDEX);
    let short = registration((lo, hi), digits(hi) - 1, maturity);
    let response = mint.register_condition(short).await.unwrap();
    let info = mint.get_condition(&response.condition_id).await.unwrap();
    assert_eq!(info.hi_bound, Some(hi));
    assert_eq!(
        info.attestation.as_ref().unwrap().status,
        AttestationStatus::Pending
    );
    assert!(SIDES.iter().all(|s| info.keysets.contains_key(*s)));
    let before = mint.keysets.load().len();
    for lower in [hi, hi + 1] {
        let request = registration((lower, hi), digits(hi), maturity);
        let result = mint.register_condition(request).await;
        assert!(matches!(&result, Err(Error::InvalidNumericRange)));
        assert_eq!(code(result), 13030);
        assert_eq!(mint.keysets.load().len(), before);
        assert_eq!(
            mint.get_conditions(None, None, &[])
                .await
                .unwrap()
                .conditions,
            std::slice::from_ref(&info)
        );
    }
}

#[tokio::test]
async fn registration_checks_the_digit_base_and_the_precision_of_the_oracle() {
    let mint = price_mint().await;
    let maturity = (unix_time() + 86_400).try_into().unwrap();
    let request = |base, announced, stated| {
        let mut request = registration((0, 9), 2, maturity);
        request.precision = stated;
        request.announcements = vec![
            create_digit_decomposition_announcement_with_maturity(
                &create_test_oracle(),
                base,
                false,
                2,
                "msats/USD",
                announced,
                &format!("base-{base}-{announced}"),
                maturity,
            )
            .1,
        ];
        request
    };
    for (base, announced, stated) in [
        (1, 0, Some(0)),
        (17, 0, Some(0)),
        (10, 0, Some(-2)),
        (10, -2, Some(0)),
        (10, -2, None),
    ] {
        let result = mint
            .register_condition(request(base, announced, stated))
            .await;
        assert_eq!(code(result), 13030, "{base} {announced} {stated:?}");
    }
    for (base, announced, stated) in [(2, 0, Some(0)), (16, 0, None), (10, -2, Some(-2))] {
        let created = mint
            .register_condition(request(base, announced, stated))
            .await
            .unwrap();
        let info = mint.get_condition(&created.condition_id).await.unwrap();
        assert_eq!(info.precision, Some(announced), "{base}");
    }

    // An omitted precision and the precision 0 are the same condition.
    let first = mint.register_condition(request(16, 0, None)).await.unwrap();
    for stated in [None, Some(0)] {
        let again = mint
            .register_condition(request(16, 0, stated))
            .await
            .unwrap();
        assert_eq!(
            (again.condition_id, again.keysets),
            (first.condition_id.clone(), first.keysets.clone())
        );
    }
}

#[tokio::test]
async fn the_announcement_must_fit_the_condition_type() {
    let mint = price_mint().await;
    let maturity = (unix_time() + 86_400).try_into().unwrap();
    let mut words = registration((0, 9), 4, maturity);
    words.announcements =
        vec![create_test_announcement(&create_test_oracle(), &["YES", "NO"], "words").1];
    // A sign without a digit: no attestation can be valid.
    let mut no_digit = registration((0, 9), 4, maturity);
    no_digit.announcements = vec![
        create_digit_decomposition_announcement_with_maturity(
            &create_test_oracle(),
            2,
            true,
            0,
            "msats/USD",
            0,
            "no-digit",
            maturity,
        )
        .1,
    ];
    let mut digits_for_enum = registration((0, 9), 4, maturity);
    digits_for_enum.condition_type = "enum".to_string();
    (
        digits_for_enum.lo_bound,
        digits_for_enum.hi_bound,
        digits_for_enum.precision,
    ) = (None, None, None);
    let before = mint.keysets.load().len();
    for request in [words, no_digit, digits_for_enum] {
        assert_eq!(code(mint.register_condition(request).await), 13011);
        assert_eq!(mint.keysets.load().len(), before);
        assert!(mint
            .get_conditions(None, None, &[])
            .await
            .unwrap()
            .conditions
            .is_empty());
    }
}

// The oracle signs a sign and digits. The mint records -120.45 as -12045.
#[tokio::test]
async fn a_signed_result_with_cents_pays_by_the_integer() {
    let mint = price_mint().await;
    let maturity = (unix_time() + 86_400).try_into().unwrap();
    // HI gets the floor of FACE * (value + 70,000) / 120,000.
    for (value, hi, lo) in [
        (-70_000, 0, FACE),
        (-69_999, 8, 999_991),
        (-12_045, 482_958, 517_041),
        (0, 583_333, 416_666),
        (49_999, 999_991, 8),
        (50_001, FACE, 0),
    ] {
        let mut request = registration((-70_000, 50_000), 5, maturity);
        request.precision = Some(-2);
        request.announcements = vec![
            create_digit_decomposition_announcement_with_maturity(
                &create_test_oracle(),
                10,
                true,
                5,
                "USD",
                -2,
                &uuid::Uuid::new_v4().to_string(),
                maturity,
            )
            .1,
        ];
        let response = mint.register_condition(request).await.unwrap();
        let market = Market {
            id: response.condition_id,
            sides: SIDES.map(|name| response.keysets[name]),
            bounds: (-70_000, 50_000),
            maturity,
        };
        let inputs = split(&mint, &market).await;
        let witness = create_numeric_oracle_witness(&create_test_oracle(), value, 10, true, 5);
        let record = submit(&mint, &market.id, &witness).await.unwrap();
        assert_eq!(
            record.attestation.unwrap().winning_outcome,
            Some(value.to_string())
        );
        for (proofs, payout) in inputs.iter().zip([hi, lo]) {
            redeem(&mint, proofs, payout).await;
        }
    }
}

async fn balances(mint: &Mint, market: &Market) -> [u64; 3] {
    let issued = mint.localstore().get_total_issued().await.unwrap();
    let redeemed = mint.localstore().get_total_redeemed().await.unwrap();
    let [hi, lo] = market.sides;
    [
        hi,
        lo,
        get_regular_keyset_id_for_unit(mint, &CurrencyUnit::Msat),
    ]
    .map(|id| {
        issued.get(&id).copied().unwrap_or_default().to_u64()
            - redeemed.get(&id).copied().unwrap_or_default().to_u64()
    })
}

#[derive(Debug, Clone, Copy)]
enum Order {
    AttestDuringCommitGap,
    SettleFirst,
    Race,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settlement_and_attestation_have_only_two_outcomes() {
    use self::Order::*;
    for order in [AttestDuringCommitGap, SettleFirst]
        .into_iter()
        .chain([Race; 6])
    {
        let mint = price_mint().await;
        let market = register(&mint, narrow(INDEX)).await;
        let witness = evidence(&market, INSIDE);
        let cash = funding(&mint).await;
        let [hi, lo] = market
            .sides
            .map(|id| create_premint(&mint, id, Amount::from(FACE)).1);
        let (a, b) = cash.split_at(cash.len() / 2);
        let request = settlement_request(
            &market.id,
            vec![
                settlement_record(a.to_vec(), hi.blinded_messages()),
                settlement_record(b.to_vec(), lo.blinded_messages()),
            ],
        );
        let before = completed_swap_count(&mint).await;
        assert_eq!(balances(&mint, &market).await, [0, 0, FACE + 1]);
        let settle = mint.process_ctf_settlement(&request, settlement_settings(), unix_time());
        let attest = submit(&mint, &market.id, &witness);
        let (result, record) = match order {
            AttestDuringCommitGap => {
                let (reached, release) = mint.arm_atomic_ctf_test_pause().await;
                tokio::join!(settle, async {
                    timeout(Duration::from_secs(10), reached)
                        .await
                        .unwrap()
                        .unwrap();
                    let result = attest.await;
                    release.send(()).unwrap();
                    result
                })
            }
            SettleFirst => (settle.await, attest.await),
            Race => {
                let start = Arc::new(tokio::sync::Barrier::new(2));
                let ready = start.clone();
                let provider = mint.clone();
                let id = market.id.clone();
                let signed = witness.clone();
                let submission = tokio::spawn(async move {
                    ready.wait().await;
                    submit(&provider, &id, &signed).await
                });
                start.wait().await;
                (settle.await, submission.await.unwrap())
            }
        };
        let record = record.unwrap();
        match result {
            Err(CtfSettlementError::Mint(Error::ConvertNotPermitted)) => {
                assert!(!matches!(order, SettleFirst));
                assert_request_absent(&mint, &request, before).await;
                assert_eq!(balances(&mint, &market).await, [0, 0, FACE + 1]);
            }
            Ok(response) => {
                assert!(!matches!(order, AttestDuringCommitGap));
                check_state(&mint, &cash, Some(State::Spent)).await;
                assert_eq!(completed_swap_count(&mint).await, before + 1);
                assert_eq!(balances(&mint, &market).await, [FACE, FACE, 0]);
                let mut signatures = response.signatures;
                assert_eq!(signatures.len(), 2);
                let inputs = [hi, lo].map(|premint| {
                    let index = request
                        .participants
                        .iter()
                        .position(|p| p.outputs == premint.blinded_messages())
                        .unwrap();
                    unblind(&mint, premint, std::mem::take(&mut signatures[index]))
                });
                let paid = redeem_pair(&mint, &market, INSIDE, inputs).await;
                assert_eq!(balances(&mint, &market).await, [0, 0, paid]);
            }
            Err(error) => panic!("{order:?}: {error}"),
        }
        check_record(&mint, &market, INSIDE, &record).await;
        mint.stop().await.unwrap();
    }
}

async fn restart<DB>(open: impl AsyncFn() -> Arc<DB>)
where
    DB: cdk_common::database::MintDatabase<cdk_common::database::Error>
        + MintKeysDatabase<Err = cdk_common::database::Error>
        + Send
        + Sync
        + 'static,
{
    let start = async || {
        build_test_mint_with_units(open().await, &[8; 64], &[(CurrencyUnit::Msat, PPK)])
            .await
            .unwrap()
    };
    let (market, inputs, record) = {
        let mint = start().await;
        let market = register(&mint, narrow(INDEX)).await;
        let inputs = split(&mint, &market).await;
        let record = submit(&mint, &market.id, &evidence(&market, INSIDE))
            .await
            .unwrap();
        mint.stop().await.unwrap();
        (market, inputs, record)
    };
    let mint = start().await;
    check_record(&mint, &market, INSIDE, &record).await;
    assert_eq!(balances(&mint, &market).await, [FACE, FACE, 0]);
    let paid = redeem_pair(&mint, &market, INSIDE, inputs).await;
    assert_eq!(balances(&mint, &market).await, [0, 0, paid]);
    mint.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_restart_before_redemption() {
    let path = std::env::temp_dir().join(format!("cdk-price-{}.db", uuid::Uuid::new_v4()));
    restart(async || {
        Arc::new(
            cdk_sqlite::mint::MintSqliteDatabase::new(path.clone())
                .await
                .unwrap(),
        )
    })
    .await;
    std::fs::remove_file(path).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the disposable PostgreSQL fixture in PG_DB_URL"]
async fn postgres_restart_before_redemption() {
    let url = std::env::var("PG_DB_URL").expect("PG_DB_URL is required");
    let url = format!("{url} schema=price_{}", uuid::Uuid::new_v4().simple());
    restart(async || {
        Arc::new(
            cdk_postgres::MintPgDatabase::new(url.as_str())
                .await
                .unwrap(),
        )
    })
    .await;
}

/// Announcements and results that the oracle of bitCaster signed. Its
/// repository has the same file and the code that makes it.
#[tokio::test]
async fn results_of_the_oracle_service_are_accepted() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("numeric_oracle_vectors.json")).unwrap();
    let mut recorded = Vec::new();
    for market in vectors["markets"].as_array().unwrap() {
        let [lo, hi] = ["lo_bound", "hi_bound"].map(|name| market[name].as_i64().unwrap());
        let mut request = registration((lo, hi), digits(hi), 0);
        request.announcements = vec![market["announcement"].as_str().unwrap().to_string()];
        for result in market["results"].as_array().unwrap() {
            let mint = price_mint().await;
            let id = mint
                .register_condition(request.clone())
                .await
                .unwrap()
                .condition_id;
            let value = result["value"].as_i64().unwrap();
            let mut witness = OracleWitness {
                oracle_sigs: vec![serde_json::from_value(serde_json::json!({
                    "oracle_pubkey": vectors["public_key"],
                    "digit_sigs": result["digit_sigs"],
                }))
                .unwrap()],
            };
            let last = witness.oracle_sigs[0].digit_sigs.as_mut().unwrap().pop();
            assert_eq!(code(submit(&mint, &id, &witness).await), 13031);
            witness.oracle_sigs[0]
                .digit_sigs
                .as_mut()
                .unwrap()
                .extend(last);
            let state = submit(&mint, &id, &witness)
                .await
                .unwrap()
                .attestation
                .unwrap();
            assert_eq!(state.winning_outcome, Some(value.to_string()));
            recorded.push(value - lo);
            recorded.push(hi - value);
        }
    }
    assert_eq!(recorded.len(), 20);
    assert_eq!(
        recorded.iter().filter(|distance| **distance == 0).count(),
        6
    );
}
