//! Redemption of nested tokens (NUT-CTF-split-merge).
//!
//! The keyset of the outputs selects the components that a redemption
//! removes. Every request here pays an input fee of 1.

use cdk_common::melt::MeltQuoteRequest;
use cdk_common::nuts::nut_ctf::{
    compute_nested_collection_id, compute_nested_payout, from_hex, to_hex, NestedComponent,
};
use cdk_common::nuts::{MeltQuoteBolt11Request, MeltRequest, Proofs};
use cdk_fake_wallet::{create_fake_invoice, FakeInvoiceDescription};

use super::nested_tests::{
    code, nested_fixture, nested_proofs, nested_test_mint, root_component, store_mismatched_keyset,
    store_nested_keyset,
};
use super::*;

/// The input fee of each request: 1 ppk per proof, rounded up.
const FEE: u64 = 1;

const E18: i64 = 1_000_000_000_000_000_000;

/// Redeem `inputs` into outputs of `amount` in `keyset` and unblind them.
async fn redeem(mint: &Mint, inputs: Proofs, keyset: Id, amount: u64) -> Result<Proofs, Error> {
    let (outputs, premint) = create_premint(mint, keyset, Amount::from(amount));
    let response = mint
        .process_redeem_outcome(RedeemOutcomeRequest { inputs, outputs })
        .await?;
    let keys = mint.keyset_pubkeys(&keyset).unwrap().keysets[0]
        .keys
        .clone();
    Ok(construct_proofs(response.signatures, premint.rs(), premint.secrets(), &keys).unwrap())
}

/// Error code of a redemption of 8 new tokens of `nested` into 1 of `keyset`.
async fn rejection(mint: &Mint, nested: Id, keyset: Id) -> ErrorCode {
    let inputs = nested_proofs(mint, nested, 8).await;
    code(redeem(mint, inputs, keyset, 1).await.unwrap_err())
}

/// Redeem `amount` new tokens of `nested` into `keyset` and check that the
/// payout is exactly `payout`, as [`assert_payout_of`] does.
async fn assert_payout(mint: &Mint, nested: Id, amount: u64, keyset: Id, payout: u64) -> Proofs {
    let inputs = nested_proofs(mint, nested, amount).await;
    assert_payout_of(mint, inputs, keyset, payout).await
}

/// Redeem `inputs` into `keyset` and check that the payout is exactly
/// `payout`: outputs of one unit more or one unit less than `payout - FEE`
/// are rejected and spend nothing, because outputs of `payout - FEE` are
/// signed next for the same inputs, which are then spent.
async fn assert_payout_of(mint: &Mint, inputs: Proofs, keyset: Id, payout: u64) -> Proofs {
    let exact = payout - FEE;
    for amount in [exact + 1, exact - 1] {
        let error = redeem(mint, inputs.clone(), keyset, amount)
            .await
            .unwrap_err();
        assert_eq!(code(error), ErrorCode::TransactionUnbalanced);
    }
    let proofs = redeem(mint, inputs.clone(), keyset, exact).await.unwrap();
    assert_eq!(proofs.total_amount().unwrap(), Amount::from(exact));
    assert!(matches!(
        redeem(mint, inputs, keyset, exact).await,
        Err(Error::TokenAlreadySpent)
    ));
    proofs
}

/// Register two numeric conditions, each `(lo_bound, hi_bound, side)`, store
/// the nested keyset of their sides and record `value` for both. Returns the
/// nested keyset and the root keyset of each side, in the order of `legs`.
async fn numeric_nested(mint: &Mint, legs: [(i64, i64, &str); 2], value: i64) -> (Id, [Id; 2]) {
    let mut components = Vec::new();
    let mut condition_ids = Vec::new();
    let mut roots = Vec::new();
    for (lo_bound, hi_bound, side) in legs {
        let (condition_id, keysets) = register_numeric_condition(mint, lo_bound, hi_bound).await;
        components.push(root_component(mint, &keysets[side]).await);
        condition_ids.push(condition_id);
        roots.push(keysets[side]);
    }
    let nested = store_nested_keyset(mint, components).await;
    let witness = create_numeric_oracle_witness(&create_test_oracle(), value, 10, false, 5);
    for condition_id in condition_ids {
        attest(mint, &condition_id, &witness).await;
    }
    (nested, [roots[0], roots[1]])
}

/// Store a nested keyset of `components` whose stored nested collection ID is
/// `collection_id`, or the one computed from the components.
async fn store_tampered_keyset(
    mint: &Mint,
    mut components: Vec<NestedComponent>,
    collection_id: Option<&str>,
) -> Id {
    components.sort_by(|a, b| a.condition_id.cmp(&b.condition_id));
    let (prepared, nested_collection_id) = mint
        .prepare_nested_keyset(CurrencyUnit::Sat, components.clone())
        .await
        .unwrap();
    let mut tx = mint.localstore().begin_transaction().await.unwrap();
    tx.acquire_conditional_keyset_write_lock().await.unwrap();
    tx.add_nested_conditional_keyset(
        prepared.info.clone(),
        collection_id.unwrap_or(&nested_collection_id),
        &components,
        unix_time(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    mint.refresh_registered_keysets().await.unwrap();
    prepared.info.id
}

fn yes() -> OracleWitness {
    create_oracle_witness(&create_test_oracle(), "YES")
}

#[tokio::test]
async fn nested_redeem_needs_a_recorded_result() {
    let mint = nested_test_mint().await;
    let fixture = nested_fixture(&mint).await;
    let mut targets = vec![get_regular_keyset_id(&mint)];
    targets.extend(fixture.conditions.iter().map(|(_, keysets)| keysets["YES"]));
    for target in targets {
        assert_eq!(
            rejection(&mint, fixture.nested, target).await,
            ErrorCode::AttestationNotRecorded
        );
    }
}

#[tokio::test]
async fn nested_redeem_with_one_result_pays_root_tokens_of_the_other_component() {
    for (resolved, open) in [(0, 1), (1, 0)] {
        let mint = nested_test_mint().await;
        let fixture = nested_fixture(&mint).await;
        attest(&mint, &fixture.conditions[resolved].0, &yes()).await;

        // Removing the open component needs its result, also beside the
        // resolved one.
        for target in [
            get_regular_keyset_id(&mint),
            fixture.conditions[resolved].1["YES"],
        ] {
            assert_eq!(
                rejection(&mint, fixture.nested, target).await,
                ErrorCode::AttestationNotRecorded
            );
        }

        let open_root = fixture.conditions[open].1["YES"];
        let roots = assert_payout(&mint, fixture.nested, 8, open_root, 8).await;

        // The root tokens are an ordinary position in the open condition.
        attest(&mint, &fixture.conditions[open].0, &yes()).await;
        redeem(&mint, roots, get_regular_keyset_id(&mint), 8 - 2 * FEE)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn nested_redeem_with_both_results_pays_collateral() {
    let mint = nested_test_mint().await;
    let fixture = nested_fixture(&mint).await;
    for (condition_id, _) in &fixture.conditions {
        attest(&mint, condition_id, &yes()).await;
    }
    assert_payout(&mint, fixture.nested, 8, get_regular_keyset_id(&mint), 8).await;
}

#[tokio::test]
async fn nested_redeem_of_a_losing_component_pays_nothing() {
    let mint = nested_test_mint().await;
    let fixture = nested_fixture(&mint).await;
    let [(losing, _), (winning, winning_keysets)] = &fixture.conditions;
    attest(
        &mint,
        losing,
        &create_oracle_witness(&create_test_oracle(), "NO"),
    )
    .await;
    attest(&mint, winning, &yes()).await;
    // Both components removed, then the losing one only.
    for target in [get_regular_keyset_id(&mint), winning_keysets["YES"]] {
        assert_eq!(
            rejection(&mint, fixture.nested, target).await,
            ErrorCode::OracleNotAttestedOutcome
        );
    }
}

/// The example of NUT-CTF-split-merge: 100 `PARTY_A∧LO`, and `C` settles first.
#[tokio::test]
async fn nested_redeem_follows_the_example_of_the_spec() {
    let mint = nested_test_mint().await;
    let oracle = create_test_oracle();
    let (election, parties) =
        register_test_condition_with_event(&mint, &["PARTY_A", "PARTY_B"], None, "election").await;
    let (numeric, sides) = register_numeric_condition(&mint, 0, 100_000).await;
    let nested = store_nested_keyset(
        &mint,
        vec![
            root_component(&mint, &parties["PARTY_A"]).await,
            root_component(&mint, &sides["LO"]).await,
        ],
    )
    .await;

    // LO ratio: (100000 - 30000) / (100000 - 0) = 0.70.
    let witness = create_numeric_oracle_witness(&oracle, 30_000, 10, false, 5);
    attest(&mint, &numeric, &witness).await;
    // The payout is 70 PARTY_A: the holder receives 70 less the fee.
    let party_a = assert_payout(&mint, nested, 100, parties["PARTY_A"], 70).await;

    // PARTY_A wins later: the PARTY_A tokens redeem at face less the fee.
    attest(&mint, &election, &create_oracle_witness(&oracle, "PARTY_A")).await;
    let collateral = redeem(&mint, party_a, get_regular_keyset_id(&mint), 70 - 2 * FEE)
        .await
        .unwrap();
    assert_eq!(collateral.total_amount().unwrap(), Amount::from(68));
}

#[tokio::test]
async fn nested_payout_is_exact_beyond_128_bits() {
    let mint = nested_test_mint().await;
    let amount = 4_000_000_000u64;
    // HI of [-4e18, 4e18] and LO of [-3e18, 5e18], both settled at 12345.
    let (nested, _) = numeric_nested(
        &mint,
        [(-4 * E18, 4 * E18, "HI"), (-3 * E18, 5 * E18, "LO")],
        12_345,
    )
    .await;
    let ratios = [
        (4_000_000_000_000_012_345, 8_000_000_000_000_000_000),
        (4_999_999_999_999_987_655, 8_000_000_000_000_000_000),
    ];
    let product = ratios
        .iter()
        .try_fold(u128::from(amount), |product, (n, _)| {
            product.checked_mul(u128::from(*n))
        });
    assert!(product.is_none(), "the product must not fit u128");

    // Computed with arbitrary-precision integers:
    //   4000000000 * 4000000000000012345 * 4999999999999987655
    //     = 80000000000000049379999999999390403900000000000
    //   8000000000000000000 * 8000000000000000000
    //     = 64000000000000000000000000000000000000
    //   floor(80000000000000049379999999999390403900000000000
    //         / 64000000000000000000000000000000000000) = 1250000000
    // Two floors pay 1249999999: floor(4000000000 * 4000000000000012345
    // / 8000000000000000000) = 2000000000, and floor(2000000000
    // * 4999999999999987655 / 8000000000000000000) = 1249999999.
    const PAYOUT: u64 = 1_250_000_000;
    assert_eq!(compute_nested_payout(amount, &ratios).unwrap(), PAYOUT);
    assert_payout(&mint, nested, amount, get_regular_keyset_id(&mint), PAYOUT).await;
}

#[tokio::test]
async fn nested_payout_rounds_once() {
    let mint = nested_test_mint().await;
    // HI of [0, 3] and LO of [0, 6], both settled at 2: each ratio is 2/3.
    // One floor:  floor(16 * 2 * 4 / (3 * 6)) = floor(128 / 18) = 7.
    // Two floors: floor(floor(16 * 2 / 3) * 4 / 6) = floor(10 * 4 / 6) = 6,
    // and floor(floor(16 * 4 / 6) * 2 / 3) = 6 in the other order.
    let (nested, _) = numeric_nested(&mint, [(0, 3, "HI"), (0, 6, "LO")], 2).await;
    assert_payout(&mint, nested, 16, get_regular_keyset_id(&mint), 7).await;
}

/// Two numeric components whose ratios are fractions in lowest terms. Both
/// conditions record 3: `[0, 7]` gives `HI = 3/7` and `LO = 4/7`, and
/// `[1, 12]` gives `HI = 2/11` and `LO = 9/11`. The payouts of 106 tokens,
/// in proofs of 64, 32, 8 and 2, each before the fee of 1:
///
/// `HI` of `[0, 7]` and `LO` of `[1, 12]`:
/// - one request: floor(106 * 27 / 77) = floor(2862 / 77) = 37;
/// - first condition, then the second: floor(106 * 3 / 7) = floor(318 / 7)
///   = 45, and of the 44 root tokens floor(44 * 9 / 11) = 36;
/// - second condition, then the first: floor(106 * 9 / 11) = floor(954 / 11)
///   = 86, and of the 85 root tokens floor(85 * 3 / 7) = floor(255 / 7) = 36.
///
/// `LO` of `[0, 7]` and `HI` of `[1, 12]`:
/// - one request: floor(106 * 8 / 77) = floor(848 / 77) = 11;
/// - first condition, then the second: floor(106 * 4 / 7) = floor(424 / 7)
///   = 60, and of the 59 root tokens floor(59 * 2 / 11) = floor(118 / 11) = 10;
/// - second condition, then the first: floor(106 * 2 / 11) = floor(212 / 11)
///   = 19, and of the 18 root tokens floor(18 * 4 / 7) = floor(72 / 7) = 10.
///
/// Without the fee, two floors also pay less than one: floor(45 * 9 / 11)
/// = floor(86 * 3 / 7) = 36 < 37, and floor(60 * 2 / 11) = floor(19 * 4 / 7)
/// = 10 < 11.
///
/// 77 tokens pay 77 * 27 / 77 = 27 and 77 * 8 / 77 = 8 without a remainder:
/// a ratio that is rounded before the multiplication pays less.
#[tokio::test]
async fn nested_redeem_of_two_numeric_components_rounds_once_per_request() {
    const AMOUNT: u64 = 106;
    // The legs, the payout of one request, the payouts of the two steps when
    // the first condition is removed first and when the second is, and the
    // payout of 77 tokens.
    let cases = [
        ([(0, 7, "HI"), (1, 12, "LO")], 37, [45, 36], [86, 36], 27),
        ([(0, 7, "LO"), (1, 12, "HI")], 11, [60, 10], [19, 10], 8),
    ];
    for (legs, one_request, first_removed, second_removed, of_77) in cases {
        let mint = nested_test_mint().await;
        let (nested, roots) = numeric_nested(&mint, legs, 3).await;
        let regular = get_regular_keyset_id(&mint);
        assert_payout(&mint, nested, AMOUNT, regular, one_request).await;
        assert_payout(&mint, nested, 77, regular, of_77).await;
        // Outputs in the root keyset of one component remove the other one.
        for (kept, [partial, root]) in [(roots[1], first_removed), (roots[0], second_removed)] {
            let tokens = assert_payout(&mint, nested, AMOUNT, kept, partial).await;
            assert_payout_of(&mint, tokens, regular, root).await;
        }
    }
}

#[test]
fn nested_payout_matches_u128_arithmetic_for_small_values() {
    for _ in 0..10_000 {
        let amount = u64::from(rand::random::<u32>());
        let ratios: Vec<(u64, u64)> = (0..rand::random_range(0..=3))
            .map(|_| {
                let denominator = rand::random_range(1..=1u64 << 24);
                (rand::random_range(0..=denominator), denominator)
            })
            .collect();
        // At most 2^32 * 2^72: the u128 product is exact.
        let numerator = ratios.iter().fold(u128::from(amount), |product, (n, _)| {
            product * u128::from(*n)
        });
        let denominator = ratios
            .iter()
            .fold(1u128, |product, (_, d)| product * u128::from(*d));
        assert_eq!(
            u128::from(compute_nested_payout(amount, &ratios).unwrap()),
            numerator / denominator,
            "{amount} {ratios:?}"
        );
    }
}

#[tokio::test]
async fn nested_redeem_rejects_outputs_outside_the_input_components() {
    let mint = nested_test_mint().await;
    let fixture = nested_fixture(&mint).await;
    let (third, third_keysets) =
        register_test_condition_with_event(&mint, &["YES", "NO"], None, "nested-c").await;
    for condition_id in fixture.conditions.iter().map(|(id, _)| id).chain([&third]) {
        attest(&mint, condition_id, &yes()).await;
    }
    let [(_, first), (_, second)] = &fixture.conditions;
    let foreign = store_nested_keyset(
        &mint,
        vec![
            root_component(&mint, &first["YES"]).await,
            root_component(&mint, &third_keysets["YES"]).await,
        ],
    )
    .await;

    // A root keyset of another condition, a nested keyset with a component of
    // another condition, and another collection of a component's condition.
    for target in [third_keysets["YES"], foreign, first["NO"], second["NO"]] {
        assert_eq!(
            rejection(&mint, fixture.nested, target).await,
            ErrorCode::OutputsMustUseRegularKeyset
        );
    }

    // Outputs in two keysets, or none.
    let mut outputs = create_premint(&mint, get_regular_keyset_id(&mint), Amount::from(3)).0;
    outputs.extend(create_premint(&mint, first["YES"], Amount::from(3)).0);
    for outputs in [outputs, Vec::new()] {
        let request = RedeemOutcomeRequest {
            inputs: nested_proofs(&mint, fixture.nested, 8).await,
            outputs,
        };
        let error = mint.process_redeem_outcome(request).await.unwrap_err();
        assert_eq!(code(error), ErrorCode::OutputsMustUseRegularKeyset);
    }

    // The input keyset itself removes nothing.
    assert_eq!(
        rejection(&mint, fixture.nested, fixture.nested).await,
        ErrorCode::AttestationNotRecorded
    );
}

#[tokio::test]
async fn nested_redeem_rejects_an_inactive_output_keyset() {
    let mint = nested_test_mint().await;
    let fixture = nested_fixture(&mint).await;
    for (condition_id, _) in &fixture.conditions {
        attest(&mint, condition_id, &yes()).await;
    }
    let retired = get_regular_keyset_id(&mint);
    let current = rotate_test_regular_fee(&mint, CurrencyUnit::Sat, 1).await;
    assert_eq!(
        rejection(&mint, fixture.nested, retired).await,
        ErrorCode::KeysetInactive
    );
    assert_payout(&mint, fixture.nested, 8, current, 8).await;
}

#[tokio::test]
async fn nested_redeem_recomputes_the_stored_identity() {
    let mint = nested_test_mint().await;
    let mut components = Vec::new();
    let mut no_ids = Vec::new();
    for event in ["identity-a", "identity-b", "identity-c"] {
        let (condition_id, keysets) =
            register_test_condition_with_event(&mint, &["YES", "NO"], None, event).await;
        components.push(root_component(&mint, &keysets["YES"]).await);
        let no = root_component(&mint, &keysets["NO"]).await;
        no_ids.push(<[u8; 32]>::try_from(from_hex(&no.outcome_collection_id).unwrap()).unwrap());
        attest(&mint, &condition_id, &yes()).await;
    }
    let regular = get_regular_keyset_id(&mint);

    // A component whose collection string does not give its root collection ID.
    let mut lying = components[1..].to_vec();
    lying[1].outcome_collection = "NO".to_string();
    let lying = store_tampered_keyset(&mint, lying, None).await;
    // A nested collection ID that is not the sum of the components.
    let wrong_id = to_hex(&compute_nested_collection_id(&no_ids[..2]).unwrap());
    let misnamed = store_tampered_keyset(&mint, components[..2].to_vec(), Some(&wrong_id)).await;
    let honest = store_nested_keyset(&mint, components).await;

    for (input, output) in [(lying, regular), (misnamed, regular), (honest, misnamed)] {
        assert_eq!(
            rejection(&mint, input, output).await,
            ErrorCode::OutputsMustUseRegularKeyset
        );
    }
    assert_payout(&mint, honest, 8, regular, 8).await;
}

#[tokio::test]
async fn nested_redeem_rejects_a_keyset_derived_for_other_components() {
    let mint = nested_test_mint().await;
    let mut components = Vec::new();
    for event in ["derived-a", "derived-b", "derived-c"] {
        let (condition_id, keysets) =
            register_test_condition_with_event(&mint, &["YES", "NO"], None, event).await;
        components.push(root_component(&mint, &keysets["YES"]).await);
        attest(&mint, &condition_id, &yes()).await;
    }
    let regular = get_regular_keyset_id(&mint);

    // The signing keys of a∧b under rows that describe a∧c. Every stored ID
    // agrees with every other, and every condition has the result YES.
    let described = vec![components[0].clone(), components[2].clone()];
    let mismatched = store_mismatched_keyset(&mint, components[..2].to_vec(), described).await;
    let honest = store_nested_keyset(&mint, components).await;

    // As the input keyset, and as the output keyset that would remove b.
    for (input, output) in [(mismatched, regular), (honest, mismatched)] {
        assert_eq!(
            rejection(&mint, input, output).await,
            ErrorCode::OutputsMustUseRegularKeyset
        );
    }
    assert_payout(&mint, honest, 8, regular, 8).await;
}

#[tokio::test]
async fn nested_redeem_at_depth_three_removes_one_two_or_three_components() {
    let mint = nested_test_mint().await;
    let mut conditions = Vec::new();
    let mut components = Vec::new();
    for event in ["depth-a", "depth-b", "depth-c"] {
        let (condition_id, keysets) =
            register_test_condition_with_event(&mint, &["YES", "NO"], None, event).await;
        components.push(root_component(&mint, &keysets["YES"]).await);
        conditions.push((condition_id, keysets["YES"]));
    }
    let [a, b, c] = [0, 1, 2].map(|index| components[index].clone());
    let abc = store_nested_keyset(&mint, components.clone()).await;
    let ab = store_nested_keyset(&mint, vec![a.clone(), b.clone()]).await;
    let ac = store_nested_keyset(&mint, vec![a, c.clone()]).await;
    let bc = store_nested_keyset(&mint, vec![b, c]).await;
    let regular = get_regular_keyset_id(&mint);

    // Results of A and B only.
    for (condition_id, _) in &conditions[..2] {
        attest(&mint, condition_id, &yes()).await;
    }
    // Remove one: A, then B.
    let bc_tokens = assert_payout(&mint, abc, 8, bc, 8).await;
    assert_payout(&mint, abc, 8, ac, 8).await;
    // Remove two: A and B.
    assert_payout(&mint, abc, 8, conditions[2].1, 8).await;
    // Removing C needs its result.
    for target in [ab, regular] {
        assert_eq!(
            rejection(&mint, abc, target).await,
            ErrorCode::AttestationNotRecorded
        );
    }

    attest(&mint, &conditions[2].0, &yes()).await;
    // Remove three.
    assert_payout(&mint, abc, 8, regular, 8).await;
    // The depth-2 tokens from the first request redeem in turn.
    redeem(&mint, bc_tokens, regular, 8 - 2 * FEE)
        .await
        .unwrap();
}

/// The only operation that signs other keysets for nested inputs is the
/// nested redemption: recorded results do not open a NUT-03 swap, a root
/// redemption into a conditional keyset or a melt.
#[tokio::test]
async fn other_operations_still_reject_nested_value_after_both_results() {
    let mint = nested_test_mint().await;
    let fixture = nested_fixture(&mint).await;
    for (condition_id, _) in &fixture.conditions {
        attest(&mint, condition_id, &yes()).await;
    }
    let [(_, first), (_, second)] = &fixture.conditions;

    for target in [first["YES"], second["YES"], get_regular_keyset_id(&mint)] {
        let request = SwapRequest::new(
            nested_proofs(&mint, fixture.nested, 8).await,
            create_premint(&mint, target, Amount::from(7)).0,
        );
        let error = mint.process_swap_request(request).await.unwrap_err();
        assert_eq!(code(error), ErrorCode::InputsMustUseSameConditionalKeyset);
    }

    for target in [fixture.nested, second["YES"], first["NO"]] {
        let request = RedeemOutcomeRequest {
            inputs: nested_proofs(&mint, first["YES"], 8).await,
            outputs: create_premint(&mint, target, Amount::from(7)).0,
        };
        let error = mint.process_redeem_outcome(request).await.unwrap_err();
        assert_eq!(code(error), ErrorCode::OutputsMustUseRegularKeyset);
    }

    let invoice = create_fake_invoice(
        4_000,
        serde_json::to_string(&FakeInvoiceDescription::default()).unwrap(),
    );
    let quote = mint
        .get_melt_quote(MeltQuoteRequest::Bolt11(MeltQuoteBolt11Request {
            request: invoice,
            unit: CurrencyUnit::Sat,
            options: None,
        }))
        .await
        .unwrap();
    let request = MeltRequest::new(
        quote.quote().expect("single-quote method").clone(),
        nested_proofs(&mint, fixture.nested, 16).await,
        None,
    );
    let error = mint.melt(&request).await.unwrap_err();
    assert_eq!(code(error), ErrorCode::OutputsMustUseRegularKeyset);
}
