//! Fail-closed guards for nested keysets (NUT-CTF-split-merge).
//!
//! No route creates a nested keyset yet. These tests store one as a later
//! registration will and check that no operation on one condition treats it as
//! a root keyset of one of its components.

use cdk_common::melt::MeltQuoteRequest;
use cdk_common::nuts::nut_ctf::{compute_nested_collection_id, from_hex, to_hex, NestedComponent};
use cdk_common::nuts::{BlindedMessage, MeltQuoteBolt11Request, MeltRequest, Proofs};
use cdk_fake_wallet::{create_fake_invoice, FakeInvoiceDescription};

use super::*;

/// Two registered conditions and the keyset of `YES` of one and `YES` of the other.
pub(super) struct NestedFixture {
    pub(super) conditions: [(String, HashMap<String, Id>); 2],
    pub(super) nested: Id,
}

/// A mint whose keysets all charge an input fee, as convert and settlement need.
pub(super) async fn nested_test_mint() -> Mint {
    create_test_mint_with_unit(CurrencyUnit::Sat, 1)
        .await
        .unwrap()
}

/// Set the `max_depth` that the mint advertises (NUT-CTF-split-merge).
pub(super) async fn set_max_depth(mint: &Mint, max_depth: u8) {
    let mut mint_info = mint.mint_info().await.unwrap();
    let settings = mint_info.nuts.nut_ctf_split_merge.unwrap_or_default();
    mint_info.nuts.nut_ctf_split_merge = Some(settings.with_max_depth(max_depth).unwrap());
    mint.set_mint_info(mint_info).await.unwrap();
}

/// The one component of a root keyset.
pub(super) async fn root_component(mint: &Mint, root_keyset: &Id) -> NestedComponent {
    let components = mint
        .localstore()
        .get_conditional_keyset_components(root_keyset)
        .await
        .unwrap()
        .expect("a conditional keyset");
    let [component] = components.as_slice() else {
        panic!("not a root keyset");
    };
    component.clone()
}

/// Register two conditions and store the nested keyset of their `YES` collections.
pub(super) async fn nested_fixture(mint: &Mint) -> NestedFixture {
    let conditions = [
        register_test_condition_with_event(mint, &["YES", "NO"], None, "nested-a").await,
        register_test_condition_with_event(mint, &["YES", "NO"], None, "nested-b").await,
    ];
    let mut components = Vec::new();
    for (_, keysets) in &conditions {
        components.push(root_component(mint, &keysets["YES"]).await);
    }
    let nested = store_nested_keyset(mint, components).await;
    NestedFixture { conditions, nested }
}

/// Store the nested keyset of `components` as registration stores a keyset,
/// without a registration request. The components are root collections of
/// different registered conditions, in any order.
pub(super) async fn store_nested_keyset(mint: &Mint, mut components: Vec<NestedComponent>) -> Id {
    components.sort_by(|a, b| a.condition_id.cmp(&b.condition_id));
    let (prepared, nested_collection_id) = mint
        .prepare_nested_keyset(CurrencyUnit::Sat, components.clone())
        .await
        .unwrap();

    let mut tx = mint.localstore().begin_transaction().await.unwrap();
    tx.acquire_conditional_keyset_write_lock().await.unwrap();
    tx.add_nested_conditional_keyset(
        prepared.info.clone(),
        &nested_collection_id,
        &components,
        unix_time(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    mint.refresh_registered_keysets().await.unwrap();

    assert!(
        mint.get_keyset_info(&prepared.info.id)
            .expect("the mint loads the nested keyset")
            .active
    );
    prepared.info.id
}

/// Store a keyset whose signing keys and ID are derived for `derived` under
/// rows that describe `stored`, a collection without a keyset. The rows are
/// consistent with each other: only the keyset ID tells that they belong to
/// another keyset.
pub(super) async fn store_mismatched_keyset(
    mint: &Mint,
    mut derived: Vec<NestedComponent>,
    mut stored: Vec<NestedComponent>,
) -> Id {
    derived.sort_by(|a, b| a.condition_id.cmp(&b.condition_id));
    stored.sort_by(|a, b| a.condition_id.cmp(&b.condition_id));
    let (prepared, _) = mint
        .prepare_nested_keyset(CurrencyUnit::Sat, derived)
        .await
        .unwrap();
    let stored_ids = stored
        .iter()
        .map(|component| {
            let id = from_hex(&component.outcome_collection_id).unwrap();
            id.try_into().unwrap()
        })
        .collect::<Vec<[u8; 32]>>();
    let stored_id = to_hex(&compute_nested_collection_id(&stored_ids).unwrap());

    let mut tx = mint.localstore().begin_transaction().await.unwrap();
    tx.acquire_conditional_keyset_write_lock().await.unwrap();
    tx.add_nested_conditional_keyset(prepared.info.clone(), &stored_id, &stored, unix_time())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    mint.refresh_registered_keysets().await.unwrap();
    prepared.info.id
}

/// One bare settlement record with its inputs in canonical order.
pub(super) fn bare_record(
    mut inputs: Proofs,
    outputs: Vec<BlindedMessage>,
) -> CtfSettlementParticipant {
    inputs.sort_by_key(|proof| (proof.keyset_id.to_string(), proof.secret.to_string()));
    CtfSettlementParticipant {
        inputs,
        outputs,
        mode: ParticipantMode::Standard,
    }
}

/// Sign proofs of a conditional keyset directly, root or nested.
pub(super) async fn nested_proofs(mint: &Mint, nested: Id, amount: u64) -> Proofs {
    let (outputs, premint) = create_premint(mint, nested, Amount::from(amount));
    let signatures = mint.signatory.blind_sign(outputs).await.unwrap();
    let keys = mint.keyset_pubkeys(&nested).unwrap().keysets[0]
        .keys
        .clone();
    construct_proofs(signatures, premint.rs(), premint.secrets(), &keys).unwrap()
}

pub(super) async fn regular_proofs(mint: &Mint, amount: u64) -> Proofs {
    mint_test_proofs_for_unit(mint, Amount::from(amount), CurrencyUnit::Sat)
        .await
        .unwrap()
}

pub(super) fn code(error: Error) -> ErrorCode {
    ErrorResponse::from(error).code
}

#[tokio::test]
async fn max_depth_defaults_to_one_and_follows_the_mint_info() {
    let mint = nested_test_mint().await;
    assert_eq!(mint.ctf_max_depth().await.unwrap(), 1);
    set_max_depth(&mint, 2).await;
    assert_eq!(mint.ctf_max_depth().await.unwrap(), 2);
}

#[tokio::test]
async fn convert_rejects_nested_keyset_on_either_side() {
    let mint = nested_test_mint().await;
    let fixture = nested_fixture(&mint).await;
    let regular = get_regular_keyset_id(&mint);
    // The first component's condition is the one in the keyset row.
    for (condition_id, keysets) in &fixture.conditions {
        // A split and a merge commit with the root keyset of YES. The same
        // requests with the nested keyset in its place conserve value if the
        // mint takes it for that root keyset, so only the guard rejects them.
        for yes in [keysets["YES"], fixture.nested] {
            let split = CtfConvertRequest {
                condition_id: condition_id.clone(),
                parent_collection_id: None,
                inputs: HashMap::from([("*".to_string(), regular_proofs(&mint, 9).await)]),
                outputs: HashMap::from([
                    (
                        "YES".to_string(),
                        create_premint(&mint, yes, Amount::from(8)).0,
                    ),
                    (
                        "NO".to_string(),
                        create_premint(&mint, keysets["NO"], Amount::from(8)).0,
                    ),
                ]),
            };
            let merge = CtfConvertRequest {
                condition_id: condition_id.clone(),
                parent_collection_id: None,
                inputs: HashMap::from([
                    ("YES".to_string(), nested_proofs(&mint, yes, 8).await),
                    (
                        "NO".to_string(),
                        nested_proofs(&mint, keysets["NO"], 8).await,
                    ),
                ]),
                outputs: HashMap::from([(
                    "*".to_string(),
                    create_premint(&mint, regular, Amount::from(7)).0,
                )]),
            };
            for (name, request) in [("split", split), ("merge", merge)] {
                let result = mint.process_ctf_convert(request).await;
                if yes == fixture.nested {
                    let error = result.expect_err(name);
                    assert_eq!(code(error), ErrorCode::ConvertPayoffFeeViolation);
                } else {
                    result.expect(name);
                }
            }
        }
    }
}

#[tokio::test]
async fn settlement_rejects_nested_keyset_like_another_condition() {
    let mint = nested_test_mint().await;
    let fixture = nested_fixture(&mint).await;
    let regular = get_regular_keyset_id(&mint);
    for (condition_id, keysets) in &fixture.conditions {
        // As in the convert test: each settlement commits with the root
        // keyset of YES, and has the nested keyset on one side only.
        for yes in [keysets["YES"], fixture.nested] {
            let issue = vec![
                bare_record(
                    regular_proofs(&mint, 5).await,
                    create_premint(&mint, yes, Amount::from(8)).0,
                ),
                bare_record(
                    regular_proofs(&mint, 4).await,
                    create_premint(&mint, keysets["NO"], Amount::from(8)).0,
                ),
            ];
            let merge = vec![
                bare_record(
                    nested_proofs(&mint, yes, 8).await,
                    create_premint(&mint, regular, Amount::from(3)).0,
                ),
                bare_record(
                    nested_proofs(&mint, keysets["NO"], 8).await,
                    create_premint(&mint, regular, Amount::from(4)).0,
                ),
            ];
            for (name, mut participants) in [("issue", issue), ("merge", merge)] {
                canonicalize_settlement_participants(&mut participants);
                let request = CtfSettlementRequest {
                    condition_id: CanonicalHash::parse(condition_id, "condition_id").unwrap(),
                    parent_collection_id: CanonicalHash::from_bytes([0; 32]),
                    participants,
                    coordinator_sig: None,
                };
                let result = mint
                    .process_ctf_settlement(&request, settlement_settings(), unix_time())
                    .await;
                if yes == fixture.nested {
                    assert!(
                        matches!(
                            result,
                            Err(CtfSettlementError::Mint(Error::OutputsMustUseRegularKeyset))
                        ),
                        "{name}: {result:?}"
                    );
                } else {
                    result.expect(name);
                }
            }
        }
    }
}

#[tokio::test]
async fn redeem_pays_collateral_for_nested_inputs_after_both_results() {
    let mint = nested_test_mint().await;
    let fixture = nested_fixture(&mint).await;
    let regular = get_regular_keyset_id(&mint);
    let witness = create_oracle_witness(&create_test_oracle(), "YES");
    for recorded in [false, true] {
        if recorded {
            for (condition_id, _) in &fixture.conditions {
                attest(&mint, condition_id, &witness).await;
            }
        }
        let request = RedeemOutcomeRequest {
            inputs: nested_proofs(&mint, fixture.nested, 8).await,
            outputs: create_premint(&mint, regular, Amount::from(7)).0,
        };
        let result = mint.process_redeem_outcome(request).await;
        match recorded {
            false => assert_eq!(code(result.unwrap_err()), ErrorCode::AttestationNotRecorded),
            true => assert_eq!(result.expect("a nested redemption").signatures.len(), 3),
        }
    }
}

#[tokio::test]
async fn swap_keeps_nested_tokens_in_their_keyset() {
    let mint = nested_test_mint().await;
    let fixture = nested_fixture(&mint).await;

    let (outputs, premint) = create_premint(&mint, fixture.nested, Amount::from(7));
    let response = mint
        .process_swap_request(SwapRequest::new(
            nested_proofs(&mint, fixture.nested, 8).await,
            outputs,
        ))
        .await
        .expect("a swap inside the nested keyset");
    let keys = mint.keyset_pubkeys(&fixture.nested).unwrap().keysets[0]
        .keys
        .clone();
    construct_proofs(response.signatures, premint.rs(), premint.secrets(), &keys).unwrap();

    let mut targets = vec![get_regular_keyset_id(&mint)];
    targets.extend(fixture.conditions.iter().map(|(_, keysets)| keysets["YES"]));
    for target in targets {
        let request = SwapRequest::new(
            nested_proofs(&mint, fixture.nested, 8).await,
            create_premint(&mint, target, Amount::from(7)).0,
        );
        let error = mint.process_swap_request(request).await.unwrap_err();
        assert_eq!(code(error), ErrorCode::InputsMustUseSameConditionalKeyset);
    }
}

#[tokio::test]
async fn melt_rejects_nested_inputs() {
    let mint = nested_test_mint().await;
    let fixture = nested_fixture(&mint).await;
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

#[tokio::test]
async fn root_keysets_keep_working_beside_a_nested_keyset() {
    let mint = nested_test_mint().await;
    let fixture = nested_fixture(&mint).await;
    let witness = create_oracle_witness(&create_test_oracle(), "YES");
    for (condition_id, keysets) in &fixture.conditions {
        let yes = keysets["YES"];
        let converted =
            convert_to_conditional(&mint, regular_proofs(&mint, 9).await, yes, Amount::from(8))
                .await;

        let (outputs, premint) = create_premint(&mint, yes, Amount::from(7));
        let response = mint
            .process_swap_request(SwapRequest::new(converted, outputs))
            .await
            .expect("a swap inside the root keyset");
        let keys = mint.keyset_pubkeys(&yes).unwrap().keysets[0].keys.clone();
        let swapped =
            construct_proofs(response.signatures, premint.rs(), premint.secrets(), &keys).unwrap();

        attest(&mint, condition_id, &witness).await;
        mint.process_redeem_outcome(RedeemOutcomeRequest {
            inputs: swapped,
            outputs: create_premint(&mint, get_regular_keyset_id(&mint), Amount::from(6)).0,
        })
        .await
        .expect("a root redemption");
    }
}
