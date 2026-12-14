//! Joint settlement over the joint outcomes of two or more conditions
//! (NUT-CTF-settle). The fixtures are those of `joint_convert_tests`: every
//! keyset charges 1 ppk, so `F = 1`.

use bitcoin::secp256k1::schnorr::Signature;
use cdk_common::nuts::nut_ctf::settlement::{
    CtfJointSettlementRequest, CtfSettlementResponse, Error as SettlementError,
};
use cdk_common::nuts::Proofs;

use super::joint_convert_tests::{
    assert_unspent, collateral, election, example_fixture, joint_fixture, range, Joint,
};
use super::nested_tests::{
    bare_record, code, nested_proofs, nested_test_mint, regular_proofs, root_component,
    set_max_depth, store_mismatched_keyset, store_nested_keyset,
};
use super::*;
use crate::mint::ctf_conservation::JointCoverageResolver;

/// The buyers of the example of NUT-CTF-settle, one output each.
const EXAMPLE: [(&str, u64); 3] = [("PARTY_A∧HI", 100), ("PARTY_A∧LO", 100), ("PARTY_B", 100)];

/// One participant record and the secrets of its outputs.
struct Party {
    record: CtfSettlementParticipant,
    premints: Vec<PreMintSecrets>,
}

/// A bare record with fresh outputs of the named keysets of `joint`.
fn party(mint: &Mint, joint: &Joint, inputs: Proofs, outputs: &[(&str, u64)]) -> Party {
    let mut messages = Vec::new();
    let mut premints = Vec::new();
    for (name, amount) in outputs {
        let (outputs, premint) = create_premint(mint, joint.keysets[*name], Amount::from(*amount));
        messages.extend(outputs);
        premints.push(premint);
    }
    let record = bare_record(inputs, messages);
    Party { record, premints }
}

/// A locked record that pays 8 of collateral for one output.
async fn locked_party(
    mint: &Mint,
    joint: &Joint,
    (name, amount): (&str, u64),
    expiry: u64,
    coordinator: Option<&str>,
) -> Party {
    let regular = joint.keysets["*"];
    let (outputs, premint) = create_premint(mint, joint.keysets[name], Amount::from(amount));
    let data = ctf_receive_commitment(&outputs).unwrap().to_string();
    let secret = settlement_pay_to_unlock_secret(regular, data, expiry, 1, coordinator);
    let input = issue_locked_proof(mint, regular_proofs(mint, 9).await, regular, secret).await;
    let record = bare_record(vec![input], outputs);
    let premints = vec![premint];
    Party { record, premints }
}

/// The joint settlement of the parties over the conditions of `joint`, with
/// the parties in canonical order.
fn settlement(joint: &Joint, mut parties: Vec<Party>) -> (CtfJointSettlementRequest, Vec<Party>) {
    parties.sort_by_key(|party| {
        let proof = &party.record.inputs[0];
        (proof.keyset_id.to_string(), proof.secret.to_string())
    });
    let ids = joint.condition_ids.iter();
    let ids = ids.map(|id| CanonicalHash::parse(id, "condition_ids").unwrap());
    let records = parties.iter().map(|party| party.record.clone()).collect();
    let request = CtfJointSettlementRequest::new(ids.collect(), records, None).unwrap();
    (request, parties)
}

/// Collateral of the three buyers of the example: 100 and the fee together.
async fn payments(mint: &Mint) -> [Proofs; 3] {
    collateral(mint, [31, 25, 45]).await
}

/// The example with these outputs, one for each buyer.
fn example(
    mint: &Mint,
    joint: &Joint,
    payments: &[Proofs; 3],
    outputs: [(&str, u64); 3],
) -> (CtfJointSettlementRequest, Vec<Party>) {
    let parties = payments.iter().zip(outputs);
    let parties = parties.map(|(inputs, output)| party(mint, joint, inputs.clone(), &[output]));
    settlement(joint, parties.collect())
}

/// The example with a locked buyer of PARTY_B.
async fn locked_example(
    mint: &Mint,
    joint: &Joint,
    expiry: u64,
    coordinator: Option<&str>,
) -> (CtfJointSettlementRequest, Vec<Party>) {
    let parties = vec![
        party(mint, joint, regular_proofs(mint, 48).await, &[EXAMPLE[0]]),
        party(mint, joint, regular_proofs(mint, 45).await, &[EXAMPLE[1]]),
        locked_party(mint, joint, EXAMPLE[2], expiry, coordinator).await,
    ];
    settlement(joint, parties)
}

/// Commit a joint settlement, unblind its signatures and check them with
/// the mint. Returns the response and the proofs issued in each keyset.
async fn commit(
    mint: &Mint,
    request: &CtfJointSettlementRequest,
    parties: &[Party],
) -> (CtfSettlementResponse, HashMap<Id, Proofs>) {
    let response = mint
        .process_ctf_joint_settlement(request, settlement_settings(), unix_time())
        .await
        .expect("the joint settlement commits");
    assert_eq!(response.signatures.len(), parties.len());
    let mut issued: HashMap<Id, Proofs> = HashMap::new();
    for (signatures, party) in response.signatures.iter().zip(parties) {
        let mut signatures = signatures.iter().cloned();
        for premint in &party.premints {
            let batch: Vec<_> = signatures.by_ref().take(premint.secrets.len()).collect();
            assert!(batch
                .iter()
                .all(|signature| signature.keyset_id == premint.keyset_id));
            let keyset = mint.keyset_pubkeys(&premint.keyset_id).unwrap().keysets[0].clone();
            let proofs = construct_proofs(batch, premint.rs(), premint.secrets(), &keyset.keys);
            let proofs = proofs.unwrap();
            mint.verify_proofs(proofs.clone()).await.expect("signed");
            issued.entry(premint.keyset_id).or_default().extend(proofs);
        }
        assert!(signatures.next().is_none());
    }
    (response, issued)
}

/// A rejected joint settlement: nothing is spent, signed or recorded.
async fn reject(mint: &Mint, request: &CtfJointSettlementRequest) -> CtfSettlementError {
    let completed = completed_swap_count(mint).await;
    let result = mint
        .process_ctf_joint_settlement(request, settlement_settings(), unix_time())
        .await;
    let Err(error) = result else {
        panic!("the joint settlement commits");
    };
    assert_nothing_moved(mint, request, completed).await;
    error
}

async fn assert_nothing_moved(mint: &Mint, request: &CtfJointSettlementRequest, completed: usize) {
    let participants = &request.settlement().participants;
    let inputs: Proofs = participants.iter().flat_map(|p| p.inputs.clone()).collect();
    assert_unspent(mint, &inputs).await;
    let outputs = participants.iter().flat_map(|p| &p.outputs);
    let outputs: Vec<_> = outputs.map(|output| output.blinded_secret).collect();
    let signatures = mint.localstore().get_blind_signatures(&outputs).await;
    assert!(signatures.unwrap().iter().all(Option::is_none));
    assert_eq!(completed_swap_count(mint).await, completed);
    let digest = request.request_digest().unwrap();
    let replay = mint.localstore().get_ctf_settlement_replay(digest).await;
    assert_eq!(replay.unwrap(), None);
}

/// What the keyset resolver of a joint settlement over `joint` says of each
/// named keyset alone: whether it is conditional, or its rejection. No
/// conservation rule is involved.
async fn resolved(mint: &Mint, joint: &Joint, names: &[&str]) -> Vec<Result<bool, ErrorCode>> {
    let mut conditions = Vec::new();
    for condition_id in &joint.condition_ids {
        let condition = mint.localstore().get_condition(condition_id).await;
        conditions.push(condition.unwrap().expect("a registered condition"));
    }
    let resolver = JointCoverageResolver::new(mint, &conditions).unwrap();
    let mut results = Vec::new();
    for name in names {
        let cover = resolver.resolve_keyset(None, &joint.keysets[*name], Some(unix_time()));
        let cover = cover.await;
        results.push(cover.map(|(_, conditional)| conditional).map_err(code));
    }
    results
}

fn mint_code(error: CtfSettlementError) -> ErrorCode {
    match error {
        CtfSettlementError::Mint(error) => code(error),
        other => panic!("not a mint error: {other:?}"),
    }
}

/// The signature of the coordinator key over `request`.
fn signature(mut request: CtfSettlementRequest) -> Option<Signature> {
    sign_coordinator_request(&mut request, 3, [0; 32]);
    request.coordinator_sig
}

#[tokio::test]
async fn three_buyers_of_the_example_pay_collateral_and_merge_back() {
    example_round_trip(nested_test_mint().await).await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database in PG_DB_URL"]
async fn test_postgres_joint_settlement_commits_and_respects_the_cutoff() {
    let units = [(CurrencyUnit::Sat, 1)];
    example_round_trip(postgres_test_mint("joint_settlement", 54, &units).await).await;
    late_attestation(postgres_test_mint("joint_settlement", 54, &units).await).await;
}

/// The example of NUT-CTF-settle on `mint`, and the same positions sold back.
async fn example_round_trip(mint: Mint) {
    let joint = example_fixture(&mint, false).await;
    let (request, parties) = example(&mint, &joint, &payments(&mint).await, EXAMPLE);
    let (_, issued) = commit(&mint, &request, &parties).await;

    // The same positions merge back to 99 of collateral, less the fee.
    let sellers = [("PARTY_A∧HI", 30), ("PARTY_A∧LO", 25), ("PARTY_B", 44)];
    let sellers = sellers.map(|(name, price)| {
        let position = issued[&joint.keysets[name]].clone();
        assert_eq!(position.total_amount().unwrap(), Amount::from(100));
        party(&mint, &joint, position, &[("*", price)])
    });
    let (request, parties) = settlement(&joint, sellers.into());
    let (_, collateral) = commit(&mint, &request, &parties).await;
    let total = collateral[&joint.keysets["*"]].total_amount().unwrap();
    assert_eq!(total, Amount::from(99));
}

#[tokio::test]
async fn root_and_nested_markets_cross_and_complementary_trades_commit() {
    let mint = nested_test_mint().await;
    let joint = example_fixture(&mint, true).await;
    // A seller of 100 PARTY_A, and two buyers of its nested halves.
    let party_a = nested_proofs(&mint, joint.keysets["PARTY_A"], 100).await;
    let [hi, lo, again] = collateral(&mint, [55, 46, 31]).await;
    let crossing = vec![
        party(&mint, &joint, party_a, &[("*", 100)]),
        party(&mint, &joint, hi, &[EXAMPLE[0]]),
        party(&mint, &joint, lo, &[EXAMPLE[1]]),
    ];
    let (request, parties) = settlement(&joint, crossing);
    let (_, issued) = commit(&mint, &request, &parties).await;

    // A seller and a buyer of the same nested token.
    let a_hi = issued[&joint.keysets["PARTY_A∧HI"]].clone();
    let complementary = vec![
        party(&mint, &joint, a_hi, &[("*", 30)]),
        party(&mint, &joint, again, &[EXAMPLE[0]]),
    ];
    let (request, parties) = settlement(&joint, complementary);
    commit(&mint, &request, &parties).await;
}

#[tokio::test]
async fn the_coordinator_signature_commits_to_the_condition_list() {
    let mint = nested_test_mint().await;
    let joint = example_fixture(&mint, false).await;
    let coordinator = Some(SETTLEMENT_COORDINATOR_KEY);
    let (request, parties) = locked_example(&mint, &joint, unix_time() + 600, coordinator).await;
    let ids = request.condition_ids();
    let single = CtfSettlementRequest {
        condition_id: ids[0],
        ..request.settlement().clone()
    };
    let other_ids = vec![ids[0], CanonicalHash::from_bytes([0xff; 32])];
    let participants = request.settlement().participants.clone();
    let other_list = CtfJointSettlementRequest::new(other_ids, participants, None).unwrap();

    // No signature, the signature of one condition, of another list.
    let other = signature(other_list.settlement().clone());
    for signed in [None, signature(single), other] {
        let error = reject(&mint, &request.clone().with_coordinator_sig(signed)).await;
        assert!(
            matches!(
                error,
                CtfSettlementError::Protocol(SettlementError::CoordinatorAuthentication)
            ),
            "{error:?}"
        );
    }
    let signed = signature(request.settlement().clone());
    commit(&mint, &request.with_coordinator_sig(signed), &parties).await;
}

#[tokio::test]
async fn conservation_holds_on_every_joint_outcome() {
    let mint = nested_test_mint().await;
    let joint = example_fixture(&mint, false).await;
    let payments = payments(&mint).await;
    let fee = ErrorCode::ConvertPayoffFeeViolation;
    // One unit less or more out on (PARTY_A, HI) only.
    for a_hi in [99, 101] {
        let outputs = [("PARTY_A∧HI", a_hi), EXAMPLE[1], EXAMPLE[2]];
        let (request, _) = example(&mint, &joint, &payments, outputs);
        assert_eq!(mint_code(reject(&mint, &request).await), fee);
    }
    // One unit more in on (PARTY_A, HI) only.
    let mut more = payments.clone();
    more[0].extend(nested_proofs(&mint, joint.keysets["PARTY_A∧HI"], 1).await);
    let (request, _) = example(&mint, &joint, &more, EXAMPLE);
    assert_eq!(mint_code(reject(&mint, &request).await), fee);

    let (request, parties) = example(&mint, &joint, &payments, EXAMPLE);
    commit(&mint, &request, &parties).await;
}

#[tokio::test]
async fn every_joint_outcome_needs_an_output() {
    let mint = nested_test_mint().await;
    let joint = example_fixture(&mint, false).await;
    let a_hi = nested_proofs(&mint, joint.keysets["PARTY_A∧HI"], 100).await;
    let a_lo = nested_proofs(&mint, joint.keysets["PARTY_A∧LO"], 100).await;
    // A nested merge to PARTY_A. With 1 of PARTY_B in and none out, each
    // joint outcome conserves value, but (PARTY_B, *) has no output.
    let merge = |party_b: Proofs, outputs: &[(&str, u64)]| {
        let parties = vec![
            party(&mint, &joint, a_hi.clone(), &[("PARTY_A", 50)]),
            party(&mint, &joint, [a_lo.clone(), party_b].concat(), outputs),
        ];
        settlement(&joint, parties)
    };
    let one = nested_proofs(&mint, joint.keysets["PARTY_B"], 1).await;
    let (request, _) = merge(one, &[("PARTY_A", 49)]);
    let error = reject(&mint, &request).await;
    assert_eq!(mint_code(error), ErrorCode::ConvertPayoffFeeViolation);

    // One unit more in and out on (PARTY_B, *).
    let two = nested_proofs(&mint, joint.keysets["PARTY_B"], 2).await;
    let (request, parties) = merge(two, &[("PARTY_A", 49), ("PARTY_B", 1)]);
    commit(&mint, &request, &parties).await;
}

#[tokio::test]
async fn keysets_of_unlisted_conditions_and_without_fee_are_rejected() {
    let mint = nested_test_mint().await;
    let mut joint = example_fixture(&mint, false).await;
    let event = "unlisted";
    let (_, unlisted) =
        register_test_condition_with_event(&mint, &["YES", "NO"], None, event).await;
    let party_b = joint.keysets["PARTY_B"];
    let components = vec![
        root_component(&mint, &party_b).await,
        root_component(&mint, &unlisted["YES"]).await,
    ];
    joint.keysets.insert("YES".into(), unlisted["YES"]);
    let nested = store_nested_keyset(&mint, components).await;
    joint.keysets.insert("PARTY_B∧YES".into(), nested);
    let payments = payments(&mint).await;
    let with = |name| {
        example(
            &mint,
            &joint,
            &payments,
            [EXAMPLE[0], EXAMPLE[1], (name, 100)],
        )
    };

    // PARTY_B∧YES is PARTY_B to a mint that drops a component of an
    // unlisted condition.
    for name in ["YES", "PARTY_B∧YES"] {
        let error = reject(&mint, &with(name).0).await;
        assert_eq!(mint_code(error), ErrorCode::ConvertPayoffFeeViolation);
    }
    // The resolver alone rejects both, so conservation is not the cause.
    let fee = || Err(ErrorCode::ConvertPayoffFeeViolation);
    let names = ["PARTY_B", "YES", "PARTY_B∧YES"];
    let results = resolved(&mint, &joint, &names).await;
    assert_eq!(results, [Ok(true), fee(), fee()]);
    let info = mint.get_keyset_info(&party_b).unwrap();
    rewrite_test_keyset(&mint, party_b, true, 0, info.final_expiry);
    let error = reject(&mint, &with("PARTY_B").0).await;
    let zero_fee = matches!(
        error,
        CtfSettlementError::Protocol(SettlementError::ZeroFeeKeyset)
    );
    assert!(zero_fee, "{error:?}");
    rewrite_test_keyset(&mint, party_b, true, 1, info.final_expiry);
    let (request, parties) = with("PARTY_B");
    commit(&mint, &request, &parties).await;
}

#[tokio::test]
async fn keysets_must_be_active_and_of_the_collateral_unit() {
    let db = Arc::new(cdk_sqlite::mint::memory::empty().await.unwrap());
    let units = [(CurrencyUnit::Sat, 1), (CurrencyUnit::Usd, 1)];
    let mint = build_test_mint_with_units(db, &[8; 32], &units)
        .await
        .unwrap();
    let mut joint = example_fixture(&mint, false).await;
    let usd = get_regular_keyset_id_for_unit(&mint, &CurrencyUnit::Usd);
    joint.keysets.insert("usd".into(), usd);
    // The example, and its three positions sold back for 99 of collateral.
    let payments = payments(&mint).await;
    let (buy, buyers) = example(&mint, &joint, &payments, EXAMPLE);
    let [a_hi, a_lo, party_b] = EXAMPLE.map(|(name, _)| joint.keysets[name]);
    let positions = [
        nested_proofs(&mint, a_hi, 100).await,
        nested_proofs(&mint, a_lo, 100).await,
        nested_proofs(&mint, party_b, 100).await,
    ];
    let sold = [("*", 30), ("*", 25), ("*", 44)];
    let (sell, sellers) = example(&mint, &joint, &positions, sold);

    // One keyset inactive at a time. The regular keyset is an input of the
    // example and an output of the sale, the root and the nested keyset the
    // other way round.
    for request in [&buy, &sell] {
        for name in ["*", "PARTY_B", "PARTY_A∧HI"] {
            let keyset = joint.keysets[name];
            let expiry = mint.get_keyset_info(&keyset).unwrap().final_expiry;
            rewrite_test_keyset(&mint, keyset, false, 1, expiry);
            let error = reject(&mint, request).await;
            rewrite_test_keyset(&mint, keyset, true, 1, expiry);
            assert_eq!(mint_code(error), ErrorCode::KeysetInactive, "{name}");
        }
    }

    // The regular keyset of another unit, as an input and as an output.
    let mut in_usd = payments.clone();
    in_usd[2] = mint_test_proofs_for_unit(&mint, Amount::from(45), CurrencyUnit::Usd)
        .await
        .unwrap();
    let out_in_usd = [("*", 30), ("*", 25), ("usd", 44)];
    let requests = [
        example(&mint, &joint, &in_usd, EXAMPLE).0,
        example(&mint, &joint, &positions, out_in_usd).0,
    ];
    for request in &requests {
        let error = reject(&mint, request).await;
        let unit = matches!(error, CtfSettlementError::CollateralUnitMismatch);
        assert!(unit, "{error:?}");
    }
    // The unit of a keyset is checked before its fee.
    let expiry = mint.get_keyset_info(&usd).unwrap().final_expiry;
    rewrite_test_keyset(&mint, usd, true, 0, expiry);
    let error = reject(&mint, &requests[0]).await;
    let unit = matches!(error, CtfSettlementError::CollateralUnitMismatch);
    assert!(unit, "{error:?}");
    rewrite_test_keyset(&mint, usd, true, 1, expiry);

    commit(&mint, &buy, &buyers).await;
    commit(&mint, &sell, &sellers).await;
}

#[tokio::test]
async fn a_keyset_with_a_forged_stored_identity_is_rejected() {
    let mint = nested_test_mint().await;
    set_max_depth(&mint, 2).await;
    let conditions = vec![election(&mint).await, range(&mint, false).await];
    let mut joint = joint_fixture(&mint, conditions, &[&["PARTY_A", "HI"]]).await;
    let mut component = HashMap::new();
    for name in ["PARTY_A", "PARTY_B", "HI", "LO"] {
        component.insert(name, root_component(&mint, &joint.keysets[name]).await);
    }
    // The genuine rows of PARTY_A∧LO under the keys and the keyset ID of
    // PARTY_B∧HI. The example conserves value with it if the mint trusts
    // the rows, so only the identity check rejects it.
    let derived = vec![component["PARTY_B"].clone(), component["HI"].clone()];
    let stored = vec![component["PARTY_A"].clone(), component["LO"].clone()];
    let forged = store_mismatched_keyset(&mint, derived, stored).await;
    joint.keysets.insert("forged".into(), forged);
    let outputs = [EXAMPLE[0], ("forged", 100), EXAMPLE[2]];
    let (request, _) = example(&mint, &joint, &payments(&mint).await, outputs);
    let error = reject(&mint, &request).await;
    assert_eq!(mint_code(error), ErrorCode::ConvertPayoffFeeViolation);

    // Every other keyset of the request resolves.
    let names = ["*", "PARTY_A∧HI", "PARTY_B", "forged"];
    let results = resolved(&mint, &joint, &names).await;
    let forged = Err(ErrorCode::ConvertPayoffFeeViolation);
    assert_eq!(results, [Ok(false), Ok(true), Ok(true), forged]);
}

#[tokio::test]
async fn an_attestation_of_any_listed_condition_rejects_the_settlement() {
    late_attestation(nested_test_mint().await).await;
}

/// A result that `mint` records between the preparation and the commit of a
/// joint settlement, and a request after it.
async fn late_attestation(mint: Mint) {
    let joint = example_fixture(&mint, false).await;
    let (request, parties) = example(&mint, &joint, &payments(&mint).await, EXAMPLE);
    commit(&mint, &request, &parties).await;

    // A result of the condition whose row the commit locks last, recorded
    // between the preparation and the commit.
    let (request, _) = example(&mint, &joint, &payments(&mint).await, EXAMPLE);
    let late = joint.condition_ids[1].clone();
    let outcome = ["PARTY_A", "HI"][usize::from(late != joint.registered[0])];
    let completed = completed_swap_count(&mint).await;
    let (reached, release) = mint.arm_atomic_ctf_test_pause().await;
    let (settle_mint, paused) = (mint.clone(), request.clone());
    let settle = tokio::spawn(async move {
        let settings = settlement_settings();
        settle_mint
            .process_ctf_joint_settlement(&paused, settings, unix_time())
            .await
    });
    let reached = timeout(Duration::from_secs(60), reached).await;
    reached
        .expect("the settlement pauses before its transaction")
        .unwrap();
    let witness = create_oracle_witness(&create_test_oracle(), outcome);
    attest(&mint, &late, &witness).await;
    release.send(()).expect("the settlement waits at the pause");
    let settled = timeout(Duration::from_secs(60), settle).await;
    let error = settled.unwrap().unwrap().unwrap_err();
    assert_eq!(mint_code(error), ErrorCode::ConvertNotPermitted);
    assert_nothing_moved(&mint, &request, completed).await;

    // A later request is rejected before it is signed.
    let (request, _) = example(&mint, &joint, &payments(&mint).await, EXAMPLE);
    let signing = mint.blind_sign_attempts();
    let error = reject(&mint, &request).await;
    assert_eq!(mint_code(error), ErrorCode::ConvertNotPermitted);
    assert_eq!(mint.blind_sign_attempts(), signing);
}

#[tokio::test]
async fn a_joint_settlement_replays_and_records_its_cutoff_rejection() {
    let mint = nested_test_mint().await;
    let joint = example_fixture(&mint, false).await;
    let now = unix_time();
    let cutoff = now + 600;
    let (request, parties) = locked_example(&mint, &joint, cutoff, None).await;
    let (response, _) = commit(&mint, &request, &parties).await;
    let completed = completed_swap_count(&mint).await;
    let signing = mint.blind_sign_attempts();
    for at in [now, cutoff] {
        let replay = mint.process_ctf_joint_settlement(&request, settlement_settings(), at);
        assert_eq!(replay.await.unwrap(), response);
    }
    assert_eq!(completed_swap_count(&mint).await, completed);
    assert_eq!(mint.blind_sign_attempts(), signing);

    // The same request at its cutoff: one rejection record, then its replay.
    let (expired, _) = locked_example(&mint, &joint, cutoff, None).await;
    let digest = expired.request_digest().unwrap();
    let completed = completed_swap_count(&mint).await;
    for _ in 0..2 {
        let result = mint.process_ctf_joint_settlement(&expired, settlement_settings(), cutoff);
        let result = result.await;
        assert!(
            matches!(result, Err(CtfSettlementError::AuthorizationExpired)),
            "{result:?}"
        );
        let record = mint.localstore().get_ctf_settlement_replay(digest).await;
        let rejected = CtfSettlementReplay::RejectedAfterCutoff { cutoff };
        assert_eq!(record.unwrap(), Some(rejected));
        let mut tx = mint.localstore().begin_transaction().await.unwrap();
        assert_eq!(tx.count_ctf_settlement_rejections(0).await.unwrap(), 1);
        tx.rollback().await.unwrap();
        let inputs = expired.settlement().participants.iter();
        let inputs = inputs.flat_map(|p| p.inputs.clone()).collect::<Proofs>();
        assert_unspent(&mint, &inputs).await;
        assert_eq!(completed_swap_count(&mint).await, completed);
    }
}

#[tokio::test]
async fn the_earliest_final_expiry_of_a_keyset_of_the_request_bounds_it() {
    let mint = nested_test_mint().await;
    let joint = example_fixture(&mint, false).await;
    let expiry = unix_time() + 600;
    let (request, parties) = locked_example(&mint, &joint, expiry, None).await;
    // PARTY_B is a conditional keyset of the request. HI is not a keyset of
    // the request, and the regular keyset of the request is not conditional.
    let [party_b, hi, regular] = ["PARTY_B", "HI", "*"].map(|name| joint.keysets[name]);
    rewrite_test_keyset(&mint, party_b, true, 1, Some(expiry));
    let error = reject(&mint, &request).await;
    let beyond = matches!(error, CtfSettlementError::AuthorizationBeyondKeysetExpiry);
    assert!(beyond, "{error:?}");
    rewrite_test_keyset(&mint, party_b, true, 1, None);
    rewrite_test_keyset(&mint, hi, true, 1, Some(expiry));
    rewrite_test_keyset(&mint, regular, true, 1, Some(expiry));
    commit(&mint, &request, &parties).await;
}

#[tokio::test]
async fn default_max_depth_rejects_every_joint_settlement_and_spends_nothing() {
    let mint = nested_test_mint().await;
    let conditions = vec![election(&mint).await, range(&mint, false).await];
    let nested: &[&[&str]] = &[&["PARTY_A", "HI"], &["PARTY_A", "LO"]];
    let joint = joint_fixture(&mint, conditions, nested).await;
    assert_eq!(mint.ctf_max_depth().await.unwrap(), 1);
    let (request, parties) = example(&mint, &joint, &payments(&mint).await, EXAMPLE);
    let signing = mint.blind_sign_attempts();
    let error = reject(&mint, &request).await;
    assert_eq!(mint_code(error), ErrorCode::InvalidParentCollectionOrDepth);
    assert_eq!(mint.blind_sign_attempts(), signing);

    // The same request commits at max_depth = 2.
    set_max_depth(&mint, 2).await;
    commit(&mint, &request, &parties).await;
}

#[tokio::test]
async fn a_settlement_on_one_condition_still_rejects_nested_keysets() {
    let mint = nested_test_mint().await;
    let joint = example_fixture(&mint, false).await;
    let (request, parties) = example(&mint, &joint, &payments(&mint).await, EXAMPLE);
    let completed = completed_swap_count(&mint).await;
    for id in request.condition_ids() {
        let single = CtfSettlementRequest {
            condition_id: *id,
            ..request.settlement().clone()
        };
        let result = mint.process_ctf_settlement(&single, settlement_settings(), unix_time());
        let result = result.await;
        let nested = matches!(
            result,
            Err(CtfSettlementError::Mint(Error::OutputsMustUseRegularKeyset))
        );
        assert!(nested, "{result:?}");
    }
    assert_nothing_moved(&mint, &request, completed).await;
    commit(&mint, &request, &parties).await;
}
