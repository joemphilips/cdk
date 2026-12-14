//! Joint convert over the joint outcomes of two or more conditions
//! (NUT-CTF-split-merge).
//!
//! Nested keysets are stored without a registration, as in `nested_tests`.
//! Every keyset charges 1 ppk, so `F = 1`.

use cdk_common::nuts::nut_ctf::{
    compute_nested_collection_id, from_hex, to_hex, CtfJointConvertRequest, NestedComponent,
};
use cdk_common::nuts::Proofs;

use super::nested_tests::{
    code, nested_proofs, nested_test_mint, regular_proofs, root_component, set_max_depth,
    store_mismatched_keyset, store_nested_keyset,
};
use super::*;
use crate::mint::ctf_conservation::{JointCoverageResolver, MAX_JOINT_OUTCOMES};
use crate::mint::swap::atomic::{execute_atomic_ctf_convert, reject_atomic_ctf_settlement};

/// The two-level split of 100 of the table "Joint Examples".
const SPLIT: [(&str, u64); 3] = [("PARTY_A∧HI", 99), ("PARTY_A∧LO", 99), ("PARTY_B", 99)];

/// Registered conditions and their keysets. A root keyset is named by its
/// collection, a nested keyset by its components joined with `∧`, and the
/// regular keyset by `*`.
pub(super) struct Joint {
    /// Condition IDs in registration order.
    pub(super) registered: Vec<String>,
    /// Condition IDs in ascending order.
    pub(super) condition_ids: Vec<String>,
    pub(super) keysets: HashMap<String, Id>,
    /// The map key of each keyset: `*` or its stored outcome collection ID.
    keys: HashMap<String, String>,
}

impl Joint {
    /// A request with fresh outputs of the given amounts. A name can repeat.
    fn request(
        &self,
        mint: &Mint,
        inputs: Vec<(&str, Proofs)>,
        outputs: &[(&str, u64)],
    ) -> (CtfJointConvertRequest, Vec<PreMintSecrets>) {
        let mut request = CtfJointConvertRequest {
            condition_ids: self.condition_ids.clone(),
            inputs: inputs
                .into_iter()
                .map(|(name, proofs)| (self.keys[name].clone(), proofs))
                .collect(),
            outputs: HashMap::new(),
        };
        let mut premints = Vec::new();
        for (name, amount) in outputs {
            let (messages, premint) =
                create_premint(mint, self.keysets[*name], Amount::from(*amount));
            let entry = request.outputs.entry(self.keys[*name].clone());
            entry.or_default().extend(messages);
            premints.push(premint);
        }
        (request, premints)
    }
}

pub(super) async fn joint_fixture(
    mint: &Mint,
    conditions: Vec<(String, HashMap<String, Id>)>,
    nested: &[&[&str]],
) -> Joint {
    let mut keysets = HashMap::from([("*".to_string(), get_regular_keyset_id(mint))]);
    for (_, roots) in &conditions {
        keysets.extend(roots.iter().map(|(name, keyset)| (name.clone(), *keyset)));
    }
    for names in nested {
        let mut components = Vec::new();
        for name in names.iter() {
            components.push(root_component(mint, &keysets[*name]).await);
        }
        keysets.insert(names.join("∧"), store_nested_keyset(mint, components).await);
    }
    let mut keys = HashMap::new();
    for (name, keyset) in &keysets {
        keys.insert(name.clone(), key_of(mint, name, *keyset).await);
    }
    let registered: Vec<String> = conditions.into_iter().map(|(id, _)| id).collect();
    let mut condition_ids = registered.clone();
    condition_ids.sort();
    Joint {
        registered,
        condition_ids,
        keysets,
        keys,
    }
}

/// The map key of a keyset: `*` or its stored outcome collection ID.
async fn key_of(mint: &Mint, name: &str, keyset: Id) -> String {
    if name == "*" {
        return name.to_string();
    }
    let binding = mint.localstore().get_condition_for_keyset(&keyset).await;
    binding.unwrap().expect("a conditional keyset").2
}

/// Condition `E` of the joint examples.
pub(super) async fn election(mint: &Mint) -> (String, HashMap<String, Id>) {
    register_test_condition_with_event(mint, &["PARTY_A", "PARTY_B"], None, "joint-election").await
}

/// Condition `C` with the atoms `HI` and `LO`: numeric, or enum with these outcomes.
pub(super) async fn range(mint: &Mint, numeric: bool) -> (String, HashMap<String, Id>) {
    if numeric {
        register_numeric_condition(mint, 0, 100_000).await
    } else {
        register_test_condition_with_event(mint, &["HI", "LO"], None, "joint-range").await
    }
}

/// `max_depth = 2`, `E`, `C`, and the nested keysets of the joint examples.
pub(super) async fn example_fixture(mint: &Mint, numeric: bool) -> Joint {
    set_max_depth(mint, 2).await;
    let conditions = vec![election(mint).await, range(mint, numeric).await];
    let nested: &[&[&str]] = &[&["PARTY_A", "HI"], &["PARTY_A", "LO"], &["PARTY_B", "HI"]];
    joint_fixture(mint, conditions, nested).await
}

/// Collateral proofs of each amount, from one mint quote and one swap.
pub(super) async fn collateral<const N: usize>(mint: &Mint, amounts: [u64; N]) -> [Proofs; N] {
    let regular = get_regular_keyset_id(mint);
    let premints = amounts.map(|amount| create_premint(mint, regular, Amount::from(amount)));
    let outputs = premints.iter().flat_map(|(outputs, _)| outputs.clone());
    let inputs = regular_proofs(mint, amounts.iter().sum::<u64>() + 1).await;
    let response = mint
        .process_swap_request(SwapRequest::new(inputs, outputs.collect()))
        .await
        .unwrap();
    let keys = mint.keyset_pubkeys(&regular).unwrap().keysets[0]
        .keys
        .clone();
    let mut signatures = response.signatures.into_iter();
    premints.map(|(outputs, premint)| {
        let batch = signatures.by_ref().take(outputs.len()).collect();
        construct_proofs(batch, premint.rs(), premint.secrets(), &keys).unwrap()
    })
}

/// Run a joint convert that must commit, unblind its signatures and check
/// them with the mint. Returns the proofs of each output, in order.
async fn joint_convert<const N: usize>(
    mint: &Mint,
    joint: &Joint,
    inputs: Vec<(&str, Proofs)>,
    outputs: [(&str, u64); N],
) -> [Proofs; N] {
    let (request, premints) = joint.request(mint, inputs, &outputs);
    let mut signatures = mint
        .process_ctf_joint_convert(request)
        .await
        .expect("the joint convert commits")
        .signatures;
    let mut premints = premints.into_iter();
    let issued = outputs.map(|(name, amount)| {
        let premint = premints.next().unwrap();
        let keyset = joint.keysets[name];
        let group = signatures.get_mut(&joint.keys[name]).unwrap();
        let batch: Vec<_> = group.drain(..premint.blinded_messages().len()).collect();
        assert!(batch.iter().all(|signature| signature.keyset_id == keyset));
        let keys = mint.keyset_pubkeys(&keyset).unwrap().keysets[0]
            .keys
            .clone();
        let proofs = construct_proofs(batch, premint.rs(), premint.secrets(), &keys).unwrap();
        assert_eq!(proofs.total_amount().unwrap(), Amount::from(amount));
        proofs
    });
    assert!(signatures.values().all(Vec::is_empty));
    for proofs in &issued {
        mint.verify_proofs(proofs.clone()).await.expect("signed");
    }
    issued
}

/// Error code of a rejected joint convert, whose inputs stay unspent.
async fn rejection(mint: &Mint, request: CtfJointConvertRequest) -> ErrorCode {
    let inputs: Proofs = request.inputs.values().flatten().cloned().collect();
    let error = mint.process_ctf_joint_convert(request).await.unwrap_err();
    assert_unspent(mint, &inputs).await;
    code(error)
}

pub(super) async fn assert_unspent(mint: &Mint, proofs: &Proofs) {
    let ys = proofs.ys().unwrap();
    let states = mint.localstore().get_proofs_states(&ys).await.unwrap();
    assert!(states.iter().all(Option::is_none), "{states:?}");
}

/// The five operations of the table "Joint Examples", each on real proofs.
async fn joint_examples(numeric: bool) {
    let mint = nested_test_mint().await;
    let joint = example_fixture(&mint, numeric).await;
    let [deposit, root_a, fee_1, fee_2, regroup, fee_3, fee_4, root_b] =
        collateral(&mint, [100, 101, 1, 1, 101, 1, 1, 101]).await;
    let root = |proofs, name: &str| {
        convert_to_conditional(&mint, proofs, joint.keysets[name], Amount::from(100))
    };

    // Two-level split: in = 100 and out = 99 on every joint outcome.
    joint_convert(&mint, &joint, vec![("*", deposit)], SPLIT).await;

    // Nested split: in = 101 on (PARTY_A, *) and 1 on (PARTY_B, *).
    let inputs = vec![("*", fee_1), ("PARTY_A", root(root_a, "PARTY_A").await)];
    let [a_hi, a_lo] = joint_convert(
        &mint,
        &joint,
        inputs,
        [("PARTY_A∧HI", 100), ("PARTY_A∧LO", 100)],
    )
    .await;

    // Nested merge back to root tokens of PARTY_A.
    let inputs = vec![("*", fee_2), ("PARTY_A∧HI", a_hi), ("PARTY_A∧LO", a_lo)];
    let [party_a] = joint_convert(&mint, &joint, inputs, [("PARTY_A", 100)]).await;

    // Regroup. A split of 101 issues PARTY_A∧HI and PARTY_B∧HI beside LO.
    let outputs = [("PARTY_A∧HI", 100), ("PARTY_B∧HI", 100), ("LO", 100)];
    let [a_hi, b_hi, _] = joint_convert(&mint, &joint, vec![("*", regroup)], outputs).await;
    let inputs = vec![("*", fee_3), ("PARTY_A∧HI", a_hi), ("PARTY_B∧HI", b_hi)];
    joint_convert(&mint, &joint, inputs, [("HI", 100)]).await;

    // Two-level merge. The root tokens of the nested merge are split again.
    let inputs = vec![("*", fee_4), ("PARTY_A", party_a)];
    let [a_hi, a_lo] = joint_convert(
        &mint,
        &joint,
        inputs,
        [("PARTY_A∧HI", 100), ("PARTY_A∧LO", 100)],
    )
    .await;
    let party_b = root(root_b, "PARTY_B").await;
    let inputs = vec![
        ("PARTY_A∧HI", a_hi),
        ("PARTY_A∧LO", a_lo),
        ("PARTY_B", party_b),
    ];
    joint_convert(&mint, &joint, inputs, [("*", 99)]).await;
}

#[tokio::test]
async fn joint_examples_over_two_enum_conditions() {
    joint_examples(false).await;
}

#[tokio::test]
async fn joint_examples_over_an_enum_and_a_numeric_condition() {
    joint_examples(true).await;
}

#[tokio::test]
async fn round_trip_from_collateral_to_nested_tokens_and_back() {
    let mint = nested_test_mint().await;
    let joint = example_fixture(&mint, true).await;
    let [deposit, fee] = collateral(&mint, [200, 1]).await;

    // Two-level split of 200: 199 on each joint outcome, in parts of 100 and 99.
    let parts = [
        ("PARTY_A∧HI", 100),
        ("PARTY_A∧HI", 99),
        ("PARTY_A∧LO", 100),
        ("PARTY_A∧LO", 99),
        ("PARTY_B", 100),
        ("PARTY_B", 99),
    ];
    let [a_hi, a_hi_rest, a_lo, a_lo_rest, party_b, party_b_rest] =
        joint_convert(&mint, &joint, vec![("*", deposit)], parts).await;

    // Nested merge of the parts of 100. The fee covers (PARTY_B, *).
    let inputs = vec![("*", fee), ("PARTY_A∧HI", a_hi), ("PARTY_A∧LO", a_lo)];
    let [party_a] = joint_convert(&mint, &joint, inputs, [("PARTY_A", 100)]).await;

    // Two-level merge of the parts of 99.
    let inputs = vec![
        ("PARTY_A∧HI", a_hi_rest),
        ("PARTY_A∧LO", a_lo_rest),
        ("PARTY_B", party_b_rest),
    ];
    let [first] = joint_convert(&mint, &joint, inputs, [("*", 98)]).await;

    // The root tokens of E merge back to collateral.
    let inputs = vec![("PARTY_A", party_a), ("PARTY_B", party_b)];
    let [second] = joint_convert(&mint, &joint, inputs, [("*", 99)]).await;

    // 201 in and 197 out: a fee of 1 for each of the four converts.
    let back = first.total_amount().unwrap() + second.total_amount().unwrap();
    assert_eq!(back, Amount::from(197));
}

#[tokio::test]
async fn default_max_depth_rejects_every_joint_convert_and_spends_nothing() {
    let mint = nested_test_mint().await;
    let conditions = vec![election(&mint).await, range(&mint, false).await];
    let nested: &[&[&str]] = &[&["PARTY_A", "HI"], &["PARTY_A", "LO"]];
    let joint = joint_fixture(&mint, conditions, nested).await;
    assert_eq!(mint.ctf_max_depth().await.unwrap(), 1);
    let deposit = regular_proofs(&mint, 100).await;

    let (request, _) = joint.request(&mint, vec![("*", deposit.clone())], &SPLIT);
    assert_eq!(
        rejection(&mint, request).await,
        ErrorCode::InvalidParentCollectionOrDepth
    );

    // The same request is valid at max_depth = 2.
    set_max_depth(&mint, 2).await;
    joint_convert(&mint, &joint, vec![("*", deposit)], SPLIT).await;
}

#[tokio::test]
async fn malformed_condition_lists_and_keys_are_rejected_before_any_lookup() {
    let mint = nested_test_mint().await;
    set_max_depth(&mint, 2).await;
    let deposit = regular_proofs(&mint, 2).await;
    let output = create_premint(&mint, get_regular_keyset_id(&mint), Amount::from(1)).0;
    let request = |condition_ids: Vec<String>, key: &str| CtfJointConvertRequest {
        condition_ids,
        inputs: HashMap::from([(key.to_string(), deposit.clone())]),
        outputs: HashMap::from([("*".to_string(), output.clone())]),
    };
    // None of these conditions is registered.
    let (low, middle, high) = ("0a".repeat(32), "a0".repeat(32), "f0".repeat(32));

    for (condition_ids, key) in [
        (vec![low.clone()], "*"),
        (vec![high.clone(), low.clone()], "*"),
        (vec![low.clone(), low.clone()], "*"),
        (vec![low.clone(), high.to_uppercase()], "*"),
        (vec![low.clone(), high.clone()], "PARTY_A"),
        (vec![low.clone(), high.clone()], &high.to_uppercase()),
    ] {
        let error = rejection(&mint, request(condition_ids, key)).await;
        assert_eq!(error, ErrorCode::ConvertPayoffFeeViolation);
    }
    // A request needs inputs and outputs.
    let mut no_inputs = request(vec![low.clone(), high.clone()], "*");
    no_inputs.inputs.clear();
    let error = mint.process_ctf_joint_convert(no_inputs).await.unwrap_err();
    assert_eq!(code(error), ErrorCode::TransactionUnbalanced);
    let mut no_outputs = request(vec![low.clone(), high.clone()], "*");
    no_outputs.outputs.clear();
    let error = rejection(&mint, no_outputs).await;
    assert_eq!(error, ErrorCode::TransactionUnbalanced);
    let error = rejection(&mint, request(vec![low.clone(), middle, high.clone()], "*")).await;
    assert_eq!(error, ErrorCode::InvalidParentCollectionOrDepth);
    let error = rejection(&mint, request(vec![low, high], "*")).await;
    assert_eq!(error, ErrorCode::ConditionNotFound);
}

/// A request of `*` to `*` over `condition_ids` in any order.
fn collateral_request(
    mint: &Mint,
    mut condition_ids: Vec<String>,
    inputs: Proofs,
) -> CtfJointConvertRequest {
    condition_ids.sort();
    let output = create_premint(mint, get_regular_keyset_id(mint), Amount::from(1)).0;
    CtfJointConvertRequest {
        condition_ids,
        inputs: HashMap::from([("*".to_string(), inputs)]),
        outputs: HashMap::from([("*".to_string(), output)]),
    }
}

#[tokio::test]
async fn conditions_must_be_registered_open_and_of_one_collateral_unit() {
    let db = Arc::new(cdk_sqlite::mint::memory::empty().await.unwrap());
    let units = [(CurrencyUnit::Sat, 1), (CurrencyUnit::Usd, 1)];
    let mint = build_test_mint_with_units(db, &[7; 32], &units)
        .await
        .unwrap();
    set_max_depth(&mint, 2).await;
    let (sat, _) = election(&mint).await;
    let (sat_2, _) = range(&mint, false).await;
    let (usd, _) =
        register_test_condition_with_collateral(&mint, &["UP", "DOWN"], CurrencyUnit::Usd).await;
    let deposit = regular_proofs(&mint, 2).await;
    let usd_proofs = mint_test_proofs_for_unit(&mint, Amount::from(2), CurrencyUnit::Usd)
        .await
        .unwrap();
    let request = |condition_ids: [&String; 2], inputs: &Proofs| {
        collateral_request(
            &mint,
            condition_ids.map(String::clone).to_vec(),
            inputs.clone(),
        )
    };

    let unknown = "ff".repeat(32);
    let cases = [
        (
            request([&sat, &unknown], &deposit),
            ErrorCode::ConditionNotFound,
        ),
        (
            request([&sat, &usd], &deposit),
            ErrorCode::InvalidParentCollectionOrDepth,
        ),
        // Collateral of another unit, as in a convert on one condition.
        (
            request([&sat, &sat_2], &usd_proofs),
            ErrorCode::MultipleUnits,
        ),
    ];
    for (request, expected) in cases {
        assert_eq!(rejection(&mint, request).await, expected);
    }
    // A recorded result of one listed condition closes the joint convert.
    let witness = create_oracle_witness(&create_test_oracle(), "PARTY_A");
    attest(&mint, &sat, &witness).await;
    let error = rejection(&mint, request([&sat, &sat_2], &deposit)).await;
    assert_eq!(error, ErrorCode::ConvertNotPermitted);
}

#[tokio::test]
async fn joint_outcomes_are_capped() {
    const _: () = assert!(255 * 255 <= MAX_JOINT_OUTCOMES && 255 * 255 * 2 > MAX_JOINT_OUTCOMES);
    let mint = nested_test_mint().await;
    set_max_depth(&mint, 3).await;
    let mut condition_ids = Vec::new();
    for (count, event) in [(255, "wide-1"), (255, "wide-2"), (2, "wide-3")] {
        let outcomes: Vec<String> = (0..count).map(|index| format!("O{index}")).collect();
        let outcomes: Vec<&str> = outcomes.iter().map(String::as_str).collect();
        let only_first = Some(vec!["O0".to_string()]);
        let registered =
            register_test_condition_with_event(&mint, &outcomes, only_first, event).await;
        condition_ids.push(registered.0);
    }
    let deposit = regular_proofs(&mint, 2).await;

    let request = collateral_request(&mint, condition_ids.clone(), deposit.clone());
    let error = rejection(&mint, request).await;
    assert_eq!(error, ErrorCode::InvalidParentCollectionOrDepth);
    // Two conditions of 255 atoms fit: collateral to collateral, less the fee.
    let request = collateral_request(&mint, condition_ids[..2].to_vec(), deposit);
    mint.process_ctf_joint_convert(request).await.unwrap();
}

#[tokio::test]
async fn a_condition_without_outcomes_leaves_no_joint_outcome() {
    let mint = nested_test_mint().await;
    let (condition_id, _) = election(&mint).await;
    let condition = mint.localstore().get_condition(&condition_id).await;
    let condition = condition.unwrap().expect("a registered condition");
    let mut other = condition.clone();
    other.condition_id = "ff".repeat(32);
    let listed = [condition, other];
    assert!(JointCoverageResolver::new(&mint, &listed).is_ok());

    // An announcement whose outcome list is empty, in the first record and
    // in the second.
    let (_, empty) = create_test_announcement(&create_test_oracle(), &[], "no-outcomes");
    let empty = serde_json::to_string(&[empty]).unwrap();
    for position in [0, 1] {
        let mut listed = listed.clone();
        listed[position].announcements_json = empty.clone();
        let error = JointCoverageResolver::new(&mint, &listed).err();
        let error = error.expect("Ω is empty");
        assert_eq!(code(error), ErrorCode::ConvertPayoffFeeViolation);
    }
}

#[tokio::test]
async fn entry_keys_and_keysets_must_match_the_stored_metadata() {
    let mint = nested_test_mint().await;
    let joint = example_fixture(&mint, false).await;
    let deposit = regular_proofs(&mint, 100).await;
    let (_, unlisted) =
        register_test_condition_with_event(&mint, &["YES", "NO"], None, "unlisted").await;
    let components = vec![
        root_component(&mint, &joint.keysets["PARTY_A"]).await,
        root_component(&mint, &unlisted["YES"]).await,
    ];
    let unlisted_nested = store_nested_keyset(&mint, components).await;
    // The two-level split with one output entry added or replaced.
    let with_output = |key: String, keyset: Id| {
        let (mut request, _) = joint.request(&mint, vec![("*", deposit.clone())], &SPLIT);
        let outputs = create_premint(&mint, keyset, Amount::from(1)).0;
        request.outputs.insert(key, outputs);
        request
    };
    let key = |name: &str| joint.keys[name].clone();
    let keyset = |name: &str| joint.keysets[name];
    let (regular, conditional) = (
        ErrorCode::OutputsMustUseRegularKeyset,
        ErrorCode::ConvertPayoffFeeViolation,
    );

    let cases = [
        // A conditional keyset under "*", a regular keyset under a collection ID.
        ("*".to_string(), keyset("PARTY_A"), regular),
        (key("PARTY_A"), keyset("*"), conditional),
        // A key that is the ID of another collection.
        (key("PARTY_A∧LO"), keyset("PARTY_A∧HI"), conditional),
        (key("PARTY_A"), keyset("PARTY_B"), conditional),
        // A collection string as key.
        ("PARTY_A".to_string(), keyset("PARTY_A"), conditional),
        // Keysets with a component of a condition that is not listed.
        (
            key_of(&mint, "YES", unlisted["YES"]).await,
            unlisted["YES"],
            conditional,
        ),
        (
            key_of(&mint, "", unlisted_nested).await,
            unlisted_nested,
            conditional,
        ),
    ];
    // Each entry is rejected by the resolver alone, where the conservation
    // rule cannot stand in for a missing check, and then in a request.
    let mut conditions = Vec::new();
    for condition_id in &joint.condition_ids {
        let condition = mint.localstore().get_condition(condition_id).await;
        conditions.push(condition.unwrap().expect("a registered condition"));
    }
    let resolver = JointCoverageResolver::new(&mint, &conditions).unwrap();
    let resolve = |key: String, keyset: Id| {
        let outputs = create_premint(&mint, keyset, Amount::from(1)).0;
        let resolver = &resolver;
        async move { resolver.resolve_output_entry(&key, &outputs).await }
    };
    for name in ["*", "PARTY_A", "PARTY_A∧HI"] {
        resolve(key(name), keyset(name)).await.expect(name);
    }
    for (key, keyset, expected) in cases {
        let error = resolve(key.clone(), keyset).await.unwrap_err();
        assert_eq!(code(error), expected);
        assert_eq!(rejection(&mint, with_output(key, keyset)).await, expected);
    }

    // A conditional keyset under "*" on the input side.
    let inputs = nested_proofs(&mint, keyset("PARTY_A∧HI"), 100).await;
    let (request, _) = joint.request(&mint, vec![("*", inputs)], &SPLIT);
    assert_eq!(rejection(&mint, request).await, regular);

    // An unknown keyset.
    let mut request = with_output("*".to_string(), keyset("*"));
    for output in request.outputs.get_mut("*").unwrap() {
        output.keyset_id = Id::from_str("00deadbeef123456").unwrap();
    }
    assert_eq!(rejection(&mint, request).await, ErrorCode::KeysetNotFound);

    // An inactive keyset: the collateral of a rotated regular keyset.
    rotate_test_regular_fee(&mint, CurrencyUnit::Sat, 1).await;
    let (request, _) = joint.request(&mint, vec![("*", deposit)], &SPLIT);
    assert_eq!(rejection(&mint, request).await, ErrorCode::KeysetInactive);
}

/// Store the keyset of `components` with `stored_id` in its row in place of
/// the nested collection ID of the components, when it is given.
async fn store_forged_keyset(
    mint: &Mint,
    mut components: Vec<NestedComponent>,
    stored_id: Option<&str>,
) -> Id {
    components.sort_by(|a, b| a.condition_id.cmp(&b.condition_id));
    let (prepared, nested_collection_id) = mint
        .prepare_nested_keyset(CurrencyUnit::Sat, components.clone())
        .await
        .unwrap();
    let stored_id = stored_id.unwrap_or(&nested_collection_id);
    let mut tx = mint.localstore().begin_transaction().await.unwrap();
    tx.acquire_conditional_keyset_write_lock().await.unwrap();
    tx.add_nested_conditional_keyset(prepared.info.clone(), stored_id, &components, unix_time())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    mint.refresh_registered_keysets().await.unwrap();
    prepared.info.id
}

#[tokio::test]
async fn stored_keyset_identity_is_recomputed() {
    let mint = nested_test_mint().await;
    set_max_depth(&mint, 2).await;
    let conditions = vec![election(&mint).await, range(&mint, false).await];
    let joint = joint_fixture(&mint, conditions, &[&["PARTY_A", "HI"]]).await;
    let component = |name: &str| root_component(&mint, &joint.keysets[name]);
    let (party_a, party_b) = (component("PARTY_A").await, component("PARTY_B").await);
    let (hi, lo) = (component("HI").await, component("LO").await);

    // A component that names PARTY_A but stores the root ID of PARTY_B. The
    // row is consistent: its ID is the sum of the stored component IDs.
    let forged_component = NestedComponent {
        outcome_collection: party_a.outcome_collection.clone(),
        ..party_b.clone()
    };
    let forged_root = store_forged_keyset(&mint, vec![forged_component, lo.clone()], None).await;
    // The genuine components of PARTY_A∧LO under the ID of PARTY_B∧HI, which
    // has no keyset: two active keysets cannot share one ID.
    let id = |component: &NestedComponent| -> [u8; 32] {
        let bytes = from_hex(&component.outcome_collection_id).unwrap();
        bytes.try_into().unwrap()
    };
    let b_hi = to_hex(&compute_nested_collection_id(&[id(&party_b), id(&hi)]).unwrap());
    let rows = vec![party_a.clone(), lo.clone()];
    let forged_nested = store_forged_keyset(&mint, rows, Some(&b_hi)).await;
    // The genuine rows of PARTY_A∧LO, with its ID, under the signing keys
    // and the keyset ID of PARTY_B∧HI.
    let mismatched = store_mismatched_keyset(&mint, vec![party_b, hi], vec![party_a, lo]).await;

    // Each keyset claims the cover of PARTY_A∧LO, so each request conserves
    // value if the mint trusts the stored identity.
    let deposit = regular_proofs(&mint, 100).await;
    let outputs = [("PARTY_A∧HI", 99), ("PARTY_B", 99)];
    for forged in [forged_root, forged_nested, mismatched] {
        let (mut request, _) = joint.request(&mint, vec![("*", deposit.clone())], &outputs);
        let forged_outputs = create_premint(&mint, forged, Amount::from(99)).0;
        let forged_key = key_of(&mint, "", forged).await;
        request.outputs.insert(forged_key, forged_outputs);
        let error = rejection(&mint, request).await;
        assert_eq!(error, ErrorCode::ConvertPayoffFeeViolation);
    }
}

#[tokio::test]
async fn conservation_holds_on_every_joint_outcome() {
    let mint = nested_test_mint().await;
    let joint = example_fixture(&mint, true).await;
    let deposit = regular_proofs(&mint, 100).await;
    let one_a_hi = nested_proofs(&mint, joint.keysets["PARTY_A∧HI"], 1).await;
    let mut doubled = deposit.clone();
    doubled.push(deposit[0].clone());
    let split = |inputs, a_hi| {
        let outputs = [("PARTY_A∧HI", a_hi), ("PARTY_A∧LO", 99), ("PARTY_B", 99)];
        joint.request(&mint, inputs, &outputs).0
    };

    let fee = ErrorCode::ConvertPayoffFeeViolation;
    let cases = [
        // One unit wrong on (PARTY_A, HI) only: on the output side, too much
        // or too little, and on the input side.
        (split(vec![("*", deposit.clone())], 100), fee),
        (split(vec![("*", deposit.clone())], 98), fee),
        (
            split(vec![("*", deposit.clone()), ("PARTY_A∧HI", one_a_hi)], 99),
            fee,
        ),
        (split(vec![("*", doubled)], 99), ErrorCode::DuplicateInputs),
    ];
    for (request, expected) in cases {
        assert_eq!(rejection(&mint, request).await, expected);
    }

    // A nested split whose inputs cover the fee on (PARTY_B, HI) but not on
    // (PARTY_B, LO).
    let party_a = nested_proofs(&mint, joint.keysets["PARTY_A"], 100).await;
    let nested_split = |fee_name, fee| {
        let inputs = vec![("PARTY_A", party_a.clone()), (fee_name, fee)];
        let outputs = [("PARTY_A∧HI", 99), ("PARTY_A∧LO", 99)];
        joint.request(&mint, inputs, &outputs).0
    };
    let b_hi = nested_proofs(&mint, joint.keysets["PARTY_B∧HI"], 1).await;
    let error = rejection(&mint, nested_split("PARTY_B∧HI", b_hi)).await;
    assert_eq!(error, fee);
    // With 1 of PARTY_B, which covers both, the same request commits.
    let party_b = nested_proofs(&mint, joint.keysets["PARTY_B"], 1).await;
    let request = nested_split("PARTY_B", party_b);
    mint.process_ctf_joint_convert(request).await.unwrap();
}

#[tokio::test]
async fn a_joint_convert_without_fee_is_rejected() {
    let mint = create_test_mint_with_unit(CurrencyUnit::Sat, 0)
        .await
        .unwrap();
    set_max_depth(&mint, 2).await;
    let conditions = vec![election(&mint).await, range(&mint, false).await];
    let joint = joint_fixture(&mint, conditions, &[]).await;
    // in = out = 100 on every joint outcome, and F = 0.
    let inputs = vec![("*", regular_proofs(&mint, 100).await)];
    let (request, _) = joint.request(&mint, inputs, &[("PARTY_A", 100), ("PARTY_B", 100)]);
    let error = rejection(&mint, request).await;
    assert_eq!(error, ErrorCode::ConvertPayoffFeeViolation);
}

#[tokio::test]
async fn an_attestation_before_the_commit_rejects_the_joint_convert() {
    let mint = nested_test_mint().await;
    let joint = example_fixture(&mint, false).await;
    let deposit = regular_proofs(&mint, 100).await;
    let (request, _) = joint.request(&mint, vec![("*", deposit.clone())], &SPLIT);
    // The condition whose row the commit locks last.
    let late = joint.condition_ids[1].clone();
    let outcome = if late == joint.registered[0] {
        "PARTY_A"
    } else {
        "HI"
    };

    let (reached, release) = mint.arm_atomic_ctf_test_pause().await;
    let convert_mint = mint.clone();
    let convert =
        tokio::spawn(async move { convert_mint.process_ctf_joint_convert(request).await });
    let reached = timeout(Duration::from_secs(60), reached).await;
    reached
        .expect("the convert pauses before its transaction")
        .unwrap();
    let witness = create_oracle_witness(&create_test_oracle(), outcome);
    attest(&mint, &late, &witness).await;
    release.send(()).expect("the convert waits at the pause");

    let result = timeout(Duration::from_secs(60), convert).await.unwrap();
    let error = result.unwrap().expect_err("the commit sees the result");
    assert_eq!(code(error), ErrorCode::ConvertNotPermitted);
    assert_unspent(&mint, &deposit).await;
}

/// A convert and a settlement take their condition locks in one order. A
/// condition list that is empty or does not ascend strictly is an internal
/// error: nothing is spent and nothing is recorded.
#[tokio::test]
async fn condition_locks_need_a_strictly_ascending_condition_list() {
    let mint = nested_test_mint().await;
    let joint = example_fixture(&mint, false).await;
    let [first, second] = [0, 1].map(|n| joint.condition_ids[n].clone());
    let deposit = regular_proofs(&mint, 2).await;
    let output = create_premint(&mint, get_regular_keyset_id(&mint), Amount::from(1)).0;
    let now = unix_time();
    let digest = |n: u8| CanonicalHash::from_bytes([n; 32]);

    let lists = [
        vec![],
        vec![second.clone(), first.clone()],
        vec![first.clone(), first],
    ];
    for (n, list) in lists.iter().enumerate() {
        let verification = mint.verify_inputs(&deposit).await.unwrap();
        let convert =
            execute_atomic_ctf_convert(&mint, list, &deposit, &output, verification).await;
        assert!(matches!(convert, Err(Error::Internal)), "{convert:?}");
        let rejection = reject_atomic_ctf_settlement(&mint, list, digest(n as u8), now, now);
        let rejection = rejection.await;
        assert!(matches!(rejection, Err(Error::Internal)), "{rejection:?}");
        let store = mint.localstore();
        let record = store.get_ctf_settlement_replay(digest(n as u8)).await;
        assert_eq!(record.unwrap(), None);
    }
    assert_unspent(&mint, &deposit).await;

    // The ascending list passes both.
    let verification = mint.verify_inputs(&deposit).await.unwrap();
    let ascending = &joint.condition_ids;
    let convert = execute_atomic_ctf_convert(&mint, ascending, &deposit, &output, verification);
    assert_eq!(convert.await.unwrap().len(), output.len());
    let rejection = reject_atomic_ctf_settlement(&mint, ascending, digest(9), now, now);
    let rejected = CtfSettlementReplay::RejectedAfterCutoff { cutoff: now };
    assert_eq!(rejection.await.unwrap(), Some(rejected));
}

#[tokio::test]
async fn three_conditions_split_and_merge_through_depth_three_keysets() {
    let mint = nested_test_mint().await;
    set_max_depth(&mint, 3).await;
    let conditions = vec![
        election(&mint).await,
        range(&mint, true).await,
        register_test_condition_with_event(&mint, &["YES", "NO"], None, "joint-third").await,
    ];
    let nested: &[&[&str]] = &[
        &["PARTY_A", "HI", "YES"],
        &["PARTY_A", "HI", "NO"],
        &["PARTY_A", "LO"],
    ];
    let joint = joint_fixture(&mint, conditions, nested).await;
    let components = mint
        .localstore()
        .get_conditional_keyset_components(&joint.keysets["PARTY_A∧HI∧YES"])
        .await;
    assert_eq!(components.unwrap().unwrap().len(), 3);

    // The four outputs partition the eight joint outcomes.
    let deposit = regular_proofs(&mint, 100).await;
    let outputs = [
        ("PARTY_A∧HI∧YES", 99),
        ("PARTY_A∧HI∧NO", 99),
        ("PARTY_A∧LO", 99),
        ("PARTY_B", 99),
    ];
    let [yes, no, a_lo, party_b] =
        joint_convert(&mint, &joint, vec![("*", deposit)], outputs).await;
    let inputs = vec![
        ("PARTY_A∧HI∧YES", yes),
        ("PARTY_A∧HI∧NO", no),
        ("PARTY_A∧LO", a_lo),
        ("PARTY_B", party_b),
    ];
    joint_convert(&mint, &joint, inputs, [("*", 98)]).await;
}
