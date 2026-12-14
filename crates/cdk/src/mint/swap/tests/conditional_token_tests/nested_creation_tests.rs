//! Nested keyset creation through `POST /v1/conditions` and discovery of
//! nested keysets (NUT-CTF-split-merge).

use cdk_common::nuts::nut_ctf::{compute_nested_collection_id, from_hex, to_hex};
use cdk_common::nuts::Proofs;

use super::nested_tests::{
    code, nested_proofs, nested_test_mint, regular_proofs, root_component, set_max_depth,
    store_mismatched_keyset,
};
use super::*;

pub(super) fn enum_request(outcomes: &[&str], event_id: &str) -> RegisterConditionRequest {
    let (_, announcement) = create_test_announcement(&create_test_oracle(), outcomes, event_id);
    enum_condition_request("nested creation", vec![announcement])
}

pub(super) fn numeric_request() -> RegisterConditionRequest {
    let (_, announcement) = create_digit_decomposition_announcement(
        &create_test_oracle(),
        10,
        false,
        5,
        "sat",
        0,
        "nested-numeric",
    );
    RegisterConditionRequest {
        threshold: 1,
        tags: Vec::new(),
        announcements: vec![announcement],
        collateral: Some("sat".to_string()),
        outcome_collections: None,
        parent_collection_id: None,
        fee: None,
        outputs: None,
        condition_type: "numeric".to_string(),
        lo_bound: Some(0),
        hi_bound: Some(100_000),
        precision: Some(0),
    }
}

pub(super) async fn register(
    mint: &Mint,
    request: &RegisterConditionRequest,
) -> (String, HashMap<String, Id>) {
    let response = mint.register_condition(request.clone()).await.unwrap();
    (response.condition_id, response.keysets)
}

/// The registration request of a condition with a parent collection. Its
/// tags differ from the registration: they are ignored.
pub(super) fn nested(
    request: &RegisterConditionRequest,
    parent: &str,
    collections: Option<&[&str]>,
) -> RegisterConditionRequest {
    let mut request = request.clone();
    request.tags = vec![vec!["ignored".to_string()]];
    request.parent_collection_id = Some(parent.to_string());
    request.outcome_collections =
        collections.map(|collections| collections.iter().map(ToString::to_string).collect());
    request
}

fn with_fee(mut request: RegisterConditionRequest, fee: &Proofs) -> RegisterConditionRequest {
    request.fee = Some(fee.clone());
    request
}

/// The collection ID of a conditional keyset, computed from its stored components.
async fn collection_id(mint: &Mint, keyset: &Id) -> String {
    let components = mint
        .localstore()
        .get_conditional_keyset_components(keyset)
        .await
        .unwrap()
        .unwrap();
    if let [root] = components.as_slice() {
        return root.outcome_collection_id.clone();
    }
    let ids = components
        .iter()
        .map(|component| {
            from_hex(&component.outcome_collection_id)
                .unwrap()
                .try_into()
                .unwrap()
        })
        .collect::<Vec<[u8; 32]>>();
    to_hex(&compute_nested_collection_id(&ids).unwrap())
}

async fn set_registration_fee(mint: &Mint, base: u64, per_keyset: u64) {
    let mut mint_info = mint.mint_info().await.unwrap();
    mint_info.nuts.nut_ctf = Some(NutCtfSettings {
        registration_fees: [CurrencyUnit::Sat, CurrencyUnit::Msat]
            .into_iter()
            .map(|unit| registration_fee_setting(unit, base, per_keyset))
            .collect(),
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(mint_info).await.unwrap();
}

async fn proof_states(mint: &Mint, proofs: &Proofs) -> Vec<Option<State>> {
    mint.localstore()
        .get_proofs_states(&proofs.ys().unwrap())
        .await
        .unwrap()
}

async fn unspent(mint: &Mint, proofs: &Proofs) -> bool {
    proof_states(mint, proofs).await.iter().all(Option::is_none)
}

#[tokio::test]
async fn nesting_an_enum_condition_under_a_numeric_collection_creates_its_keysets() {
    let mint = nested_test_mint().await;
    let e_request = enum_request(&["PARTY_A", "PARTY_B"], "nested-e");
    let (e, e_roots) = register(&mint, &e_request).await;
    let (_, c_roots) = register(&mint, &numeric_request()).await;
    let hi = root_component(&mint, &c_roots["HI"]).await;
    let request = nested(&e_request, &hi.outcome_collection_id, None);

    // The default max_depth of 1 refuses the request and changes nothing.
    let error = mint.register_condition(request.clone()).await.unwrap_err();
    assert_eq!(code(error), ErrorCode::InvalidParentCollectionOrDepth);
    let listed = mint
        .get_conditional_keysets(None, None, None)
        .await
        .unwrap();
    assert_eq!(listed.keysets.len(), 4);

    set_max_depth(&mint, 2).await;
    let response = mint.register_condition(request).await.unwrap();
    assert_eq!(response.condition_id, e);
    assert!(response.change.is_none());
    let mut collections = response.keysets.keys().cloned().collect::<Vec<_>>();
    collections.sort();
    assert_eq!(collections, ["PARTY_A", "PARTY_B"]);
    for (collection, id) in &response.keysets {
        let mut components = vec![
            root_component(&mint, &e_roots[collection]).await,
            hi.clone(),
        ];
        components.sort_by(|a, b| a.condition_id.cmp(&b.condition_id));
        assert_eq!(
            mint.localstore()
                .get_conditional_keyset_components(id)
                .await
                .unwrap(),
            Some(components.clone())
        );
        // A wallet recomputes the keyset ID from the keys and the components.
        let keyset = mint.keyset_pubkeys(id).unwrap().keysets[0].clone();
        let pairs = components
            .iter()
            .map(|c| (c.condition_id.as_str(), c.outcome_collection_id.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            *id,
            Id::v2_from_data_nested(
                &keyset.keys,
                &keyset.unit,
                keyset.input_fee_ppk,
                keyset.final_expiry,
                &pairs
            )
        );
        let ids = components
            .iter()
            .map(|c| {
                from_hex(&c.outcome_collection_id)
                    .unwrap()
                    .try_into()
                    .unwrap()
            })
            .collect::<Vec<[u8; 32]>>();
        let stored = mint
            .localstore()
            .get_conditional_keyset_by_collection_id(&to_hex(
                &compute_nested_collection_id(&ids).unwrap(),
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((stored.keyset_id, stored.depth), (*id, 2));

        // The mint verifies and signs nested proofs in a swap.
        let (outputs, _) = create_premint(&mint, *id, Amount::from(7));
        mint.process_swap_request(SwapRequest::new(
            nested_proofs(&mint, *id, 8).await,
            outputs,
        ))
        .await
        .expect("a swap inside the new nested keyset");
    }
}

#[tokio::test]
async fn nested_creation_charges_the_per_keyset_fee_for_new_keysets_only() {
    let mint = nested_test_mint().await;
    set_max_depth(&mint, 2).await;
    let e_request = enum_request(&["PARTY_A", "PARTY_B"], "nested-e");
    let (_, e_roots) = register(&mint, &e_request).await;
    let c_request = numeric_request();
    let (_, c_roots) = register(&mint, &c_request).await;
    set_registration_fee(&mint, 7, 3).await;
    let request = nested(
        &e_request,
        &collection_id(&mint, &c_roots["HI"]).await,
        None,
    );

    // Two new keysets cost 6, without the base fee.
    let error = mint.register_condition(request.clone()).await.unwrap_err();
    assert_eq!(code(error), ErrorCode::RegistrationFeeInsufficient);
    let short = regular_proofs(&mint, 5).await;
    let error = mint
        .register_condition(with_fee(request.clone(), &short))
        .await
        .unwrap_err();
    assert_eq!(code(error), ErrorCode::RegistrationFeeInsufficient);
    assert!(unspent(&mint, &short).await);

    let fee = regular_proofs(&mint, 8).await;
    let mut paid = with_fee(request.clone(), &fee);
    paid.outputs = Some(create_premint(&mint, get_regular_keyset_id(&mint), Amount::from(8)).0);
    let created = mint.register_condition(paid).await.unwrap();
    let change = created.change.clone().expect("change of the excess fee");
    assert_eq!(change.iter().map(|s| s.amount.to_u64()).sum::<u64>(), 2);
    assert!(proof_states(&mint, &fee)
        .await
        .iter()
        .all(|state| *state == Some(State::Spent)));

    // A repeated request, and the request that names the other side as the
    // parent, return the existing keysets without a charge.
    let unused = regular_proofs(&mint, 8).await;
    let repeated = mint
        .register_condition(with_fee(request, &unused))
        .await
        .unwrap();
    let party_a = collection_id(&mint, &e_roots["PARTY_A"]).await;
    let other_side = mint
        .register_condition(with_fee(
            nested(&c_request, &party_a, Some(&["HI"])),
            &unused,
        ))
        .await
        .unwrap();
    assert_eq!(repeated.keysets, created.keysets);
    assert_eq!(
        other_side.keysets,
        HashMap::from([("HI".to_string(), created.keysets["PARTY_A"])])
    );
    assert!(repeated.change.is_none() && other_side.change.is_none());
    assert!(unspent(&mint, &unused).await);

    // The existing keysets are returned also after the mint has dropped the
    // fee setting of their unit. A new keyset then has no fee to pay.
    let mut mint_info = mint.mint_info().await.unwrap();
    mint_info.nuts.nut_ctf = Some(NutCtfSettings::default());
    mint.set_mint_info(mint_info).await.unwrap();
    let hi = collection_id(&mint, &c_roots["HI"]).await;
    let existing = mint.register_condition(nested(&e_request, &hi, None)).await;
    assert_eq!(existing.unwrap().keysets, created.keysets);
    let new = nested(&c_request, &party_a, Some(&["LO"]));
    let error = mint.register_condition(new).await.unwrap_err();
    assert_eq!(code(error), ErrorCode::UnsupportedCollateralUnit);
}

#[tokio::test]
async fn nested_creation_rejects_invalid_requests_without_charging() {
    let db = Arc::new(cdk_sqlite::mint::memory::empty().await.unwrap());
    let units = [(CurrencyUnit::Sat, 1), (CurrencyUnit::Msat, 1)];
    let mint = build_test_mint_with_units(db, &[9; 32], &units)
        .await
        .unwrap();
    set_max_depth(&mint, 2).await;
    let e_request = enum_request(&["PARTY_A", "PARTY_B"], "nested-e");
    let (e, e_roots) = register(&mint, &e_request).await;
    let c_request = numeric_request();
    let (_, c_roots) = register(&mint, &c_request).await;
    let f_request = enum_request(&["YES", "NO"], "nested-f");
    let (f, f_roots) = register(&mint, &f_request).await;
    let mut m_request = enum_request(&["YES", "NO"], "nested-m");
    m_request.collateral = Some("msat".to_string());
    let (_, m_roots) = register(&mint, &m_request).await;
    let hi = collection_id(&mint, &c_roots["HI"]).await;
    let e_hi = mint
        .register_condition(nested(&e_request, &hi, None))
        .await
        .unwrap();
    set_registration_fee(&mint, 0, 1).await;
    let fee = regular_proofs(&mint, 8).await;

    let mut msat_e = e_request.clone();
    msat_e.collateral = Some("msat".to_string());
    let mut no_precision = c_request.clone();
    no_precision.precision = None;
    let party_a = collection_id(&mint, &e_roots["PARTY_A"]).await;
    let party_a_hi = collection_id(&mint, &e_hi.keysets["PARTY_A"]).await;
    let unregistered = enum_request(&["PARTY_A", "PARTY_B"], "nested-unregistered");
    let cases = [
        (
            nested(&unregistered, &hi, None),
            ErrorCode::ConditionNotFound,
        ),
        (
            nested(&msat_e, &hi, None),
            ErrorCode::ConditionAlreadyExists,
        ),
        (
            nested(&no_precision, &party_a, None),
            ErrorCode::ConditionAlreadyExists,
        ),
        // An unknown parent, a parent of the same condition, a parent of
        // another unit, and depth 3 above max_depth 2.
        (
            nested(&e_request, &"ab".repeat(32), None),
            ErrorCode::InvalidParentCollectionOrDepth,
        ),
        (
            nested(&e_request, &party_a, None),
            ErrorCode::InvalidParentCollectionOrDepth,
        ),
        (
            nested(
                &e_request,
                &collection_id(&mint, &m_roots["YES"]).await,
                None,
            ),
            ErrorCode::InvalidParentCollectionOrDepth,
        ),
        (
            nested(&f_request, &party_a_hi, None),
            ErrorCode::InvalidParentCollectionOrDepth,
        ),
    ];
    for (request, expected) in cases {
        let error = mint
            .register_condition(with_fee(request, &fee))
            .await
            .unwrap_err();
        assert_eq!(code(error), expected);
        assert!(unspent(&mint, &fee).await);
    }

    // A recorded result of either condition refuses the request, also when
    // its keysets exist.
    let oracle = create_test_oracle();
    attest(&mint, &e, &create_oracle_witness(&oracle, "PARTY_A")).await;
    attest(&mint, &f, &create_oracle_witness(&oracle, "YES")).await;
    let f_yes = collection_id(&mint, &f_roots["YES"]).await;
    for request in [
        nested(&e_request, &hi, None),
        nested(&c_request, &f_yes, Some(&["HI"])),
    ] {
        let error = mint
            .register_condition(with_fee(request, &fee))
            .await
            .unwrap_err();
        assert_eq!(code(error), ErrorCode::ConvertNotPermitted);
        assert!(unspent(&mint, &fee).await);
    }
}

#[tokio::test]
async fn nested_creation_requires_a_keyset_without_each_component() {
    let mint = nested_test_mint().await;
    set_max_depth(&mint, 3).await;
    let mut requests = Vec::new();
    let mut x = Vec::new();
    for event in ["nested-a", "nested-b", "nested-c"] {
        let request = enum_request(&["X", "Y"], event);
        let (_, roots) = register(&mint, &request).await;
        x.push(collection_id(&mint, &roots["X"]).await);
        requests.push(request);
    }
    let create = |request: &RegisterConditionRequest, parent: &str| {
        mint.register_condition(nested(request, parent, Some(&["X"])))
    };
    let ab = create(&requests[0], &x[1]).await.unwrap().keysets["X"];
    let ab = collection_id(&mint, &ab).await;

    // A∧B exists, A∧C and B∧C do not.
    let error = create(&requests[2], &ab).await.unwrap_err();
    assert_eq!(code(error), ErrorCode::KeysetNotFound);
    create(&requests[0], &x[2]).await.unwrap();
    let error = create(&requests[2], &ab).await.unwrap_err();
    assert_eq!(code(error), ErrorCode::KeysetNotFound);
    create(&requests[1], &x[2]).await.unwrap();

    let abc = create(&requests[2], &ab).await.unwrap().keysets["X"];
    let components = mint
        .localstore()
        .get_conditional_keyset_components(&abc)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(components.len(), 3);
}

/// A stored keyset is used only when its ID is derived from its stored
/// components and those components are the ones of the collection.
#[tokio::test]
async fn nested_creation_refuses_a_stored_keyset_that_is_not_of_its_collection() {
    let mint = nested_test_mint().await;
    set_max_depth(&mint, 3).await;
    let mut requests = Vec::new();
    let mut x = Vec::new();
    let mut y = Vec::new();
    for event in ["nested-a", "nested-b", "nested-c"] {
        let request = enum_request(&["X", "Y"], event);
        let (_, roots) = register(&mint, &request).await;
        x.push(root_component(&mint, &roots["X"]).await);
        y.push(root_component(&mint, &roots["Y"]).await);
        requests.push(request);
    }
    let create = |request: &RegisterConditionRequest, parent: &str| {
        mint.register_condition(nested(request, parent, Some(&["X"])))
    };
    let count_keysets = || async {
        let page = mint.get_conditional_keysets(None, None, None).await;
        page.unwrap().keysets.len()
    };
    let keysets_before = count_keysets().await;

    // The rows of A∧B name the two X collections. The keyset ID is derived
    // for the two Y collections.
    let forged = store_mismatched_keyset(
        &mint,
        vec![y[0].clone(), y[1].clone()],
        vec![x[0].clone(), x[1].clone()],
    )
    .await;
    let ab = collection_id(&mint, &forged).await;
    // It is not a parent collection, and it is not the keyset of A∧B.
    let error = create(&requests[2], &ab).await.unwrap_err();
    assert_eq!(code(error), ErrorCode::InvalidParentCollectionOrDepth);
    let error = create(&requests[0], &x[1].outcome_collection_id)
        .await
        .unwrap_err();
    assert_eq!(code(error), ErrorCode::KeysetNotFound);

    // A keyset of C and one other condition: its ID is derived for their X
    // collections and it is stored under their collection ID. One of its rows
    // names a Y collection: the first row for A, the second row for B.
    for (other, changed) in [(0, 0), (1, 1)] {
        let mut pairs = [(&x[other], &y[other]), (&x[2], &y[2])];
        pairs.sort_by(|a, b| a.0.condition_id.cmp(&b.0.condition_id));
        let derived = vec![pairs[0].0.clone(), pairs[1].0.clone()];
        let mut rows = derived.clone();
        rows[changed] = pairs[changed].1.clone();
        let (prepared, id) = mint
            .prepare_nested_keyset(CurrencyUnit::Sat, derived)
            .await
            .unwrap();
        let mut tx = mint.localstore().begin_transaction().await.unwrap();
        tx.acquire_conditional_keyset_write_lock().await.unwrap();
        tx.add_nested_conditional_keyset(prepared.info, &id, &rows, unix_time())
            .await
            .unwrap();
        tx.commit().await.unwrap();
        mint.refresh_registered_keysets().await.unwrap();
        let error = create(&requests[other], &x[2].outcome_collection_id)
            .await
            .unwrap_err();
        assert_eq!(code(error), ErrorCode::KeysetNotFound);
    }

    // The refused requests create no keyset: only the three stored ones are new.
    assert_eq!(count_keysets().await, keysets_before + 3);
}

/// A request with a parent collection names at most 256 outcome collections.
#[tokio::test]
async fn nested_creation_takes_at_most_the_maximum_number_of_collections() {
    let mint = nested_test_mint().await;
    set_max_depth(&mint, 2).await;
    let names: Vec<String> = (0..23).map(|n| format!("O{n:02}")).collect();
    let outcomes: Vec<&str> = names.iter().map(String::as_str).collect();
    let wide = enum_request(&outcomes, "nested-wide");
    register(&mint, &wide).await;
    let (_, roots) = register(&mint, &enum_request(&["X", "Y"], "nested-parent")).await;
    let parent = collection_id(&mint, &roots["X"]).await;
    // The 253 pairs of the 23 outcomes, then four single outcomes.
    let mut collections = Vec::new();
    for (first, a) in names.iter().enumerate() {
        for b in &names[first + 1..] {
            collections.push(format!("{a}|{b}"));
        }
    }
    collections.extend(names[..4].iter().cloned());
    let request = |count: usize| {
        let mut request = nested(&wide, &parent, None);
        request.outcome_collections = Some(collections[..count].to_vec());
        request
    };

    let error = mint.register_condition(request(257)).await.unwrap_err();
    assert!(
        matches!(&error, Error::Custom(message) if message.contains("exceed maximum")),
        "{error:?}"
    );
    // 256 collections pass the limit. The first of them has no root keyset.
    let error = mint.register_condition(request(256)).await.unwrap_err();
    assert_eq!(code(error), ErrorCode::KeysetNotFound);
}

#[tokio::test]
async fn discovery_lists_a_nested_keyset_under_each_of_its_conditions() {
    let mint = nested_test_mint().await;
    set_max_depth(&mint, 2).await;
    let e_request = enum_request(&["PARTY_A", "PARTY_B"], "nested-e");
    let (e, _) = register(&mint, &e_request).await;
    let (c, c_roots) = register(&mint, &numeric_request()).await;
    let mut roots = Vec::new();
    for condition_id in [&e, &c] {
        roots.push(mint.get_condition(condition_id).await.unwrap().keysets);
    }
    let hi = collection_id(&mint, &c_roots["HI"]).await;
    let created = mint
        .register_condition(nested(&e_request, &hi, None))
        .await
        .unwrap();
    let nested_ids = created.keysets.values().copied().collect::<HashSet<_>>();

    for (condition_id, root_keysets) in [&e, &c].into_iter().zip(&roots) {
        assert_eq!(
            &mint.get_condition(condition_id).await.unwrap().keysets,
            root_keysets
        );
        let mut listed = Vec::new();
        let mut cursor = None;
        loop {
            let page = mint
                .get_conditional_keysets_page_with_condition(
                    None,
                    Some(3),
                    None,
                    cursor.as_deref(),
                    Some(condition_id.as_str()),
                )
                .await
                .unwrap();
            assert!(page.keysets.len() <= 3);
            listed.extend(page.keysets);
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(listed.len(), 4);
        for entry in &listed {
            match &entry.components {
                Some(components) => {
                    assert!(nested_ids.contains(&entry.id));
                    assert!(entry.condition_id.is_none() && entry.outcome_collection.is_none());
                    assert_eq!(
                        entry.outcome_collection_id,
                        collection_id(&mint, &entry.id).await
                    );
                    assert_eq!(components.len(), 2);
                    assert!(components[0].condition_id < components[1].condition_id);
                    assert!(components.iter().any(|c| &c.condition_id == condition_id));
                }
                None => assert_eq!(entry.condition_id.as_ref(), Some(condition_id)),
            }
        }
        assert!(nested_ids
            .iter()
            .all(|id| listed.iter().any(|entry| entry.id == *id)));
    }
}

#[tokio::test]
async fn identical_requests_at_the_same_time_create_one_keyset_and_charge_once() {
    let mint = nested_test_mint().await;
    set_max_depth(&mint, 2).await;
    let e_request = enum_request(&["PARTY_A", "PARTY_B"], "nested-e");
    let (_, e_roots) = register(&mint, &e_request).await;
    let c_request = numeric_request();
    let (_, c_roots) = register(&mint, &c_request).await;
    set_registration_fee(&mint, 0, 3).await;

    let fee = regular_proofs(&mint, 6).await;
    let hi = collection_id(&mint, &c_roots["HI"]).await;
    let request = with_fee(nested(&e_request, &hi, None), &fee);
    let (first, second) = tokio::join!(
        mint.register_condition(request.clone()),
        mint.register_condition(request)
    );
    assert_eq!(first.unwrap().keysets, second.unwrap().keysets);
    assert!(proof_states(&mint, &fee)
        .await
        .iter()
        .all(|state| *state == Some(State::Spent)));

    // A request whose keyset appears before its transaction writes and charges
    // nothing; the run from step 1 then returns that keyset.
    let fee = regular_proofs(&mint, 3).await;
    let party_a = collection_id(&mint, &e_roots["PARTY_A"]).await;
    let request = with_fee(nested(&c_request, &party_a, Some(&["LO"])), &fee);
    let parent = from_hex(&party_a).unwrap().try_into().unwrap();
    let stale = mint.plan_nested_keysets(&request, parent, 2).await.unwrap();
    let created = mint.register_condition(request.clone()).await.unwrap();
    assert!(mint.create_nested_keysets(stale).await.unwrap().is_none());
    let repeated = mint.register_condition(request).await.unwrap();
    assert_eq!(repeated.keysets, created.keysets);
    assert!(repeated.change.is_none());
}
