//! ConditionsDatabase tests (NUT-CTF)

use std::str::FromStr;

use bitcoin::bip32::DerivationPath;
use cashu::{CurrencyUnit, Id};

use crate::database::mint::{
    ConditionsDatabase, CtfSettlementReplay, CtfSettlementReplayDatabase, Database, Error,
    KeysDatabase, KeysetCondition, KeysetTotals, OutputConflictRecord,
};
use crate::mint::{MintKeySetInfo, Operation, StoredCondition, StoredConditionalKeyset};
use crate::nuts::nut_ctf::settlement::{CanonicalHash, CtfSettlementResponse, OutputConflictState};
use crate::nuts::nut_ctf::test_helpers::{
    create_numeric_oracle_witness, create_oracle_witness, create_test_oracle,
};
use crate::nuts::nut_ctf::{ConditionalKeySetInfo, NestedComponent};
use crate::nuts::{BlindSignature, BlindedMessage, Proof, SecretKey, State};
use crate::secret::Secret;
use crate::Amount;

/// Build a minimal conditional keyset info for tests. The amounts/derivation_path
/// values are arbitrary but syntactically valid.
fn test_conditional_keyset_info(
    id: Id,
    condition_id: &str,
    outcome_collection: &str,
    outcome_collection_id: &str,
) -> MintKeySetInfo {
    MintKeySetInfo {
        id,
        unit: CurrencyUnit::Sat,
        active: true,
        valid_from: 0,
        derivation_path: DerivationPath::from_str("m/0'/0'/0'").unwrap(),
        derivation_path_index: Some(0),
        amounts: vec![1, 2, 4, 8],
        input_fee_ppk: 0,
        final_expiry: None,
        issuer_version: None,
        condition_id: Some(condition_id.to_string()),
        outcome_collection: Some(outcome_collection.to_string()),
        outcome_collection_id: Some(outcome_collection_id.to_string()),
    }
}

fn test_condition(condition_id: &str) -> StoredCondition {
    StoredCondition {
        condition_id: condition_id.to_string(),
        threshold: 1,
        tags_json: r#"[["description","Test condition"]]"#.to_string(),
        announcements_json: r#"["deadbeef"]"#.to_string(),
        collateral: Some(CurrencyUnit::Sat),
        attestation_status: "pending".to_string(),
        winning_outcome: None,
        attested_at: None,
        oracle_sigs: None,
        created_at: 1000000,
        condition_type: "enum".to_string(),
        lo_bound: None,
        hi_bound: None,
        precision: None,
    }
}

/// Test add and get a condition
pub async fn add_and_get_condition<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error>,
{
    let condition = test_condition("aa".repeat(32).as_str());
    db.add_condition(condition.clone()).await.unwrap();

    let retrieved = db.get_condition(&condition.condition_id).await.unwrap();
    assert!(retrieved.is_some());
    let retrieved = retrieved.unwrap();
    assert_eq!(retrieved.condition_id, condition.condition_id);
    assert_eq!(retrieved.threshold, 1);
    assert_eq!(retrieved.attestation_status, "pending");
    assert!(retrieved.winning_outcome.is_none());
}

/// Test get_condition returns None for nonexistent condition
pub async fn get_nonexistent_condition<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error>,
{
    let result = db.get_condition("does_not_exist").await.unwrap();
    assert!(result.is_none());
}

/// Test acquiring a condition through the transaction locking API.
pub async fn get_condition_for_update<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error>,
{
    let condition = test_condition(&"ab".repeat(32));
    db.add_condition(condition.clone()).await.unwrap();

    let mut tx = db.begin_transaction().await.unwrap();
    let acquired = tx
        .get_condition_for_update(&condition.condition_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(acquired.condition_id, condition.condition_id);
    tx.commit().await.unwrap();
}

/// Test get_conditions returns multiple conditions
pub async fn get_conditions_multiple<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error>,
{
    let cond1 = test_condition(&"aa".repeat(32));
    let mut cond2 = test_condition(&"bb".repeat(32));
    cond2.tags_json = r#"[["description","Second condition"]]"#.to_string();

    db.add_condition(cond1).await.unwrap();
    db.add_condition(cond2).await.unwrap();

    let all = db.get_conditions(None, None, &[]).await.unwrap();
    assert_eq!(all.len(), 2);
}

/// Test get_conditions with since filter
pub async fn get_conditions_since<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error>,
{
    let mut cond1 = test_condition(&"c1".repeat(32));
    cond1.created_at = 1000;

    let mut cond2 = test_condition(&"c2".repeat(32));
    cond2.created_at = 2000;

    let mut cond3 = test_condition(&"c3".repeat(32));
    cond3.created_at = 3000;

    db.add_condition(cond1).await.unwrap();
    db.add_condition(cond2).await.unwrap();
    db.add_condition(cond3).await.unwrap();

    // No filter returns all
    let all = db.get_conditions(None, None, &[]).await.unwrap();
    assert_eq!(all.len(), 3);

    // since=2000 returns conditions with created_at >= 2000
    let filtered = db.get_conditions(Some(2000), None, &[]).await.unwrap();
    assert_eq!(filtered.len(), 2);

    // since=3000 returns only the latest
    let filtered = db.get_conditions(Some(3000), None, &[]).await.unwrap();
    assert_eq!(filtered.len(), 1);

    // since=4000 returns none
    let filtered = db.get_conditions(Some(4000), None, &[]).await.unwrap();
    assert!(filtered.is_empty());
}

/// Test updating condition attestation status
pub async fn update_condition_attestation<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error>,
{
    let cond = test_condition(&"cc".repeat(32));
    db.add_condition(cond.clone()).await.unwrap();

    db.update_condition_attestation(
        &cond.condition_id,
        "attested",
        Some("YES"),
        Some(2000000),
        &crate::nuts::nut_ctf::test_helpers::create_oracle_witness(
            &crate::nuts::nut_ctf::test_helpers::create_test_oracle(),
            "YES",
        )
        .oracle_sigs,
    )
    .await
    .unwrap();

    let updated = db.get_condition(&cond.condition_id).await.unwrap().unwrap();
    assert_eq!(updated.attestation_status, "attested");
    assert_eq!(updated.winning_outcome, Some("YES".to_string()));
    assert_eq!(updated.attested_at, Some(2000000));
}

/// Test add and get conditional keyset info
pub async fn add_and_get_conditional_keyset_info<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error> + KeysDatabase<Err = Error> + Sync,
{
    let cond = test_condition(&"dd".repeat(32));
    db.add_condition(cond.clone()).await.unwrap();

    let keyset_id = Id::from_str("00916bbf7ef91a36").unwrap();
    let info = test_conditional_keyset_info(keyset_id, &cond.condition_id, "YES", &"ee".repeat(32));
    <DB as KeysDatabase>::add_conditional_keyset(&db, info, 1000000)
        .await
        .unwrap();

    let keysets = db
        .get_conditional_keysets_for_condition(&cond.condition_id)
        .await
        .unwrap();
    assert_eq!(keysets.len(), 1);
    assert_eq!(keysets.get("YES"), Some(&keyset_id));
}

/// Test multiple outcome collections for the same condition
pub async fn get_conditional_keysets_multiple<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error> + KeysDatabase<Err = Error> + Sync,
{
    let cond = test_condition(&"ff".repeat(32));
    db.add_condition(cond.clone()).await.unwrap();

    let ks_yes = Id::from_str("00916bbf7ef91a36").unwrap();
    let ks_no = Id::from_str("009a1f293253e41e").unwrap();

    let info_yes =
        test_conditional_keyset_info(ks_yes, &cond.condition_id, "YES", &"e1".repeat(32));
    let info_no = test_conditional_keyset_info(ks_no, &cond.condition_id, "NO", &"e2".repeat(32));
    <DB as KeysDatabase>::add_conditional_keyset(&db, info_yes, 1000000)
        .await
        .unwrap();
    <DB as KeysDatabase>::add_conditional_keyset(&db, info_no, 1000001)
        .await
        .unwrap();

    let keysets = db
        .get_conditional_keysets_for_condition(&cond.condition_id)
        .await
        .unwrap();
    assert_eq!(keysets.len(), 2);
    assert_eq!(keysets.get("YES"), Some(&ks_yes));
    assert_eq!(keysets.get("NO"), Some(&ks_no));
}

/// Test that condition-scoped keyset reads preserve rotated history.
pub async fn get_conditional_keyset_infos_preserve_rotated_rows<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error> + KeysDatabase<Err = Error> + Sync,
{
    let condition = test_condition(&"f5".repeat(32));
    db.add_condition(condition.clone()).await.unwrap();

    let old_id = Id::from_str("001711afb1de20ce").unwrap();
    let new_id = Id::from_str("001711afb1de20cf").unwrap();
    let outcome_collection_id = "f6".repeat(32);
    for (id, active, expiry) in [(new_id, true, 3_000), (old_id, false, 2_000)] {
        let mut info = test_conditional_keyset_info(
            id,
            &condition.condition_id,
            "YES",
            &outcome_collection_id,
        );
        info.active = active;
        info.final_expiry = Some(expiry);
        <DB as KeysDatabase>::add_conditional_keyset(&db, info, 1_000)
            .await
            .unwrap();
    }

    let returned = db
        .get_conditional_keyset_infos_for_condition(&condition.condition_id)
        .await
        .unwrap();
    assert_eq!(returned.len(), 2);
    assert_eq!(
        returned
            .iter()
            .map(|keyset| (keyset.id, keyset.final_expiry))
            .collect::<Vec<_>>(),
        vec![(old_id, Some(2_000)), (new_id, Some(3_000))]
    );

    let active = db
        .get_conditional_keysets_for_condition(&condition.condition_id)
        .await
        .unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active.get("YES"), Some(&new_id));
}

/// Test that the public keyset cursor includes every row at its boundary.
pub async fn get_conditional_keysets_since_includes_boundary<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error> + KeysDatabase<Err = Error> + Sync,
{
    let condition = test_condition(&"f1".repeat(32));
    db.add_condition(condition.clone()).await.unwrap();
    let first = Id::from_str("001711afb1de20cb").unwrap();
    let second = Id::from_str("001711afb1de20cc").unwrap();

    for (id, outcome, outcome_id) in [
        (first, "YES", "f2".repeat(32)),
        (second, "NO", "f3".repeat(32)),
    ] {
        let info = test_conditional_keyset_info(id, &condition.condition_id, outcome, &outcome_id);
        <DB as KeysDatabase>::add_conditional_keyset(&db, info, 2_000)
            .await
            .unwrap();
    }

    let returned = db
        .get_all_conditional_keyset_infos(Some(2_000), None, None)
        .await
        .unwrap();
    assert_eq!(returned.len(), 2);
    assert!(returned.iter().any(|keyset| keyset.id == first));
    assert!(returned.iter().any(|keyset| keyset.id == second));
}

/// Condition filtering applies before pagination and keeps inactive history.
pub async fn conditional_keyset_condition_filter_is_scoped_before_pagination<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error> + KeysDatabase<Err = Error> + Sync,
{
    let selected_condition_id = "a7".repeat(32);
    let other_condition_id = "a8".repeat(32);
    db.add_condition(test_condition(&selected_condition_id))
        .await
        .unwrap();
    db.add_condition(test_condition(&other_condition_id))
        .await
        .unwrap();

    // These earlier unrelated rows would consume the first page if the
    // condition predicate were applied after pagination.
    for index in 1..=3 {
        let info = test_conditional_keyset_info(
            Id::from_str(&format!("00{index:014x}")).unwrap(),
            &other_condition_id,
            "OTHER",
            &format!("{index:064x}"),
        );
        <DB as KeysDatabase>::add_conditional_keyset(&db, info, 10 + index)
            .await
            .unwrap();
    }

    let selected = [
        (11_u64, "001711afb1de20ce", true),
        (12, "001711afb1de20cf", false),
        (13, "001711afb1de20d0", true),
    ];
    for (created_at, raw_id, active) in selected {
        let mut info = test_conditional_keyset_info(
            Id::from_str(raw_id).unwrap(),
            &selected_condition_id,
            "SELECTED",
            &format!("{created_at:064x}"),
        );
        info.active = active;
        <DB as KeysDatabase>::add_conditional_keyset(&db, info, created_at)
            .await
            .unwrap();
    }

    let first = db
        .get_conditional_keyset_infos_page_with_condition(
            None,
            Some(2),
            None,
            Some(&selected_condition_id),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        first
            .iter()
            .map(|row| row.id.to_string())
            .collect::<Vec<_>>(),
        ["001711afb1de20ce", "001711afb1de20cf"]
    );
    assert!(first[0].active);
    assert!(
        !first[1].active,
        "active=None must retain historical inactive rows"
    );

    let after = (first[1].registered_at, first[1].id.to_string());
    let second = db
        .get_conditional_keyset_infos_page_with_condition(
            None,
            Some(2),
            None,
            Some(&selected_condition_id),
            Some(&after),
        )
        .await
        .unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].id.to_string(), "001711afb1de20d0");

    let unknown = db
        .get_conditional_keyset_infos_page_with_condition(
            None,
            Some(2),
            None,
            Some(&"af".repeat(32)),
            None,
        )
        .await
        .unwrap();
    assert!(unknown.is_empty());

    let since_inactive = db
        .get_conditional_keyset_infos_page_with_condition(
            Some(12),
            Some(1),
            None,
            Some(&selected_condition_id),
            None,
        )
        .await
        .unwrap();
    assert_eq!(since_inactive.len(), 1);
    assert_eq!(since_inactive[0].id.to_string(), "001711afb1de20cf");
    assert!(!since_inactive[0].active);
}

/// Test that a settlement response and its completed operation commit atomically.
pub async fn ctf_settlement_replay_round_trip<DB>(db: DB)
where
    DB: Database<Error> + CtfSettlementReplayDatabase<Err = Error>,
{
    let digest = CanonicalHash::from_bytes([0x42; 32]);
    let response = CtfSettlementResponse {
        signatures: vec![Vec::new(), Vec::new()],
    };
    let operation = Operation::new_swap(Amount::ZERO, Amount::ZERO, Amount::ZERO);

    let mut orphan = db.begin_transaction().await.unwrap();
    assert!(orphan
        .add_ctf_settlement_replay(digest, operation.id(), &response)
        .await
        .is_err());
    orphan.rollback().await.unwrap();

    let mut transaction = db.begin_transaction().await.unwrap();
    transaction
        .add_completed_operation(&operation, &std::collections::HashMap::new())
        .await
        .unwrap();
    transaction
        .add_ctf_settlement_replay(digest, operation.id(), &response)
        .await
        .unwrap();
    assert_eq!(
        transaction.get_ctf_settlement_replay(digest).await.unwrap(),
        Some(CtfSettlementReplay::Committed(response.clone()))
    );
    transaction.commit().await.unwrap();

    assert_eq!(
        db.get_ctf_settlement_replay(digest).await.unwrap(),
        Some(CtfSettlementReplay::Committed(response))
    );
}

/// Test that a cutoff rejection commits without a completed swap operation.
pub async fn ctf_settlement_rejection_round_trip<DB>(db: DB)
where
    DB: Database<Error> + CtfSettlementReplayDatabase<Err = Error>,
{
    let digest = CanonicalHash::from_bytes([0x24; 32]);
    let cutoff = 1_723_456_789;
    let mut transaction = db.begin_transaction().await.unwrap();
    transaction
        .add_ctf_settlement_rejection(digest, cutoff)
        .await
        .unwrap();
    assert_eq!(
        transaction.get_ctf_settlement_replay(digest).await.unwrap(),
        Some(CtfSettlementReplay::RejectedAfterCutoff { cutoff })
    );
    transaction.commit().await.unwrap();

    assert_eq!(
        db.get_ctf_settlement_replay(digest).await.unwrap(),
        Some(CtfSettlementReplay::RejectedAfterCutoff { cutoff })
    );
}

/// Five outputs: pending, none, signed, none, signed.
fn test_output_conflict_record() -> OutputConflictRecord {
    OutputConflictRecord::from_states(&[
        Some(OutputConflictState::Pending),
        None,
        Some(OutputConflictState::Signed),
        None,
        Some(OutputConflictState::Signed),
    ])
    .expect("three conflicts")
}

/// Test that an output conflict record reads back as the terminal outcome of its digest.
pub async fn ctf_settlement_output_conflict_round_trip<DB>(db: DB)
where
    DB: Database<Error> + CtfSettlementReplayDatabase<Err = Error>,
{
    let record = test_output_conflict_record();
    assert_eq!(record.packed_states(), &[0b0010_0001, 0b0000_0010]);
    let digest = CanonicalHash::from_bytes([0x51; 32]);
    let cutoff = 1_723_456_789;
    let expected = CtfSettlementReplay::RejectedOutputConflict {
        record: record.clone(),
        cutoff,
    };
    let mut transaction = db.begin_transaction().await.unwrap();
    transaction
        .add_ctf_settlement_output_conflict(digest, &record, cutoff)
        .await
        .unwrap();
    assert_eq!(
        transaction.get_ctf_settlement_replay(digest).await.unwrap(),
        Some(expected.clone())
    );
    transaction.commit().await.unwrap();
    assert_eq!(
        db.get_ctf_settlement_replay(digest).await.unwrap(),
        Some(expected)
    );

    let mut duplicate = db.begin_transaction().await.unwrap();
    assert!(duplicate
        .add_ctf_settlement_output_conflict(digest, &record, cutoff)
        .await
        .is_err());
    duplicate.rollback().await.unwrap();
}

/// Test that the output state read tells a signed output from a pending one.
pub async fn ctf_output_states_distinguish_signed_and_pending<DB>(db: DB)
where
    DB: Database<Error>,
{
    let keyset_id = Id::from_str("001711afb1de20cb").unwrap();
    let pending = BlindedMessage::new(
        Amount::from(1u64),
        keyset_id,
        SecretKey::generate().public_key(),
    );
    let signed = SecretKey::generate().public_key();
    let unknown = SecretKey::generate().public_key();
    let operation = Operation::new_swap(Amount::ZERO, Amount::ZERO, Amount::ZERO);
    let mut transaction = db.begin_transaction().await.unwrap();
    transaction
        .add_blinded_messages(None, std::slice::from_ref(&pending), &operation)
        .await
        .unwrap();
    transaction
        .add_blind_signatures(
            &[signed],
            &[BlindSignature {
                amount: Amount::from(2u64),
                keyset_id,
                c: SecretKey::generate().public_key(),
                dleq: None,
            }],
            None,
        )
        .await
        .unwrap();
    transaction.commit().await.unwrap();

    let mut transaction = db.begin_transaction().await.unwrap();
    assert_eq!(
        transaction
            .get_ctf_output_states(&[unknown, signed, pending.blinded_secret])
            .await
            .unwrap(),
        vec![
            None,
            Some(OutputConflictState::Signed),
            Some(OutputConflictState::Pending)
        ]
    );
    assert!(transaction
        .get_ctf_output_states(&[])
        .await
        .unwrap()
        .is_empty());
    transaction.rollback().await.unwrap();
}

/// Test that cleanup deletes only expired output conflict records, oldest first, up to its limit.
pub async fn ctf_settlement_output_conflict_cleanup_is_bounded<DB>(db: DB)
where
    DB: Database<Error> + CtfSettlementReplayDatabase<Err = Error>,
{
    let record = test_output_conflict_record();
    let records = [
        (CanonicalHash::from_bytes([0x61; 32]), 100),
        (CanonicalHash::from_bytes([0x62; 32]), 200),
        (CanonicalHash::from_bytes([0x63; 32]), 300),
    ];
    let mut transaction = db.begin_transaction().await.unwrap();
    for (digest, cutoff) in records {
        transaction
            .add_ctf_settlement_output_conflict(digest, &record, cutoff)
            .await
            .unwrap();
    }
    transaction.commit().await.unwrap();

    // (expired_at, limit, deleted, digests that remain)
    let passes: [(u64, u64, u64, [bool; 3]); 3] = [
        (250, 1, 1, [false, true, true]),
        (200, 10, 1, [false, false, true]),
        (299, 10, 0, [false, false, true]),
    ];
    for (expired_at, limit, deleted, remaining) in passes {
        let mut transaction = db.begin_transaction().await.unwrap();
        assert_eq!(
            transaction
                .delete_expired_ctf_settlement_output_conflicts(expired_at, limit)
                .await
                .unwrap(),
            deleted,
            "expired_at={expired_at} limit={limit}"
        );
        transaction.commit().await.unwrap();
        for ((digest, _), remains) in records.iter().zip(remaining) {
            assert_eq!(
                db.get_ctf_settlement_replay(*digest)
                    .await
                    .unwrap()
                    .is_some(),
                remains,
                "expired_at={expired_at}: record {digest}"
            );
        }
    }
}

/// Test that the record count excludes exactly the records that cleanup can delete.
pub async fn ctf_settlement_output_conflict_count_excludes_expired_records<DB>(db: DB)
where
    DB: Database<Error> + CtfSettlementReplayDatabase<Err = Error>,
{
    let record = test_output_conflict_record();
    let mut transaction = db.begin_transaction().await.unwrap();
    assert_eq!(
        transaction
            .count_ctf_settlement_output_conflicts(0)
            .await
            .unwrap(),
        0
    );
    for (byte, cutoff) in [(0x71, 100), (0x72, 200), (0x73, 200), (0x74, 300)] {
        transaction
            .add_ctf_settlement_output_conflict(
                CanonicalHash::from_bytes([byte; 32]),
                &record,
                cutoff,
            )
            .await
            .unwrap();
    }
    // A transaction counts its own records.
    assert_eq!(
        transaction
            .count_ctf_settlement_output_conflicts(0)
            .await
            .unwrap(),
        4
    );
    transaction.commit().await.unwrap();

    for (expired_at, live) in [(99, 4), (100, 3), (199, 3), (200, 1), (299, 1), (300, 0)] {
        let mut transaction = db.begin_transaction().await.unwrap();
        assert_eq!(
            transaction
                .count_ctf_settlement_output_conflicts(expired_at)
                .await
                .unwrap(),
            live,
            "expired_at={expired_at}"
        );
        assert_eq!(
            transaction
                .delete_expired_ctf_settlement_output_conflicts(expired_at, 10)
                .await
                .unwrap(),
            4 - live,
            "expired_at={expired_at}"
        );
        transaction.rollback().await.unwrap();
    }
}

/// Test that only expired cutoff rejections are deleted, oldest first, up to the limit, and that
/// the count excludes exactly the rejections that cleanup can delete.
///
/// A committed outcome and an output conflict record do not count and stay.
pub async fn ctf_settlement_rejection_cleanup_is_bounded_and_keeps_commits<DB>(db: DB)
where
    DB: Database<Error> + CtfSettlementReplayDatabase<Err = Error>,
{
    let committed = CanonicalHash::from_bytes([0x81; 32]);
    let response = CtfSettlementResponse {
        signatures: vec![Vec::new(), Vec::new()],
    };
    let operation = Operation::new_swap(Amount::ZERO, Amount::ZERO, Amount::ZERO);
    let conflict = CanonicalHash::from_bytes([0x82; 32]);
    let rejections = [
        (CanonicalHash::from_bytes([0x91; 32]), 100),
        (CanonicalHash::from_bytes([0x92; 32]), 200),
        (CanonicalHash::from_bytes([0x93; 32]), 200),
        (CanonicalHash::from_bytes([0x94; 32]), 300),
    ];
    let mut transaction = db.begin_transaction().await.unwrap();
    assert_eq!(
        transaction
            .count_ctf_settlement_rejections(0)
            .await
            .unwrap(),
        0
    );
    transaction
        .add_completed_operation(&operation, &std::collections::HashMap::new())
        .await
        .unwrap();
    transaction
        .add_ctf_settlement_replay(committed, operation.id(), &response)
        .await
        .unwrap();
    transaction
        .add_ctf_settlement_output_conflict(conflict, &test_output_conflict_record(), 100)
        .await
        .unwrap();
    for (digest, cutoff) in rejections {
        transaction
            .add_ctf_settlement_rejection(digest, cutoff)
            .await
            .unwrap();
    }
    // A transaction counts its own rejections.
    assert_eq!(
        transaction
            .count_ctf_settlement_rejections(0)
            .await
            .unwrap(),
        4
    );
    transaction.commit().await.unwrap();

    for (expired_at, live) in [(99, 4), (100, 3), (199, 3), (200, 1), (299, 1), (300, 0)] {
        let mut transaction = db.begin_transaction().await.unwrap();
        assert_eq!(
            transaction
                .count_ctf_settlement_rejections(expired_at)
                .await
                .unwrap(),
            live,
            "expired_at={expired_at}"
        );
        assert_eq!(
            transaction
                .delete_expired_ctf_settlement_rejections(expired_at, 10)
                .await
                .unwrap(),
            4 - live,
            "expired_at={expired_at}"
        );
        transaction.rollback().await.unwrap();
    }

    // (expired_at, limit, deleted, rejections that remain)
    let passes: [(u64, u64, u64, u64); 4] = [
        (u64::MAX >> 1, 1, 1, 3),
        (199, 10, 0, 3),
        (200, 10, 2, 1),
        (u64::MAX >> 1, 10, 1, 0),
    ];
    for (expired_at, limit, deleted, remaining) in passes {
        let mut transaction = db.begin_transaction().await.unwrap();
        assert_eq!(
            transaction
                .delete_expired_ctf_settlement_rejections(expired_at, limit)
                .await
                .unwrap(),
            deleted,
            "expired_at={expired_at} limit={limit}"
        );
        transaction.commit().await.unwrap();
        // The oldest rejections go first, and each one that remains still reads back.
        let mut read = Vec::new();
        for (digest, _) in rejections {
            read.push(db.get_ctf_settlement_replay(digest).await.unwrap());
        }
        assert_eq!(read.iter().flatten().count() as u64, remaining);
        assert_eq!(
            read.iter().skip_while(|record| record.is_none()).count() as u64,
            remaining,
            "{read:?}"
        );
    }
    assert_eq!(
        db.get_ctf_settlement_replay(committed).await.unwrap(),
        Some(CtfSettlementReplay::Committed(response))
    );
    assert!(matches!(
        db.get_ctf_settlement_replay(conflict).await.unwrap(),
        Some(CtfSettlementReplay::RejectedOutputConflict { .. })
    ));
}

/// Test get_condition_for_keyset lookup by keyset_id
pub async fn get_condition_for_keyset<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error> + KeysDatabase<Err = Error> + Sync,
{
    let cond = test_condition(&"a1".repeat(32));
    db.add_condition(cond.clone()).await.unwrap();

    let keyset_id = Id::from_str("00916bbf7ef91a36").unwrap();
    let oc_id = "b1".repeat(32);
    let info = test_conditional_keyset_info(keyset_id, &cond.condition_id, "YES", &oc_id);
    <DB as KeysDatabase>::add_conditional_keyset(&db, info, 1000000)
        .await
        .unwrap();

    let result = db.get_condition_for_keyset(&keyset_id).await.unwrap();
    assert!(result.is_some());
    let (cid, oc, ocid) = result.unwrap();
    assert_eq!(cid, cond.condition_id);
    assert_eq!(oc, "YES");
    assert_eq!(ocid, oc_id);
}

/// Test get_condition_for_keyset returns None for nonexistent keyset
pub async fn get_condition_for_keyset_nonexistent<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error>,
{
    let keyset_id = Id::from_str("009a1f293253e41e").unwrap();
    let result = db.get_condition_for_keyset(&keyset_id).await.unwrap();
    assert!(result.is_none());
}

/// Test that the keyset totals join each keyset with its own condition.
pub async fn get_keyset_totals_joins_conditions<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error> + KeysDatabase<Err = Error> + Sync,
{
    assert!(db.get_keyset_totals().await.unwrap().is_empty());

    let pending = test_condition(&"a1".repeat(32));
    let resolved = test_condition(&"a2".repeat(32));
    let mut numeric = test_condition(&"a3".repeat(32));
    numeric.condition_type = "numeric".to_string();
    numeric.lo_bound = Some(0);
    numeric.hi_bound = Some(100);
    numeric.precision = Some(0);
    for condition in [&pending, &resolved, &numeric] {
        db.add_condition(condition.clone()).await.unwrap();
    }
    let oracle = create_test_oracle();
    for (condition, winner, witness) in [
        (&resolved, "YES", create_oracle_witness(&oracle, "YES")),
        (
            &numeric,
            "50",
            create_numeric_oracle_witness(&oracle, 50, 10, false, 2),
        ),
    ] {
        assert!(db
            .update_condition_attestation(
                &condition.condition_id,
                "attested",
                Some(winner),
                Some(2_000_000),
                &witness.oracle_sigs,
            )
            .await
            .unwrap());
    }

    let regular = Id::from_str("001711afb1de20c1").unwrap();
    let pending_yes = Id::from_str("001711afb1de20c2").unwrap();
    let pending_rest = Id::from_str("001711afb1de20c3").unwrap();
    let resolved_yes = Id::from_str("001711afb1de20c4").unwrap();
    let numeric_hi = Id::from_str("001711afb1de20c5").unwrap();
    let without_tokens = Id::from_str("001711afb1de20c6").unwrap();
    for (byte, (id, condition, collection)) in [
        (pending_yes, &pending, "A"),
        (pending_rest, &pending, "B|C"),
        (resolved_yes, &resolved, "YES"),
        (numeric_hi, &numeric, "HI"),
        (without_tokens, &resolved, "NO"),
    ]
    .into_iter()
    .enumerate()
    {
        let info = test_conditional_keyset_info(
            id,
            &condition.condition_id,
            collection,
            &format!("b{byte}").repeat(32),
        );
        <DB as KeysDatabase>::add_conditional_keyset(&db, info, 1_000_000)
            .await
            .unwrap();
    }

    let mut transaction = Database::begin_transaction(&db).await.unwrap();
    for (keyset_id, amount) in [
        (regular, 100),
        (pending_yes, 10),
        (pending_yes, 1),
        (pending_rest, 20),
        (resolved_yes, 30),
        (numeric_hi, 40),
    ] {
        transaction
            .add_blind_signatures(
                &[SecretKey::generate().public_key()],
                &[BlindSignature {
                    amount: Amount::from(amount),
                    keyset_id,
                    c: SecretKey::generate().public_key(),
                    dleq: None,
                }],
                None,
            )
            .await
            .unwrap();
    }
    let spent = vec![Proof::new(
        Amount::from(12),
        resolved_yes,
        Secret::generate(),
        SecretKey::generate().public_key(),
    )];
    let mut spent = transaction
        .add_proofs(
            spent,
            None,
            &Operation::new_swap(Amount::ZERO, Amount::ZERO, Amount::ZERO),
        )
        .await
        .unwrap();
    for state in [State::Pending, State::Spent] {
        transaction
            .update_proofs_state(&mut spent, state)
            .await
            .unwrap();
    }
    transaction.commit().await.unwrap();

    let bound = |condition: &StoredCondition, collection: &str, winning_outcome: Option<&str>| {
        Some(KeysetCondition {
            condition_id: condition.condition_id.clone(),
            outcome_collection: collection.to_string(),
            winning_outcome: winning_outcome.map(ToString::to_string),
        })
    };
    let mut totals = db.get_keyset_totals().await.unwrap();
    totals.sort_by_key(|totals| totals.keyset_id);
    assert_eq!(
        totals,
        [
            (regular, 100, 0, None),
            (pending_yes, 11, 0, bound(&pending, "A", None)),
            (pending_rest, 20, 0, bound(&pending, "B|C", None)),
            (resolved_yes, 30, 12, bound(&resolved, "YES", Some("YES"))),
            // The result of a numeric condition is not an outcome.
            (numeric_hi, 40, 0, bound(&numeric, "HI", None)),
        ]
        .map(|(keyset_id, issued, redeemed, condition)| KeysetTotals {
            keyset_id,
            issued: Amount::from(issued),
            redeemed: Amount::from(redeemed),
            condition,
        })
    );
}

/// Test get_conditions with limit parameter
pub async fn get_conditions_limit<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error>,
{
    let mut cond1 = test_condition(&"l1".repeat(32));
    cond1.created_at = 1000;
    let mut cond2 = test_condition(&"l2".repeat(32));
    cond2.created_at = 2000;
    let mut cond3 = test_condition(&"l3".repeat(32));
    cond3.created_at = 3000;

    db.add_condition(cond1).await.unwrap();
    db.add_condition(cond2).await.unwrap();
    db.add_condition(cond3).await.unwrap();

    // limit=1 returns only 1 condition
    let limited = db.get_conditions(None, Some(1), &[]).await.unwrap();
    assert_eq!(limited.len(), 1);

    // limit=2 returns 2 conditions
    let limited = db.get_conditions(None, Some(2), &[]).await.unwrap();
    assert_eq!(limited.len(), 2);

    // No limit returns all
    let all = db.get_conditions(None, None, &[]).await.unwrap();
    assert_eq!(all.len(), 3);
}

/// Test get_conditions with status filter
pub async fn get_conditions_status_filter<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error>,
{
    let mut cond1 = test_condition(&"s1".repeat(32));
    cond1.created_at = 1000;
    let mut cond2 = test_condition(&"s2".repeat(32));
    cond2.created_at = 2000;

    db.add_condition(cond1.clone()).await.unwrap();
    db.add_condition(cond2.clone()).await.unwrap();

    // Attest second condition
    db.update_condition_attestation(
        &cond2.condition_id,
        "attested",
        Some("YES"),
        Some(3000),
        &crate::nuts::nut_ctf::test_helpers::create_oracle_witness(
            &crate::nuts::nut_ctf::test_helpers::create_test_oracle(),
            "YES",
        )
        .oracle_sigs,
    )
    .await
    .unwrap();

    // Filter by pending only
    let pending = db
        .get_conditions(None, None, &["pending".to_string()])
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].attestation_status, "pending");

    // Filter by attested only
    let attested = db
        .get_conditions(None, None, &["attested".to_string()])
        .await
        .unwrap();
    assert_eq!(attested.len(), 1);
    assert_eq!(attested[0].attestation_status, "attested");

    // Filter by both returns all
    let both = db
        .get_conditions(None, None, &["pending".to_string(), "attested".to_string()])
        .await
        .unwrap();
    assert_eq!(both.len(), 2);
}

/// Test get_conditions returns results in ascending order by created_at
pub async fn get_conditions_ascending_order<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error>,
{
    let mut cond1 = test_condition(&"o1".repeat(32));
    cond1.created_at = 3000;
    let mut cond2 = test_condition(&"o2".repeat(32));
    cond2.created_at = 1000;
    let mut cond3 = test_condition(&"o3".repeat(32));
    cond3.created_at = 2000;

    // Insert out of order
    db.add_condition(cond1).await.unwrap();
    db.add_condition(cond2).await.unwrap();
    db.add_condition(cond3).await.unwrap();

    let all = db.get_conditions(None, None, &[]).await.unwrap();
    assert_eq!(all.len(), 3);
    assert!(
        all[0].created_at <= all[1].created_at && all[1].created_at <= all[2].created_at,
        "conditions should be sorted ascending by created_at"
    );
}

/// Conditional keysets share the epoch and rollback boundary with condition writes.
pub async fn conditional_keyset_epoch_transaction<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error> + KeysDatabase<Err = Error> + Sync,
{
    let condition = test_condition(&"ab".repeat(32));
    let id = Id::from_str("009a1f293253e41e").unwrap();
    let info = test_conditional_keyset_info(id, &condition.condition_id, "YES", &"cd".repeat(32));
    let before = db.keysets_epoch().await.unwrap();
    let mut tx = Database::begin_transaction(&db).await.unwrap();
    tx.acquire_conditional_keyset_write_lock().await.unwrap();
    tx.add_condition(condition.clone()).await.unwrap();
    tx.add_conditional_keyset(info.clone(), 1).await.unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(before, db.keysets_epoch().await.unwrap());
    assert!(db
        .get_condition(&condition.condition_id)
        .await
        .unwrap()
        .is_none());
    assert!(db
        .get_all_conditional_mint_keyset_infos()
        .await
        .unwrap()
        .is_empty());

    let mut tx = Database::begin_transaction(&db).await.unwrap();
    tx.acquire_conditional_keyset_write_lock().await.unwrap();
    tx.add_condition(condition).await.unwrap();
    tx.add_conditional_keyset(info.clone(), 1).await.unwrap();
    tx.commit().await.unwrap();
    let committed = db.keysets_epoch().await.unwrap();
    assert_eq!(committed, before + 1);
    let mut keys = KeysDatabase::begin_transaction(&db).await.unwrap();
    assert!(keys.get_keyset_infos().await.unwrap().is_empty());
    assert_eq!(
        keys.get_all_conditional_mint_keyset_infos().await.unwrap()[0].id,
        id
    );
    keys.commit().await.unwrap();

    let mut inactive = info;
    inactive.active = false;
    KeysDatabase::add_conditional_keyset(&db, inactive, 1)
        .await
        .unwrap();
    assert_eq!(db.keysets_epoch().await.unwrap(), committed + 1);
    assert!(!db.get_all_conditional_mint_keyset_infos().await.unwrap()[0].active);
}

fn test_component(condition_id: &str, outcome_collection_id: &str) -> NestedComponent {
    NestedComponent {
        condition_id: condition_id.to_string(),
        outcome_collection: "YES".to_string(),
        outcome_collection_id: outcome_collection_id.to_string(),
    }
}

/// Register two conditions with one root keyset each and return their
/// components in ascending condition ID order.
async fn add_two_root_keysets<DB>(db: &DB) -> [NestedComponent; 2]
where
    DB: Database<Error> + ConditionsDatabase<Err = Error> + KeysDatabase<Err = Error> + Sync,
{
    let components = [
        test_component(&"5a".repeat(32), &"6a".repeat(32)),
        test_component(&"5b".repeat(32), &"6b".repeat(32)),
    ];
    for (component, id) in components
        .iter()
        .zip(["001711afb1de20e1", "001711afb1de20e2"])
    {
        db.add_condition(test_condition(&component.condition_id))
            .await
            .unwrap();
        let info = test_conditional_keyset_info(
            Id::from_str(id).unwrap(),
            &component.condition_id,
            &component.outcome_collection,
            &component.outcome_collection_id,
        );
        <DB as KeysDatabase>::add_conditional_keyset(db, info, 1_000)
            .await
            .unwrap();
    }
    components
}

/// The discovery entry of a nested keyset: its components in place of a
/// condition and a collection string.
fn assert_nested_entry(
    entry: &ConditionalKeySetInfo,
    id: Id,
    nested_collection_id: &str,
    components: &[NestedComponent],
) {
    assert_eq!(entry.id, id);
    assert_eq!(entry.outcome_collection_id, nested_collection_id);
    assert_eq!(entry.components.as_deref(), Some(components));
    assert!(entry.condition_id.is_none() && entry.outcome_collection.is_none());
}

/// A nested keyset has its components, is found by its collection ID, keeps
/// its legacy triple, stays out of every per-condition root view, and is
/// listed by discovery with its components.
pub async fn nested_conditional_keyset_round_trip<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error> + KeysDatabase<Err = Error> + Sync,
{
    let components = add_two_root_keysets(&db).await;
    let root_id = Id::from_str("001711afb1de20e1").unwrap();
    let nested_id = Id::from_str("001711afb1de20e3").unwrap();
    let nested_collection_id = "7a".repeat(32);
    let info = test_conditional_keyset_info(nested_id, "ignored", "ignored", "ignored");
    let mut tx = Database::begin_transaction(&db).await.unwrap();
    tx.add_nested_conditional_keyset(info, &nested_collection_id, &components, 2_000)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    assert_eq!(
        db.get_conditional_keyset_components(&nested_id)
            .await
            .unwrap(),
        Some(components.to_vec())
    );
    assert_eq!(
        db.get_conditional_keyset_components(&root_id)
            .await
            .unwrap(),
        Some(vec![components[0].clone()])
    );
    let regular_id = Id::from_str("001711afb1de20e4").unwrap();
    let mut regular = test_conditional_keyset_info(regular_id, "", "", "");
    regular.condition_id = None;
    regular.outcome_collection = None;
    regular.outcome_collection_id = None;
    let mut keys = KeysDatabase::begin_transaction(&db).await.unwrap();
    keys.add_keyset_info(regular).await.unwrap();
    keys.commit().await.unwrap();
    assert_eq!(
        db.get_conditional_keyset_components(&regular_id)
            .await
            .unwrap(),
        None
    );

    assert_eq!(
        db.get_conditional_keyset_by_collection_id(&nested_collection_id)
            .await
            .unwrap(),
        Some(StoredConditionalKeyset {
            keyset_id: nested_id,
            unit: CurrencyUnit::Sat,
            depth: 2,
            components: components.to_vec(),
        })
    );
    let root = db
        .get_conditional_keyset_by_collection_id(&components[0].outcome_collection_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (root.keyset_id, root.depth, root.components),
        (root_id, 1, vec![components[0].clone()])
    );
    assert!(db
        .get_conditional_keyset_by_collection_id(&"7f".repeat(32))
        .await
        .unwrap()
        .is_none());

    for component in &components {
        let map = db
            .get_conditional_keysets_for_condition(&component.condition_id)
            .await
            .unwrap();
        assert_eq!(map.len(), 1);
        assert!(!map.values().any(|id| *id == nested_id));
        let infos = db
            .get_conditional_keyset_infos_for_condition(&component.condition_id)
            .await
            .unwrap();
        assert_eq!(infos.len(), 1);
        assert_ne!(infos[0].id, nested_id);
        // Discovery scoped to either condition lists the root and the nested keyset.
        let listed = db
            .get_conditional_keyset_infos_page_with_condition(
                None,
                None,
                None,
                Some(&component.condition_id),
                None,
            )
            .await
            .unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(
            listed[0].condition_id.as_ref(),
            Some(&component.condition_id)
        );
        assert!(listed[0].components.is_none());
        assert_nested_entry(&listed[1], nested_id, &nested_collection_id, &components);
    }
    let condition_ids = components
        .iter()
        .map(|component| component.condition_id.clone())
        .collect::<Vec<_>>();
    let maps = db
        .get_conditional_keysets_for_conditions(&condition_ids)
        .await
        .unwrap();
    let root_ids = ["001711afb1de20e1", "001711afb1de20e2"];
    assert_eq!(maps.len(), 2);
    for (component, id) in components.iter().zip(root_ids) {
        let expected =
            std::collections::HashMap::from([("YES".to_string(), Id::from_str(id).unwrap())]);
        assert_eq!(maps.get(&component.condition_id), Some(&expected));
    }
    // A transaction finds the same keysets by collection ID.
    let mut tx = Database::begin_transaction(&db).await.unwrap();
    for (collection_id, expected) in [
        (nested_collection_id.clone(), Some((nested_id, 2))),
        (
            components[1].outcome_collection_id.clone(),
            Some((Id::from_str(root_ids[1]).unwrap(), 1)),
        ),
        ("7f".repeat(32), None),
    ] {
        let found = tx
            .get_conditional_keyset_by_collection_id(&collection_id)
            .await
            .unwrap();
        assert_eq!(
            found.map(|keyset| (keyset.keyset_id, keyset.depth)),
            expected
        );
    }
    tx.rollback().await.unwrap();
    let listed = db
        .get_all_conditional_keyset_infos(None, None, None)
        .await
        .unwrap();
    assert_eq!(listed.len(), 3);
    assert!(listed[..2]
        .iter()
        .all(|keyset| keyset.components.is_none() && keyset.condition_id.is_some()));
    assert_nested_entry(&listed[2], nested_id, &nested_collection_id, &components);

    assert_eq!(
        db.get_condition_for_keyset(&nested_id).await.unwrap(),
        Some((
            components[0].condition_id.clone(),
            components[0].outcome_collection.clone(),
            nested_collection_id,
        ))
    );
    assert!(db
        .get_all_conditional_mint_keyset_infos()
        .await
        .unwrap()
        .iter()
        .any(|keyset| keyset.id == nested_id));
}

/// Nested keyset insertion rejects invalid component lists.
pub async fn nested_conditional_keyset_rejects_invalid_components<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error> + KeysDatabase<Err = Error> + Sync,
{
    let [first, second] = add_two_root_keysets(&db).await;
    let nested_id = Id::from_str("001711afb1de20e3").unwrap();
    let unregistered = test_component(&"5c".repeat(32), &"6c".repeat(32));
    let valid_id = "7a".repeat(32);
    // IDs that are not 64 lowercase hexadecimal characters. An uppercase
    // first condition ID would sort before the second one as a string.
    let upper = test_component(&"5A".repeat(32), &first.outcome_collection_id);
    let short_collection = test_component(&second.condition_id, &"6b".repeat(31));
    let non_hex_collection = test_component(&second.condition_id, &"zz".repeat(32));
    for (components, nested_collection_id) in [
        (vec![first.clone()], &valid_id),
        (vec![second.clone(), first.clone()], &valid_id),
        (vec![first.clone(), first.clone()], &valid_id),
        (vec![first.clone(), second.clone(), unregistered], &valid_id),
        (vec![upper, second.clone()], &valid_id),
        (vec![first.clone(), short_collection], &valid_id),
        (vec![first.clone(), non_hex_collection], &valid_id),
        (vec![first.clone(), second.clone()], &"7A".repeat(32)),
        (vec![first.clone(), second.clone()], &"7a".repeat(33)),
    ] {
        let info = test_conditional_keyset_info(nested_id, "", "", "");
        let mut tx = Database::begin_transaction(&db).await.unwrap();
        let result = tx
            .add_nested_conditional_keyset(info, nested_collection_id, &components, 2_000)
            .await;
        tx.rollback().await.unwrap();
        assert!(
            result.is_err(),
            "accepted {components:?} {nested_collection_id}"
        );
    }
    assert!(db
        .get_conditional_keyset_components(&nested_id)
        .await
        .unwrap()
        .is_none());
}

/// A nested keyset is inserted only under a new keyset ID, and a root keyset
/// write never changes a nested row.
pub async fn nested_conditional_keyset_ids_are_never_overwritten<DB>(db: DB)
where
    DB: Database<Error> + ConditionsDatabase<Err = Error> + KeysDatabase<Err = Error> + Sync,
{
    let components = add_two_root_keysets(&db).await;
    let root_id = Id::from_str("001711afb1de20e1").unwrap();
    let nested_id = Id::from_str("001711afb1de20e3").unwrap();
    let nested_collection_id = "7a".repeat(32);
    let add_nested = |id: Id, collection_id: String| {
        let components = components.clone();
        let db = &db;
        async move {
            let info = test_conditional_keyset_info(id, "", "", "");
            let mut tx = Database::begin_transaction(db).await.unwrap();
            let result = tx
                .add_nested_conditional_keyset(info, &collection_id, &components, 2_000)
                .await;
            match result {
                Ok(()) => tx.commit().await.unwrap(),
                Err(_) => tx.rollback().await.unwrap(),
            }
            result
        }
    };
    add_nested(nested_id, nested_collection_id.clone())
        .await
        .unwrap();

    // The ID of a root keyset or of the nested keyset cannot be inserted again.
    assert!(add_nested(root_id, "7b".repeat(32)).await.is_err());
    assert!(add_nested(nested_id, "7c".repeat(32)).await.is_err());
    assert_eq!(
        db.get_conditional_keyset_components(&root_id)
            .await
            .unwrap(),
        Some(vec![components[0].clone()])
    );

    // A root write with the nested ID fails and leaves the nested row as it was.
    let root_write = test_conditional_keyset_info(
        nested_id,
        &components[0].condition_id,
        "NO",
        &"6f".repeat(32),
    );
    assert!(
        <DB as KeysDatabase>::add_conditional_keyset(&db, root_write, 3_000)
            .await
            .is_err()
    );
    assert_eq!(
        db.get_conditional_keyset_by_collection_id(&nested_collection_id)
            .await
            .unwrap(),
        Some(StoredConditionalKeyset {
            keyset_id: nested_id,
            unit: CurrencyUnit::Sat,
            depth: 2,
            components: components.to_vec(),
        })
    );
    assert!(db
        .get_conditional_keyset_by_collection_id(&"6f".repeat(32))
        .await
        .unwrap()
        .is_none());

    // A root write still updates a root row.
    let mut inactive = test_conditional_keyset_info(
        root_id,
        &components[0].condition_id,
        &components[0].outcome_collection,
        &components[0].outcome_collection_id,
    );
    inactive.active = false;
    <DB as KeysDatabase>::add_conditional_keyset(&db, inactive, 1_000)
        .await
        .unwrap();
    assert!(db
        .get_conditional_keyset_by_collection_id(&components[0].outcome_collection_id)
        .await
        .unwrap()
        .is_none());
}
