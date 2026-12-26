//! The mint completes a request when its client goes away.
//!
//! The server drops the future of a request when its connection ends. This test
//! drops it at the first point where it waits. The client must then get all
//! signatures from a restore, without a second request.

use std::future::Future;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::Router;
use cdk::amount::SplitTarget;
use cdk::dhke::construct_proofs;
use cdk::mint::{Mint, MintBuilder, UnitConfig};
use cdk::nuts::nut_ctf::test_helpers::{
    create_oracle_witness, create_test_announcement, create_test_oracle,
};
use cdk::nuts::nut_ctf::{NutCtfSettings, RegisterConditionRequest, RegistrationFeeSetting};
use cdk::nuts::{CurrencyUnit, Id, PreMintSecrets, Proofs};
use serde_json::{json, Value};
use tower::ServiceExt;

const AMOUNT: u64 = 100;

fn premint(keyset: Id) -> PreMintSecrets {
    let amounts = (0..32).map(|index| 1u64 << index).collect::<Vec<_>>();
    PreMintSecrets::random(
        keyset,
        AMOUNT.into(),
        &SplitTarget::default(),
        &(0, amounts).into(),
    )
    .unwrap()
}

async fn proofs(mint: &Mint, keyset: Id) -> Proofs {
    let premint = premint(keyset);
    let signatures = mint.blind_sign(premint.blinded_messages()).await.unwrap();
    let keys = mint.keyset_pubkeys(&keyset).unwrap().keysets[0]
        .keys
        .clone();
    construct_proofs(signatures, premint.rs(), premint.secrets(), &keys).unwrap()
}

async fn send(router: &Router, path: &str, body: &Value) -> (StatusCode, Value) {
    let request = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

async fn assert_completes_without_its_client(mint: &Arc<Mint>, path: &str, inputs: Id) {
    let router = crate::create_mint_router(mint.clone(), Vec::new())
        .await
        .unwrap();
    let regular = mint.get_active_keysets()[&CurrencyUnit::Sat];
    let outputs = premint(regular).blinded_messages();
    let body = json!({ "inputs": proofs(mint, inputs).await, "outputs": outputs });

    let mut request = Box::pin(send(&router, path, &body));
    let answer = std::future::poll_fn(|cx| Poll::Ready(request.as_mut().poll(cx))).await;
    assert!(answer.is_pending(), "The request ended before the drop");
    drop(request);

    let restore = json!({ "outputs": outputs });
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (status, restored) = send(&router, "/v1/restore", &restore).await;
            assert_eq!(status, StatusCode::OK, "{restored}");
            if restored["signatures"].as_array().unwrap().len() == outputs.len() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{path}: the mint did not complete the request"));
}

#[tokio::test]
async fn swap_and_redemption_complete_without_their_client() {
    let db = Arc::new(cdk_sqlite::mint::memory::empty().await.unwrap());
    let mut builder = MintBuilder::new(db.clone());
    let unit = UnitConfig {
        amounts: (0..32).map(|index| 1u64 << index).collect(),
        input_fee_ppk: 0,
    };
    builder.configure_unit(CurrencyUnit::Sat, unit).unwrap();
    let mint = Arc::new(builder.build_with_seed(db, &[8; 64]).await.unwrap());
    let mut info = mint.mint_info().await.unwrap();
    info.nuts.nut_ctf = Some(NutCtfSettings {
        registration_fees: vec![RegistrationFeeSetting {
            unit: "sat".to_string(),
            registration_fee_base: 0,
            registration_fee_per_keyset: 0,
        }],
        ..NutCtfSettings::default()
    });
    mint.set_mint_info(info).await.unwrap();
    let regular = mint.get_active_keysets()[&CurrencyUnit::Sat];
    assert_completes_without_its_client(&mint, "/v1/swap", regular).await;

    let oracle = create_test_oracle();
    let (_, announcement) = create_test_announcement(&oracle, &["YES", "NO"], "dropped");
    let condition = mint
        .register_condition(RegisterConditionRequest {
            threshold: 1,
            tags: Vec::new(),
            announcements: vec![announcement],
            collateral: Some("sat".to_string()),
            outcome_collections: Some(vec!["YES".to_string(), "NO".to_string()]),
            fee: None,
            outputs: None,
            condition_type: "enum".to_string(),
            lo_bound: None,
            hi_bound: None,
            precision: None,
            parent_collection_id: None,
        })
        .await
        .unwrap();
    let router = crate::create_mint_router(mint.clone(), Vec::new())
        .await
        .unwrap();
    let path = format!("/v1/conditions/{}/attestation", condition.condition_id);
    let witness = serde_json::to_value(create_oracle_witness(&oracle, "YES")).unwrap();
    assert_eq!(send(&router, &path, &witness).await.0, StatusCode::OK);
    assert_completes_without_its_client(&mint, "/v1/redeem_outcome", condition.keysets["YES"])
        .await;
}
