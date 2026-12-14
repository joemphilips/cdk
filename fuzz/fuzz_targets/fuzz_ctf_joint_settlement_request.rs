#![no_main]

//! NUT-CTF-settle joint settlement: raw bytes to `CtfJointSettlementRequest`
//! and `CtfSettlementRequest` with fixed limits. An accepted joint request has
//! a strictly ascending list, the `joint_id` of that list, both digests, and a
//! lossless round trip.

use cashu::nuts::nut_ctf::compute_joint_id;
use cashu::nuts::nut_ctf::settlement::{
    CtfJointSettlementRequest, CtfSettlementLimits, CtfSettlementRequest,
};
use libfuzzer_sys::fuzz_target;

const LIMITS: CtfSettlementLimits = CtfSettlementLimits {
    max_request_bytes: 64 * 1024,
    max_participants: 8,
    max_inputs: 16,
    max_outputs: 16,
    max_pool_entries: 32,
};

fuzz_target!(|data: &[u8]| {
    let single = CtfSettlementRequest::decode(data, LIMITS);
    let Ok(request) = CtfJointSettlementRequest::decode(data, LIMITS) else {
        return;
    };
    assert!(single.is_err(), "a body is joint or not");
    let ids = request.condition_ids();
    assert!(ids.len() >= 2 && ids.windows(2).all(|pair| pair[0] < pair[1]));
    let bytes = ids.iter().map(|id| id.to_bytes()).collect::<Vec<_>>();
    assert_eq!(request.joint_id().to_bytes(), compute_joint_id(&bytes));
    let settlement = request.settlement();
    assert_eq!(settlement.condition_id, request.joint_id());
    assert!(settlement.parent_collection_id.is_zero());
    assert_eq!(request.request_digest(), settlement.request_digest());
    assert_eq!(
        request.coordinator_digest(),
        settlement.coordinator_digest()
    );
    let encoded = serde_json::to_vec(&request).expect("serializable");
    assert_eq!(
        CtfJointSettlementRequest::decode(&encoded, LIMITS),
        Ok(request)
    );
});
