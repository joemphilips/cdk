#![no_main]

//! NUT-CTF registration request: JSON decoding, the nested
//! `parent_collection_id` against the protocol, and a lossless round trip.

use cashu::nuts::nut_ctf::RegisterConditionRequest;
use cdk_fuzz::ctf_models::{is_wire_id, model_decode};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    let Ok(request) = serde_json::from_str::<RegisterConditionRequest>(data) else {
        return;
    };
    let parent = request.nested_parent_collection_id();
    match request.parent_collection_id.as_deref() {
        None => assert_eq!(parent.ok(), Some(None)),
        Some(id) if is_wire_id(id) => {
            let bytes = model_decode(id).expect("hex");
            let expected = bytes.iter().any(|&byte| byte != 0).then_some(bytes);
            assert_eq!(parent.ok().map(|id| id.map(Vec::from)), Some(expected));
        }
        Some(_) => assert!(parent.is_err()),
    }
    let json = serde_json::to_value(&request).expect("serializable");
    let decoded: RegisterConditionRequest =
        serde_json::from_value(json.clone()).expect("round trip");
    assert_eq!(serde_json::to_value(&decoded).expect("serializable"), json);
});
