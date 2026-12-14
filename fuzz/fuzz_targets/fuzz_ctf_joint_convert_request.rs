#![no_main]

//! NUT-CTF-split-merge joint convert request: JSON decoding, `validate_shape`
//! against the protocol predicate, and a lossless round trip.

use cashu::nuts::nut_ctf::CtfJointConvertRequest;
use cdk_fuzz::ctf_models::{is_wire_id, model_condition_ids};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    let Ok(request) = serde_json::from_str::<CtfJointConvertRequest>(data) else {
        return;
    };
    let expected = model_condition_ids(&request.condition_ids)
        && request
            .inputs
            .keys()
            .chain(request.outputs.keys())
            .all(|key| key == "*" || is_wire_id(key));
    assert_eq!(request.validate_shape().is_ok(), expected);
    if expected {
        let json = serde_json::to_string(&request).expect("serializable");
        let decoded: CtfJointConvertRequest = serde_json::from_str(&json).expect("round trip");
        assert_eq!(decoded.condition_ids, request.condition_ids);
        assert_eq!(decoded.inputs, request.inputs);
        assert_eq!(decoded.outputs, request.outputs);
    }
});
