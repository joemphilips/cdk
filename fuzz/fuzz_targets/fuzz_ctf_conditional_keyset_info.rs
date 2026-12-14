#![no_main]

//! NUT-CTF conditional keyset entry, root or nested: JSON decoding and a
//! lossless round trip.

use cashu::nuts::nut_ctf::ConditionalKeySetInfo;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    let Ok(info) = serde_json::from_str::<ConditionalKeySetInfo>(data) else {
        return;
    };
    let json = serde_json::to_string(&info).expect("serializable");
    let decoded: ConditionalKeySetInfo = serde_json::from_str(&json).expect("round trip");
    assert_eq!(decoded.components, info.components);
    assert_eq!(decoded.condition_id, info.condition_id);
    assert_eq!(decoded.outcome_collection, info.outcome_collection);
    assert_eq!(serde_json::to_string(&decoded).expect("serializable"), json);
});
