#![no_main]

//! The path of a `POST /v1/ctf/convert` body: both preflights with fixed
//! limits, then both multi-party decoders. A joint request has no
//! `condition_id` and an ascending `condition_ids`; a settlement on one
//! condition has no `condition_ids`; never both decoders accept one body.

use cashu::nuts::nut_ctf::settlement::{
    CtfConvertAdmission, CtfConvertMode, CtfSettlementLimits, Error,
};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

const LIMITS: CtfSettlementLimits = CtfSettlementLimits {
    max_request_bytes: 64 * 1024,
    max_participants: 8,
    max_inputs: 16,
    max_outputs: 16,
    max_pool_entries: 32,
};

fn admit(data: &[u8], legacy_limits: bool) -> Result<CtfConvertAdmission<'_>, Error> {
    if legacy_limits {
        CtfConvertAdmission::preflight_convert(data, LIMITS, 16 * 1024, 16, 16)
    } else {
        CtfConvertAdmission::preflight(data, LIMITS)
    }
}

fuzz_target!(|data: &[u8]| {
    let body = serde_json::from_slice::<Value>(data).ok();
    let has = |member: &str| {
        body.as_ref()
            .and_then(Value::as_object)
            .is_some_and(|object| object.contains_key(member))
    };
    for legacy_limits in [false, true] {
        let Ok(admission) = admit(data, legacy_limits) else {
            continue;
        };
        let mode = admission.mode();
        let single = admit(data, legacy_limits)
            .expect("same body")
            .decode_multi_party();
        let joint = admit(data, legacy_limits)
            .expect("same body")
            .decode_joint_multi_party();
        let legacy = admission.decode_single_party();
        if mode == CtfConvertMode::SingleParty {
            assert_eq!(single, Err(Error::WrongRequestMode));
            assert_eq!(joint, Err(Error::WrongRequestMode));
            continue;
        }
        assert!(matches!(legacy, Err(Error::WrongRequestMode)));
        assert!(single.is_err() || joint.is_err(), "both decoders accept");
        if let Ok(request) = joint {
            assert!(!has("condition_id"));
            let ids = request.condition_ids();
            assert!(ids.len() >= 2 && ids.windows(2).all(|pair| pair[0] < pair[1]));
        }
        if single.is_ok() {
            assert!(!has("condition_ids"));
        }
    }
});
