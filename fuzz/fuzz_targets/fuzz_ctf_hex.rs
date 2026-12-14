#![no_main]

//! NUT-CTF `from_hex` and `to_hex`: `from_hex` accepts exactly an even number
//! of ASCII hex digits, and `from_hex(to_hex(bytes))` is `bytes`.

use cashu::nuts::nut_ctf::{from_hex, to_hex};
use cdk_fuzz::ctf_models::model_decode;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(from_hex(&to_hex(data)).ok().as_deref(), Some(data));
    if let Ok(text) = std::str::from_utf8(data) {
        assert_eq!(from_hex(text).ok(), model_decode(text), "{text:?}");
    }
});
