#![no_main]

//! NUT-CTF-split-merge nested collection ID of a list of 32-byte values:
//! `x_only(lift_x(id_1) + ... + lift_x(id_k))`, the same in any order.

use bitcoin::secp256k1::{Parity, PublicKey, XOnlyPublicKey};
use cashu::nuts::nut_ctf::{compute_nested_collection_id, Error};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let ids = data
        .chunks_exact(32)
        .map(|id| <[u8; 32]>::try_from(id).expect("32 bytes"))
        .collect::<Vec<_>>();
    let result = compute_nested_collection_id(&ids);
    if ids.len() < 2 {
        assert!(matches!(result, Err(Error::InvalidParentCollectionOrDepth)));
        return;
    }
    let points = ids
        .iter()
        .map(|id| XOnlyPublicKey::from_slice(id).ok())
        .map(|x| x.map(|x| PublicKey::from_x_only_public_key(x, Parity::Even)))
        .collect::<Option<Vec<_>>>();
    let model = points.and_then(|points| {
        let refs = points.iter().collect::<Vec<_>>();
        PublicKey::combine_keys(&refs).ok()
    });
    assert_eq!(
        result.as_ref().ok(),
        model
            .map(|sum| sum.x_only_public_key().0.serialize())
            .as_ref()
    );
    let mut reversed = ids.clone();
    reversed.reverse();
    let mut rotated = ids.clone();
    rotated.rotate_left(1);
    for order in [reversed, rotated] {
        assert_eq!(
            compute_nested_collection_id(&order).ok(),
            result.as_ref().ok().copied()
        );
    }
});
