use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;

use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv};
#[cfg(feature = "conditional-tokens")]
use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::secp256k1::{self, All, Secp256k1};
use cdk_common::common::IssuerVersion;
use cdk_common::error::Error;
use cdk_common::mint::MintKeySetInfo;
#[cfg(feature = "conditional-tokens")]
use cdk_common::nuts::nut_ctf::NestedComponent;
use cdk_common::nuts::{CurrencyUnit, MintKeySet};
use cdk_common::util::unix_time;
use cdk_common::{database, nut02};

/// Initialize keysets
pub async fn init_keysets(
    xpriv: Xpriv,
    secp_ctx: &Secp256k1<All>,
    localstore: &Arc<dyn database::MintKeysDatabase<Err = database::Error> + Send + Sync>,
    supported_units: &HashMap<CurrencyUnit, (u64, Vec<u64>)>,
) -> Result<(), Error> {
    let mut tx = localstore.begin_transaction().await?;

    // The transaction holds the global keyset advisory lock, so reading each
    // unit's keysets and reassigning the active pointer is atomic against any
    // concurrent rotation. A pre-transaction read would reopen that race.
    //
    // Iterate in a deterministic order for reproducibility; HashMap iteration
    // order is randomized per process.
    let mut units: Vec<_> = supported_units.iter().collect();
    units.sort_by(|a, b| a.0.cmp(b.0));

    for (unit, (input_fee_ppk, amounts)) in units {
        let mut keysets = tx.get_keyset_infos_by_unit(unit).await?;
        keysets.sort_by_key(|b| std::cmp::Reverse(b.derivation_path_index));

        let Some(highest_index_keyset) = keysets.first() else {
            continue;
        };

        if highest_index_keyset.is_expired() {
            tracing::info!(
                "Highest index keyset for unit {} has expired, skipping reactivation",
                unit
            );
            continue;
        }

        // Check if it matches our criteria
        if highest_index_keyset.input_fee_ppk == *input_fee_ppk
            && highest_index_keyset.amounts == *amounts
        {
            tracing::debug!(
                "Current highest index keyset matches expect fee and amounts. Setting active"
            );
            let id = highest_index_keyset.id;

            // Validate we can generate it (sanity check)
            let _ = MintKeySet::generate_from_xpriv(
                secp_ctx,
                xpriv,
                &highest_index_keyset.amounts,
                highest_index_keyset.unit.clone(),
                highest_index_keyset.derivation_path.clone(),
                highest_index_keyset.input_fee_ppk,
                highest_index_keyset.final_expiry,
                highest_index_keyset.id.get_version(),
            );

            let mut keyset_info = highest_index_keyset.clone();
            keyset_info.active = true;
            tx.add_keyset_info(keyset_info).await?;
            tx.set_active_keyset(unit.clone(), id).await?;
        }
    }

    tx.commit().await?;

    Ok(())
}

/// Generate new [`MintKeySetInfo`] from path
#[tracing::instrument(skip_all)]
#[allow(clippy::too_many_arguments)]
pub fn create_new_keyset<C: secp256k1::Signing>(
    secp: &secp256k1::Secp256k1<C>,
    xpriv: Xpriv,
    derivation_path: DerivationPath,
    derivation_path_index: Option<u32>,
    unit: CurrencyUnit,
    amounts: &[u64],
    input_fee_ppk: u64,
    final_expiry: Option<u64>,
    keyset_id_version: nut02::KeySetVersion,
) -> (MintKeySet, MintKeySetInfo) {
    let keyset = MintKeySet::generate(
        secp,
        xpriv
            .derive_priv(secp, &derivation_path)
            .expect("RNG busted"),
        unit,
        amounts,
        input_fee_ppk,
        final_expiry,
        keyset_id_version,
    );
    let keyset_info = MintKeySetInfo {
        id: keyset.id,
        unit: keyset.unit.clone(),
        active: true,
        valid_from: unix_time(),
        final_expiry: keyset.final_expiry,
        derivation_path,
        derivation_path_index,
        amounts: amounts.to_owned(),
        input_fee_ppk,
        issuer_version: IssuerVersion::from_str(&format!("cdk/{}", env!("CARGO_PKG_VERSION"))).ok(),
        #[cfg(feature = "conditional-tokens")]
        condition_id: None,
        #[cfg(feature = "conditional-tokens")]
        outcome_collection: None,
        #[cfg(feature = "conditional-tokens")]
        outcome_collection_id: None,
    };
    (keyset, keyset_info)
}

/// Create a new keyset for a conditional token (NUT-CTF).
///
/// Uses all 256 bits of a domain-separated SHA-256 hash of the condition and
/// outcome collection to derive a collision-resistant hardened path.
#[cfg(feature = "conditional-tokens")]
#[allow(clippy::too_many_arguments)]
pub fn create_conditional_keyset<C: secp256k1::Signing>(
    secp: &secp256k1::Secp256k1<C>,
    xpriv: Xpriv,
    unit: CurrencyUnit,
    condition_id: &str,
    outcome_collection_id: &str,
    amounts: &[u64],
    input_fee_ppk: u64,
    final_expiry: Option<u64>,
) -> Option<(MintKeySet, MintKeySetInfo)> {
    let path = conditional_derivation_path(&unit, condition_id, outcome_collection_id);
    Some(conditional_keyset_at(
        secp,
        xpriv,
        unit,
        path,
        &[(condition_id, outcome_collection_id)],
        outcome_collection_id,
        amounts,
        input_fee_ppk,
        final_expiry,
    ))
}

/// Create a new keyset for a nested collection (NUT-CTF-split-merge).
///
/// `components` must hold two or more root collections in strictly ascending
/// condition ID order. The path is derived like a root keyset's, under its
/// own domain tag, from every `(condition_id, outcome_collection_id)` pair.
/// The returned row carries the first component's condition and outcome
/// collection and `nested_collection_id` as its `outcome_collection_id`.
#[cfg(feature = "conditional-tokens")]
#[allow(clippy::too_many_arguments)]
pub fn create_nested_keyset<C: secp256k1::Signing>(
    secp: &secp256k1::Secp256k1<C>,
    xpriv: Xpriv,
    unit: CurrencyUnit,
    components: &[NestedComponent],
    nested_collection_id: &str,
    amounts: &[u64],
    input_fee_ppk: u64,
    final_expiry: Option<u64>,
) -> Result<(MintKeySet, MintKeySetInfo), Error> {
    let [first, _, ..] = components else {
        return Err(Error::InvalidParentCollectionOrDepth);
    };
    if components
        .windows(2)
        .any(|pair| pair[0].condition_id >= pair[1].condition_id)
    {
        return Err(Error::InvalidParentCollectionOrDepth);
    }
    let pairs: Vec<(&str, &str)> = components
        .iter()
        .map(|c| (c.condition_id.as_str(), c.outcome_collection_id.as_str()))
        .collect();
    let path = nested_derivation_path(&unit, &pairs);
    let (keyset, mut info) = conditional_keyset_at(
        secp,
        xpriv,
        unit,
        path,
        &pairs,
        nested_collection_id,
        amounts,
        input_fee_ppk,
        final_expiry,
    );
    info.outcome_collection = Some(first.outcome_collection.clone());
    Ok((keyset, info))
}

/// Generate a conditional keyset at `path` with the ID of its components.
#[cfg(feature = "conditional-tokens")]
#[allow(clippy::too_many_arguments)]
fn conditional_keyset_at<C: secp256k1::Signing>(
    secp: &secp256k1::Secp256k1<C>,
    xpriv: Xpriv,
    unit: CurrencyUnit,
    (derivation_path, first_hash_index): (DerivationPath, u32),
    components: &[(&str, &str)],
    outcome_collection_id: &str,
    amounts: &[u64],
    input_fee_ppk: u64,
    final_expiry: Option<u64>,
) -> (MintKeySet, MintKeySetInfo) {
    let mut keyset = MintKeySet::generate(
        secp,
        xpriv
            .derive_priv(secp, &derivation_path)
            .expect("RNG busted"),
        unit,
        amounts,
        input_fee_ppk,
        final_expiry,
        cdk_common::nut02::KeySetVersion::Version01,
    );

    // Override the keyset ID with V2 conditional derivation
    let pub_keys: cdk_common::nuts::Keys = keyset.keys.clone().into();
    keyset.id = cdk_common::nuts::Id::v2_from_data_nested(
        &pub_keys,
        &keyset.unit,
        input_fee_ppk,
        final_expiry,
        components,
    );

    let keyset_info = MintKeySetInfo {
        id: keyset.id,
        unit: keyset.unit.clone(),
        active: true,
        valid_from: unix_time(),
        final_expiry: keyset.final_expiry,
        derivation_path,
        derivation_path_index: Some(first_hash_index),
        amounts: amounts.to_owned(),
        input_fee_ppk,
        issuer_version: None,
        condition_id: components
            .first()
            .map(|(condition_id, _)| condition_id.to_string()),
        outcome_collection: None, // Set by the caller
        outcome_collection_id: Some(outcome_collection_id.to_string()),
    };
    (keyset, keyset_info)
}

#[cfg(feature = "conditional-tokens")]
fn conditional_derivation_path(
    unit: &CurrencyUnit,
    condition_id: &str,
    outcome_collection_id: &str,
) -> (DerivationPath, u32) {
    let mut engine = sha256::Hash::engine();
    engine.input(b"cdk:nut-ctf:keyset:v1");
    input_length_prefixed(&mut engine, unit.to_string().as_bytes());
    input_length_prefixed(&mut engine, condition_id.as_bytes());
    input_length_prefixed(&mut engine, outcome_collection_id.as_bytes());
    derivation_path_from_hash(unit, sha256::Hash::from_engine(engine))
}

#[cfg(feature = "conditional-tokens")]
fn nested_derivation_path(
    unit: &CurrencyUnit,
    components: &[(&str, &str)],
) -> (DerivationPath, u32) {
    let mut engine = sha256::Hash::engine();
    engine.input(b"cdk:nut-ctf:nested-keyset:v1");
    input_length_prefixed(&mut engine, unit.to_string().as_bytes());
    engine.input(&(components.len() as u64).to_be_bytes());
    for (condition_id, outcome_collection_id) in components {
        input_length_prefixed(&mut engine, condition_id.as_bytes());
        input_length_prefixed(&mut engine, outcome_collection_id.as_bytes());
    }
    derivation_path_from_hash(unit, sha256::Hash::from_engine(engine))
}

#[cfg(feature = "conditional-tokens")]
fn input_length_prefixed(engine: &mut sha256::HashEngine, data: &[u8]) {
    engine.input(&(data.len() as u64).to_be_bytes());
    engine.input(data);
}

#[cfg(feature = "conditional-tokens")]
fn derivation_path_from_hash(unit: &CurrencyUnit, hash: sha256::Hash) -> (DerivationPath, u32) {
    let hash_indices = split_hash_into_hardened_indices(hash.as_byte_array());

    let mut path = Vec::with_capacity(2 + hash_indices.len());
    path.push(ChildNumber::from_hardened_idx(0).expect("0 is a valid index"));
    path.push(
        ChildNumber::from_hardened_idx(unit.hashed_derivation_index())
            .expect("hashed unit index is a valid hardened index"),
    );
    path.extend(hash_indices.map(|index| {
        ChildNumber::from_hardened_idx(index).expect("31-bit hash segment is a valid index")
    }));

    (DerivationPath::from(path), hash_indices[0])
}

#[cfg(feature = "conditional-tokens")]
fn split_hash_into_hardened_indices(hash: &[u8; 32]) -> [u32; 9] {
    let mut indices = [0_u32; 9];
    for bit_index in 0..256 {
        let bit = (hash[bit_index / 8] >> (7 - (bit_index % 8))) & 1;
        let segment = bit_index / 31;
        indices[segment] = (indices[segment] << 1) | u32::from(bit);
    }
    indices
}

pub fn derivation_path_from_unit(unit: CurrencyUnit, index: u32) -> Option<DerivationPath> {
    let unit_index = unit.hashed_derivation_index();

    Some(DerivationPath::from(vec![
        ChildNumber::from_hardened_idx(129372).expect("129372 is a valid index"),
        ChildNumber::from_hardened_idx(unit_index).expect("unit index should be valid"),
        ChildNumber::from_hardened_idx(index).expect("0 is a valid index"),
    ]))
}

#[cfg(all(test, feature = "conditional-tokens"))]
mod conditional_keyset_tests {
    use bitcoin::hashes::{sha256, Hash};
    use bitcoin::Network;
    use cdk_common::util::hex;

    use super::*;

    #[test]
    fn conditional_derivation_uses_more_than_the_legacy_31_bit_prefix() {
        let first_condition = "condition-57823";
        let second_condition = "condition-58876";
        let outcome_collection = "outcome";
        assert_eq!(
            legacy_index(first_condition, outcome_collection),
            legacy_index(second_condition, outcome_collection),
            "fixture must collide under the old 31-bit derivation"
        );

        let secp = Secp256k1::new();
        let xpriv =
            Xpriv::new_master(Network::Bitcoin, &[42; 32]).expect("test seed should be valid");
        let first = create_conditional_keyset(
            &secp,
            xpriv,
            CurrencyUnit::Sat,
            first_condition,
            outcome_collection,
            &[1, 2, 4],
            0,
            None,
        )
        .expect("sat is supported");
        let second = create_conditional_keyset(
            &secp,
            xpriv,
            CurrencyUnit::Sat,
            second_condition,
            outcome_collection,
            &[1, 2, 4],
            0,
            None,
        )
        .expect("sat is supported");

        assert_ne!(first.1.derivation_path, second.1.derivation_path);
        assert_ne!(first.0.keys, second.0.keys);
    }

    fn component(condition: u8, collection: u8) -> NestedComponent {
        NestedComponent {
            condition_id: hex::encode([condition; 32]),
            outcome_collection: "YES".to_string(),
            outcome_collection_id: hex::encode([collection; 32]),
        }
    }

    fn nested(components: &[NestedComponent]) -> Result<(MintKeySet, MintKeySetInfo), Error> {
        let xpriv = Xpriv::new_master(Network::Bitcoin, &[42; 32]).expect("valid seed");
        let nested_id = hex::encode([0xee; 32]);
        create_nested_keyset(
            &Secp256k1::new(),
            xpriv,
            CurrencyUnit::Sat,
            components,
            &nested_id,
            &[1, 2, 4],
            1,
            None,
        )
    }

    #[test]
    fn nested_keyset_is_deterministic_and_bound_to_every_component() {
        let components = [component(0xa1, 0xb1), component(0xa2, 0xb2)];
        let (keyset, info) = nested(&components).expect("valid components");
        let (again, again_info) = nested(&components).expect("valid components");
        assert_eq!(keyset.keys, again.keys);
        assert_eq!(info.id, again_info.id);
        let pairs = components
            .iter()
            .map(|c| (c.condition_id.as_str(), c.outcome_collection_id.as_str()))
            .collect::<Vec<_>>();
        let public: cdk_common::nuts::Keys = keyset.keys.clone().into();
        assert_eq!(
            info.id,
            cdk_common::nuts::Id::v2_from_data_nested(&public, &CurrencyUnit::Sat, 1, None, &pairs)
        );
        assert_eq!(info.condition_id, Some(components[0].condition_id.clone()));
        assert_eq!(info.outcome_collection.as_deref(), Some("YES"));
        assert_eq!(info.outcome_collection_id, Some(hex::encode([0xee; 32])));

        let other = nested(&[component(0xa1, 0xb1), component(0xa2, 0xb3)]).expect("valid");
        assert_ne!(other.0.keys, keyset.keys);
        assert_ne!(other.1.id, info.id);
        let root = create_conditional_keyset(
            &Secp256k1::new(),
            Xpriv::new_master(Network::Bitcoin, &[42; 32]).expect("valid seed"),
            CurrencyUnit::Sat,
            &components[0].condition_id,
            &components[0].outcome_collection_id,
            &[1, 2, 4],
            1,
            None,
        )
        .expect("sat is supported");
        assert_ne!(root.1.derivation_path, info.derivation_path);
    }

    #[test]
    fn nested_keyset_rejects_one_component_and_unordered_components() {
        for components in [
            vec![component(0xa1, 0xb1)],
            vec![component(0xa2, 0xb2), component(0xa1, 0xb1)],
            vec![component(0xa1, 0xb1), component(0xa1, 0xb2)],
        ] {
            assert!(matches!(
                nested(&components),
                Err(Error::InvalidParentCollectionOrDepth)
            ));
        }
    }

    fn legacy_index(condition_id: &str, outcome_collection_id: &str) -> u32 {
        let hash = sha256::Hash::hash(
            [condition_id.as_bytes(), outcome_collection_id.as_bytes()]
                .concat()
                .as_slice(),
        );
        let bytes = hash.as_byte_array();
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) & 0x7FFF_FFFF
    }
}

/// take all the keyset units and if te new keyset is a new unit we check
pub fn check_unit_string_collision(
    keysets: Vec<crate::signatory::SignatoryKeySet>,
    new_keyset: &MintKeySetInfo,
) -> Result<(), Error> {
    let mut unit_hash: HashSet<CurrencyUnit> = HashSet::new();

    for key in keysets {
        unit_hash.insert(key.unit);
    }

    if unit_hash.contains(&new_keyset.unit) {
        // the currency unit already exists so we don't have to check it
        return Ok(());
    }

    let new_unit_int = new_keyset.unit.hashed_derivation_index();
    for unit in unit_hash.iter() {
        let existing_unit_string = unit.hashed_derivation_index();
        if existing_unit_string == new_unit_int {
            return Err(Error::UnitStringCollision(new_keyset.unit.clone()));
        }
    }

    Ok(())
}
