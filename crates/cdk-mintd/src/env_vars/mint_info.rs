//! MintInfo environment variables

use std::env;

#[cfg(feature = "conditional-tokens")]
use anyhow::{anyhow, bail, Context, Result};

use crate::config::MintInfo;
#[cfg(feature = "conditional-tokens")]
use crate::config::{CtfRegistrationFeeConfig, CtfSettlementConfig};

// MintInfo environment variables
pub const ENV_MINT_NAME: &str = "CDK_MINTD_MINT_NAME";
pub const ENV_MINT_PUBKEY: &str = "CDK_MINTD_MINT_PUBKEY";
pub const ENV_MINT_DESCRIPTION: &str = "CDK_MINTD_MINT_DESCRIPTION";
pub const ENV_MINT_DESCRIPTION_LONG: &str = "CDK_MINTD_MINT_DESCRIPTION_LONG";
pub const ENV_MINT_ICON_URL: &str = "CDK_MINTD_MINT_ICON_URL";
pub const ENV_MINT_MOTD: &str = "CDK_MINTD_MINT_MOTD";
pub const ENV_MINT_CONTACT_NOSTR: &str = "CDK_MINTD_MINT_CONTACT_NOSTR";
pub const ENV_MINT_CONTACT_EMAIL: &str = "CDK_MINTD_MINT_CONTACT_EMAIL";
pub const ENV_MINT_TOS_URL: &str = "CDK_MINTD_MINT_TOS_URL";
#[cfg(feature = "conditional-tokens")]
pub const ENV_MINT_CTF_DEFAULT_KEYSET_CREATION: &str = "CDK_MINTD_CTF_DEFAULT_KEYSET_CREATION";
#[cfg(feature = "conditional-tokens")]
pub const ENV_MINT_CTF_VESTING_PERIOD: &str = "CDK_MINTD_CTF_VESTING_PERIOD";
#[cfg(feature = "conditional-tokens")]
pub const ENV_MINT_CTF_REGISTRATION_FEE_MSAT_BASE: &str =
    "CDK_MINTD_CTF_REGISTRATION_FEE_MSAT_BASE";
#[cfg(feature = "conditional-tokens")]
pub const ENV_MINT_CTF_REGISTRATION_FEE_MSAT_PER_KEYSET: &str =
    "CDK_MINTD_CTF_REGISTRATION_FEE_MSAT_PER_KEYSET";
#[cfg(feature = "conditional-tokens")]
pub const ENV_MINT_CTF_REGISTRATION_FEE_USD_BASE: &str = "CDK_MINTD_CTF_REGISTRATION_FEE_USD_BASE";
#[cfg(feature = "conditional-tokens")]
pub const ENV_MINT_CTF_REGISTRATION_FEE_USD_PER_KEYSET: &str =
    "CDK_MINTD_CTF_REGISTRATION_FEE_USD_PER_KEYSET";
#[cfg(feature = "conditional-tokens")]
pub const ENV_MINT_CTF_SETTLEMENT_MAX_PARTICIPANTS: &str =
    "CDK_MINTD_CTF_SETTLEMENT_MAX_PARTICIPANTS";
#[cfg(feature = "conditional-tokens")]
pub const ENV_MINT_CTF_SETTLEMENT_MAX_INPUTS: &str = "CDK_MINTD_CTF_SETTLEMENT_MAX_INPUTS";
#[cfg(feature = "conditional-tokens")]
pub const ENV_MINT_CTF_SETTLEMENT_MAX_OUTPUTS: &str = "CDK_MINTD_CTF_SETTLEMENT_MAX_OUTPUTS";
#[cfg(feature = "conditional-tokens")]
pub const ENV_MINT_CTF_SETTLEMENT_MAX_REQUEST_BYTES: &str =
    "CDK_MINTD_CTF_SETTLEMENT_MAX_REQUEST_BYTES";
#[cfg(feature = "conditional-tokens")]
pub const ENV_MINT_CTF_SETTLEMENT_MAX_EXPIRY_SECONDS: &str =
    "CDK_MINTD_CTF_SETTLEMENT_MAX_EXPIRY_SECONDS";
#[cfg(feature = "conditional-tokens")]
pub const ENV_MINT_CTF_SETTLEMENT_MAX_POOL_ENTRIES: &str =
    "CDK_MINTD_CTF_SETTLEMENT_MAX_POOL_ENTRIES";
/// Removed: output conflict detail is always on. A leftover value is refused.
#[cfg(feature = "conditional-tokens")]
const REMOVED_ENV_MINT_CTF_SETTLEMENT_OUTPUT_CONFLICT_DETAIL: &str =
    "CDK_MINTD_CTF_SETTLEMENT_OUTPUT_CONFLICT_DETAIL";

#[cfg(feature = "conditional-tokens")]
fn registration_fee_from_env(
    unit: &str,
    base_env: &str,
    per_keyset_env: &str,
) -> Option<CtfRegistrationFeeConfig> {
    let base = env::var(base_env).ok().and_then(|value| value.parse().ok());
    let per_keyset = env::var(per_keyset_env)
        .ok()
        .and_then(|value| value.parse().ok());

    match (base, per_keyset) {
        (Some(base), Some(per_keyset)) => Some(CtfRegistrationFeeConfig {
            unit: unit.to_string(),
            base,
            per_keyset,
        }),
        (Some(_), None) | (None, Some(_)) => panic!(
            "CTF registration fee for unit '{unit}': both {base_env} and {per_keyset_env} must be set"
        ),
        (None, None) => None,
    }
}

#[cfg(feature = "conditional-tokens")]
pub(crate) fn ctf_vesting_period_from_env() -> Result<Option<u64>> {
    read_optional_env(ENV_MINT_CTF_VESTING_PERIOD)?
        .map(|value| value.parse())
        .transpose()
        .with_context(|| format!("{ENV_MINT_CTF_VESTING_PERIOD} must be an unsigned integer"))
}

#[cfg(feature = "conditional-tokens")]
pub(crate) fn ctf_settlement_from_env() -> Result<Option<CtfSettlementConfig>> {
    if env::var_os(REMOVED_ENV_MINT_CTF_SETTLEMENT_OUTPUT_CONFLICT_DETAIL).is_some() {
        bail!(
            "{REMOVED_ENV_MINT_CTF_SETTLEMENT_OUTPUT_CONFLICT_DETAIL} was removed: output conflict \
             detail is always on; unset the variable"
        );
    }
    let fields = [
        (
            ENV_MINT_CTF_SETTLEMENT_MAX_PARTICIPANTS,
            read_optional_env(ENV_MINT_CTF_SETTLEMENT_MAX_PARTICIPANTS)?,
        ),
        (
            ENV_MINT_CTF_SETTLEMENT_MAX_INPUTS,
            read_optional_env(ENV_MINT_CTF_SETTLEMENT_MAX_INPUTS)?,
        ),
        (
            ENV_MINT_CTF_SETTLEMENT_MAX_OUTPUTS,
            read_optional_env(ENV_MINT_CTF_SETTLEMENT_MAX_OUTPUTS)?,
        ),
        (
            ENV_MINT_CTF_SETTLEMENT_MAX_REQUEST_BYTES,
            read_optional_env(ENV_MINT_CTF_SETTLEMENT_MAX_REQUEST_BYTES)?,
        ),
        (
            ENV_MINT_CTF_SETTLEMENT_MAX_EXPIRY_SECONDS,
            read_optional_env(ENV_MINT_CTF_SETTLEMENT_MAX_EXPIRY_SECONDS)?,
        ),
        (
            ENV_MINT_CTF_SETTLEMENT_MAX_POOL_ENTRIES,
            read_optional_env(ENV_MINT_CTF_SETTLEMENT_MAX_POOL_ENTRIES)?,
        ),
    ];
    if fields.iter().all(|(_, value)| value.is_none()) {
        return Ok(None);
    }

    let parse = |index: usize| -> Result<u64> {
        let (name, value) = &fields[index];
        value
            .as_deref()
            .ok_or_else(|| anyhow!("{name} must be set with every CTF settlement limit"))?
            .parse()
            .with_context(|| format!("{name} must be an unsigned integer"))
    };

    Ok(Some(CtfSettlementConfig {
        max_participants: parse(0)?,
        max_inputs: parse(1)?,
        max_outputs: parse(2)?,
        max_request_bytes: parse(3)?,
        max_expiry_seconds: parse(4)?,
        max_pool_entries: parse(5)?,
    }))
}

#[cfg(feature = "conditional-tokens")]
fn read_optional_env(name: &str) -> Result<Option<String>> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => bail!("{name} must be valid Unicode"),
    }
}

impl MintInfo {
    pub fn from_env(mut self) -> Self {
        // Required fields
        if let Ok(name) = env::var(ENV_MINT_NAME) {
            self.name = name;
        }

        if let Ok(description) = env::var(ENV_MINT_DESCRIPTION) {
            self.description = description;
        }

        // Optional fields
        if let Ok(pubkey_str) = env::var(ENV_MINT_PUBKEY) {
            // Assuming PublicKey has a from_str implementation
            if let Ok(pubkey) = pubkey_str.parse() {
                self.pubkey = Some(pubkey);
            }
        }

        if let Ok(desc_long) = env::var(ENV_MINT_DESCRIPTION_LONG) {
            self.description_long = Some(desc_long);
        }

        if let Ok(icon_url) = env::var(ENV_MINT_ICON_URL) {
            self.icon_url = Some(icon_url);
        }

        if let Ok(motd) = env::var(ENV_MINT_MOTD) {
            self.motd = Some(motd);
        }

        if let Ok(nostr_key) = env::var(ENV_MINT_CONTACT_NOSTR) {
            self.contact_nostr_public_key = Some(nostr_key);
        }

        if let Ok(email) = env::var(ENV_MINT_CONTACT_EMAIL) {
            self.contact_email = Some(email);
        }

        if let Ok(tos_url) = env::var(ENV_MINT_TOS_URL) {
            self.tos_url = Some(tos_url);
        }

        #[cfg(feature = "conditional-tokens")]
        if let Ok(policy) = env::var(ENV_MINT_CTF_DEFAULT_KEYSET_CREATION) {
            self.ctf_default_keyset_creation = Some(policy);
        }
        #[cfg(feature = "conditional-tokens")]
        {
            let mut fees = Vec::new();
            if let Some(fee) = registration_fee_from_env(
                "msat",
                ENV_MINT_CTF_REGISTRATION_FEE_MSAT_BASE,
                ENV_MINT_CTF_REGISTRATION_FEE_MSAT_PER_KEYSET,
            ) {
                fees.push(fee);
            }
            if let Some(fee) = registration_fee_from_env(
                "usd",
                ENV_MINT_CTF_REGISTRATION_FEE_USD_BASE,
                ENV_MINT_CTF_REGISTRATION_FEE_USD_PER_KEYSET,
            ) {
                fees.push(fee);
            }
            if !fees.is_empty() {
                self.ctf_registration_fees = Some(fees);
            }
        }

        self
    }
}

#[cfg(test)]
#[cfg(feature = "conditional-tokens")]
mod tests {
    use super::*;

    const FORMER_OUTPUT_CONFLICT_DETAIL: &str = "CDK_MINTD_CTF_SETTLEMENT_OUTPUT_CONFLICT_DETAIL";

    fn clear_registration_fee_env() {
        env::remove_var(ENV_MINT_CTF_REGISTRATION_FEE_MSAT_BASE);
        env::remove_var(ENV_MINT_CTF_REGISTRATION_FEE_MSAT_PER_KEYSET);
        env::remove_var(ENV_MINT_CTF_REGISTRATION_FEE_USD_BASE);
        env::remove_var(ENV_MINT_CTF_REGISTRATION_FEE_USD_PER_KEYSET);
    }

    fn clear_settlement_env() {
        env::remove_var(ENV_MINT_CTF_SETTLEMENT_MAX_PARTICIPANTS);
        env::remove_var(ENV_MINT_CTF_SETTLEMENT_MAX_INPUTS);
        env::remove_var(ENV_MINT_CTF_SETTLEMENT_MAX_OUTPUTS);
        env::remove_var(ENV_MINT_CTF_SETTLEMENT_MAX_REQUEST_BYTES);
        env::remove_var(ENV_MINT_CTF_SETTLEMENT_MAX_EXPIRY_SECONDS);
        env::remove_var(ENV_MINT_CTF_SETTLEMENT_MAX_POOL_ENTRIES);
        env::remove_var(FORMER_OUTPUT_CONFLICT_DETAIL);
    }

    fn set_complete_settlement_limits() {
        env::set_var(ENV_MINT_CTF_SETTLEMENT_MAX_PARTICIPANTS, "32");
        env::set_var(ENV_MINT_CTF_SETTLEMENT_MAX_INPUTS, "512");
        env::set_var(ENV_MINT_CTF_SETTLEMENT_MAX_OUTPUTS, "512");
        env::set_var(ENV_MINT_CTF_SETTLEMENT_MAX_REQUEST_BYTES, "1048576");
        env::set_var(ENV_MINT_CTF_SETTLEMENT_MAX_EXPIRY_SECONDS, "86400");
        env::set_var(ENV_MINT_CTF_SETTLEMENT_MAX_POOL_ENTRIES, "128");
    }

    #[test]
    fn registration_fee_from_env_requires_base_when_per_keyset_is_set() {
        let _guard = crate::test_utils::env_lock();
        clear_registration_fee_env();
        env::set_var(ENV_MINT_CTF_REGISTRATION_FEE_MSAT_PER_KEYSET, "10000");

        let result = std::panic::catch_unwind(|| {
            registration_fee_from_env(
                "msat",
                ENV_MINT_CTF_REGISTRATION_FEE_MSAT_BASE,
                ENV_MINT_CTF_REGISTRATION_FEE_MSAT_PER_KEYSET,
            )
        });

        clear_registration_fee_env();
        assert!(result.is_err());
    }

    #[test]
    fn registration_fee_from_env_requires_per_keyset_when_base_is_set() {
        let _guard = crate::test_utils::env_lock();
        clear_registration_fee_env();
        env::set_var(ENV_MINT_CTF_REGISTRATION_FEE_MSAT_BASE, "10000");

        let result = std::panic::catch_unwind(|| {
            registration_fee_from_env(
                "msat",
                ENV_MINT_CTF_REGISTRATION_FEE_MSAT_BASE,
                ENV_MINT_CTF_REGISTRATION_FEE_MSAT_PER_KEYSET,
            )
        });

        clear_registration_fee_env();
        assert!(result.is_err());
    }

    #[test]
    fn registration_fee_from_env_returns_fee_when_both_fields_are_set() {
        let _guard = crate::test_utils::env_lock();
        clear_registration_fee_env();
        env::set_var(ENV_MINT_CTF_REGISTRATION_FEE_MSAT_BASE, "10000");
        env::set_var(ENV_MINT_CTF_REGISTRATION_FEE_MSAT_PER_KEYSET, "20000");

        let fee = registration_fee_from_env(
            "msat",
            ENV_MINT_CTF_REGISTRATION_FEE_MSAT_BASE,
            ENV_MINT_CTF_REGISTRATION_FEE_MSAT_PER_KEYSET,
        )
        .expect("complete fee config should be present");

        clear_registration_fee_env();
        assert_eq!(fee.unit, "msat");
        assert_eq!(fee.base, 10000);
        assert_eq!(fee.per_keyset, 20000);
    }

    #[test]
    fn registration_fee_from_env_omits_unit_when_neither_field_is_set() {
        let _guard = crate::test_utils::env_lock();
        clear_registration_fee_env();

        let fee = registration_fee_from_env(
            "msat",
            ENV_MINT_CTF_REGISTRATION_FEE_MSAT_BASE,
            ENV_MINT_CTF_REGISTRATION_FEE_MSAT_PER_KEYSET,
        );

        assert!(fee.is_none());
    }

    #[test]
    fn registration_fee_from_env_does_not_create_zero_fee_from_malformed_values() {
        let _guard = crate::test_utils::env_lock();
        clear_registration_fee_env();
        env::set_var(ENV_MINT_CTF_REGISTRATION_FEE_MSAT_BASE, "abc");
        env::set_var(ENV_MINT_CTF_REGISTRATION_FEE_MSAT_PER_KEYSET, "def");

        let fee = registration_fee_from_env(
            "msat",
            ENV_MINT_CTF_REGISTRATION_FEE_MSAT_BASE,
            ENV_MINT_CTF_REGISTRATION_FEE_MSAT_PER_KEYSET,
        );
        let mint_info = MintInfo::default().from_env();

        clear_registration_fee_env();
        assert!(fee.is_none());
        assert!(mint_info.ctf_registration_fees.is_none());
    }

    #[cfg(feature = "fakewallet")]
    #[test]
    fn ctf_vesting_period_env_overrides_toml() {
        let _guard = crate::test_utils::env_lock();
        let name = "CDK_MINTD_CTF_VESTING_PERIOD";
        let toml = "payment_backend.backend = 'fakewallet'\nmint_info.ctf_vesting_period = 42";
        let settings = crate::config::Settings::try_from_toml(toml).unwrap();
        let load = |value: &str| {
            env::set_var(name, value);
            let result = settings.clone().from_env();
            env::remove_var(name);
            result.map(|s| s.mint_info.ctf_vesting_period)
        };
        assert_eq!(load("0").unwrap(), Some(0));
        assert_eq!(load("10368000").unwrap(), Some(10_368_000));
        assert!(load("-1").unwrap_err().to_string().contains(name));
        let info = settings.clone().from_env().unwrap().mint_info;
        assert_eq!(info.ctf_vesting_period, Some(42));
    }

    #[test]
    fn ctf_settlement_env_requires_every_limit() {
        let _guard = crate::test_utils::env_lock();
        clear_settlement_env();
        env::set_var(ENV_MINT_CTF_SETTLEMENT_MAX_PARTICIPANTS, "32");

        let result = ctf_settlement_from_env();

        clear_settlement_env();
        assert!(result.is_err());
    }

    #[test]
    fn ctf_settlement_env_parses_complete_limits() {
        let _guard = crate::test_utils::env_lock();
        clear_settlement_env();
        env::set_var(ENV_MINT_CTF_SETTLEMENT_MAX_PARTICIPANTS, "32");
        env::set_var(ENV_MINT_CTF_SETTLEMENT_MAX_INPUTS, "512");
        env::set_var(ENV_MINT_CTF_SETTLEMENT_MAX_OUTPUTS, "512");
        env::set_var(ENV_MINT_CTF_SETTLEMENT_MAX_REQUEST_BYTES, "1048576");
        env::set_var(ENV_MINT_CTF_SETTLEMENT_MAX_EXPIRY_SECONDS, "86400");
        env::set_var(ENV_MINT_CTF_SETTLEMENT_MAX_POOL_ENTRIES, "128");

        let settlement = ctf_settlement_from_env()
            .expect("settlement env")
            .expect("configured settlement");

        clear_settlement_env();
        assert_eq!(settlement.max_inputs, 512);
        assert_eq!(settlement.max_expiry_seconds, 86_400);
    }

    /// Output conflict detail is always on. The former variable is refused,
    /// with and without the limits: it is never ignored.
    #[test]
    fn ctf_settlement_env_refuses_the_former_output_conflict_detail_variable() {
        let _guard = crate::test_utils::env_lock();
        for value in ["true", "false", ""] {
            clear_settlement_env();
            env::set_var(FORMER_OUTPUT_CONFLICT_DETAIL, value);
            let without_limits = ctf_settlement_from_env();
            set_complete_settlement_limits();
            let with_limits = ctf_settlement_from_env();
            clear_settlement_env();

            for refused in [without_limits, with_limits] {
                let error = refused
                    .expect_err("the former variable must be refused")
                    .to_string();
                assert!(
                    error.contains(FORMER_OUTPUT_CONFLICT_DETAIL),
                    "{value:?}: {error}"
                );
            }
        }
    }
}
