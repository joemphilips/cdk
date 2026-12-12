//! Database environment variables

use std::env;

use anyhow::{anyhow, bail, Result};

use crate::config::{PostgresAuthConfig, PostgresConfig};
use crate::secret::SecretRef;

pub const ENV_POSTGRES_URL: &str = "CDK_MINTD_POSTGRES_URL";
pub const ENV_POSTGRES_TLS_MODE: &str = "CDK_MINTD_POSTGRES_TLS_MODE";
pub const ENV_POSTGRES_MAX_CONNECTIONS: &str = "CDK_MINTD_POSTGRES_MAX_CONNECTIONS";
pub const ENV_POSTGRES_CONNECTION_TIMEOUT: &str = "CDK_MINTD_POSTGRES_CONNECTION_TIMEOUT_SECONDS";

pub const ENV_AUTH_POSTGRES_URL: &str = "CDK_MINTD_AUTH_POSTGRES_URL";
pub const ENV_AUTH_POSTGRES_TLS_MODE: &str = "CDK_MINTD_AUTH_POSTGRES_TLS_MODE";
pub const ENV_AUTH_POSTGRES_MAX_CONNECTIONS: &str = "CDK_MINTD_AUTH_POSTGRES_MAX_CONNECTIONS";
pub const ENV_AUTH_POSTGRES_CONNECTION_TIMEOUT: &str =
    "CDK_MINTD_AUTH_POSTGRES_CONNECTION_TIMEOUT_SECONDS";

pub(crate) fn resolve_postgres_url(name: &str, url: &mut String) -> Result<()> {
    if !url.starts_with("file:") {
        return Ok(());
    }
    let reference = SecretRef::parse(url).map_err(|err| anyhow!("{name}: {err}"))?;
    let contents = reference
        .resolve()
        .map_err(|err| anyhow!("{name}: {err}"))?;
    let value = contents.trim_end_matches(['\r', '\n']);
    if value.trim().is_empty() {
        bail!("{name}: {reference} contains an empty PostgreSQL URL");
    }
    #[cfg(feature = "postgres")]
    cdk_postgres::PgConfig::from(value)
        .validate()
        .map_err(|_| anyhow!("{name}: invalid PostgreSQL URL in {reference}"))?;
    *url = value.to_owned();
    Ok(())
}

impl PostgresConfig {
    fn env_overrides(mut self) -> (Self, Option<&'static str>) {
        // Check for new PostgreSQL URL env var first, then fallback to legacy DATABASE_URL
        let source = if let Ok(url) = env::var(ENV_POSTGRES_URL) {
            self.url = url;
            Some(ENV_POSTGRES_URL)
        } else if let Ok(url) = env::var(super::DATABASE_URL_ENV_VAR) {
            // Backward compatibility with the existing DATABASE_URL env var
            self.url = url;
            Some(super::DATABASE_URL_ENV_VAR)
        } else {
            None
        };

        if let Ok(tls_mode) = env::var(ENV_POSTGRES_TLS_MODE) {
            self.tls_mode = Some(tls_mode);
        }

        if let Ok(max_connections) = env::var(ENV_POSTGRES_MAX_CONNECTIONS) {
            if let Ok(parsed) = max_connections.parse::<usize>() {
                self.max_connections = Some(parsed);
            }
        }

        if let Ok(timeout) = env::var(ENV_POSTGRES_CONNECTION_TIMEOUT) {
            if let Ok(parsed) = timeout.parse::<u64>() {
                self.connection_timeout_seconds = Some(parsed);
            }
        }

        (self, source)
    }

    /// Apply raw environment overrides without reading secret files.
    pub fn from_env(self) -> Self {
        self.env_overrides().0
    }

    pub(crate) fn try_from_env(self) -> Result<Self> {
        let (mut config, source) = self.env_overrides();
        if let Some(name) = source {
            resolve_postgres_url(name, &mut config.url)?;
        }
        Ok(config)
    }
}

impl PostgresAuthConfig {
    pub fn from_env(mut self) -> Self {
        if let Ok(url) = env::var(ENV_AUTH_POSTGRES_URL) {
            self.url = url;
        }

        if let Ok(tls_mode) = env::var(ENV_AUTH_POSTGRES_TLS_MODE) {
            self.tls_mode = Some(tls_mode);
        }

        if let Ok(max_connections) = env::var(ENV_AUTH_POSTGRES_MAX_CONNECTIONS) {
            if let Ok(parsed) = max_connections.parse::<usize>() {
                self.max_connections = Some(parsed);
            }
        }

        if let Ok(timeout) = env::var(ENV_AUTH_POSTGRES_CONNECTION_TIMEOUT) {
            if let Ok(parsed) = timeout.parse::<u64>() {
                self.connection_timeout_seconds = Some(parsed);
            }
        }

        self
    }
}
