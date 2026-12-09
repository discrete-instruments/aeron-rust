use std::path::{Path, PathBuf};

use aeron_common::ats::AtsSecurityMode;
use aeron_common::error::{AeronError, Result};
use aeron_common::properties::PropertyStore;

use crate::crypto::{parse_private_key_pem, parse_public_keys_pem, IdentityPrivateKey, IdentityPublicKey};

pub const ENV_CONF_FILE: &str = "AERON_TRANSPORT_SECURITY_CONF_FILE";
pub const ENV_CONF_DIR: &str = "AERON_TRANSPORT_SECURITY_CONF_DIR";
pub const DEFAULT_CONF_FILE: &str = "ats.conf";

pub const PROP_PRIVATE_KEY_FILE: &str = "private.key.file";
pub const PROP_PUBLIC_KEY_FILE: &str = "public.key.file";
pub const PROP_ATS_MODE: &str = "ats.mode";
pub const PROP_INCLUDE_PQ_IDENTITY_KEY: &str = "include.pq.identity.key";

/// Loaded ATS configuration and cryptographic identity material for one Media Driver.
#[derive(Debug, Clone)]
pub struct AtsConfig {
    pub mode: AtsSecurityMode,
    pub private_key: IdentityPrivateKey,
    pub public_key: IdentityPublicKey,
    pub trusted_peers: Vec<IdentityPublicKey>,
    pub include_pq_identity_key: bool,
}

impl AtsConfig {
    pub fn from_keys(
        mode: AtsSecurityMode,
        private_key: IdentityPrivateKey,
        trusted_peers: Vec<IdentityPublicKey>,
    ) -> Result<Self> {
        let public_key = private_key.public_key();
        Self::validate_key_policy(mode, &private_key)?;
        Ok(Self {
            mode,
            private_key,
            public_key,
            trusted_peers,
            include_pq_identity_key: false,
        })
    }

    pub fn with_include_pq_identity_key(mut self, include: bool) -> Self {
        self.include_pq_identity_key = include;
        self
    }

    fn validate_key_policy(mode: AtsSecurityMode, priv_key: &IdentityPrivateKey) -> Result<()> {
        match (mode, priv_key) {
            (AtsSecurityMode::Cnsa2, IdentityPrivateKey::Rsa(_)) => Err(AeronError::Configuration(
                "ats.mode=cnsa2 requires an ML-DSA-87 private key (RSA is disallowed by CNSA 2.0)".into(),
            )),
            (AtsSecurityMode::Classical, IdentityPrivateKey::MlDsa87(_)) => {
                Err(AeronError::Configuration(
                    "ats.mode=classical requires an RSA private key".into(),
                ))
            }
            _ => Ok(()),
        }
    }

    /// Resolves `AERON_TRANSPORT_SECURITY_CONF_FILE` / `AERON_TRANSPORT_SECURITY_CONF_DIR` (§3.2).
    pub fn from_env() -> Result<Self> {
        let conf_dir_env = std::env::var(ENV_CONF_DIR).ok().filter(|s| !s.trim().is_empty());
        let conf_file_env = std::env::var(ENV_CONF_FILE).ok().filter(|s| !s.trim().is_empty());
        let conf_dir = conf_dir_env.as_deref().map(Path::new);
        let conf_file = conf_file_env.as_deref().unwrap_or(DEFAULT_CONF_FILE);
        let resolved_conf = resolve_with_conf_dir(conf_dir, Path::new(conf_file));

        if !resolved_conf.exists() {
            return Err(AeronError::Configuration(format!(
                "ATS configuration file not found at {} (set {ENV_CONF_FILE} / {ENV_CONF_DIR})",
                resolved_conf.display()
            )));
        }

        Self::from_file(&resolved_conf, conf_dir)
    }

    pub fn from_file(conf_path: &Path, conf_dir: Option<&Path>) -> Result<Self> {
        let mut store = PropertyStore::new();
        store.load_file(conf_path)?;

        let mode = match store.get(PROP_ATS_MODE) {
            Some(raw) => raw.parse::<AtsSecurityMode>()?,
            None => AtsSecurityMode::Hybrid,
        };
        let include_pq_identity_key = store.get_bool(PROP_INCLUDE_PQ_IDENTITY_KEY, false)?;

        let priv_rel = store.get(PROP_PRIVATE_KEY_FILE).ok_or_else(|| {
            AeronError::Configuration(format!(
                "missing mandatory '{PROP_PRIVATE_KEY_FILE}' in {}",
                conf_path.display()
            ))
        })?;
        let priv_path = resolve_with_conf_dir(conf_dir, Path::new(priv_rel.trim()));
        let priv_pem = std::fs::read_to_string(&priv_path).map_err(|e| {
            AeronError::Configuration(format!(
                "failed reading private.key.file {}: {e}",
                priv_path.display()
            ))
        })?;
        let private_key = parse_private_key_pem(&priv_pem)?;
        Self::validate_key_policy(mode, &private_key)?;

        let mut trusted_peers = Vec::new();
        if let Some(pub_rel) = store.get(PROP_PUBLIC_KEY_FILE) {
            let trimmed = pub_rel.trim();
            if !trimmed.is_empty() {
                let pub_path = resolve_with_conf_dir(conf_dir, Path::new(trimmed));
                let pub_pem = std::fs::read_to_string(&pub_path).map_err(|e| {
                    AeronError::Configuration(format!(
                        "failed reading public.key.file {}: {e}",
                        pub_path.display()
                    ))
                })?;
                trusted_peers = parse_public_keys_pem(&pub_pem)?;
            }
        }

        Ok(Self {
            public_key: private_key.public_key(),
            mode,
            private_key,
            trusted_peers,
            include_pq_identity_key,
        })
    }
}

fn resolve_with_conf_dir(conf_dir: Option<&Path>, raw_path: &Path) -> PathBuf {
    match conf_dir {
        Some(dir) if raw_path.is_relative() => dir.join(raw_path),
        _ => raw_path.to_path_buf(),
    }
}
