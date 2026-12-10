use std::io::Read;
use std::path::{Path, PathBuf};

use aeron_common::ats::AtsSecurityMode;
use aeron_common::error::{AeronError, Result};
use aeron_common::properties::PropertyStore;
use zeroize::Zeroizing;

use crate::crypto::{
    parse_private_key_pem, parse_public_keys_pem, CachedVerifyingKey, IdentityPrivateKey,
    IdentityPublicKey,
};

pub const ENV_CONF_FILE: &str = "AERON_TRANSPORT_SECURITY_CONF_FILE";
pub const ENV_CONF_DIR: &str = "AERON_TRANSPORT_SECURITY_CONF_DIR";
pub const DEFAULT_CONF_FILE: &str = "ats.conf";

pub const PROP_PRIVATE_KEY_FILE: &str = "private.key.file";
pub const PROP_PUBLIC_KEY_FILE: &str = "public.key.file";
pub const PROP_ATS_MODE: &str = "ats.mode";
pub const PROP_INCLUDE_PQ_IDENTITY_KEY: &str = "include.pq.identity.key";

const MAX_PRIV_KEY_BYTES: usize = 1024 * 1024;
const MAX_PUB_KEY_BYTES: usize = 16 * 1024 * 1024;

/// Loaded ATS configuration and cryptographic identity material for one Media Driver.
#[derive(Debug, Clone)]
pub struct AtsConfig {
    pub mode: AtsSecurityMode,
    pub private_key: IdentityPrivateKey,
    pub public_key: IdentityPublicKey,
    /// Trusted peer identity keys (`public.key.file`).
    ///
    /// Note: in `AtsSecurityMode::Hybrid`, RSA and ML-DSA-87 peer keys are evaluated with OR
    /// semantics. When migrating a peer from RSA to ML-DSA-87, operators must remove the peer's
    /// legacy RSA public key from `public.key.file` to prevent downgrade to the RSA identity.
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
        for peer in &trusted_peers {
            CachedVerifyingKey::from_public_key(peer)?;
        }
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

    pub fn validate_algorithm_policy(mode: AtsSecurityMode, is_pqc: bool) -> Result<()> {
        match (mode, is_pqc) {
            (AtsSecurityMode::Cnsa2, false) => Err(AeronError::Configuration(
                "ats.mode=cnsa2 requires an ML-DSA-87 private key (RSA is disallowed by CNSA 2.0)".into(),
            )),
            (AtsSecurityMode::Classical, true) => Err(AeronError::Configuration(
                "ats.mode=classical requires an RSA private key".into(),
            )),
            _ => Ok(()),
        }
    }

    pub fn validate_key_policy(mode: AtsSecurityMode, priv_key: &IdentityPrivateKey) -> Result<()> {
        Self::validate_algorithm_policy(mode, priv_key.is_pqc())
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

        let effective_conf_dir =
            conf_dir.or_else(|| conf_path.parent().filter(|p| !p.as_os_str().is_empty()));

        let mode = match store.get_file_only(PROP_ATS_MODE) {
            Some(raw) => raw.parse::<AtsSecurityMode>()?,
            None => AtsSecurityMode::Hybrid,
        };
        let include_pq_identity_key =
            store.get_file_only_bool(PROP_INCLUDE_PQ_IDENTITY_KEY, false)?;

        let priv_rel = store.get_file_only(PROP_PRIVATE_KEY_FILE).ok_or_else(|| {
            AeronError::Configuration(format!(
                "missing mandatory '{PROP_PRIVATE_KEY_FILE}' in {}",
                conf_path.display()
            ))
        })?;
        let priv_path = resolve_with_conf_dir(effective_conf_dir, Path::new(priv_rel.trim()));
        let priv_pem = read_private_key_file(&priv_path)?;
        let private_key = parse_private_key_pem(&priv_pem)?;
        Self::validate_key_policy(mode, &private_key)?;

        let mut trusted_peers = Vec::new();
        if let Some(pub_rel) = store.get_file_only(PROP_PUBLIC_KEY_FILE) {
            let trimmed = pub_rel.trim();
            if !trimmed.is_empty() {
                let pub_path = resolve_with_conf_dir(effective_conf_dir, Path::new(trimmed));
                trusted_peers = read_public_keys_file(&pub_path)?;
            }
        }
        for peer in &trusted_peers {
            CachedVerifyingKey::from_public_key(peer)?;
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

fn open_nofollow_regular(
    path: &Path,
    label: &str,
) -> Result<(std::fs::File, std::fs::Metadata)> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| {
                AeronError::Configuration(format!("failed opening {label} {}: {e}", path.display()))
            })?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path).map_err(|e| {
        AeronError::Configuration(format!("failed opening {label} {}: {e}", path.display()))
    })?;

    let meta = file.metadata().map_err(|e| {
        AeronError::Configuration(format!("failed inspecting {label} {}: {e}", path.display()))
    })?;
    if !meta.is_file() {
        return Err(AeronError::Configuration(format!(
            "{label} {} is not a regular file",
            path.display()
        )));
    }
    Ok((file, meta))
}

fn read_private_key_file(path: &Path) -> Result<Zeroizing<String>> {
    #[cfg_attr(not(unix), allow(unused_variables))]
    let (file, meta) = open_nofollow_regular(path, PROP_PRIVATE_KEY_FILE)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = meta.permissions().mode() & 0o777;
        if (perms & 0o077) != 0 {
            return Err(AeronError::Configuration(format!(
                "private.key.file {} has overly permissive mode {perms:04o} (expected no group/world access, e.g. 0600)",
                path.display()
            )));
        }
    }
    let mut raw = Zeroizing::new(Vec::new());
    file.take((MAX_PRIV_KEY_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| {
            AeronError::Configuration(format!(
                "failed reading {PROP_PRIVATE_KEY_FILE} {}: {e}",
                path.display()
            ))
        })?;
    if raw.len() > MAX_PRIV_KEY_BYTES {
        return Err(AeronError::Configuration(format!(
            "{PROP_PRIVATE_KEY_FILE} {} exceeds max size ({MAX_PRIV_KEY_BYTES} bytes)",
            path.display()
        )));
    }
    match String::from_utf8(std::mem::take(&mut *raw)) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) => {
            let _bad = Zeroizing::new(e.into_bytes());
            Err(AeronError::Configuration(format!(
                "{PROP_PRIVATE_KEY_FILE} {} is not valid UTF-8",
                path.display()
            )))
        }
    }
}

pub(crate) fn read_public_keys_file(path: &Path) -> Result<Vec<IdentityPublicKey>> {
    let (file, _) = open_nofollow_regular(path, PROP_PUBLIC_KEY_FILE)?;
    let mut pem = String::new();
    file.take((MAX_PUB_KEY_BYTES + 1) as u64)
        .read_to_string(&mut pem)
        .map_err(|e| {
            AeronError::Configuration(format!(
                "failed reading {PROP_PUBLIC_KEY_FILE} {}: {e}",
                path.display()
            ))
        })?;
    if pem.len() > MAX_PUB_KEY_BYTES {
        return Err(AeronError::Configuration(format!(
            "{PROP_PUBLIC_KEY_FILE} {} exceeds max size ({MAX_PUB_KEY_BYTES} bytes)",
            path.display()
        )));
    }
    parse_public_keys_pem(&pem)
}

fn resolve_with_conf_dir(conf_dir: Option<&Path>, raw_path: &Path) -> PathBuf {
    match conf_dir {
        Some(dir) if raw_path.is_relative() => dir.join(raw_path),
        _ => raw_path.to_path_buf(),
    }
}
