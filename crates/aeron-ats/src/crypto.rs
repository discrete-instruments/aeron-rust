use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use aes_gcm::aead::{AeadInPlace, KeyInit as AeadKeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use aeron_common::ats::{CipherSuite, KeyAgreementType, ATS_KEY_FINGERPRINT_LEN};
use aeron_common::error::{AeronError, Result};
use hkdf::Hkdf;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa87, Signature, Signer as DsaSigner,
    SigningKey, Verifier as DsaVerifier, VerifyingKey,
};
use ml_kem::kem::{Decapsulate, Encapsulate, EncapsulationKey};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem1024, MlKem1024Params};
use p384::ecdh::EphemeralSecret;
use p384::PublicKey as P384PublicKey;
use pem_rfc7468::{decode_vec, encode_string, LineEnding};
use pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs1v15::{
    Signature as RsaSignature, SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey,
};
use rsa::signature::{
    SignatureEncoding as _, Signer as RsaSigner, Verifier as RsaVerifier,
};
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256, Sha384};
use spki::{DecodePublicKey, EncodePublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const PEM_LABEL_ML_DSA_PRIVATE: &str = "MLDSA PRIVATE KEY";
pub const PEM_LABEL_ML_DSA_PUBLIC: &str = "MLDSA PUBLIC KEY";

/// Explicit RFC 5869 HKDF salt and labels (§6). Never silently alter without breaking wire compat.
pub const ATS_HKDF_SALT: &[u8] = b"aeron-ats-hkdf-salt-v1";
pub const ATS_SESSION_KEY_LABEL: &[u8] = b"aeron-ats-session-key-v1";
pub const ATS_WRAP_KEY_LABEL: &[u8] = b"aeron-ats-wrap-key-v1";
pub const ATS_SM_AUTH_KEY_LABEL: &[u8] = b"aeron-ats-sm-auth-key-v1";
pub const ATS_CTRL_TX_TO_RX_KEY_LABEL: &[u8] = b"aeron-ats-ctrl-tx-to-rx-v1";
pub const MAX_AES_GCM_RECORDS_PER_KEY: u64 = 1u64 << 32;
pub const SOFT_REKEY_AES_GCM_RECORDS: u64 = 1u64 << 31;
pub const MIN_RSA_KEY_BITS: usize = 2048;
pub const MAX_RSA_KEY_BITS: usize = 8192;

fn validate_rsa_bits(bits: usize, kind: &str) -> Result<()> {
    if !(MIN_RSA_KEY_BITS..=MAX_RSA_KEY_BITS).contains(&bits) {
        return Err(AeronError::Configuration(format!(
            "{kind} {bits} bits outside allowed range {MIN_RSA_KEY_BITS}..={MAX_RSA_KEY_BITS} bits"
        )));
    }
    Ok(())
}

#[inline]
pub fn sha256_fingerprint(bytes: &[u8]) -> [u8; ATS_KEY_FINGERPRINT_LEN] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; ATS_KEY_FINGERPRINT_LEN];
    out.copy_from_slice(&digest);
    out
}

#[derive(Clone)]
pub enum IdentityPrivateKey {
    MlDsa87(Zeroizing<[u8; 32]>),
    Rsa(Box<RsaPrivateKey>),
}

/// Both variants zeroize secret key material on drop (`Zeroizing<[u8; 32]>` for ML-DSA-87 and
/// `rsa::RsaPrivateKey`'s built-in `Drop` + `ZeroizeOnDrop` for `d`, `primes`, and `precomputed`).
impl ZeroizeOnDrop for IdentityPrivateKey {}

impl std::fmt::Debug for IdentityPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MlDsa87(_) => f.write_str("IdentityPrivateKey::MlDsa87([REDACTED])"),
            Self::Rsa(_) => f.write_str("IdentityPrivateKey::Rsa([REDACTED])"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityPublicKey {
    MlDsa87(Vec<u8>),
    Rsa(Vec<u8>),
}

impl IdentityPublicKey {
    pub fn algorithm_name(&self) -> &'static str {
        match self {
            Self::MlDsa87(_) => "ML-DSA-87",
            Self::Rsa(_) => "RSA",
        }
    }

    pub fn is_pqc(&self) -> bool {
        matches!(self, Self::MlDsa87(_))
    }

    pub fn canonical_bytes(&self) -> &[u8] {
        match self {
            Self::MlDsa87(b) | Self::Rsa(b) => b,
        }
    }

    pub fn fingerprint(&self) -> [u8; ATS_KEY_FINGERPRINT_LEN] {
        sha256_fingerprint(self.canonical_bytes())
    }

    pub fn to_pem(&self) -> Result<String> {
        match self {
            Self::MlDsa87(raw) => encode_string(PEM_LABEL_ML_DSA_PUBLIC, LineEnding::LF, raw)
                .map_err(|e| AeronError::Configuration(format!("failed encoding ML-DSA pub PEM: {e}"))),
            Self::Rsa(der) => {
                let rsa = RsaPublicKey::from_public_key_der(der).map_err(|e| {
                    AeronError::Configuration(format!("invalid RSA SPKI DER: {e}"))
                })?;
                rsa.to_public_key_pem(LineEnding::LF).map_err(|e| {
                    AeronError::Configuration(format!("failed encoding RSA public PEM: {e}"))
                })
            }
        }
    }

    pub fn verify_transcript(&self, transcript: &[u8], sig: &[u8]) -> bool {
        CachedVerifyingKey::from_public_key(self)
            .is_ok_and(|k| k.verify_transcript(transcript, sig))
    }
}

impl IdentityPrivateKey {
    pub fn algorithm_name(&self) -> &'static str {
        match self {
            Self::MlDsa87(_) => "ML-DSA-87",
            Self::Rsa(_) => "RSA",
        }
    }

    pub fn is_pqc(&self) -> bool {
        matches!(self, Self::MlDsa87(_))
    }

    pub fn generate_ml_dsa_87() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *seed);
        Self::MlDsa87(seed)
    }

    pub fn generate_rsa(bits: usize) -> Result<Self> {
        validate_rsa_bits(bits, "RSA key size")?;
        let key = RsaPrivateKey::new(&mut OsRng, bits)
            .map_err(|e| AeronError::Configuration(format!("RSA-{bits} keygen failed: {e}")))?;
        Ok(Self::Rsa(Box::new(key)))
    }

    pub fn public_key(&self) -> IdentityPublicKey {
        match self {
            Self::MlDsa87(seed) => {
                let mut seed_arr = ml_dsa::Seed::try_from(seed.as_slice()).expect("32-byte seed");
                let sk = SigningKey::<MlDsa87>::from_seed(&seed_arr);
                seed_arr.as_mut_slice().zeroize();
                let vk = Keypair::verifying_key(&sk);
                IdentityPublicKey::MlDsa87(vk.encode().as_slice().to_vec())
            }
            Self::Rsa(sk) => {
                let pk = RsaPublicKey::from(sk.as_ref());
                let der = pk
                    .to_public_key_der()
                    .expect("valid RSA public key encodes to SPKI DER");
                IdentityPublicKey::Rsa(der.as_bytes().to_vec())
            }
        }
    }

    pub fn to_pem(&self) -> Result<Zeroizing<String>> {
        match self {
            Self::MlDsa87(seed) => {
                let pem = encode_string(PEM_LABEL_ML_DSA_PRIVATE, LineEnding::LF, seed.as_ref())
                    .map_err(|e| {
                        AeronError::Configuration(format!("failed encoding ML-DSA priv PEM: {e}"))
                    })?;
                Ok(Zeroizing::new(pem))
            }
            Self::Rsa(sk) => sk
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| AeronError::Configuration(format!("failed encoding RSA priv PEM: {e}"))),
        }
    }

    pub fn sign_transcript(&self, transcript: &[u8]) -> Result<Vec<u8>> {
        Ok(CachedSigningKey::from_private_key(self).sign_transcript(transcript))
    }
}

#[derive(Clone)]
pub(crate) enum CachedVerifyingKey {
    MlDsa87 {
        raw: Vec<u8>,
        key: Box<VerifyingKey<MlDsa87>>,
    },
    Rsa {
        spki_der: Vec<u8>,
        key: RsaVerifyingKey<Sha256>,
    },
}

impl CachedVerifyingKey {
    pub(crate) fn from_public_key(pk: &IdentityPublicKey) -> Result<Self> {
        match pk {
            IdentityPublicKey::MlDsa87(raw) => {
                let enc_vk =
                    EncodedVerifyingKey::<MlDsa87>::try_from(raw.as_slice()).map_err(|_| {
                        AeronError::Configuration(format!(
                            "invalid ML-DSA-87 verifying key length {} bytes",
                            raw.len()
                        ))
                    })?;
                let key = Box::new(VerifyingKey::<MlDsa87>::decode(&enc_vk));
                Ok(Self::MlDsa87 {
                    raw: raw.clone(),
                    key,
                })
            }
            IdentityPublicKey::Rsa(spki_der) => {
                let pub_key = RsaPublicKey::from_public_key_der(spki_der).map_err(|e| {
                    AeronError::Configuration(format!("invalid RSA SPKI DER: {e}"))
                })?;
                validate_rsa_bits(pub_key.n().bits(), "RSA public key size")?;
                Ok(Self::Rsa {
                    spki_der: spki_der.clone(),
                    key: RsaVerifyingKey::<Sha256>::new(pub_key),
                })
            }
        }
    }

    #[inline]
    pub(crate) fn is_pqc(&self) -> bool {
        matches!(self, Self::MlDsa87 { .. })
    }

    #[inline]
    pub(crate) fn canonical_bytes(&self) -> &[u8] {
        match self {
            Self::MlDsa87 { raw, .. } => raw,
            Self::Rsa { spki_der, .. } => spki_der,
        }
    }

    pub(crate) fn verify_transcript(&self, transcript: &[u8], sig: &[u8]) -> bool {
        match self {
            Self::MlDsa87 { key, .. } => {
                let Ok(enc_sig) = EncodedSignature::<MlDsa87>::try_from(sig) else {
                    return false;
                };
                let Some(parsed_sig) = Signature::<MlDsa87>::decode(&enc_sig) else {
                    return false;
                };
                DsaVerifier::verify(key.as_ref(), transcript, &parsed_sig).is_ok()
            }
            Self::Rsa { key, .. } => {
                let Ok(rsa_sig) = RsaSignature::try_from(sig) else {
                    return false;
                };
                RsaVerifier::verify(key, transcript, &rsa_sig).is_ok()
            }
        }
    }
}

pub(crate) enum CachedSigningKey {
    MlDsa87(Box<SigningKey<MlDsa87>>),
    Rsa(Box<RsaSigningKey<Sha256>>),
}

impl CachedSigningKey {
    pub(crate) fn from_private_key(sk: &IdentityPrivateKey) -> Self {
        match sk {
            IdentityPrivateKey::MlDsa87(seed) => {
                let mut seed_arr = ml_dsa::Seed::try_from(seed.as_slice()).expect("32-byte seed");
                let key = Box::new(SigningKey::<MlDsa87>::from_seed(&seed_arr));
                seed_arr.as_mut_slice().zeroize();
                Self::MlDsa87(key)
            }
            IdentityPrivateKey::Rsa(rsa_sk) => {
                Self::Rsa(Box::new(RsaSigningKey::<Sha256>::new(rsa_sk.as_ref().clone())))
            }
        }
    }

    pub(crate) fn sign_transcript(&self, transcript: &[u8]) -> Vec<u8> {
        match self {
            Self::MlDsa87(sk) => DsaSigner::sign(sk.as_ref(), transcript)
                .encode()
                .as_slice()
                .to_vec(),
            Self::Rsa(signing_key) => RsaSigner::sign(signing_key.as_ref(), transcript).to_vec(),
        }
    }
}

pub fn parse_private_key_pem(pem: &str) -> Result<IdentityPrivateKey> {
    if let Ok((label, der)) = decode_vec(pem.as_bytes()) {
        let der = Zeroizing::new(der);
        if label == PEM_LABEL_ML_DSA_PRIVATE {
            if der.len() == 32 {
                let mut seed = Zeroizing::new([0u8; 32]);
                seed.copy_from_slice(&der);
                return Ok(IdentityPrivateKey::MlDsa87(seed));
            }
            return Err(AeronError::Configuration(format!(
                "invalid ML-DSA-87 private key seed length {} (expected 32)",
                der.len()
            )));
        }
    }
    if let Ok(rsa_key) = RsaPrivateKey::from_pkcs8_pem(pem) {
        validate_rsa_bits(rsa_key.n().bits(), "RSA private key size")?;
        return Ok(IdentityPrivateKey::Rsa(Box::new(rsa_key)));
    }
    if let Ok(rsa_key) = RsaPrivateKey::from_pkcs1_pem(pem) {
        validate_rsa_bits(rsa_key.n().bits(), "RSA private key size")?;
        return Ok(IdentityPrivateKey::Rsa(Box::new(rsa_key)));
    }
    Err(AeronError::Configuration(
        "unrecognized private key PEM (expected ML-DSA-87 PRIVATE KEY or RSA PRIVATE KEY)".into(),
    ))
}

fn validate_non_pem_gap(gap: &str) -> Result<()> {
    for line in gap.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            return Err(AeronError::Configuration(format!(
                "unexpected non-PEM content in public.key.file: '{trimmed}'"
            )));
        }
    }
    Ok(())
}

pub fn parse_public_keys_pem(pem: &str) -> Result<Vec<IdentityPublicKey>> {
    let mut keys = Vec::new();
    let mut rest = pem;
    while let Some(begin_pos) = rest.find("-----BEGIN ") {
        validate_non_pem_gap(&rest[..begin_pos])?;
        let block_start = &rest[begin_pos..];
        let Some(end_rel) = block_start.find("-----END ") else {
            return Err(AeronError::Configuration(
                "unterminated PEM block in public.key.file".into(),
            ));
        };
        let after_end = &block_start[end_rel..];
        let block_end_offset = after_end
            .find('\n')
            .map(|i| end_rel + i + 1)
            .unwrap_or(block_start.len());
        let block = &block_start[..block_end_offset];
        keys.push(parse_single_public_key_pem(block)?);
        rest = &block_start[block_end_offset..];
    }
    validate_non_pem_gap(rest)?;
    Ok(keys)
}

fn parse_single_public_key_pem(block: &str) -> Result<IdentityPublicKey> {
    if let Ok((label, der)) = decode_vec(block.as_bytes()) {
        if label == PEM_LABEL_ML_DSA_PUBLIC {
            let _ = EncodedVerifyingKey::<MlDsa87>::try_from(der.as_slice()).map_err(|_| {
                AeronError::Configuration(format!(
                    "invalid ML-DSA-87 verifying key length {} bytes",
                    der.len()
                ))
            })?;
            return Ok(IdentityPublicKey::MlDsa87(der));
        }
    }
    if let Ok(rsa_pub) = RsaPublicKey::from_public_key_pem(block) {
        validate_rsa_bits(rsa_pub.n().bits(), "RSA public key size")?;
        let der = rsa_pub
            .to_public_key_der()
            .map_err(|e| AeronError::Configuration(format!("RSA SPKI encode failed: {e}")))?;
        return Ok(IdentityPublicKey::Rsa(der.as_bytes().to_vec()));
    }
    if let Ok(rsa_pub) = RsaPublicKey::from_pkcs1_pem(block) {
        validate_rsa_bits(rsa_pub.n().bits(), "RSA public key size")?;
        let der = rsa_pub
            .to_public_key_der()
            .map_err(|e| AeronError::Configuration(format!("RSA SPKI encode failed: {e}")))?;
        return Ok(IdentityPublicKey::Rsa(der.as_bytes().to_vec()));
    }
    Err(AeronError::Configuration(
        "unrecognized public key PEM block".into(),
    ))
}

/// Builds a domain-separated, length-prefixed signature transcript across all modes.
#[allow(clippy::too_many_arguments)]
pub fn build_auth_transcript(
    is_from_sender: bool,
    suite: CipherSuite,
    ka: KeyAgreementType,
    signer_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    frame_hdr_bytes: &[u8],
    ec_key: &[u8],
    pq_or_ct: &[u8],
    wrapped_secret: &[u8],
    init_nonce: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let nonce_slice = init_nonce.unwrap_or(&[]);
    let cap = 17usize
        .saturating_add(1)
        .saturating_add(4)
        .saturating_add(ATS_KEY_FINGERPRINT_LEN)
        .saturating_add(20)
        .saturating_add(frame_hdr_bytes.len())
        .saturating_add(ec_key.len())
        .saturating_add(pq_or_ct.len())
        .saturating_add(wrapped_secret.len())
        .saturating_add(nonce_slice.len());
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(b"aeron-ats-auth-v2");
    out.push(if is_from_sender { 1 } else { 2 });
    out.extend_from_slice(&suite.to_be_bytes());
    out.extend_from_slice(&ka.to_be_bytes());
    out.extend_from_slice(signer_fp);
    for field in [frame_hdr_bytes, ec_key, pq_or_ct, wrapped_secret, nonce_slice] {
        let len = u32::try_from(field.len()).map_err(|_| {
            AeronError::IllegalArgument("ATS transcript field length exceeds u32::MAX".into())
        })?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field);
    }
    Ok(out)
}

pub struct P384Ephemeral {
    secret: EphemeralSecret,
    pub public_der: Vec<u8>,
}

impl P384Ephemeral {
    pub fn generate() -> Self {
        let secret = EphemeralSecret::random(&mut OsRng);
        let pub_key = P384PublicKey::from(&secret);
        let public_der = pub_key
            .to_public_key_der()
            .expect("P-384 public key DER")
            .as_bytes()
            .to_vec();
        Self { secret, public_der }
    }

    pub fn diffie_hellman(&self, peer_spki_der: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let peer_pub = P384PublicKey::from_public_key_der(peer_spki_der).map_err(|e| {
            AeronError::IllegalArgument(format!("invalid peer P-384 public key: {e}"))
        })?;
        let ss = self.secret.diffie_hellman(&peer_pub);
        Ok(Zeroizing::new(ss.raw_secret_bytes().to_vec()))
    }
}

pub struct MlKem1024Ephemeral {
    dk_bytes: Zeroizing<Vec<u8>>,
    pub ek_bytes: Vec<u8>,
}

impl MlKem1024Ephemeral {
    pub fn generate() -> Self {
        let (dk, ek) = MlKem1024::generate(&mut OsRng);
        let mut dk_enc = dk.as_bytes();
        let dk_bytes = Zeroizing::new(dk_enc.as_slice().to_vec());
        dk_enc.as_mut_slice().zeroize();
        Self {
            dk_bytes,
            ek_bytes: ek.as_bytes().as_slice().to_vec(),
        }
    }

    pub fn encapsulate(peer_ek_bytes: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
        let enc_arr = Encoded::<EncapsulationKey<MlKem1024Params>>::try_from(peer_ek_bytes)
            .map_err(|_| {
                AeronError::IllegalArgument(format!(
                    "invalid ML-KEM-1024 encapsulation key length {}",
                    peer_ek_bytes.len()
                ))
            })?;
        // FIPS 203 §7.2 modulus check: every 12-bit coefficient in ek[..1536] must be < 3329.
        for chunk in peer_ek_bytes[..1536].chunks_exact(3) {
            let d1 = u16::from(chunk[0]) | (u16::from(chunk[1] & 0x0F) << 8);
            let d2 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);
            if d1 >= 3329 || d2 >= 3329 {
                return Err(AeronError::IllegalArgument(
                    "non-canonical ML-KEM-1024 encapsulation key coefficient >= 3329".into(),
                ));
            }
        }
        let ek = EncapsulationKey::<MlKem1024Params>::from_bytes(&enc_arr);
        let (ct, mut ss) = ek
            .encapsulate(&mut OsRng)
            .map_err(|_| AeronError::IllegalArgument("ML-KEM-1024 encapsulation failed".into()))?;
        let mut ss_arr = Zeroizing::new([0u8; 32]);
        ss_arr.copy_from_slice(ss.as_slice());
        ss.as_mut_slice().zeroize();
        Ok((ct.as_slice().to_vec(), ss_arr))
    }

    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let mut dk_arr = Encoded::<<MlKem1024 as KemCore>::DecapsulationKey>::try_from(
            self.dk_bytes.as_slice(),
        )
        .map_err(|_| AeronError::IllegalState("corrupt local ML-KEM decapsulation key".into()))?;
        let dk = <MlKem1024 as KemCore>::DecapsulationKey::from_bytes(&dk_arr);
        dk_arr.as_mut_slice().zeroize();
        let ct = Ciphertext::<MlKem1024>::try_from(ct_bytes).map_err(|_| {
            AeronError::IllegalArgument(format!(
                "invalid ML-KEM-1024 ciphertext length {}",
                ct_bytes.len()
            ))
        })?;
        let mut ss = dk
            .decapsulate(&ct)
            .map_err(|_| AeronError::IllegalArgument("ML-KEM-1024 decapsulation failed".into()))?;
        let mut ss_arr = Zeroizing::new([0u8; 32]);
        ss_arr.copy_from_slice(ss.as_slice());
        ss.as_mut_slice().zeroize();
        Ok(ss_arr)
    }
}

/// Derives a 32-byte AES-256-GCM key via RFC 5869 HKDF-SHA384 with explicit salt and context (§6).
#[deprecated(note = "use derive_session_key_32 instead")]
pub fn derive_key_32(
    ikm: &[u8],
    label: &[u8],
    session_id: i32,
    stream_id: i32,
    key_agreement: KeyAgreementType,
) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha384>::new(Some(ATS_HKDF_SALT), ikm);
    let mut info = Vec::with_capacity(label.len() + 10);
    info.extend_from_slice(label);
    info.extend_from_slice(&session_id.to_le_bytes());
    info.extend_from_slice(&stream_id.to_le_bytes());
    info.extend_from_slice(&key_agreement.to_be_bytes());
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *okm)
        .expect("32 bytes is valid HKDF-SHA384 output length");
    okm
}

/// Derives a 32-byte AES-256-GCM session/control key bound to identities, nonces, and public shares.
#[allow(clippy::too_many_arguments)]
pub fn derive_session_key_32(
    ikm: &[u8],
    label: &[u8],
    session_id: i32,
    stream_id: i32,
    suite: CipherSuite,
    key_agreement: KeyAgreementType,
    sender_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    receiver_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    init_nonce: &[u8],
    tx_ec_pub: &[u8],
    rx_ec_pub: &[u8],
    rx_pq_ek: &[u8],
    pq_ct: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha384>::new(Some(ATS_HKDF_SALT), ikm);
    let cap = label
        .len()
        .saturating_add(16 + ATS_KEY_FINGERPRINT_LEN * 2 + 20)
        .saturating_add(init_nonce.len())
        .saturating_add(tx_ec_pub.len())
        .saturating_add(rx_ec_pub.len())
        .saturating_add(rx_pq_ek.len())
        .saturating_add(pq_ct.len());
    let mut info = Vec::with_capacity(cap);
    let label_len = u32::try_from(label.len()).map_err(|_| {
        AeronError::IllegalArgument("ATS label length exceeds u32::MAX".into())
    })?;
    info.extend_from_slice(&label_len.to_be_bytes());
    info.extend_from_slice(label);
    info.extend_from_slice(&session_id.to_le_bytes());
    info.extend_from_slice(&stream_id.to_le_bytes());
    info.extend_from_slice(&suite.to_be_bytes());
    info.extend_from_slice(&key_agreement.to_be_bytes());
    info.extend_from_slice(sender_fp);
    info.extend_from_slice(receiver_fp);
    for field in [init_nonce, tx_ec_pub, rx_ec_pub, rx_pq_ek, pq_ct] {
        let len = u32::try_from(field.len()).map_err(|_| {
            AeronError::IllegalArgument("ATS KDF field length exceeds u32::MAX".into())
        })?;
        info.extend_from_slice(&len.to_be_bytes());
        info.extend_from_slice(field);
    }
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *okm)
        .map_err(|_| AeronError::IllegalState("HKDF-SHA384 expand failed".into()))?;
    Ok(okm)
}

pub fn combine_hybrid_ikm(ss_pq: &[u8], ss_ec: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_pq.len() + ss_ec.len()));
    ikm.extend_from_slice(ss_pq);
    ikm.extend_from_slice(ss_ec);
    ikm
}

const REPLAY_WINDOW_SIZE: u64 = 256;

/// RFC 6479 256-bit sliding replay-protection window checked strictly after AEAD authentication.
struct ReplayWindow {
    initialized: bool,
    max_seq: u64,
    bitmap: [u64; 4],
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            initialized: false,
            max_seq: 0,
            bitmap: [0u64; 4],
        }
    }

    fn would_accept(&self, seq: u64) -> bool {
        if !self.initialized || seq > self.max_seq {
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= REPLAY_WINDOW_SIZE {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = diff % 64;
        (self.bitmap[word] & (1u64 << bit)) == 0
    }

    fn check_and_accept(&mut self, seq: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max_seq = seq;
            self.bitmap = [1, 0, 0, 0];
            return true;
        }
        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            if shift >= REPLAY_WINDOW_SIZE {
                self.bitmap = [1, 0, 0, 0];
            } else {
                self.shift_left(shift);
                self.bitmap[0] |= 1;
            }
            self.max_seq = seq;
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= REPLAY_WINDOW_SIZE {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = diff % 64;
        let mask = 1u64 << bit;
        if (self.bitmap[word] & mask) != 0 {
            return false;
        }
        self.bitmap[word] |= mask;
        true
    }

    fn shift_left(&mut self, shift: u64) {
        let word_shift = (shift / 64) as usize;
        let bit_shift = (shift % 64) as u32;
        let mut next = [0u64; 4];
        for (i, dst) in next.iter_mut().enumerate().skip(word_shift) {
            let mut val = self.bitmap[i - word_shift] << bit_shift;
            if bit_shift > 0 && i > word_shift {
                val |= self.bitmap[i - word_shift - 1] >> (64 - bit_shift);
            }
            *dst = val;
        }
        self.bitmap = next;
    }
}

struct ReplayState {
    peer_nonce_salt: Option<[u8; 4]>,
    window: ReplayWindow,
}

/// Session AEAD cipher using AES-256-GCM with strictly monotonic 96-bit nonces (`salt[4] || ctr[8]`).
pub struct SessionCipher {
    suite: CipherSuite,
    cipher: Aes256Gcm,
    nonce_salt: [u8; 4],
    tx_counter: AtomicU64,
    rx_state: Mutex<ReplayState>,
}

impl SessionCipher {
    pub fn new(suite: CipherSuite, key: Zeroizing<[u8; 32]>) -> Self {
        let cipher = Aes256Gcm::new_from_slice(&*key).expect("32-byte AES-256-GCM key");
        let mut nonce_salt = [0u8; 4];
        OsRng.fill_bytes(&mut nonce_salt);
        Self {
            suite,
            cipher,
            nonce_salt,
            tx_counter: AtomicU64::new(0),
            rx_state: Mutex::new(ReplayState {
                peer_nonce_salt: None,
                window: ReplayWindow::new(),
            }),
        }
    }

    #[inline]
    pub fn tx_counter(&self) -> u64 {
        self.tx_counter.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn needs_rekey(&self) -> bool {
        self.tx_counter() >= SOFT_REKEY_AES_GCM_RECORDS
    }

    #[cfg(test)]
    pub(crate) fn set_tx_counter_for_test(&self, val: u64) {
        self.tx_counter.store(val, Ordering::Relaxed);
    }

    pub fn encrypt_in_place_into(
        &self,
        header_aad: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let ctr = loop {
            let c = self.tx_counter.load(Ordering::Relaxed);
            if c >= MAX_AES_GCM_RECORDS_PER_KEY {
                return Err(AeronError::IllegalState(
                    "ATS AEAD invocation limit (2^32) reached; re-key required".into(),
                ));
            }
            if self
                .tx_counter
                .compare_exchange_weak(c, c + 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break c;
            }
        };

        if plaintext.len() > u32::MAX as usize {
            return Err(AeronError::IllegalArgument(
                "ATS plaintext exceeds u32::MAX bytes".into(),
            ));
        }
        let iv_len = self.suite.iv_len();
        let tag_len = self.suite.tag_len();
        let mut iv = [0u8; 12];
        iv[..4].copy_from_slice(&self.nonce_salt);
        iv[4..12].copy_from_slice(&ctr.to_be_bytes());

        let aad_len = header_aad.len();
        let tag_start = aad_len
            .checked_add(iv_len)
            .ok_or_else(|| AeronError::IllegalArgument("ATS tag offset overflow".into()))?;
        let ct_start = tag_start
            .checked_add(tag_len)
            .ok_or_else(|| AeronError::IllegalArgument("ATS ciphertext offset overflow".into()))?;
        let total_len = ct_start
            .checked_add(plaintext.len())
            .ok_or_else(|| AeronError::IllegalArgument("ATS packet length overflow".into()))?;

        out.clear();
        out.reserve(total_len);
        out.extend_from_slice(header_aad);
        out.extend_from_slice(&iv[..iv_len]);
        out.resize(ct_start, 0);
        out.extend_from_slice(plaintext);

        let nonce: Nonce<_> = iv.into();
        let (aad_slice, rest) = out.split_at_mut(aad_len);
        let (_, tag_and_ct) = rest.split_at_mut(iv_len);
        let (tag_slice, ct_slice) = tag_and_ct.split_at_mut(tag_len);
        let tag = self
            .cipher
            .encrypt_in_place_detached(&nonce, aad_slice, ct_slice)
            .map_err(|_| AeronError::IllegalState("AES-256-GCM encryption failed".into()))?;
        let tag_arr: [u8; 16] = tag.into();
        tag_slice.copy_from_slice(&tag_arr[..tag_len]);
        Ok(())
    }

    pub fn encrypt_datagram(
        &self,
        header_aad: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        self.encrypt_in_place_into(header_aad, plaintext, out)
    }

    pub fn decrypt_datagram_into(
        &self,
        header_aad: &[u8],
        body: &[u8],
        out: &mut Vec<u8>,
    ) -> bool {
        self.decrypt_datagram_checked_into(header_aad, body, out, |_| true)
    }

    pub(crate) fn decrypt_datagram_checked_into<F>(
        &self,
        header_aad: &[u8],
        body: &[u8],
        out: &mut Vec<u8>,
        validate: F,
    ) -> bool
    where
        F: FnOnce(&[u8]) -> bool,
    {
        let iv_len = self.suite.iv_len();
        let tag_len = self.suite.tag_len();
        if body.len() < iv_len + tag_len {
            out.clear();
            return false;
        }
        let Ok(iv) = <[u8; 12]>::try_from(&body[..iv_len]) else {
            out.clear();
            return false;
        };
        let Ok(tag_bytes) = <[u8; 16]>::try_from(&body[iv_len..iv_len + tag_len]) else {
            out.clear();
            return false;
        };
        let seq = u64::from_be_bytes([
            iv[4], iv[5], iv[6], iv[7], iv[8], iv[9], iv[10], iv[11],
        ]);
        if seq >= MAX_AES_GCM_RECORDS_PER_KEY {
            out.clear();
            return false;
        }
        let salt = [iv[0], iv[1], iv[2], iv[3]];
        {
            let state = self.rx_state.lock().expect("rx_state poisoned");
            if state.peer_nonce_salt.is_some_and(|s| s != salt) || !state.window.would_accept(seq) {
                out.clear();
                return false;
            }
        }
        out.clear();
        out.extend_from_slice(&body[iv_len + tag_len..]);

        let nonce: Nonce<_> = iv.into();
        let tag: Tag = tag_bytes.into();
        if self
            .cipher
            .decrypt_in_place_detached(&nonce, header_aad, out, &tag)
            .is_err()
        {
            out.zeroize();
            out.clear();
            return false;
        }
        if !validate(out) {
            out.zeroize();
            out.clear();
            return false;
        }
        let mut state = self.rx_state.lock().expect("rx_state poisoned");
        if state.peer_nonce_salt.is_some_and(|s| s != salt) || !state.window.check_and_accept(seq) {
            drop(state);
            out.zeroize();
            out.clear();
            return false;
        }
        if state.peer_nonce_salt.is_none() {
            state.peer_nonce_salt = Some(salt);
        }
        true
    }

    pub fn decrypt_datagram(&self, header_aad: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        let mut pt = Vec::with_capacity(body.len());
        if self.decrypt_datagram_into(header_aad, body, &mut pt) {
            Some(pt)
        } else {
            None
        }
    }
}

/// Encrypts a 32-byte stream secret for a receiver ephemeral fingerprint (`[32B rx_fp][12B iv][16B tag][32B ct]`).
pub fn wrap_shared_secret(
    suite: CipherSuite,
    wrap_key: &Zeroizing<[u8; 32]>,
    receiver_ephemeral_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    stream_secret: &Zeroizing<[u8; 32]>,
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(&**wrap_key).expect("32-byte wrap key");
    let iv_len = suite.iv_len();
    let tag_len = suite.tag_len();
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv[..iv_len]);

    let mut ct = Zeroizing::new(stream_secret.to_vec());
    let nonce: Nonce<_> = iv.into();
    let tag = cipher
        .encrypt_in_place_detached(&nonce, receiver_ephemeral_fp, &mut ct)
        .map_err(|_| AeronError::IllegalState("ATS secret key wrap failed".into()))?;
    let tag_arr: [u8; 16] = tag.into();

    let mut out = Vec::with_capacity(ATS_KEY_FINGERPRINT_LEN + iv_len + tag_len + ct.len());
    out.extend_from_slice(receiver_ephemeral_fp);
    out.extend_from_slice(&iv[..iv_len]);
    out.extend_from_slice(&tag_arr[..tag_len]);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn unwrap_shared_secret(
    suite: CipherSuite,
    wrap_key: &Zeroizing<[u8; 32]>,
    expected_receiver_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    payload: &[u8],
) -> Option<Zeroizing<[u8; 32]>> {
    let iv_len = suite.iv_len();
    let tag_len = suite.tag_len();
    if payload.len() != ATS_KEY_FINGERPRINT_LEN + iv_len + tag_len + 32 {
        return None;
    }
    let fp = &payload[..ATS_KEY_FINGERPRINT_LEN];
    if fp != expected_receiver_fp {
        return None;
    }
    let iv: [u8; 12] = payload[ATS_KEY_FINGERPRINT_LEN..ATS_KEY_FINGERPRINT_LEN + iv_len]
        .try_into()
        .ok()?;
    let tag_bytes: [u8; 16] = payload
        [ATS_KEY_FINGERPRINT_LEN + iv_len..ATS_KEY_FINGERPRINT_LEN + iv_len + tag_len]
        .try_into()
        .ok()?;
    let mut pt = Zeroizing::new(payload[ATS_KEY_FINGERPRINT_LEN + iv_len + tag_len..].to_vec());

    let cipher = Aes256Gcm::new_from_slice(&**wrap_key).ok()?;
    let nonce: Nonce<_> = iv.into();
    let tag: Tag = tag_bytes.into();
    cipher
        .decrypt_in_place_detached(&nonce, fp, &mut pt, &tag)
        .ok()?;
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&pt);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn identity_private_keys_zeroize_on_drop() {
        assert_zeroize_on_drop::<RsaPrivateKey>();
        assert_zeroize_on_drop::<Zeroizing<[u8; 32]>>();
        assert_zeroize_on_drop::<IdentityPrivateKey>();
    }

    #[test]
    fn replay_window_accepts_out_of_order_and_rejects_duplicates_or_stale() {
        let cipher = SessionCipher::new(
            CipherSuite::Aes256GcmSha384,
            Zeroizing::new([0x5Au8; 32]),
        );
        let aad = [0x11u8; 32];
        let mut packets = Vec::new();
        for i in 0u32..300 {
            let mut body = Vec::new();
            cipher
                .encrypt_datagram(&aad, &i.to_le_bytes(), &mut body)
                .unwrap();
            packets.push((i, body));
        }

        // Accept out-of-order within window (10, then 5, then duplicate 5 rejected).
        assert!(cipher.decrypt_datagram(&aad, &packets[10].1[32..]).is_some());
        assert!(cipher.decrypt_datagram(&aad, &packets[5].1[32..]).is_some());
        assert!(cipher.decrypt_datagram(&aad, &packets[5].1[32..]).is_none());
        assert!(cipher.decrypt_datagram(&aad, &packets[10].1[32..]).is_none());

        // Tampered high-sequence packet (seq=299) fails AEAD and MUST NOT advance max_seq!
        let mut tampered = packets[299].1[32..].to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(cipher.decrypt_datagram(&aad, &tampered).is_none());

        // Packet 0 is still within 256 of max_seq=10 because tampered 299 did not advance it.
        assert!(cipher.decrypt_datagram(&aad, &packets[0].1[32..]).is_some());

        // Advance max_seq to 290, then packet 1 (< 290 - 255 = 35) must be rejected as stale.
        assert!(cipher.decrypt_datagram(&aad, &packets[290].1[32..]).is_some());
        assert!(cipher.decrypt_datagram(&aad, &packets[1].1[32..]).is_none());
        // Packet 35 is 255 behind 290 -> still inside 256-bit window.
        assert!(cipher.decrypt_datagram(&aad, &packets[35].1[32..]).is_some());
        assert!(cipher.decrypt_datagram(&aad, &packets[35].1[32..]).is_none());
    }

    #[test]
    fn session_cipher_enforces_2_pow_32_invocation_limit() {
        let cipher = SessionCipher::new(
            CipherSuite::Aes256GcmSha384,
            Zeroizing::new([0x33u8; 32]),
        );
        cipher
            .tx_counter
            .store(MAX_AES_GCM_RECORDS_PER_KEY - 1, Ordering::Relaxed);
        let mut out = Vec::new();
        assert!(cipher.encrypt_datagram(&[0u8; 32], b"last", &mut out).is_ok());
        assert!(cipher.encrypt_datagram(&[0u8; 32], b"over", &mut out).is_err());
    }
}
