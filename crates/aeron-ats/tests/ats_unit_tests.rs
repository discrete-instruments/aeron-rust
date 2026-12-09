use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use aeron_ats::config::AtsConfig;
use aeron_ats::crypto::{
    combine_hybrid_ikm, derive_key_32, parse_private_key_pem, parse_public_keys_pem,
    sha256_fingerprint, unwrap_shared_secret, wrap_shared_secret, IdentityPrivateKey,
    MlKem1024Ephemeral, P384Ephemeral, SessionCipher, ATS_SESSION_KEY_LABEL,
};
use aeron_common::ats::{AtsSecurityMode, CipherSuite, KeyAgreementType};
use zeroize::Zeroizing;

fn unique_dir(name: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("aeron-ats-unit-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn ats_unit_01_pqc_and_rsa4096_keygen_pem_fingerprints_and_kdf() {
    // 1. ML-DSA-87 keypair + PEM roundtrip + 32-byte SHA-256 fingerprint.
    let dsa_sk = IdentityPrivateKey::generate_ml_dsa_87();
    let dsa_pk = dsa_sk.public_key();
    assert_eq!(dsa_pk.canonical_bytes().len(), 2592);
    let dsa_priv_pem = dsa_sk.to_pem().unwrap();
    let dsa_pub_pem = dsa_pk.to_pem().unwrap();
    let parsed_dsa_sk = parse_private_key_pem(&dsa_priv_pem).unwrap();
    assert_eq!(parsed_dsa_sk.public_key().fingerprint(), dsa_pk.fingerprint());
    let sig = dsa_sk.sign_transcript(b"test transcript").unwrap();
    assert_eq!(sig.len(), 4627);
    assert!(dsa_pk.verify_transcript(b"test transcript", &sig));
    assert!(!dsa_pk.verify_transcript(b"tampered transcript", &sig));

    // 2. RSA-4096 PEM roundtrip + SHA-256 over DER + PKCS#1 v1.5 SHA-256 sign/verify.
    let rsa_sk = IdentityPrivateKey::generate_rsa(4096).unwrap();
    let rsa_pk = rsa_sk.public_key();
    assert!(rsa_pk.canonical_bytes().len() > 500);
    assert_eq!(
        rsa_pk.fingerprint(),
        sha256_fingerprint(rsa_pk.canonical_bytes())
    );
    let rsa_priv_pem = rsa_sk.to_pem().unwrap();
    let rsa_pub_pem = rsa_pk.to_pem().unwrap();
    assert_eq!(
        parse_private_key_pem(&rsa_priv_pem)
            .unwrap()
            .public_key()
            .fingerprint(),
        rsa_pk.fingerprint()
    );
    let rsa_sig = rsa_sk.sign_transcript(rsa_pk.canonical_bytes()).unwrap();
    assert_eq!(rsa_sig.len(), 512);
    assert!(rsa_pk.verify_transcript(rsa_pk.canonical_bytes(), &rsa_sig));

    // 3. Concatenated multi-key public.key.file parser (mixed ML-DSA-87 + RSA).
    let combined_pem = format!("{dsa_pub_pem}\n{rsa_pub_pem}");
    let parsed_peers = parse_public_keys_pem(&combined_pem).unwrap();
    assert_eq!(parsed_peers.len(), 2);
    assert_eq!(parsed_peers[0], dsa_pk);
    assert_eq!(parsed_peers[1], rsa_pk);

    // 4. Hybrid SecP384r1MLKEM1024 + HKDF-SHA384 + AES-256-GCM AAD verification.
    let tx_ec = P384Ephemeral::generate();
    let rx_ec = P384Ephemeral::generate();
    let rx_kem = MlKem1024Ephemeral::generate();

    let ss_ec_tx = tx_ec.diffie_hellman(&rx_ec.public_der).unwrap();
    let ss_ec_rx = rx_ec.diffie_hellman(&tx_ec.public_der).unwrap();
    assert_eq!(&*ss_ec_tx, &*ss_ec_rx);

    let (ct, ss_pq_tx) = MlKem1024Ephemeral::encapsulate(&rx_kem.ek_bytes).unwrap();
    let ss_pq_rx = rx_kem.decapsulate(&ct).unwrap();
    assert_eq!(&*ss_pq_tx, &*ss_pq_rx);

    let ikm_tx = combine_hybrid_ikm(&*ss_pq_tx, &ss_ec_tx);
    let ikm_rx = combine_hybrid_ikm(&*ss_pq_rx, &ss_ec_rx);
    let k_tx = derive_key_32(
        &ikm_tx,
        ATS_SESSION_KEY_LABEL,
        42,
        1001,
        KeyAgreementType::HybridSecP384r1MlKem1024,
    );
    let k_rx = derive_key_32(
        &ikm_rx,
        ATS_SESSION_KEY_LABEL,
        42,
        1001,
        KeyAgreementType::HybridSecP384r1MlKem1024,
    );
    assert_eq!(&*k_tx, &*k_rx);

    // Different session_id produces distinct key.
    let k_other = derive_key_32(
        &ikm_tx,
        ATS_SESSION_KEY_LABEL,
        43,
        1001,
        KeyAgreementType::HybridSecP384r1MlKem1024,
    );
    assert_ne!(&*k_tx, &*k_other);

    let cipher_tx = SessionCipher::new(CipherSuite::Aes256GcmSha384, k_tx.clone());
    let cipher_rx = SessionCipher::new(CipherSuite::Aes256GcmSha384, k_rx);
    let aad = [0xAA; 32];
    let mut enc = Vec::new();
    cipher_tx.encrypt_datagram(&aad, b"classified payload", &mut enc).unwrap();
    assert_eq!(cipher_rx.decrypt_datagram(&aad, &enc[32..]).unwrap(), b"classified payload");

    let mut tampered = enc.clone();
    tampered[40] ^= 0x01;
    assert!(cipher_rx.decrypt_datagram(&aad, &tampered[32..]).is_none());

    // Wrap / unwrap shared secret.
    let mut stream_sec = Zeroizing::new([0x55; 32]);
    stream_sec[0] = 0x77;
    let rx_fp = sha256_fingerprint(&rx_ec.public_der);
    let wrapped = wrap_shared_secret(CipherSuite::Aes256GcmSha384, &k_tx, &rx_fp, &stream_sec).unwrap();
    assert_eq!(
        &*unwrap_shared_secret(CipherSuite::Aes256GcmSha384, &k_tx, &rx_fp, &wrapped).unwrap(),
        &*stream_sec
    );
}

#[test]
fn ats_unit_02_config_loader_policy_and_keygen_binary() {
    let dir = unique_dir("cfg");
    let _g = DirGuard(dir.clone());

    let bin = env!("CARGO_BIN_EXE_aeron-ats-keygen");
    let out = Command::new(bin)
        .args(["--algorithm", "ml-dsa-87", "--mode", "cnsa2", "--out-dir"])
        .arg(&dir)
        .args(["--name", "node0"])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));

    let cfg = AtsConfig::from_file(&dir.join("node0-ats.conf"), Some(&dir)).unwrap();
    assert_eq!(cfg.mode, AtsSecurityMode::Cnsa2);
    assert!(cfg.private_key.is_pqc());
    assert_eq!(cfg.trusted_peers.len(), 1);
    assert_eq!(cfg.trusted_peers[0], cfg.public_key);

    // Classical config rejects ML-DSA-87 private key.
    std::fs::write(
        dir.join("bad-classical.conf"),
        "ats.mode=classical\nprivate.key.file=node0-private-key.pem\n",
    )
    .unwrap();
    assert!(AtsConfig::from_file(&dir.join("bad-classical.conf"), Some(&dir)).is_err());

    // Missing private.key.file fails.
    std::fs::write(dir.join("missing-priv.conf"), "ats.mode=hybrid\n").unwrap();
    assert!(AtsConfig::from_file(&dir.join("missing-priv.conf"), Some(&dir)).is_err());
}
