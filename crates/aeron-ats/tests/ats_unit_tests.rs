use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use aeron_ats::config::AtsConfig;
#[allow(deprecated)]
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
    #[allow(deprecated)]
    let k_tx = derive_key_32(
        &ikm_tx,
        ATS_SESSION_KEY_LABEL,
        42,
        1001,
        KeyAgreementType::HybridSecP384r1MlKem1024,
    );
    #[allow(deprecated)]
    let k_rx = derive_key_32(
        &ikm_rx,
        ATS_SESSION_KEY_LABEL,
        42,
        1001,
        KeyAgreementType::HybridSecP384r1MlKem1024,
    );
    assert_eq!(&*k_tx, &*k_rx);

    // Different session_id produces distinct key.
    #[allow(deprecated)]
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

#[test]
fn ats_11_rsa_min_bits_policy_and_conf_dir_hygiene() {
    assert!(IdentityPrivateKey::generate_rsa(512).is_err());
    assert!(IdentityPrivateKey::generate_rsa(1024).is_err());

    let dir = unique_dir("hygiene");
    let _g = DirGuard(dir.clone());
    let sk = IdentityPrivateKey::generate_ml_dsa_87();
    let pk = sk.public_key();
    std::fs::write(dir.join("node.key"), sk.to_pem().unwrap()).unwrap();
    std::fs::write(dir.join("node.pub"), pk.to_pem().unwrap()).unwrap();
    let conf_path = dir.join("ats.conf");
    std::fs::write(
        &conf_path,
        "ats.mode=cnsa2\nprivate.key.file=node.key\npublic.key.file=node.pub\n",
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.join("node.key"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert!(AtsConfig::from_file(&conf_path, None).is_err());
        std::fs::set_permissions(dir.join("node.key"), std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }

    // Passing conf_dir=None falls back to conf_path.parent(), not process CWD.
    let cfg = AtsConfig::from_file(&conf_path, None).unwrap();
    assert_eq!(cfg.mode, AtsSecurityMode::Cnsa2);
    assert_eq!(cfg.public_key, pk);
}

#[test]
fn ats_config_nofollow_non_pem_and_keygen_checks() {
    let dir = unique_dir("ats-cfg");
    let _g = DirGuard(dir.clone());
    let sk = IdentityPrivateKey::generate_ml_dsa_87();
    let pk = sk.public_key();
    let key_path = dir.join("node.key");
    let pub_path = dir.join("node.pub");
    let conf_path = dir.join("ats.conf");

    std::fs::write(&key_path, sk.to_pem().unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Comment lines + blank lines around PEM block must succeed, while non-PEM garbage fails.
    let pub_with_comments = format!("# peer key\n\n{}\n# footer\n", pk.to_pem().unwrap());
    std::fs::write(&pub_path, pub_with_comments).unwrap();
    std::fs::write(
        &conf_path,
        "ats.mode=cnsa2\nprivate.key.file=node.key\npublic.key.file=node.pub\n",
    )
    .unwrap();
    assert!(AtsConfig::from_file(&conf_path, None).is_ok());

    std::fs::write(&pub_path, format!("UNEXPECTED_GARBAGE\n{}", pk.to_pem().unwrap())).unwrap();
    assert!(AtsConfig::from_file(&conf_path, None).is_err());

    // Restore valid pub_path and verify Unix O_NOFOLLOW symlink rejection on key & pub files.
    std::fs::write(&pub_path, pk.to_pem().unwrap()).unwrap();
    #[cfg(unix)]
    {
        let link_key = dir.join("link.key");
        std::os::unix::fs::symlink(&key_path, &link_key).unwrap();
        let link_conf = dir.join("link-priv.conf");
        std::fs::write(
            &link_conf,
            "ats.mode=cnsa2\nprivate.key.file=link.key\npublic.key.file=node.pub\n",
        )
        .unwrap();
        assert!(AtsConfig::from_file(&link_conf, None).is_err());

        let link_pub = dir.join("link.pub");
        std::os::unix::fs::symlink(&pub_path, &link_pub).unwrap();
        let link_pub_conf = dir.join("link-pub.conf");
        std::fs::write(
            &link_pub_conf,
            "ats.mode=cnsa2\nprivate.key.file=node.key\npublic.key.file=link.pub\n",
        )
        .unwrap();
        assert!(AtsConfig::from_file(&link_pub_conf, None).is_err());
    }

    // Keygen binary rejects missing --out-dir, unsafe --name, and overwrite without --force.
    let bin = env!("CARGO_BIN_EXE_aeron-ats-keygen");
    let no_dir = Command::new(bin)
        .args(["--algorithm", "ml-dsa-87", "--name", "ok"])
        .output()
        .unwrap();
    assert!(!no_dir.status.success());

    let bad_name = Command::new(bin)
        .args(["--algorithm", "ml-dsa-87", "--out-dir"])
        .arg(&dir)
        .args(["--name", "../escape"])
        .output()
        .unwrap();
    assert!(!bad_name.status.success());

    let first_gen = Command::new(bin)
        .args(["--algorithm", "ml-dsa-87", "--mode", "cnsa2", "--out-dir"])
        .arg(&dir)
        .args(["--name", "kgen"])
        .output()
        .unwrap();
    assert!(first_gen.status.success());
    let dup_gen = Command::new(bin)
        .args(["--algorithm", "ml-dsa-87", "--mode", "cnsa2", "--out-dir"])
        .arg(&dir)
        .args(["--name", "kgen"])
        .output()
        .unwrap();
    assert!(!dup_gen.status.success());
}
