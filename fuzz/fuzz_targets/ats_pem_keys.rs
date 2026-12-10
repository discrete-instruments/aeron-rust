#![cfg_attr(feature = "libfuzzer", no_main)]

use aeron_ats::crypto::{parse_private_key_pem, parse_public_keys_pem, IdentityPrivateKey};

fn fuzz_one(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let lossy;
    let pem = if (data[0] & 1) == 0 {
        match std::str::from_utf8(&data[1..]) {
            Ok(s) => s,
            Err(_) => return,
        }
    } else {
        lossy = String::from_utf8_lossy(&data[1..]);
        &lossy
    };

    if let Ok(priv_key) = parse_private_key_pem(pem) {
        let _ = priv_key.public_key().fingerprint();
        if let Ok(re_pem) = priv_key.to_pem() {
            let _ = parse_private_key_pem(&re_pem);
        }
    }
    if let Ok(pub_keys) = parse_public_keys_pem(pem) {
        for pk in pub_keys {
            let _ = pk.fingerprint();
            if let Ok(re_pem) = pk.to_pem() {
                let _ = parse_public_keys_pem(&re_pem);
            }
        }
    }
}

fn build_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let pq = IdentityPrivateKey::generate_ml_dsa_87();
    let pq_priv = pq.to_pem().unwrap();
    let pq_pub = pq.public_key().to_pem().unwrap();

    let rsa = IdentityPrivateKey::generate_rsa(2048).unwrap();
    let rsa_priv = rsa.to_pem().unwrap();
    let rsa_pub = rsa.public_key().to_pem().unwrap();

    for (mode, text) in [
        (0u8, pq_priv.as_str()),
        (0u8, pq_pub.as_str()),
        (0u8, rsa_priv.as_str()),
        (0u8, rsa_pub.as_str()),
    ] {
        let mut s = vec![mode];
        s.extend_from_slice(text.as_bytes());
        seeds.push(s);
    }

    let mut bundle = vec![1u8];
    bundle.extend_from_slice(pq_pub.as_bytes());
    bundle.extend_from_slice(rsa_pub.as_bytes());
    seeds.push(bundle);

    seeds
}

#[cfg(not(feature = "libfuzzer"))]
fn main() {
    let dict: &[&[u8]] = &[
        b"-----BEGIN ",
        b"-----END ",
        b"MLDSA PRIVATE KEY",
        b"MLDSA PUBLIC KEY",
        b"PRIVATE KEY",
        b"PUBLIC KEY",
        b"RSA PRIVATE KEY",
        b"RSA PUBLIC KEY",
    ];
    aeron_fuzz::run_target("ats_pem_keys", build_seeds(), dict, 8192, fuzz_one);
}

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz_one(data);
});
