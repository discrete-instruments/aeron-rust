#![cfg_attr(feature = "libfuzzer", no_main)]

use aeron_common::ats::{AtsHeaderSet, CipherSuite, KeyAgreementType, ATS_SM_TAG_LEN};
use aeron_common::protocol::{
    encode_option_header, OPT_HDR_TYPE_ATS_RSA_KEY_ID, OPT_HDR_TYPE_ATS_SUITE,
};

fn fuzz_one(data: &[u8]) {
    if let Some(hs) = AtsHeaderSet::decode(data) {
        let mut reenc = Vec::new();
        if hs.encode_into(&mut reenc).is_ok() {
            assert_eq!(reenc.len() % 4, 0, "AtsHeaderSet encoding not 4-byte aligned");
            assert_eq!(
                AtsHeaderSet::decode(&reenc),
                Some(hs),
                "AtsHeaderSet roundtrip mismatch"
            );
        }
    }
}

fn build_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();

    let mut hs1 = AtsHeaderSet::new(
        CipherSuite::Aes256GcmSha384,
        KeyAgreementType::HybridSecP384r1MlKem1024,
    );
    hs1.rsa_key = Some(vec![0x30; 64]);
    hs1.rsa_key_id = Some([0x11; 32]);
    hs1.ec_key = Some(vec![0x22; 120]);
    hs1.ec_sig = Some(vec![0x33; 64]);
    hs1.pq_key = Some(vec![0x44; 96]);
    hs1.pq_ct = Some(vec![0x55; 96]);
    hs1.pq_sig = Some(vec![0x66; 96]);
    hs1.pq_identity_key = Some(vec![0x77; 96]);
    hs1.init_nonce = Some([0x88; 16]);
    hs1.secret = Some(vec![0x99; 92]);
    hs1.group_tag = Some(-42);
    hs1.sm_tag = Some([0xAA; ATS_SM_TAG_LEN]);
    let mut enc1 = Vec::new();
    hs1.encode_into(&mut enc1).unwrap();
    seeds.push(enc1.clone());

    // Unknown ignorable option header (I = 1)
    let mut with_ign = enc1.clone();
    encode_option_header(&mut with_ign, 0x0500, true, &[1, 2, 3]).unwrap();
    seeds.push(with_ign);

    // Duplicate option header
    let mut with_dup = enc1;
    encode_option_header(&mut with_dup, OPT_HDR_TYPE_ATS_RSA_KEY_ID, false, &[0x22; 32]).unwrap();
    seeds.push(with_dup);

    // ATS option header with illegal I = 1
    let mut bad_ignore = Vec::new();
    encode_option_header(
        &mut bad_ignore,
        OPT_HDR_TYPE_ATS_SUITE,
        true,
        &[0x13, 0x02, 0x00, 0x02],
    )
    .unwrap();
    seeds.push(bad_ignore);

    seeds
}

#[cfg(not(feature = "libfuzzer"))]
fn main() {
    let dict: &[&[u8]] = &[
        &[0x08, 0x00, 0x01, 0x00, 0x13, 0x02, 0x00, 0x02],
        &[0x08, 0x00, 0x01, 0x80, 0x13, 0x02, 0x00, 0x03],
        &[0x24, 0x00, 0x03, 0x00],
        &[0x20, 0x00, 0x15, 0x00],
        &[0x14, 0x00, 0x14, 0x00],
    ];
    aeron_fuzz::run_target("ats_header_set", build_seeds(), dict, 8192, fuzz_one);
}

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz_one(data);
});
