use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use aeron_ats::crypto::{
    combine_hybrid_ikm, derive_session_key_32, sha256_fingerprint, unwrap_shared_secret,
    MlKem1024Ephemeral, P384Ephemeral, ATS_WRAP_KEY_LABEL,
};
use aeron_ats::{AtsChannelInterceptor, AtsConfig, IdentityPrivateKey};
use aeron_cluster::codecs::{
    BackupResponse, ClusterMembersExtendedResponse, StandbySnapshot,
};
use aeron_common::ats::{
    encode_ats_data_header, AtsHeaderSet, AtsSecurityMode, CipherSuite, KeyAgreementType,
    ATS_INTERCEPTOR_SYMBOL_NAME,
};
use aeron_common::channel_uri::{ChannelUri, ChannelUriStringBuilder};
use aeron_common::clock::SystemEpochClock;
use aeron_common::command::CorrelatedMessage;
use aeron_common::concurrent::{AlignedBuffer, AtomicBuffer, CountersManager};
use aeron_common::interceptor::{
    ChannelInterceptor, IncomingDecision, InterceptorEndpointKind, NotificationType,
    OutgoingDecision, TransportMetadata,
};
use aeron_common::error::AeronError;
use aeron_common::logbuffer::descriptor::TERM_MIN_LENGTH;
use aeron_common::properties::PropertyStore;
use aeron_common::protocol::{
    encode_option_header, is_frame_valid, set_frame_length, DataHeader, SetupFrame,
    StatusMessageFrame, CURRENT_VERSION, DATA_HEADER_LENGTH, DATA_UNFRAGMENTED, HDR_TYPE_DATA,
    HDR_TYPE_PAD, OPT_HDR_TYPE_ATS_EC_KEY, SETUP_HEADER_LENGTH, SM_HEADER_LENGTH,
    SM_SEND_SETUP_FLAG,
};
use aeron_driver::congestion_control::StaticWindowCongestionControl;
use aeron_driver::context::Context;
use aeron_driver::interceptor::InterceptorChains;
use aeron_driver::loss_detector::{LossDetector, StaticFeedbackDelayGenerator};
use aeron_driver::loss_report::LossReport;
use aeron_driver::publication_image::PublicationImageConductor;
use aeron_driver::raw_log::FileStoreLogFactory;
use aeron_driver::system_counters::SystemCounters;
use aeron_driver::transport::ReceiveChannelEndpoint;
use aeron_driver::udp_channel::UdpChannel;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use sbe_domain_mapper_core::schema::{parse_schema_xml, TypeRef};

struct TrackingAllocator;
static PEAK_SINGLE_ALLOC: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        PEAK_SINGLE_ALLOC.fetch_max(layout.size(), Ordering::Relaxed);
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        PEAK_SINGLE_ALLOC.fetch_max(new_size, Ordering::Relaxed);
        System.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static GLOBAL: TrackingAllocator = TrackingAllocator;

fn leak_cm() -> CountersManager {
    let meta = Box::leak(Box::new(AlignedBuffer::with_capacity(64 * 1024)));
    let vals = Box::leak(Box::new(AlignedBuffer::with_capacity(16 * 1024)));
    CountersManager::new(
        unsafe { meta.as_atomic_buffer() },
        unsafe { vals.as_atomic_buffer() },
        Arc::new(SystemEpochClock),
        0,
    )
    .unwrap()
}

fn make_meta(
    endpoint_id: u64,
    kind: InterceptorEndpointKind,
    is_multicast: bool,
    remote_control: SocketAddr,
    local_address: SocketAddr,
) -> TransportMetadata {
    TransportMetadata {
        endpoint_id,
        kind,
        channel_uri: "aeron:udp?endpoint=127.0.0.1:41001".to_string(),
        is_multicast,
        is_mdc: false,
        ats_enabled: true,
        has_explicit_control: false,
        remote_control,
        local_address,
    }
}

fn make_setup(session_id: i32, stream_id: i32, initial_term_id: i32) -> [u8; SETUP_HEADER_LENGTH] {
    let mut buf = [0u8; SETUP_HEADER_LENGTH];
    SetupFrame {
        flags: 0,
        term_offset: 0,
        session_id,
        stream_id,
        initial_term_id,
        active_term_id: initial_term_id,
        term_length: 65536,
        mtu_length: 1408,
        ttl: 0,
    }
    .encode(&mut buf);
    buf
}

fn make_sm(flags: u8, session_id: i32, stream_id: i32, offset: i32) -> Vec<u8> {
    let mut buf = vec![0u8; SM_HEADER_LENGTH];
    StatusMessageFrame {
        flags,
        session_id,
        stream_id,
        consumption_term_id: 1,
        consumption_term_offset: offset,
        receiver_window: 32768,
        receiver_id: 77,
        group_tag: None,
    }
    .encode(&mut buf);
    buf
}

fn make_data(session_id: i32, stream_id: i32, term_offset: i32, fill: u8) -> Vec<u8> {
    let mut buf = vec![0u8; 64];
    let ab = unsafe { AtomicBuffer::from_mut_slice(&mut buf) };
    DataHeader {
        frame_length: 64,
        version: CURRENT_VERSION,
        flags: DATA_UNFRAGMENTED,
        header_type: HDR_TYPE_DATA,
        term_offset,
        session_id,
        stream_id,
        term_id: 1,
        reserved_value: 0,
    }
    .encode(ab, 0);
    buf[DATA_HEADER_LENGTH..].fill(fill);
    buf
}

fn hex_str(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn establish_unicast(
    tx: &AtsChannelInterceptor,
    rx: &AtsChannelInterceptor,
    send_meta: &TransportMetadata,
    recv_meta: &TransportMetadata,
    tx_addr: SocketAddr,
    rx_addr: SocketAddr,
    session_id: i32,
    stream_id: i32,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    tx.on_publication_notification(send_meta, session_id, stream_id, 1, NotificationType::Add);
    let plain_setup = make_setup(session_id, stream_id, 1);
    let plain_sm = make_sm(0, session_id, stream_id, 0);

    let OutgoingDecision::Replace(setup1) = tx.on_outgoing(send_meta, rx_addr, &plain_setup, 1_000_000_000).unwrap() else {
        panic!("expected ATS_SETUP #1");
    };
    let sm1 = match rx.on_incoming(recv_meta, tx_addr, &setup1, 1_100_000_000).unwrap() {
        IncomingDecision::Drop { reply: Some((_, r)) } => r,
        IncomingDecision::Replace(_) => {
            let OutgoingDecision::Replace(r) = rx.on_outgoing(recv_meta, tx_addr, &plain_sm, 1_100_000_000).unwrap() else {
                panic!("expected signed ATS_SM");
            };
            r
        }
        other => panic!("unexpected setup1 rx decision: {other:?}"),
    };
    let IncomingDecision::Replace(_) = tx.on_incoming(send_meta, rx_addr, &sm1, 1_200_000_000).unwrap() else {
        panic!("expected tx to accept sm1");
    };
    let OutgoingDecision::Replace(setup2) = tx.on_outgoing(send_meta, rx_addr, &plain_setup, 1_300_000_000).unwrap() else {
        panic!("expected ATS_SETUP #2");
    };
    let IncomingDecision::Replace(_) = rx.on_incoming(recv_meta, tx_addr, &setup2, 1_400_000_000).unwrap() else {
        panic!("expected rx to accept setup2");
    };
    (setup1, sm1, setup2)
}

fn verify_ats_01() {
    let addr_rx = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41001);
    let addr_tx = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41002);
    let spoof_src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 49999);

    // 1. Hybrid unicast: spoofed replay of rx's initial signed ATS_SM must NOT overwrite active cipher or deadlock
    let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
    let sk_rx = IdentityPrivateKey::generate_ml_dsa_87();
    let mut cm_tx = leak_cm();
    let mut cm_rx = leak_cm();
    let tx = AtsChannelInterceptor::load(
        AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_tx.clone(), vec![sk_rx.public_key()]).unwrap(),
        &mut cm_tx,
    ).unwrap();
    let rx = AtsChannelInterceptor::load(
        AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx.clone(), vec![sk_tx.public_key()]).unwrap(),
        &mut cm_rx,
    ).unwrap();
    let smeta = make_meta(1, InterceptorEndpointKind::Send, false, addr_rx, addr_tx);
    let rmeta = make_meta(2, InterceptorEndpointKind::Receive, false, addr_rx, addr_tx);

    let (_s1, sm1, _s2) = establish_unicast(&tx, &rx, &smeta, &rmeta, addr_tx, addr_rx, 10, 1001);
    let d1 = make_data(10, 1001, 0, 0x11);
    let OutgoingDecision::Replace(w1) = tx.on_outgoing(&smeta, addr_rx, &d1, 6_000).unwrap() else { panic!() };
    assert!(matches!(rx.on_incoming(&rmeta, addr_tx, &w1, 6_500).unwrap(), IncomingDecision::Replace(_)));

    // Attacker replays sm1 from spoofed UDP source port: active cipher must stay untouched
    let _ = tx.on_incoming(&smeta, spoof_src, &sm1, 7_000).unwrap();

    let d2 = make_data(10, 1001, 64, 0x22);
    let OutgoingDecision::Replace(w2) = tx.on_outgoing(&smeta, addr_rx, &d2, 8_000).unwrap() else { panic!() };
    assert!(matches!(
        rx.on_incoming(&rmeta, addr_tx, &w2, 8_500).unwrap(),
        IncomingDecision::Replace(p) if &p[..] == &d2[..]
    ));
    assert_eq!(rx.counters().aead_errors.get(), 0);

    // 2. Classical unicast (RSA-2048): tx_counter must continue monotonically (not reset to 0)
    let rsa_tx = IdentityPrivateKey::generate_rsa(2048).unwrap();
    let rsa_rx = IdentityPrivateKey::generate_rsa(2048).unwrap();
    let mut cm_ctx = leak_cm();
    let mut cm_crx = leak_cm();
    let ctx_i = AtsChannelInterceptor::load(
        AtsConfig::from_keys(AtsSecurityMode::Classical, rsa_tx.clone(), vec![rsa_rx.public_key()]).unwrap(),
        &mut cm_ctx,
    ).unwrap();
    let crx_i = AtsChannelInterceptor::load(
        AtsConfig::from_keys(AtsSecurityMode::Classical, rsa_rx.clone(), vec![rsa_tx.public_key()]).unwrap(),
        &mut cm_crx,
    ).unwrap();
    let (_, c_sm1, _) = establish_unicast(&ctx_i, &crx_i, &smeta, &rmeta, addr_tx, addr_rx, 20, 1002);

    let mut salt_259 = [0u8; 4];
    for seq in 0..260u64 {
        let d = make_data(20, 1002, (seq as i32) * 64, 0x44);
        let OutgoingDecision::Replace(w) = ctx_i.on_outgoing(&smeta, addr_rx, &d, 20_000 + seq as i64).unwrap() else { panic!() };
        assert!(matches!(crx_i.on_incoming(&rmeta, addr_tx, &w, 20_000 + seq as i64).unwrap(), IncomingDecision::Replace(_)));
        if seq == 259 {
            salt_259.copy_from_slice(&w[32..36]);
            let ctr_259 = u64::from_be_bytes(w[36..44].try_into().unwrap());
            assert_eq!(ctr_259, 259);
        }
    }
    let _ = ctx_i.on_incoming(&smeta, spoof_src, &c_sm1, 30_000).unwrap();
    let d260 = make_data(20, 1002, 260 * 64, 0x55);
    let OutgoingDecision::Replace(w260) = ctx_i.on_outgoing(&smeta, addr_rx, &d260, 31_000).unwrap() else { panic!() };
    let salt_260 = &w260[32..36];
    let ctr_260 = u64::from_be_bytes(w260[36..44].try_into().unwrap());
    assert_eq!(ctr_260, 260);
    assert_eq!(salt_260, &salt_259);
    assert!(matches!(
        crx_i.on_incoming(&rmeta, addr_tx, &w260, 31_500).unwrap(),
        IncomingDecision::Replace(_)
    ));
    assert_eq!(crx_i.counters().aead_errors.get(), 0);

    println!(
        "[ATS-01] REMEDIATED: Hybrid spoofed SM replay ignored cleanly (aead_errors=0); Classical monotonic counter preserved (ctr_260={ctr_260}, salt={}, aead_errors=0)",
        hex_str(salt_260)
    );
}

fn verify_ats_02() {
    let addr_rx = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41001);
    let addr_tx = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41002);
    let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
    let sk_rx = IdentityPrivateKey::generate_ml_dsa_87();

    let mut cm_tx = leak_cm();
    let mut cm_rx = leak_cm();
    let tx = AtsChannelInterceptor::load(
        AtsConfig::from_keys(AtsSecurityMode::Cnsa2, sk_tx.clone(), vec![sk_rx.public_key()]).unwrap(),
        &mut cm_tx,
    ).unwrap();
    let rx = AtsChannelInterceptor::load(
        AtsConfig::from_keys(AtsSecurityMode::Cnsa2, sk_rx.clone(), vec![sk_tx.public_key()]).unwrap(),
        &mut cm_rx,
    ).unwrap();
    let smeta = make_meta(1, InterceptorEndpointKind::Send, false, addr_rx, addr_tx);
    let rmeta = make_meta(2, InterceptorEndpointKind::Receive, false, addr_rx, addr_tx);

    let (setup1, _sm1, setup2) = establish_unicast(&tx, &rx, &smeta, &rmeta, addr_tx, addr_rx, 30, 1003);

    let d1 = make_data(30, 1003, 0, 0x66);
    let OutgoingDecision::Replace(w1) = tx.on_outgoing(&smeta, addr_rx, &d1, 6_000).unwrap() else { panic!() };
    assert!(matches!(rx.on_incoming(&rmeta, addr_tx, &w1, 6_100).unwrap(), IncomingDecision::Replace(_)));
    assert!(matches!(rx.on_incoming(&rmeta, addr_tx, &w1, 6_200).unwrap(), IncomingDecision::Drop { .. }));

    // Emit 2 compact SMs to advance sm_cipher counter to 1
    let plain_sm = make_sm(0, 30, 1003, 0);
    let OutgoingDecision::Replace(_) = rx.on_outgoing(&rmeta, addr_tx, &plain_sm, 6_300).unwrap() else { panic!() };
    let OutgoingDecision::Replace(c_sm2) = rx.on_outgoing(&rmeta, addr_tx, &plain_sm, 6_400).unwrap() else { panic!() };
    let hs_before = AtsHeaderSet::decode(&c_sm2[SM_HEADER_LENGTH..]).unwrap();
    let sm_ctr_before = u64::from_be_bytes(hs_before.sm_tag.unwrap()[4..12].try_into().unwrap());
    assert_eq!(sm_ctr_before, 1);

    // Appending inapplicable OPT_HDR_TYPE_ATS_EC_KEY in Cnsa2 must be dropped cleanly
    let mut mutated_s2 = setup2.clone();
    encode_option_header(&mut mutated_s2, OPT_HDR_TYPE_ATS_EC_KEY, false, &1u32.to_le_bytes()).unwrap();
    let new_len = mutated_s2.len() as i32;
    let ab = unsafe { AtomicBuffer::from_mut_slice(&mut mutated_s2) };
    set_frame_length(ab, 0, new_len);

    assert!(matches!(rx.on_incoming(&rmeta, addr_tx, &mutated_s2, 7_000).unwrap(), IncomingDecision::Drop { reply: None }));
    assert_eq!(rx.counters().unicast_rekeyings.get(), 0);
    // Replay of w1 must STILL be rejected!
    assert!(matches!(rx.on_incoming(&rmeta, addr_tx, &w1, 7_100).unwrap(), IncomingDecision::Drop { reply: None }));

    // Compact SM counter must remain monotonic (2, not reset to 0)
    let OutgoingDecision::Replace(c_sm_after) = rx.on_outgoing(&rmeta, addr_tx, &plain_sm, 7_200).unwrap() else { panic!() };
    let hs_after = AtsHeaderSet::decode(&c_sm_after[SM_HEADER_LENGTH..]).unwrap();
    let sm_ctr_after = u64::from_be_bytes(hs_after.sm_tag.unwrap()[4..12].try_into().unwrap());
    assert_eq!(sm_ctr_after, 2);

    // Back-to-back mutated/replayed elicitations at 0ns delta must respect ELICITATION_COOLDOWN_NS
    let mut cm_rx_amp = leak_cm();
    let rx_amp = AtsChannelInterceptor::load(
        AtsConfig::from_keys(AtsSecurityMode::Cnsa2, sk_rx.clone(), vec![sk_tx.public_key()]).unwrap(),
        &mut cm_rx_amp,
    ).unwrap();
    let mut mutated_s1 = setup1.clone();
    encode_option_header(&mut mutated_s1, OPT_HDR_TYPE_ATS_EC_KEY, false, &1u32.to_le_bytes()).unwrap();
    let ml = mutated_s1.len() as i32;
    set_frame_length(unsafe { AtomicBuffer::from_mut_slice(&mut mutated_s1) }, 0, ml);
    // Inapplicable TLV is dropped even on first packet
    assert!(matches!(rx_amp.on_incoming(&rmeta, addr_tx, &mutated_s1, 100_000_000).unwrap(), IncomingDecision::Drop { reply: None }));
    // Genuine setup1 elicits once, then 0ns later is throttled by cooldown
    assert!(matches!(rx_amp.on_incoming(&rmeta, addr_tx, &setup1, 100_000_000).unwrap(), IncomingDecision::Drop { reply: Some(_) }));
    assert!(matches!(rx_amp.on_incoming(&rmeta, addr_tx, &setup1, 100_000_000).unwrap(), IncomingDecision::Drop { reply: None }));

    println!(
        "[ATS-02] REMEDIATED: Cnsa2 inapplicable EC_KEY dropped (rekeyings=0); ReplayWindow blocked replay; sm_cipher ctr monotonic ({sm_ctr_before} -> {sm_ctr_after}); 0ns cooldown enforced"
    );
}

fn verify_ats_03() {
    let mcast = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 1, 1)), 41010);
    let tx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41011);
    let rx2_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41012);

    let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
    let sk_rx1 = IdentityPrivateKey::generate_ml_dsa_87();
    let sk_rx2 = IdentityPrivateKey::generate_ml_dsa_87();

    let mut cm_tx = leak_cm();
    let mut cm_rx1 = leak_cm();
    let tx = AtsChannelInterceptor::load(
        AtsConfig::from_keys(
            AtsSecurityMode::Hybrid,
            sk_tx.clone(),
            vec![sk_rx1.public_key(), sk_rx2.public_key()],
        ).unwrap(),
        &mut cm_tx,
    ).unwrap();
    let rx1 = AtsChannelInterceptor::load(
        AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx1.clone(), vec![sk_tx.public_key()]).unwrap(),
        &mut cm_rx1,
    ).unwrap();

    let smeta = make_meta(1, InterceptorEndpointKind::Send, true, mcast, tx_addr);
    let rmeta = make_meta(2, InterceptorEndpointKind::Receive, true, mcast, mcast);
    let (s1, _sm1, _s2) = establish_unicast(&tx, &rx1, &smeta, &rmeta, tx_addr, mcast, 10, 1001);
    let s1_hs = AtsHeaderSet::decode(&s1[SETUP_HEADER_LENGTH..]).unwrap();

    // Join a second trusted subscriber with session init_nonce to extract shared_stream_secret
    let rx2_ec = P384Ephemeral::generate();
    let rx2_kem = MlKem1024Ephemeral::generate();
    let rx2_fp = sk_rx2.public_key().fingerprint();
    let mut hs_rx2 = AtsHeaderSet::new(CipherSuite::Aes256GcmSha384, KeyAgreementType::HybridShared);
    hs_rx2.rsa_key_id = Some(rx2_fp);
    hs_rx2.ec_key = Some(rx2_ec.public_der.clone());
    hs_rx2.pq_key = Some(rx2_kem.ek_bytes.clone());
    hs_rx2.init_nonce = s1_hs.init_nonce;
    let sm_frame = StatusMessageFrame {
        flags: 0,
        session_id: 10,
        stream_id: 1001,
        consumption_term_id: 1,
        consumption_term_offset: 0,
        receiver_window: 32768,
        receiver_id: 88,
        group_tag: None,
    };
    let sm_bytes = aeron_ats::session::canonical_sm_fields(&sm_frame, None);
    let tr = aeron_ats::crypto::build_auth_transcript(
        false,
        CipherSuite::Aes256GcmSha384,
        KeyAgreementType::HybridShared,
        &rx2_fp,
        &sm_bytes,
        &rx2_ec.public_der,
        &rx2_kem.ek_bytes,
        &[],
        hs_rx2.init_nonce.as_ref().map(|n| n.as_slice()),
    );
    hs_rx2.pq_sig = Some(sk_rx2.sign_transcript(&tr).unwrap());
    let mut sm_pkt = vec![0u8; SM_HEADER_LENGTH];
    sm_frame.encode(&mut sm_pkt);
    hs_rx2.encode_into(&mut sm_pkt).unwrap();
    let sm_len = sm_pkt.len() as i32;
    let ab = unsafe { AtomicBuffer::from_mut_slice(&mut sm_pkt) };
    aeron_common::protocol::set_frame_type(ab, 0, aeron_common::protocol::HDR_TYPE_ATS_SM);
    set_frame_length(ab, 0, sm_len);
    assert!(matches!(tx.on_incoming(&smeta, rx2_addr, &sm_pkt, 10_000).unwrap(), IncomingDecision::Replace(_)));

    // Round-robin multicast SETUP delivery: rx1 is still in pending_mcast_peers until it sends a compact SM,
    // so call on_outgoing up to 2 times until we get the SETUP addressed to rx2_eph_fp.
    let rx2_eph_fp = sha256_fingerprint(&rx2_ec.public_der);
    let hs_setup = (0..2)
        .find_map(|i| {
            let OutgoingDecision::Replace(pkt) = tx
                .on_outgoing(&smeta, mcast, &make_setup(10, 1001, 1), 11_000 + i)
                .unwrap()
            else {
                return None;
            };
            let hs = AtsHeaderSet::decode(&pkt[SETUP_HEADER_LENGTH..]).unwrap();
            (hs.secret.as_deref().is_some_and(|s| s.starts_with(&rx2_eph_fp))).then_some(hs)
        })
        .expect("expected SETUP carrying rx2 wrapped secret");
    let ss_ec = rx2_ec.diffie_hellman(hs_setup.ec_key.as_deref().unwrap()).unwrap();
    let ss_pq = rx2_kem.decapsulate(hs_setup.pq_ct.as_deref().unwrap()).unwrap();
    let ikm = combine_hybrid_ikm(ss_pq.as_slice(), ss_ec.as_slice());
    let wrap_key = derive_session_key_32(
        &ikm,
        ATS_WRAP_KEY_LABEL,
        10,
        1001,
        CipherSuite::Aes256GcmSha384,
        KeyAgreementType::HybridShared,
        &sk_tx.public_key().fingerprint(),
        &rx2_fp,
        hs_setup.init_nonce.as_ref().unwrap(),
        hs_setup.ec_key.as_deref().unwrap(),
        &rx2_ec.public_der,
        &rx2_kem.ek_bytes,
        hs_setup.pq_ct.as_deref().unwrap(),
    );
    let stream_secret = unwrap_shared_secret(
        CipherSuite::Aes256GcmSha384,
        &wrap_key,
        &rx2_eph_fp,
        hs_setup.secret.as_deref().unwrap(),
    ).expect("unwrapped shared stream secret");

    let aes = Aes256Gcm::new_from_slice(&*stream_secret).unwrap();
    let forge = |inner: &[u8], iv: [u8; 12]| -> Vec<u8> {
        let total_len = DATA_HEADER_LENGTH + 12 + 16 + inner.len();
        let mut aad = [0u8; DATA_HEADER_LENGTH];
        encode_ats_data_header(&mut aad, total_len, DATA_UNFRAGMENTED, 10, 1001, 1);
        let mut ct = inner.to_vec();
        let tag = aes.encrypt_in_place_detached(&Nonce::from(iv), &aad, &mut ct).unwrap();
        let mut wire = Vec::with_capacity(total_len);
        wire.extend_from_slice(&aad);
        wire.extend_from_slice(&iv);
        wire.extend_from_slice(&tag);
        wire.extend_from_slice(&ct);
        wire
    };

    // (a) Inner DATA with different session/stream must be dropped cleanly
    let inner_data = make_data(9999, 8888, 0, 0x77);
    let w_inj_data = forge(&inner_data, [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 5]);
    assert!(matches!(
        rx1.on_incoming(&rmeta, rx2_addr, &w_inj_data, 12_000).unwrap(),
        IncomingDecision::Drop { reply: None }
    ));

    // (b) Inner SETUP frame injected through ATS_DATA must be dropped cleanly
    let inner_setup = make_setup(7777, 8888, 99);
    let w_inj_setup = forge(&inner_setup, [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 6]);
    assert!(matches!(
        rx1.on_incoming(&rmeta, rx2_addr, &w_inj_setup, 13_000).unwrap(),
        IncomingDecision::Drop { reply: None }
    ));

    // (c) seq = u64::MAX must be rejected and NOT block genuine sender packets
    let mut inner_pad = make_data(10, 1001, 0, 0);
    aeron_common::protocol::set_frame_type(unsafe { AtomicBuffer::from_mut_slice(&mut inner_pad) }, 0, HDR_TYPE_PAD);
    let w_poison = forge(&inner_pad, [0xDE, 0xAD, 0xBE, 0xEF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    assert!(matches!(
        rx1.on_incoming(&rmeta, rx2_addr, &w_poison, 14_000).unwrap(),
        IncomingDecision::Drop { reply: None }
    ));

    let OutgoingDecision::Replace(genuine_after) = tx.on_outgoing(&smeta, mcast, &make_data(10, 1001, 64, 0x88), 15_000).unwrap() else { panic!() };
    assert!(matches!(
        rx1.on_incoming(&rmeta, tx_addr, &genuine_after, 15_100).unwrap(),
        IncomingDecision::Replace(_)
    ));

    println!("[ATS-03] REMEDIATED: Inner DATA(9999,8888) & SETUP injection + seq=u64::MAX dropped; genuine sender decrypted cleanly");
}

fn verify_ats_04() {
    let addr_rx = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41020);
    let addr_tx = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41021);
    let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
    let sk_rx = IdentityPrivateKey::generate_ml_dsa_87();
    let sk_rx2 = IdentityPrivateKey::generate_ml_dsa_87();

    let mut cm_tx1 = leak_cm();
    let mut cm_rx1 = leak_cm();
    let tx_live = AtsChannelInterceptor::load(
        AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_tx.clone(), vec![sk_rx.public_key()]).unwrap(),
        &mut cm_tx1,
    ).unwrap();
    let rx = AtsChannelInterceptor::load(
        AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx.clone(), vec![sk_tx.public_key()]).unwrap(),
        &mut cm_rx1,
    ).unwrap();
    let smeta = make_meta(1, InterceptorEndpointKind::Send, false, addr_rx, addr_tx);
    let rmeta = make_meta(2, InterceptorEndpointKind::Receive, false, addr_rx, addr_tx);
    let (_s1, _sm1, setup_live) = establish_unicast(&tx_live, &rx, &smeta, &rmeta, addr_tx, addr_rx, 10, 1001);

    // Second tx (same identity sk_tx, same (10,1001)) completes handshake with rx2
    let mut cm_tx2 = leak_cm();
    let mut cm_rx2 = leak_cm();
    let tx_other = AtsChannelInterceptor::load(
        AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_tx.clone(), vec![sk_rx2.public_key()]).unwrap(),
        &mut cm_tx2,
    ).unwrap();
    let rx2 = AtsChannelInterceptor::load(
        AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx2.clone(), vec![sk_tx.public_key()]).unwrap(),
        &mut cm_rx2,
    ).unwrap();
    let (_os1, _osm1, setup_other) = establish_unicast(&tx_other, &rx2, &smeta, &rmeta, addr_tx, addr_rx, 10, 1001);

    // Feed setup_other (encapsulated for rx2, NOT rx!) to rx: unconfirmed candidate is staged, NOT installed
    let _ = rx.on_incoming(&rmeta, addr_tx, &setup_other, 20_000).unwrap();
    let OutgoingDecision::Replace(live_data) = tx_live.on_outgoing(&smeta, addr_rx, &make_data(10, 1001, 0, 0xAA), 21_000).unwrap() else { panic!() };
    assert!(matches!(rx.on_incoming(&rmeta, addr_tx, &live_data, 21_100).unwrap(), IncomingDecision::Replace(_)));
    assert_eq!(rx.counters().aead_errors.get(), 0);
    // setup_live is NOT blacklisted and second live frame continues flowing
    assert!(matches!(rx.on_incoming(&rmeta, addr_tx, &setup_live, 22_000).unwrap(), IncomingDecision::Replace(_)));
    let OutgoingDecision::Replace(live_data2) = tx_live.on_outgoing(&smeta, addr_rx, &make_data(10, 1001, 64, 0xAB), 23_000).unwrap() else { panic!() };
    assert!(matches!(rx.on_incoming(&rmeta, addr_tx, &live_data2, 23_100).unwrap(), IncomingDecision::Replace(_)));

    println!("[ATS-04] REMEDIATED: Cross-endpoint setup_other staged safely without breaking tx_live data flow or blacklisting setup_live");
}

fn verify_ats_05() {
    // 1. Shared multicast confirmed peer_sm_ciphers survive 1,024 spoofed signed ATS_SM replays
    let mcast = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 1, 2)), 41030);
    let tx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41031);
    let rx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41032);
    let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
    let sk_rx = IdentityPrivateKey::generate_ml_dsa_87();

    let mut cm_tx = leak_cm();
    let mut cm_rx = leak_cm();
    let tx = AtsChannelInterceptor::load(
        AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_tx.clone(), vec![sk_rx.public_key()]).unwrap(),
        &mut cm_tx,
    ).unwrap();
    let rx = AtsChannelInterceptor::load(
        AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx.clone(), vec![sk_tx.public_key()]).unwrap(),
        &mut cm_rx,
    ).unwrap();
    let smeta = make_meta(1, InterceptorEndpointKind::Send, true, mcast, tx_addr);
    let rmeta = make_meta(2, InterceptorEndpointKind::Receive, true, mcast, mcast);
    tx.on_publication_notification(&smeta, 10, 1001, 1, NotificationType::Add);
    let OutgoingDecision::Replace(s1) = tx.on_outgoing(&smeta, mcast, &make_setup(10, 1001, 1), 1_000_000_000).unwrap() else { panic!() };
    let IncomingDecision::Drop { reply: Some((_, sm_rx)) } = rx.on_incoming(&rmeta, tx_addr, &s1, 1_100_000_000).unwrap() else { panic!() };
    assert!(matches!(tx.on_incoming(&smeta, rx_addr, &sm_rx, 1_200_000_000).unwrap(), IncomingDecision::Replace(_)));
    let OutgoingDecision::Replace(s2) = tx.on_outgoing(&smeta, mcast, &make_setup(10, 1001, 1), 1_300_000_000).unwrap() else { panic!() };
    assert!(matches!(rx.on_incoming(&rmeta, tx_addr, &s2, 1_400_000_000).unwrap(), IncomingDecision::Replace(_)));
    let OutgoingDecision::Replace(d1) = tx.on_outgoing(&smeta, mcast, &make_data(10, 1001, 0, 1), 1_500_000_000).unwrap() else { panic!() };
    assert!(matches!(rx.on_incoming(&rmeta, tx_addr, &d1, 1_600_000_000).unwrap(), IncomingDecision::Replace(_)));

    let OutgoingDecision::Replace(c_sm_ok) = rx.on_outgoing(&rmeta, mcast, &make_sm(0, 10, 1001, 64), 6_200).unwrap() else { panic!() };
    assert!(matches!(tx.on_incoming(&smeta, rx_addr, &c_sm_ok, 6_300).unwrap(), IncomingDecision::Replace(_)));

    for i in 0..1024usize {
        let spoof = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8)), 50000);
        let _ = tx.on_incoming(&smeta, spoof, &sm_rx, 7_000 + i as i64).unwrap();
    }
    let OutgoingDecision::Replace(c_sm_kept) = rx.on_outgoing(&rmeta, mcast, &make_sm(0, 10, 1001, 128), 9_000).unwrap() else { panic!() };
    assert!(matches!(tx.on_incoming(&smeta, rx_addr, &c_sm_kept, 9_100).unwrap(), IncomingDecision::Replace(_)));
    assert_eq!(tx.counters().aead_errors.get(), 0);

    // 2. Unicast pre-handshake elicitation (session_id = 0) does NOT pin unicast_peer_fp or lock out rx2
    let sk_rx2 = IdentityPrivateKey::generate_ml_dsa_87();
    let mut cm_rx2 = leak_cm();
    let rx2 = AtsChannelInterceptor::load(
        AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx2.clone(), vec![sk_tx.public_key()]).unwrap(),
        &mut cm_rx2,
    ).unwrap();
    let mut cm_tx2 = leak_cm();
    let tx2 = AtsChannelInterceptor::load(
        AtsConfig::from_keys(
            AtsSecurityMode::Hybrid,
            sk_tx.clone(),
            vec![sk_rx.public_key(), sk_rx2.public_key()],
        ).unwrap(),
        &mut cm_tx2,
    ).unwrap();
    let smeta_u = make_meta(9, InterceptorEndpointKind::Send, false, rx_addr, tx_addr);
    let rmeta_u = make_meta(10, InterceptorEndpointKind::Receive, false, rx_addr, tx_addr);

    let OutgoingDecision::Replace(elicit_rx1) = rx.on_outgoing(&rmeta_u, tx_addr, &make_sm(SM_SEND_SETUP_FLAG, 0, 1001, 0), 1_000).unwrap() else { panic!() };
    let _ = tx2.on_incoming(&smeta_u, rx_addr, &elicit_rx1, 2_000).unwrap();
    tx2.on_publication_notification(&smeta_u, 55, 1001, 1, NotificationType::Add);
    let OutgoingDecision::Replace(s1_tx2) = tx2.on_outgoing(&smeta_u, rx_addr, &make_setup(55, 1001, 1), 3_000).unwrap() else { panic!() };

    let sm_rx2 = match rx2.on_incoming(&rmeta_u, tx_addr, &s1_tx2, 4_000).unwrap() {
        IncomingDecision::Drop { reply: Some((_, r)) } => r,
        IncomingDecision::Replace(_) => {
            let OutgoingDecision::Replace(r) = rx2.on_outgoing(&rmeta_u, tx_addr, &make_sm(0, 55, 1001, 0), 4_000).unwrap() else { panic!() };
            r
        }
        other => panic!("unexpected rx2 decision: {other:?}"),
    };
    assert!(matches!(tx2.on_incoming(&smeta_u, rx_addr, &sm_rx2, 5_000).unwrap(), IncomingDecision::Replace(_)));
    assert_eq!(tx2.counters().unicast_rekeying_rsa_key_mismatch.get(), 0);

    println!("[ATS-05] REMEDIATED: 1,024 spoofed SM replays preserved confirmed compact SM (aead_errors=0); rx2 handshake succeeded (mismatch=0)");
}

fn verify_ats_06_11_12() {
    let sk = IdentityPrivateKey::generate_ml_dsa_87();
    let cfg = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk.clone(), vec![sk.public_key()]).unwrap();
    let mut cm = leak_cm();
    let ctx = Context::new()
        .set_ats_config(cfg)
        .set_incoming_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME);
    let err = InterceptorChains::load(&ctx, &mut cm)
        .err()
        .expect("asymmetric incoming-only ATS chain must fail");
    assert!(matches!(err, AeronError::Configuration(_)));

    assert!(IdentityPrivateKey::generate_rsa(512).is_err());

    let bad_ek = [0xFFu8; 1568];
    assert!(MlKem1024Ephemeral::encapsulate(&bad_ek).is_err());

    println!("[ATS-06/11/12] REMEDIATED: Asymmetric ATS rejected (Err(Configuration)); 512-bit RSA rejected; non-canonical ML-KEM-1024 ek=[0xFF;1568] rejected");
}

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn verify_pi_01_02() {
    let dir: PathBuf = std::env::temp_dir().join(format!(
        "aeron-verify-pi-{}-{}",
        std::process::id(),
        DIR_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cmgr = leak_cm();
    let sys = SystemCounters::new(&mut cmgr).unwrap();
    let mapped_bytes = sys.get(aeron_common::counters::SYSTEM_COUNTER_ID_BYTES_CURRENTLY_MAPPED);
    let ctx = Context::new();
    let factory = FileStoreLogFactory::new(
        &dir,
        4096,
        0,
        false,
        Arc::clone(ctx.error_handler()),
        mapped_bytes,
    )
    .unwrap();
    let udp = UdpChannel::parse("aeron:udp?endpoint=127.0.0.1:40123").unwrap();
    let status_ind = cmgr.allocate(1, &[0; 8], "rcv-ch").unwrap();
    let bytes_rx = sys.get(aeron_common::counters::SYSTEM_COUNTER_ID_BYTES_RECEIVED);
    let invalid_pkts = sys.get(aeron_common::counters::SYSTEM_COUNTER_ID_INVALID_PACKETS);
    let ep = ReceiveChannelEndpoint::new_with_transport(
        udp,
        cmgr.atomic_counter(status_ind).unwrap(),
        &mut cmgr,
        None,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40123),
        bytes_rx,
        invalid_pkts,
        None,
        Arc::from([]),
        Arc::from([]),
        Arc::clone(ctx.nano_clock()),
    )
    .unwrap();
    let hwm_id = cmgr.allocate(2, &[0; 8], "hwm").unwrap();
    let rbd_id = cmgr.allocate(3, &[0; 8], "rbd").unwrap();
    let nak_id = cmgr.allocate(4, &[0; 8], "naks").unwrap();
    let loss_report = LossReport::create(&dir, 4096, mapped_bytes).unwrap();
    let raw_log = factory.new_image(99, TERM_MIN_LENGTH, false).unwrap();
    let term_buf = raw_log.term_buffers()[0];

    let (_cond, mut rx) = PublicationImageConductor::create_pair(
        99,
        ep,
        0,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40123),
        10,
        1001,
        1,
        1,
        0,
        TERM_MIN_LENGTH,
        1408,
        true,
        false,
        1_000_000_000,
        1_000_000_000,
        1_000_000_000,
        raw_log,
        LossDetector::new(Box::new(StaticFeedbackDelayGenerator::new(0, 1_000))),
        Box::new(StaticWindowCongestionControl::new(TERM_MIN_LENGTH, TERM_MIN_LENGTH)),
        Vec::new(),
        cmgr.atomic_counter(hwm_id).unwrap(),
        cmgr.atomic_counter(rbd_id).unwrap(),
        cmgr.atomic_counter(nak_id).unwrap(),
        "127.0.0.1:40123".to_string(),
        42,
        None,
        &ctx,
        &sys,
        loss_report,
        1_000,
    );

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40124);
    let mut f0 = make_data(10, 1001, 0, 0x41);
    f0[DATA_HEADER_LENGTH..DATA_HEADER_LENGTH + 4].copy_from_slice(&[0, 0, 0, 0]);
    assert!(is_frame_valid(&f0));
    rx.insert_packet(&f0, addr, 0, 2_000);

    let f1 = make_data(10, 1001, 64, 0x42);
    assert!(is_frame_valid(&f1));
    rx.insert_packet(&f1, addr, 0, 3_000);
    assert_eq!(term_buf.get_int(64), 64);

    let f_overlap = make_data(10, 1001, 32, 0xCC);
    assert!(is_frame_valid(&f_overlap));
    rx.insert_packet(&f_overlap, addr, 0, 4_000);
    // Offset 64's published frame_length MUST remain 64!
    assert_eq!(term_buf.get_int(64), 64);

    let short_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rx.insert_packet(&[0u8; 4], addr, 0, 5_000);
    }));
    assert!(short_res.is_ok());

    drop(_cond);
    drop(rx);
    let _ = std::fs::remove_dir_all(&dir);
    println!("[PI-01/PI-02] REMEDIATED: Overlapping frame rejected (term[64]=64); 4-byte insert_packet returned cleanly without panic");
}

fn verify_clus_01() {
    let craft_ext: [u8; 12] = [0, 0, 43, 0, 111, 0, 0, 0, 0, 0, 0xFF, 0xFF];
    PEAK_SINGLE_ALLOC.store(0, Ordering::SeqCst);
    assert!(ClusterMembersExtendedResponse::decode(&craft_ext).is_err());
    let peak_ext = PEAK_SINGLE_ALLOC.load(Ordering::SeqCst);

    let mut craft_standby = [0u8; 24];
    craft_standby[..8].copy_from_slice(&[0, 0, 81, 0, 111, 0, 0, 0]);
    craft_standby[8..12].copy_from_slice(&[44, 0, 0xFF, 0xFF]);
    PEAK_SINGLE_ALLOC.store(0, Ordering::SeqCst);
    assert!(StandbySnapshot::decode(&craft_standby).is_err());
    let peak_standby = PEAK_SINGLE_ALLOC.load(Ordering::SeqCst);

    let mut craft_backup = [0u8; 64];
    craft_backup[..8].copy_from_slice(&[0, 0, 78, 0, 111, 0, 0, 0]);
    craft_backup[8..12].copy_from_slice(&[0, 0, 0xFF, 0xFF]);
    PEAK_SINGLE_ALLOC.store(0, Ordering::SeqCst);
    assert!(BackupResponse::decode(&craft_backup).is_err());
    let peak_backup = PEAK_SINGLE_ALLOC.load(Ordering::SeqCst);

    assert!(peak_ext < 16 * 1024 && peak_standby < 16 * 1024 && peak_backup < 16 * 1024);
    println!(
        "[CLUS-01] REMEDIATED: Bounded single allocations confirmed (12B->{peak_ext}B, 24B->{peak_standby}B, 64B->{peak_backup}B)"
    );
}

fn collect_unique_arc_ptrs(tr: &TypeRef, seen: &mut HashSet<usize>) {
    if let TypeRef::Composite(c) = tr {
        seen.insert(Arc::as_ptr(c) as usize);
        for f in &c.fields {
            collect_unique_arc_ptrs(&f.kind, seen);
        }
    }
}

fn verify_sbe_01() {
    let mut xml = String::from(
        r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="poc" id="1" version="0"><types><composite name="c0"><type name="v" primitiveType="uint8" length="0" presence="constant">0</type></composite>"#,
    );
    for i in 1..=16 {
        xml.push_str(&format!(
            r#"<composite name="c{i}"><ref name="a" type="c{}" offset="0"/><ref name="b" type="c{}" offset="0"/></composite>"#,
            i - 1,
            i - 1
        ));
    }
    xml.push_str(
        r#"</types><sbe:message name="M" id="1"><field name="x" id="1" type="c16"/></sbe:message></sbe:messageSchema>"#,
    );
    let mut msgs = BTreeMap::new();
    parse_schema_xml(&xml, &mut msgs).expect("valid DAG XML");
    let msg = msgs.get("poc.M").unwrap();
    let mut ptrs = HashSet::new();
    collect_unique_arc_ptrs(&msg.fields[0].ty, &mut ptrs);
    assert_eq!(ptrs.len(), 17);

    // 40-level nested <group> must return Err cleanly instead of overflowing stack
    let mut deep_group_xml = String::from(
        r#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="poc" id="2" version="0">
        <types><composite name="groupSizeEncoding"><type name="blockLength" primitiveType="uint16"/><type name="numInGroup" primitiveType="uint16"/></composite></types>
        <sbe:message name="Deep" id="1">"#,
    );
    for i in 0..40 {
        deep_group_xml.push_str(&format!(r#"<group name="g{i}" id="{}">"#, i + 1));
    }
    deep_group_xml.push_str(r#"<field name="leaf" id="99" type="uint8"/>"#);
    for _ in 0..40 {
        deep_group_xml.push_str("</group>");
    }
    deep_group_xml.push_str("</sbe:message></sbe:messageSchema>");
    let mut deep_msgs = BTreeMap::new();
    assert!(parse_schema_xml(&deep_group_xml, &mut deep_msgs).is_err());

    println!(
        "[SBE-01] REMEDIATED: 16-level DAG shared across {} Arc nodes; 40-level nested <group> returned Err cleanly",
        ptrs.len()
    );
}

fn verify_cmd_01_uri_01() {
    let buf = [0u8; 16];
    let ab = unsafe { AtomicBuffer::from_slice(&buf) };
    let cmd_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        CorrelatedMessage::decode(ab, 8, 16, 1)
    }));
    assert!(matches!(cmd_res, Ok(Err(_))));

    assert!(ChannelUri::parse("aeron:udp?endpoint=127.0.0.1:40123|ats=true|ats=false").is_err());
    assert!(ChannelUri::add_alias_if_absent(
        "aeron:udp?endpoint=127.0.0.1:40123",
        "x|ats=false",
    )
    .is_err());
    assert!(ChannelUriStringBuilder::new()
        .media("udp")
        .endpoint("127.0.0.1:40123")
        .ats(true)
        .tags("1|ats=false")
        .build()
        .is_err());

    let mut store = PropertyStore::new();
    store.load_str("# comment\raeron.ats.test=injected\na=1\rb=2");
    assert_eq!(store.get("aeron.ats.test").as_deref(), Some("injected"));
    assert_eq!(store.get("a").as_deref(), Some("1"));
    assert_eq!(store.get("b").as_deref(), Some("2"));

    println!("[CMD-01/URI-01] REMEDIATED: CorrelatedMessage OOB returned Err; duplicate/injected ATS rejected; PropertyStore bare-CR split cleanly");
}

fn main() {
    verify_ats_01();
    verify_ats_02();
    verify_ats_03();
    verify_ats_04();
    verify_ats_05();
    verify_ats_06_11_12();
    verify_pi_01_02();
    verify_clus_01();
    verify_sbe_01();
    verify_cmd_01_uri_01();
    println!("ALL REMEDIATION VERIFICATIONS PASSED");
}
