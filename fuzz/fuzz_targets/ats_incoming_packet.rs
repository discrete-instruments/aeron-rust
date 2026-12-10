#![cfg_attr(feature = "libfuzzer", no_main)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};

use aeron_ats::crypto::SessionCipher;
use aeron_ats::session::{
    decode_ats_ctrl_frame_into, decode_ats_nak_into, decode_plain_setup_from_ats_into,
    encode_ats_ctrl_frame_into, encode_ats_data_datagram_into, encode_ats_nak_into,
    ATS_ERR_RX_AAD_LABEL, ATS_RSP_SETUP_RX_AAD_LABEL, ATS_RTTM_RX_AAD_LABEL,
};
use aeron_ats::{AtsChannelInterceptor, AtsConfig, IdentityPrivateKey, IdentityPublicKey};
use aeron_common::ats::{AtsSecurityMode, CipherSuite, ATS_KEY_FINGERPRINT_LEN};
use aeron_common::clock::SystemEpochClock;
use aeron_common::concurrent::{AlignedBuffer, AtomicBuffer, CountersManager};
use aeron_common::interceptor::{
    ChannelInterceptor, IncomingDecision, InterceptorEndpointKind, NotificationType,
    OutgoingDecision, TransportMetadata,
};
use aeron_common::protocol::{
    set_frame_length, set_frame_type, DataHeader, NakFrame, SetupFrame, StatusMessageFrame,
    CURRENT_VERSION, DATA_HEADER_LENGTH, DATA_UNFRAGMENTED, ERROR_MAX_FRAME_LENGTH,
    ERR_HEADER_LENGTH, HDR_TYPE_DATA, HDR_TYPE_ERR, HDR_TYPE_RSP_SETUP, HDR_TYPE_RTTM,
    NAK_HEADER_LENGTH, RSP_SETUP_HEADER_LENGTH, RTTM_HEADER_LENGTH, SETUP_HEADER_LENGTH,
    SM_HEADER_LENGTH,
};
use zeroize::Zeroizing;

struct InterceptorPair {
    tx: Arc<AtsChannelInterceptor>,
    rx: Arc<AtsChannelInterceptor>,
    send_meta: TransportMetadata,
    recv_meta: TransportMetadata,
}

struct Fixtures {
    unestablished: Vec<InterceptorPair>,
    established: Vec<InterceptorPair>,
    rekey_pair: InterceptorPair,
    rekey_rx_pk: IdentityPublicKey,
    live_cipher_key: Zeroizing<[u8; 32]>,
    local_fp: [u8; ATS_KEY_FINGERPRINT_LEN],
    seeds: Vec<Vec<u8>>,
}

static FIXTURES: OnceLock<Fixtures> = OnceLock::new();

fn leak_cm() -> CountersManager {
    let meta = Box::leak(Box::new(AlignedBuffer::with_capacity(64 * 1024)));
    let vals = Box::leak(Box::new(AlignedBuffer::with_capacity(16 * 1024)));
    CountersManager::new(
        unsafe { meta.as_atomic_buffer() },
        unsafe { vals.as_atomic_buffer() },
        Arc::new(SystemEpochClock),
        0,
    )
    .expect("CountersManager")
}

fn make_pair(
    mode: AtsSecurityMode,
    is_multicast: bool,
    tx_sk: IdentityPrivateKey,
    rx_sk: IdentityPrivateKey,
    establish: bool,
    seeds: &mut Vec<Vec<u8>>,
) -> InterceptorPair {
    let tx_pk = tx_sk.public_key();
    let rx_pk = rx_sk.public_key();
    let tx_cfg = AtsConfig::from_keys(mode, tx_sk, vec![rx_pk]).unwrap();
    let rx_cfg = AtsConfig::from_keys(mode, rx_sk, vec![tx_pk]).unwrap();
    let mut cm_tx = leak_cm();
    let mut cm_rx = leak_cm();
    let tx = AtsChannelInterceptor::load(tx_cfg, &mut cm_tx).unwrap();
    let rx = AtsChannelInterceptor::load(rx_cfg, &mut cm_rx).unwrap();

    let rx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40102);
    let tx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40101);
    let send_meta = TransportMetadata {
        endpoint_id: 1,
        kind: InterceptorEndpointKind::Send,
        channel_uri: "aeron:udp?endpoint=127.0.0.1:40102".to_string(),
        is_multicast,
        is_mdc: false,
        ats_enabled: true,
        has_explicit_control: false,
        remote_control: rx_addr,
        local_address: tx_addr,
    };
    let recv_meta = TransportMetadata {
        endpoint_id: 2,
        kind: InterceptorEndpointKind::Receive,
        ..send_meta.clone()
    };

    tx.on_publication_notification(&send_meta, 10, 1001, 1, NotificationType::Add);

    if establish {
        let mut setup_plain = [0u8; SETUP_HEADER_LENGTH];
        SetupFrame {
            flags: 0,
            term_offset: 0,
            session_id: 10,
            stream_id: 1001,
            initial_term_id: 1,
            active_term_id: 1,
            term_length: 65536,
            mtu_length: 1408,
            ttl: 0,
        }
        .encode(&mut setup_plain);

        let mut sm_plain = vec![0u8; SM_HEADER_LENGTH];
        StatusMessageFrame {
            flags: 0,
            session_id: 10,
            stream_id: 1001,
            consumption_term_id: 1,
            consumption_term_offset: 0,
            receiver_window: 32768,
            receiver_id: 77,
            group_tag: None,
        }
        .encode(&mut sm_plain);

        let OutgoingDecision::Replace(setup1) = tx
            .on_outgoing(&send_meta, rx_addr, &setup_plain, 1_000_000_000)
            .unwrap()
        else {
            panic!("expected ATS_SETUP");
        };
        seeds.push(setup1.clone());

        let sm1 = match rx
            .on_incoming(&recv_meta, tx_addr, &setup1, 1_100_000_000)
            .unwrap()
        {
            IncomingDecision::Drop { reply: Some((_, r)) } => r,
            IncomingDecision::Replace(_) => {
                let OutgoingDecision::Replace(r) = rx
                    .on_outgoing(&recv_meta, tx_addr, &sm_plain, 1_100_000_000)
                    .unwrap()
                else {
                    panic!("expected ATS_SM");
                };
                r
            }
            other => panic!("unexpected setup1 rx decision: {other:?}"),
        };
        seeds.push(sm1.clone());

        let _ = tx.on_incoming(&send_meta, rx_addr, &sm1, 1_200_000_000).unwrap();

        let OutgoingDecision::Replace(setup2) = tx
            .on_outgoing(&send_meta, rx_addr, &setup_plain, 1_300_000_000)
            .unwrap()
        else {
            panic!("expected ATS_SETUP #2");
        };
        seeds.push(setup2.clone());

        let IncomingDecision::Replace(_) = rx
            .on_incoming(&recv_meta, tx_addr, &setup2, 1_400_000_000)
            .unwrap()
        else {
            panic!("expected setup2 acceptance");
        };

        let mut data_plain = vec![0u8; 64];
        let dab = unsafe { AtomicBuffer::from_mut_slice(&mut data_plain) };
        DataHeader {
            frame_length: 64,
            version: CURRENT_VERSION,
            flags: DATA_UNFRAGMENTED,
            header_type: HDR_TYPE_DATA,
            term_offset: 0,
            session_id: 10,
            stream_id: 1001,
            term_id: 1,
            reserved_value: 0,
        }
        .encode(dab, 0);
        data_plain[DATA_HEADER_LENGTH..].fill(0xA5);

        let OutgoingDecision::Replace(ats_data) = tx
            .on_outgoing(&send_meta, rx_addr, &data_plain, 6_000)
            .unwrap()
        else {
            panic!("expected ATS_DATA");
        };
        seeds.push(ats_data.clone());
        let IncomingDecision::Replace(_) = rx
            .on_incoming(&recv_meta, tx_addr, &ats_data, 7_000)
            .unwrap()
        else {
            panic!("expected ATS_DATA decrypt");
        };

        if let Ok(OutgoingDecision::Replace(compact_sm)) =
            rx.on_outgoing(&recv_meta, tx_addr, &sm_plain, 8_000)
        {
            seeds.push(compact_sm);
        }

        let mut nak_plain = [0u8; NAK_HEADER_LENGTH];
        NakFrame {
            session_id: 10,
            stream_id: 1001,
            term_id: 1,
            term_offset: 0,
            length: 64,
        }
        .encode(&mut nak_plain);
        if let Ok(OutgoingDecision::Replace(ats_nak)) =
            rx.on_outgoing(&recv_meta, tx_addr, &nak_plain, 9_000)
        {
            seeds.push(ats_nak);
        }
    }

    InterceptorPair {
        tx,
        rx,
        send_meta,
        recv_meta,
    }
}

fn init_fixtures() -> &'static Fixtures {
    FIXTURES.get_or_init(|| {
        let mldsa_tx = IdentityPrivateKey::generate_ml_dsa_87();
        let mldsa_rx = IdentityPrivateKey::generate_ml_dsa_87();
        let rsa_tx = IdentityPrivateKey::generate_rsa(2048).expect("RSA-2048 keygen");
        let rsa_rx = IdentityPrivateKey::generate_rsa(2048).expect("RSA-2048 keygen");

        let mut seeds = Vec::new();
        let mut unestablished = Vec::new();
        let mut established = Vec::new();

        for (mode, tx_k, rx_k) in [
            (AtsSecurityMode::Hybrid, &mldsa_tx, &mldsa_rx),
            (AtsSecurityMode::Cnsa2, &mldsa_tx, &mldsa_rx),
            (AtsSecurityMode::Classical, &rsa_tx, &rsa_rx),
        ] {
            for &is_mcast in &[false, true] {
                unestablished.push(make_pair(
                    mode,
                    is_mcast,
                    tx_k.clone(),
                    rx_k.clone(),
                    false,
                    &mut seeds,
                ));
                established.push(make_pair(
                    mode,
                    is_mcast,
                    tx_k.clone(),
                    rx_k.clone(),
                    true,
                    &mut seeds,
                ));
            }
        }

        let live_cipher_key = Zeroizing::new([0x42u8; 32]);
        let local_fp = [0x24u8; ATS_KEY_FINGERPRINT_LEN];
        let live_cipher = SessionCipher::new(CipherSuite::Aes256GcmSha384, live_cipher_key.clone());

        let mut plain_nak = [0u8; NAK_HEADER_LENGTH];
        NakFrame {
            session_id: 10,
            stream_id: 1001,
            term_id: 1,
            term_offset: 0,
            length: 64,
        }
        .encode(&mut plain_nak);
        let mut nak_wire = Vec::new();
        encode_ats_nak_into(&live_cipher, &local_fp, &plain_nak, &mut nak_wire).unwrap();

        let mut data_wire = Vec::new();
        let mut plain_data = vec![0u8; 64];
        plain_data[6..8].copy_from_slice(&HDR_TYPE_DATA.to_le_bytes());
        encode_ats_data_datagram_into(&live_cipher, 10, 1001, 1, &plain_data, &mut data_wire)
            .unwrap();

        // Prefix seeds with selector bytes covering all branches.
        let mut tagged_seeds = Vec::new();
        for (i, s) in seeds.iter().enumerate() {
            let mut v1 = Vec::with_capacity(s.len() + 2);
            v1.push((i % 24) as u8);
            v1.push(0);
            v1.extend_from_slice(s);
            tagged_seeds.push(v1);

            let mut v2 = Vec::with_capacity(s.len() + 2);
            v2.push(((i % 12) + 12) as u8);
            v2.push(0);
            v2.extend_from_slice(s);
            tagged_seeds.push(v2);
        }
        let mut nak_seed = vec![24, 0];
        nak_seed.extend_from_slice(&nak_wire);
        tagged_seeds.push(nak_seed);

        let mut dec_seed = vec![25, 0];
        dec_seed.extend_from_slice(&data_wire);
        tagged_seeds.push(dec_seed);

        let mut plain_rttm = [0u8; RTTM_HEADER_LENGTH];
        let rttm_ab = unsafe { AtomicBuffer::from_mut_slice(&mut plain_rttm) };
        set_frame_type(rttm_ab, 0, HDR_TYPE_RTTM);
        set_frame_length(rttm_ab, 0, RTTM_HEADER_LENGTH as i32);
        let mut rttm_wire = Vec::new();
        encode_ats_ctrl_frame_into(
            &live_cipher,
            &local_fp,
            HDR_TYPE_RTTM,
            RTTM_HEADER_LENGTH,
            RTTM_HEADER_LENGTH,
            ATS_RTTM_RX_AAD_LABEL,
            &plain_rttm,
            &mut rttm_wire,
        )
        .unwrap();
        let mut s27 = vec![27, 0];
        s27.extend_from_slice(&rttm_wire);
        tagged_seeds.push(s27);

        let mut plain_err = [0u8; ERR_HEADER_LENGTH];
        let err_ab = unsafe { AtomicBuffer::from_mut_slice(&mut plain_err) };
        set_frame_type(err_ab, 0, HDR_TYPE_ERR);
        set_frame_length(err_ab, 0, ERR_HEADER_LENGTH as i32);
        let mut err_wire = Vec::new();
        encode_ats_ctrl_frame_into(
            &live_cipher,
            &local_fp,
            HDR_TYPE_ERR,
            ERR_HEADER_LENGTH,
            ERROR_MAX_FRAME_LENGTH,
            ATS_ERR_RX_AAD_LABEL,
            &plain_err,
            &mut err_wire,
        )
        .unwrap();
        let mut s28 = vec![28, 0];
        s28.extend_from_slice(&err_wire);
        tagged_seeds.push(s28);

        let mut plain_rsp = [0u8; RSP_SETUP_HEADER_LENGTH];
        let rsp_ab = unsafe { AtomicBuffer::from_mut_slice(&mut plain_rsp) };
        set_frame_type(rsp_ab, 0, HDR_TYPE_RSP_SETUP);
        set_frame_length(rsp_ab, 0, RSP_SETUP_HEADER_LENGTH as i32);
        let mut rsp_wire = Vec::new();
        encode_ats_ctrl_frame_into(
            &live_cipher,
            &local_fp,
            HDR_TYPE_RSP_SETUP,
            RSP_SETUP_HEADER_LENGTH,
            RSP_SETUP_HEADER_LENGTH,
            ATS_RSP_SETUP_RX_AAD_LABEL,
            &plain_rsp,
            &mut rsp_wire,
        )
        .unwrap();
        let mut s29 = vec![29, 0];
        s29.extend_from_slice(&rsp_wire);
        tagged_seeds.push(s29);

        let rekey_rx_pk = mldsa_rx.public_key();
        let rekey_pair = make_pair(
            AtsSecurityMode::Cnsa2,
            true,
            mldsa_tx.clone(),
            mldsa_rx.clone(),
            true,
            &mut seeds,
        );
        let _ = rekey_pair.tx.reload_trusted_keys(vec![rekey_rx_pk.clone()]);

        Fixtures {
            unestablished,
            established,
            rekey_pair,
            rekey_rx_pk,
            live_cipher_key,
            local_fp,
            seeds: tagged_seeds,
        }
    })
}

fn fuzz_one(data: &[u8]) {
    if data.len() < 2 {
        return;
    }
    let fix = init_fixtures();
    let sel = data[0] % 32;
    let port_var = data[1];
    let payload = &data[2..];

    let src = if (port_var & 1) == 0 {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40101)
    } else {
        SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            40100u16.wrapping_add(port_var as u16),
        )
    };
    let now_ns = 1_000_000_000i64.saturating_add((port_var as i64) * 1_000_000);
    let mut out = Vec::new();

    match sel {
        0..=5 => {
            let p = &fix.unestablished[sel as usize];
            let _ = p.rx.on_incoming_into(&p.recv_meta, src, payload, now_ns, &mut out);
        }
        6..=11 => {
            let p = &fix.unestablished[(sel - 6) as usize];
            let _ = p.tx.on_incoming_into(&p.send_meta, src, payload, now_ns, &mut out);
        }
        12..=17 => {
            let p = &fix.established[(sel - 12) as usize];
            let _ = p.rx.on_incoming_into(&p.recv_meta, src, payload, now_ns, &mut out);
        }
        18..=23 => {
            let p = &fix.established[(sel - 18) as usize];
            let _ = p.tx.on_incoming_into(&p.send_meta, src, payload, now_ns, &mut out);
        }
        24 => {
            let cipher = SessionCipher::new(
                CipherSuite::Aes256GcmSha384,
                fix.live_cipher_key.clone(),
            );
            let _ = decode_ats_nak_into(&cipher, &fix.local_fp, payload, &mut out);
        }
        25 => {
            let cipher = SessionCipher::new(
                CipherSuite::Aes256GcmSha384,
                fix.live_cipher_key.clone(),
            );
            if payload.len() >= DATA_HEADER_LENGTH {
                let _ = cipher.decrypt_datagram_into(
                    &payload[..DATA_HEADER_LENGTH],
                    &payload[DATA_HEADER_LENGTH..],
                    &mut out,
                );
            } else {
                let _ = cipher.decrypt_datagram_into(&[], payload, &mut out);
            }
        }
        26 => {
            let _ = decode_plain_setup_from_ats_into(payload, &mut out);
        }
        27 => {
            let cipher = SessionCipher::new(
                CipherSuite::Aes256GcmSha384,
                fix.live_cipher_key.clone(),
            );
            let _ = decode_ats_ctrl_frame_into(
                &cipher,
                &fix.local_fp,
                HDR_TYPE_RTTM,
                RTTM_HEADER_LENGTH,
                RTTM_HEADER_LENGTH,
                ATS_RTTM_RX_AAD_LABEL,
                payload,
                &mut out,
            );
        }
        28 => {
            let cipher = SessionCipher::new(
                CipherSuite::Aes256GcmSha384,
                fix.live_cipher_key.clone(),
            );
            let _ = decode_ats_ctrl_frame_into(
                &cipher,
                &fix.local_fp,
                HDR_TYPE_ERR,
                ERR_HEADER_LENGTH,
                ERROR_MAX_FRAME_LENGTH,
                ATS_ERR_RX_AAD_LABEL,
                payload,
                &mut out,
            );
        }
        29 => {
            let cipher = SessionCipher::new(
                CipherSuite::Aes256GcmSha384,
                fix.live_cipher_key.clone(),
            );
            let _ = decode_ats_ctrl_frame_into(
                &cipher,
                &fix.local_fp,
                HDR_TYPE_RSP_SETUP,
                RSP_SETUP_HEADER_LENGTH,
                RSP_SETUP_HEADER_LENGTH,
                ATS_RSP_SETUP_RX_AAD_LABEL,
                payload,
                &mut out,
            );
        }
        30 => {
            if (port_var & 0x1F) == 0 {
                let _ = fix.rekey_pair.tx.reload_trusted_keys(vec![]);
                let mut data_pkt = [0u8; 64];
                let pkt_len = if payload.len() >= DATA_HEADER_LENGTH {
                    let copy_len = payload.len().min(data_pkt.len());
                    data_pkt[..copy_len].copy_from_slice(&payload[..copy_len]);
                    copy_len
                } else {
                    data_pkt.len()
                };
                data_pkt[0..4].copy_from_slice(&(pkt_len as i32).to_le_bytes());
                data_pkt[4] = CURRENT_VERSION as u8;
                data_pkt[6..8].copy_from_slice(&HDR_TYPE_DATA.to_le_bytes());
                data_pkt[12..16].copy_from_slice(&10i32.to_le_bytes());
                data_pkt[16..20].copy_from_slice(&1001i32.to_le_bytes());
                data_pkt[20..24].copy_from_slice(&1i32.to_le_bytes());
                let dst = if (port_var & 0x20) == 0 {
                    fix.rekey_pair.send_meta.remote_control
                } else {
                    src
                };
                let _ = fix.rekey_pair.tx.on_outgoing_into(
                    &fix.rekey_pair.send_meta,
                    dst,
                    &data_pkt[..pkt_len],
                    now_ns,
                    &mut out,
                );
                let _ = fix
                    .rekey_pair
                    .tx
                    .reload_trusted_keys(vec![fix.rekey_rx_pk.clone()]);
            }
            let _ = fix.rekey_pair.rx.on_incoming_into(
                &fix.rekey_pair.recv_meta,
                src,
                payload,
                now_ns,
                &mut out,
            );
        }
        _ => {
            if payload.len() >= DATA_HEADER_LENGTH {
                let cipher = SessionCipher::new(
                    CipherSuite::Aes256GcmSha384,
                    fix.live_cipher_key.clone(),
                );
                let _ = encode_ats_data_datagram_into(&cipher, 10, 1001, 1, payload, &mut out);
            }
        }
    }
}

#[cfg(not(feature = "libfuzzer"))]
fn main() {
    let fix = init_fixtures();
    let dict: &[&[u8]] = &[
        &[0x13, 0x02, 0x00, 0x01],
        &[0x13, 0x02, 0x00, 0x02],
        &[0x13, 0x02, 0x00, 0x03],
        &[0x13, 0x02, 0x01, 0x02],
    ];
    aeron_fuzz::run_target("ats_incoming_packet", fix.seeds.clone(), dict, 12_288, fuzz_one);
}

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz_one(data);
});
