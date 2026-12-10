use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aeron_ats::{AtsConfig, IdentityPrivateKey};
use aeron_client::{Aeron, Context as ClientContext};
use aeron_common::ats::{AtsSecurityMode, ATS_INTERCEPTOR_SYMBOL_NAME};
use aeron_common::concurrent::counters::RECORD_ALLOCATED;
use aeron_common::concurrent::{AtomicBuffer, CountersReader};
use aeron_common::counters::{
    ATS_AEAD_ERRORS_TYPE_ID, ATS_BYTES_DECRYPTED_TYPE_ID, ATS_BYTES_ENCRYPTED_TYPE_ID,
    ATS_DISCARDS_NON_ATS_TYPE_ID, ATS_DROPPED_SM_TYPE_ID, ATS_EC_KEY_SIG_ERRORS_TYPE_ID,
    ATS_RSA_KEY_UNKNOWN_TYPE_ID, ATS_TRANSPORTS_TYPE_ID,
    ATS_UNICAST_RE_KEYING_RSA_KEY_MISMATCH_TYPE_ID, ATS_UNICAST_RE_KEYINGS_TYPE_ID,
};
use aeron_common::error::Result;
use aeron_common::interceptor::{
    ChannelInterceptor, IncomingDecision, OutgoingDecision, TransportMetadata,
};
use aeron_common::protocol::{
    frame_length, frame_type, DataHeader, StatusMessageFrame, DATA_HEADER_LENGTH,
    HDR_TYPE_ATS_DATA, HDR_TYPE_ATS_SETUP, HDR_TYPE_SETUP, OPT_HDR_TYPE_ATS_EC_SIG,
    OPT_HDR_TYPE_ATS_PQ_SIG, SETUP_HEADER_LENGTH, SM_HEADER_LENGTH,
};
use aeron_driver::{Context as DriverContext, MediaDriver};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_dir(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("aeron-ats-it-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn free_udp_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
}

fn connect_client(dir: &PathBuf) -> Aeron {
    Aeron::connect(
        ClientContext::new()
            .set_aeron_dir(dir)
            .set_idle_sleep_duration_ns(500_000)
            .set_driver_timeout_ms(5_000),
    )
    .expect("connect Aeron client")
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let dl = Instant::now() + timeout;
    while Instant::now() < dl {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    pred()
}

fn launch_ats_driver(name: &str, cfg: AtsConfig, custom_fn: impl FnOnce(DriverContext) -> DriverContext) -> (MediaDriver, PathBuf) {
    let dir = unique_dir(name);
    let ctx = DriverContext::new()
        .set_aeron_dir(&dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .small_buffers()
        .set_outgoing_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
        .set_incoming_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
        .set_ats_config(cfg);
    let ctx = custom_fn(ctx);
    let driver = MediaDriver::launch(ctx).expect("launch ATS MediaDriver");
    (driver, dir)
}

fn read_ats_counter(reader: &CountersReader, type_id: i32) -> Option<i64> {
    for id in 0..=reader.max_counter_id() {
        if reader.get_counter_state(id).ok() == Some(RECORD_ALLOCATED)
            && reader.get_counter_type_id(id).ok() == Some(type_id)
        {
            return reader.get_counter_value(id).ok();
        }
    }
    None
}

fn read_ats_counter_label(reader: &CountersReader, type_id: i32) -> Option<String> {
    for id in 0..=reader.max_counter_id() {
        if reader.get_counter_state(id).ok() == Some(RECORD_ALLOCATED)
            && reader.get_counter_type_id(id).ok() == Some(type_id)
        {
            return reader.get_counter_label(id).ok();
        }
    }
    None
}

struct WireSpyInterceptor {
    pre_ats_setup_len_ok: AtomicBool,
    saw_pre_ats_setup: AtomicBool,
    wire_ats_data_ok: AtomicBool,
    wire_initial_term_id: AtomicI32,
    wire_ciphertext_different: AtomicBool,
    expected_plaintext: Mutex<Vec<u8>>,
    tamper_next_ats_data: AtomicBool,
    corrupt_next_ats_setup_sig: AtomicBool,
}

impl WireSpyInterceptor {
    fn new(expected_plaintext: &[u8]) -> Self {
        Self {
            pre_ats_setup_len_ok: AtomicBool::new(true),
            saw_pre_ats_setup: AtomicBool::new(false),
            wire_ats_data_ok: AtomicBool::new(false),
            wire_initial_term_id: AtomicI32::new(i32::MIN),
            wire_ciphertext_different: AtomicBool::new(false),
            expected_plaintext: Mutex::new(expected_plaintext.to_vec()),
            tamper_next_ats_data: AtomicBool::new(false),
            corrupt_next_ats_setup_sig: AtomicBool::new(false),
        }
    }
}

impl ChannelInterceptor for WireSpyInterceptor {
    fn name(&self) -> &str {
        "wire_spy"
    }

    fn on_outgoing(
        &self,
        _transport: &TransportMetadata,
        _dest: SocketAddr,
        packet: &[u8],
        _now_ns: i64,
    ) -> Result<OutgoingDecision> {
        let ab = unsafe { AtomicBuffer::from_slice(packet) };
        match frame_type(ab, 0) {
            HDR_TYPE_SETUP => {
                // Pre-ATS SETUP verification (§9 normative).
                self.saw_pre_ats_setup.store(true, Ordering::Release);
                if frame_length(ab, 0) != SETUP_HEADER_LENGTH as i32 {
                    self.pre_ats_setup_len_ok.store(false, Ordering::Release);
                }
            }
            HDR_TYPE_ATS_SETUP => {
                if self.corrupt_next_ats_setup_sig.swap(false, Ordering::AcqRel) {
                    // Locate signature option header (EC_SIG or PQ_SIG) and flip a byte inside its payload.
                    let mut pkt = packet.to_vec();
                    let mut off = SETUP_HEADER_LENGTH;
                    while off + 4 <= pkt.len() {
                        let opt_len = u16::from_le_bytes([pkt[off], pkt[off + 1]]) as usize;
                        let opt_type = u16::from_le_bytes([pkt[off + 2], pkt[off + 3]]) & 0x7FFF;
                        if (opt_type == OPT_HDR_TYPE_ATS_EC_SIG || opt_type == OPT_HDR_TYPE_ATS_PQ_SIG)
                            && opt_len > 6
                            && off + 5 < pkt.len()
                        {
                            pkt[off + 5] ^= 0xFF;
                            break;
                        }
                        let step = ((opt_len + 3) & !3).max(4);
                        off += step;
                    }
                    return Ok(OutgoingDecision::Replace(pkt));
                }
            }
            HDR_TYPE_ATS_DATA => {
                let dh = DataHeader::decode(ab, 0);
                // Check term_offset == 0 and constant term_id == initial_term_id across rotation.
                let init_tid = self.wire_initial_term_id.load(Ordering::Acquire);
                if init_tid == i32::MIN {
                    self.wire_initial_term_id.store(dh.term_id, Ordering::Release);
                    if dh.term_offset == 0 {
                        self.wire_ats_data_ok.store(true, Ordering::Release);
                    }
                } else if dh.term_offset != 0 || dh.term_id != init_tid {
                    self.wire_ats_data_ok.store(false, Ordering::Release);
                }
                let expected = self.expected_plaintext.lock().unwrap();
                if !expected.is_empty()
                    && packet.len() >= DATA_HEADER_LENGTH + 28 + expected.len()
                    && !packet.windows(expected.len()).any(|w| w == expected.as_slice())
                {
                    self.wire_ciphertext_different.store(true, Ordering::Release);
                }
                // Skip ATS-wrapped empty heartbeats (32 B outer + 28 B IV/tag + 32 B inner header = 92 B).
                if packet.len() > DATA_HEADER_LENGTH + 28 + DATA_HEADER_LENGTH
                    && self.tamper_next_ats_data.swap(false, Ordering::AcqRel)
                {
                    let mut pkt = packet.to_vec();
                    pkt[65] ^= 0x5A; // Flip byte in ciphertext / tag.
                    return Ok(OutgoingDecision::Replace(pkt));
                }
            }
            _ => {}
        }
        Ok(OutgoingDecision::PassThrough)
    }

    fn on_incoming(
        &self,
        _transport: &TransportMetadata,
        _src: SocketAddr,
        _packet: &[u8],
        _now_ns: i64,
    ) -> Result<IncomingDecision> {
        Ok(IncomingDecision::PassThrough)
    }
}

#[test]
fn ats_01_uri_mixing_rules_and_non_ats_driver_errors() {
    let port1 = free_udp_port();
    let port2 = free_udp_port();
    let port3 = free_udp_port();

    // 1. Plain driver rejects both `ats=true` and `ats=false`.
    let plain_dir = unique_dir("plain-err");
    let plain_drv = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&plain_dir)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .small_buffers(),
    )
    .unwrap();
    let plain_cli = connect_client(&plain_dir);
    assert!(plain_cli
        .add_publication(&format!("aeron:udp?endpoint=127.0.0.1:{port1}|ats=true"), 1001)
        .is_err());
    assert!(plain_cli
        .add_subscription(&format!("aeron:udp?endpoint=127.0.0.1:{port1}|ats=false"), 1001)
        .is_err());
    drop(plain_cli);
    drop(plain_drv);

    // 2. ATS driver mixing checks.
    let sk = IdentityPrivateKey::generate_ml_dsa_87();
    let pk = sk.public_key();
    let cfg = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk, vec![pk]).unwrap();
    let (drv, dir) = launch_ats_driver("mix", cfg, |c| c);
    let cli = connect_client(&dir);

    // Invalid value & IPC rejection.
    assert!(cli.add_publication("aeron:ipc|ats=true", 1001).is_err());
    assert!(cli.add_subscription("aeron:ipc|ats=false", 1001).is_err());
    assert!(cli
        .add_publication(&format!("aeron:udp?endpoint=127.0.0.1:{port1}|ats=maybe"), 1001)
        .is_err());

    // Publication: secured existing -> ats=false rejected; ats=false existing -> secured rejected.
    let _p_sec = cli
        .add_publication(&format!("aeron:udp?endpoint=127.0.0.1:{port1}"), 1001)
        .unwrap();
    assert!(cli
        .add_publication(&format!("aeron:udp?endpoint=127.0.0.1:{port1}|ats=false"), 1002)
        .is_err());

    let _p_plain = cli
        .add_publication(&format!("aeron:udp?endpoint=127.0.0.1:{port2}|ats=false"), 1001)
        .unwrap();
    assert!(cli
        .add_publication(&format!("aeron:udp?endpoint=127.0.0.1:{port2}"), 1002)
        .is_err());

    // Subscription: secured existing -> ats=false rejected; ats=false existing -> secured rejected.
    let _s_sec = cli
        .add_subscription(&format!("aeron:udp?endpoint=127.0.0.1:{port2}"), 1001)
        .unwrap();
    assert!(cli
        .add_subscription(&format!("aeron:udp?endpoint=127.0.0.1:{port2}|ats=false"), 1002)
        .is_err());

    let _s_plain = cli
        .add_subscription(&format!("aeron:udp?endpoint=127.0.0.1:{port3}|ats=false"), 1001)
        .unwrap();
    assert!(cli
        .add_subscription(&format!("aeron:udp?endpoint=127.0.0.1:{port3}"), 1002)
        .is_err());

    drop(cli);
    drop(drv);
}

#[test]
fn ats_02_invisibility_and_non_ats_discards() {
    let port_ats_to_plain = free_udp_port();
    let port_plain_to_ats = free_udp_port();

    let sk_a = IdentityPrivateKey::generate_ml_dsa_87();
    let pk_a = sk_a.public_key();
    let cfg_a = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_a, vec![pk_a]).unwrap();
    let (ats_drv, ats_dir) = launch_ats_driver("inv-ats", cfg_a, |c| c);

    let plain_dir = unique_dir("inv-plain");
    let plain_drv = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&plain_dir)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .small_buffers(),
    )
    .unwrap();

    let ats_cli = connect_client(&ats_dir);
    let plain_cli = connect_client(&plain_dir);

    let p_ats = ats_cli
        .add_publication(&format!("aeron:udp?endpoint=127.0.0.1:{port_ats_to_plain}"), 1001)
        .unwrap();
    let s_plain = plain_cli
        .add_subscription(&format!("aeron:udp?endpoint=127.0.0.1:{port_ats_to_plain}"), 1001)
        .unwrap();

    let p_plain = plain_cli
        .add_publication(&format!("aeron:udp?endpoint=127.0.0.1:{port_plain_to_ats}"), 1002)
        .unwrap();
    let s_ats = ats_cli
        .add_subscription(&format!("aeron:udp?endpoint=127.0.0.1:{port_plain_to_ats}"), 1002)
        .unwrap();

    // Also probe raw plain SM injection at an ATS sender control socket -> increments 66 & 74.
    let deadline = Instant::now() + Duration::from_millis(400);
    while Instant::now() < deadline {
        let _ = p_plain.offer(b"plain-to-ats");
        let _ = p_ats.offer(b"ats-to-plain");
        std::thread::sleep(Duration::from_millis(10));
    }

    assert!(!s_plain.is_connected(), "plain subscriber must not connect to ATS pub");
    assert!(!s_ats.is_connected(), "ATS subscriber must not connect to plain pub");

    let discards = read_ats_counter(&ats_cli.counters_reader(), ATS_DISCARDS_NON_ATS_TYPE_ID).unwrap_or(0);
    assert!(discards > 0, "expected non-ATS discards > 0, got {discards}");

    // Send a raw plain SM to a secured sender via another port or existing endpoint.
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut sm_buf = [0u8; SM_HEADER_LENGTH];
    StatusMessageFrame {
        flags: 0x80,
        session_id: p_ats.session_id(),
        stream_id: 1001,
        consumption_term_id: 0,
        consumption_term_offset: 0,
        receiver_window: 4096,
        receiver_id: 99,
        group_tag: None,
    }
    .encode(&mut sm_buf);
    // Look up p_ats send local sockaddr via counters or local endpoint isn't bound fixed, so bind explicit control!
    let ctrl_port = free_udp_port();
    let data_port = free_udp_port();
    let _p_explicit = ats_cli
        .add_publication(
            &format!("aeron:udp?endpoint=127.0.0.1:{data_port}|control=127.0.0.1:{ctrl_port}|control-mode=dynamic"),
            1003,
        )
        .unwrap();
    let _ = sock.send_to(&sm_buf, format!("127.0.0.1:{ctrl_port}"));
    assert!(wait_until(Duration::from_secs(2), || {
        read_ats_counter(&ats_cli.counters_reader(), ATS_DROPPED_SM_TYPE_ID).unwrap_or(0) > 0
    }));

    drop(p_ats);
    drop(s_plain);
    drop(p_plain);
    drop(s_ats);
    drop(ats_cli);
    drop(plain_cli);
    drop(ats_drv);
    drop(plain_drv);
}

#[test]
fn ats_03_hybrid_pqc_live_roundtrip_term_rotation_and_counters() {
    let port = free_udp_port();
    let payload_secret_text = b"SECRET_HYBRID_PQC_MESSAGE_MARKER";

    let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
    let sk_rx = IdentityPrivateKey::generate_ml_dsa_87();
    let pk_tx = sk_tx.public_key();
    let pk_rx = sk_rx.public_key();

    let spy = Arc::new(WireSpyInterceptor::new(payload_secret_text));
    let spy_clone = Arc::clone(&spy);

    let cfg_tx = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_tx, vec![pk_rx]).unwrap();
    let cfg_rx = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx, vec![pk_tx]).unwrap();

    let tx_dir = unique_dir("hyb-tx");
    let tx_ctx = DriverContext::new()
        .set_aeron_dir(&tx_dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .small_buffers()
        .set_publication_term_buffer_length(64 * 1024)
        .register_interceptor_factory("wire_spy", Arc::new(move |_, _| Ok(Arc::clone(&spy_clone) as _)))
        .set_outgoing_interceptors(format!("wire_spy,{ATS_INTERCEPTOR_SYMBOL_NAME},wire_spy"))
        .set_incoming_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
        .set_ats_config(cfg_tx);
    let tx_drv = MediaDriver::launch(tx_ctx).unwrap();

    let (rx_drv, rx_dir) = launch_ats_driver("hyb-rx", cfg_rx, |c| c);

    let tx_cli = connect_client(&tx_dir);
    let rx_cli = connect_client(&rx_dir);

    let chan = format!("aeron:udp?endpoint=127.0.0.1:{port}");
    let pub_hdl = tx_cli.add_publication(&chan, 2001).unwrap();
    let sub_hdl = rx_cli.add_subscription(&chan, 2001).unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        pub_hdl.is_connected() && sub_hdl.is_connected()
    }));

    // Send 150 x 1024-byte messages (> 150 KB) across 64 KB terms to exercise term rotation.
    let mut seen = Vec::new();
    let mut next = 0usize;
    let dl = Instant::now() + Duration::from_secs(8);
    while seen.len() < 150 && Instant::now() < dl {
        if next < 150 {
            let mut msg = vec![0x42u8; 1024];
            msg[..8].copy_from_slice(&(next as u64).to_le_bytes());
            msg[8..8 + payload_secret_text.len()].copy_from_slice(payload_secret_text);
            if pub_hdl.offer(&msg).is_ok() {
                next += 1;
            }
        }
        sub_hdl.poll(
            |data, _| {
                assert_eq!(data.len(), 1024);
                assert_eq!(&data[8..8 + payload_secret_text.len()], payload_secret_text);
                seen.push(u64::from_le_bytes(data[..8].try_into().unwrap()) as usize);
            },
            16,
        );
    }
    assert_eq!(seen.len(), 150, "expected 150 messages across 64KB term rotation");
    assert_eq!(seen[0], 0);
    assert_eq!(seen[149], 149);

    assert!(spy.saw_pre_ats_setup.load(Ordering::Acquire));
    assert!(spy.pre_ats_setup_len_ok.load(Ordering::Acquire));
    assert!(spy.wire_ats_data_ok.load(Ordering::Acquire));
    assert!(spy.wire_ciphertext_different.load(Ordering::Acquire));

    let tx_reader = tx_cli.counters_reader();
    let rx_reader = rx_cli.counters_reader();
    let tx_label = read_ats_counter_label(&tx_reader, ATS_TRANSPORTS_TYPE_ID).unwrap();
    assert!(tx_label.contains("mode=hybrid"));
    assert!(tx_label.contains("SecP384r1MLKEM1024"));
    assert!(read_ats_counter(&tx_reader, ATS_TRANSPORTS_TYPE_ID).unwrap() >= 1);
    assert!(read_ats_counter(&tx_reader, ATS_BYTES_ENCRYPTED_TYPE_ID).unwrap() > 150_000);
    assert!(read_ats_counter(&rx_reader, ATS_BYTES_DECRYPTED_TYPE_ID).unwrap() > 150_000);
    assert_eq!(read_ats_counter(&rx_reader, ATS_AEAD_ERRORS_TYPE_ID).unwrap(), 0);
    // Verify all 10 counters allocated at 65..=74.
    for tid in ATS_TRANSPORTS_TYPE_ID..=ATS_DROPPED_SM_TYPE_ID {
        assert!(read_ats_counter(&tx_reader, tid).is_some(), "missing counter {tid}");
    }

    drop(sub_hdl);
    drop(pub_hdl);
    // Wait briefly for transport close notification to decrement ATS_TRANSPORTS_TYPE_ID back to 0.
    assert!(wait_until(Duration::from_secs(7), || {
        read_ats_counter(&tx_cli.counters_reader(), ATS_TRANSPORTS_TYPE_ID) == Some(0)
    }));

    drop(tx_cli);
    drop(rx_cli);
    drop(tx_drv);
    drop(rx_drv);
}

#[test]
fn ats_04_cnsa2_and_classical_modes_plus_downgrade_rejection() {
    // 1. Pure CNSA 2.0 (ML-KEM-1024 + ML-DSA-87).
    let port_cnsa = free_udp_port();
    let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
    let sk_rx = IdentityPrivateKey::generate_ml_dsa_87();
    let pk_tx = sk_tx.public_key();
    let pk_rx = sk_rx.public_key();

    let (tx_drv, tx_dir) = launch_ats_driver(
        "cnsa-tx",
        AtsConfig::from_keys(AtsSecurityMode::Cnsa2, sk_tx, vec![pk_rx.clone()]).unwrap(),
        |c| c,
    );
    let (rx_drv, rx_dir) = launch_ats_driver(
        "cnsa-rx",
        AtsConfig::from_keys(AtsSecurityMode::Cnsa2, sk_rx, vec![pk_tx]).unwrap(),
        |c| c,
    );

    let tx_cli = connect_client(&tx_dir);
    let rx_cli = connect_client(&rx_dir);
    let chan = format!("aeron:udp?endpoint=127.0.0.1:{port_cnsa}");
    let pub_c = tx_cli.add_publication(&chan, 3001).unwrap();
    let sub_c = rx_cli.add_subscription(&chan, 3001).unwrap();
    assert!(wait_until(Duration::from_secs(5), || pub_c.is_connected() && sub_c.is_connected()));
    assert!(wait_until(Duration::from_secs(3), || {
        pub_c.offer(b"cnsa-2.0-verified").is_ok()
    }));
    let mut got = Vec::new();
    assert!(wait_until(Duration::from_secs(3), || {
        sub_c.poll(|buf, _| got.extend_from_slice(buf), 4);
        !got.is_empty()
    }));
    assert_eq!(got, b"cnsa-2.0-verified");
    assert!(read_ats_counter_label(&tx_cli.counters_reader(), ATS_TRANSPORTS_TYPE_ID)
        .unwrap()
        .contains("mode=cnsa2"));

    // 2. Classical mode (P-384 ECDHE + RSA-2048; RSA-4096 verified in ats_unit_01).
    let port_cls = free_udp_port();
    let rsa_tx = IdentityPrivateKey::generate_rsa(2048).unwrap();
    let rsa_rx = IdentityPrivateKey::generate_rsa(2048).unwrap();
    let rsa_pk_tx = rsa_tx.public_key();
    let rsa_pk_rx = rsa_rx.public_key();

    let (cls_tx_drv, cls_tx_dir) = launch_ats_driver(
        "cls-tx",
        AtsConfig::from_keys(
            AtsSecurityMode::Classical,
            rsa_tx,
            vec![rsa_pk_rx, pk_rx],
        )
        .unwrap(),
        |c| c,
    );
    let (cls_rx_drv, cls_rx_dir) = launch_ats_driver(
        "cls-rx",
        AtsConfig::from_keys(AtsSecurityMode::Classical, rsa_rx, vec![rsa_pk_tx.clone()]).unwrap(),
        |c| c,
    );

    let cls_tx_cli = connect_client(&cls_tx_dir);
    let cls_rx_cli = connect_client(&cls_rx_dir);
    let chan_cls = format!("aeron:udp?endpoint=127.0.0.1:{port_cls}");
    let pub_cls = cls_tx_cli.add_publication(&chan_cls, 3002).unwrap();
    let sub_cls = cls_rx_cli.add_subscription(&chan_cls, 3002).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_cls.is_connected() && sub_cls.is_connected()
    }));
    assert!(wait_until(Duration::from_secs(3), || {
        pub_cls.offer(b"classical-ats").is_ok()
    }));
    let mut got_cls = Vec::new();
    assert!(wait_until(Duration::from_secs(3), || {
        sub_cls.poll(|buf, _| got_cls.extend_from_slice(buf), 4);
        !got_cls.is_empty()
    }));
    assert_eq!(got_cls, b"classical-ats");

    // 3. CNSA2 driver rejects Classical peer trying to connect on same channel.
    let port_downgrade = free_udp_port();
    let chan_dg = format!("aeron:udp?endpoint=127.0.0.1:{port_downgrade}");
    let pub_cls_bad = cls_tx_cli.add_publication(&chan_dg, 3003).unwrap();
    let sub_cnsa_strict = rx_cli.add_subscription(&chan_dg, 3003).unwrap();
    let dl = Instant::now() + Duration::from_millis(300);
    while Instant::now() < dl {
        let _ = pub_cls_bad.offer(b"downgrade");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!sub_cnsa_strict.is_connected(), "cnsa2 must reject classical peer");

    drop(sub_cnsa_strict);
    drop(pub_cls_bad);
    drop(sub_cls);
    drop(pub_cls);
    drop(sub_c);
    drop(pub_c);
    drop(cls_tx_cli);
    drop(cls_rx_cli);
    drop(tx_cli);
    drop(rx_cli);
    drop(cls_tx_drv);
    drop(cls_rx_drv);
    drop(tx_drv);
    drop(rx_drv);
}

#[test]
fn ats_05_tamper_aead_unknown_key_and_bad_sig_counters() {
    // 1. Tamper ciphertext -> ATS_AEAD_ERRORS_TYPE_ID (69) increments, frame dropped.
    let port = free_udp_port();
    let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
    let sk_rx = IdentityPrivateKey::generate_ml_dsa_87();
    let pk_tx = sk_tx.public_key();
    let pk_rx = sk_rx.public_key();

    let spy = Arc::new(WireSpyInterceptor::new(b"clean"));
    let spy_clone = Arc::clone(&spy);

    let cfg_tx = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_tx, vec![pk_rx.clone()]).unwrap();
    let cfg_rx = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx, vec![pk_tx.clone()]).unwrap();

    let tx_dir = unique_dir("tamper-tx");
    let tx_drv = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&tx_dir)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .small_buffers()
            .register_interceptor_factory("wire_spy", Arc::new(move |_, _| Ok(Arc::clone(&spy_clone) as _)))
            .set_outgoing_interceptors(format!("{ATS_INTERCEPTOR_SYMBOL_NAME},wire_spy"))
            .set_incoming_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
            .set_ats_config(cfg_tx),
    )
    .unwrap();
    let (rx_drv, rx_dir) = launch_ats_driver("tamper-rx", cfg_rx, |c| c);

    let tx_cli = connect_client(&tx_dir);
    let rx_cli = connect_client(&rx_dir);
    let chan = format!("aeron:udp?endpoint=127.0.0.1:{port}|reliable=false");
    let pub_hdl = tx_cli.add_publication(&chan, 4001).unwrap();
    let sub_hdl = rx_cli.add_subscription(&chan, 4001).unwrap();
    assert!(wait_until(Duration::from_secs(5), || pub_hdl.is_connected() && sub_hdl.is_connected()));

    spy.tamper_next_ats_data.store(true, Ordering::Release);
    assert!(wait_until(Duration::from_secs(3), || pub_hdl.offer(b"corrupt-me").is_ok()));
    assert!(wait_until(Duration::from_secs(3), || {
        read_ats_counter(&rx_cli.counters_reader(), ATS_AEAD_ERRORS_TYPE_ID).unwrap_or(0) >= 1
    }));

    assert!(wait_until(Duration::from_secs(3), || {
        pub_hdl.offer(b"clean-after-tamper").is_ok()
    }));
    let mut received = Vec::new();
    assert!(wait_until(Duration::from_secs(3), || {
        sub_hdl.poll(|buf, _| received.push(buf.to_vec()), 8);
        received.iter().any(|m| m == b"clean-after-tamper")
    }));
    assert!(!received.iter().any(|m| m == b"corrupt-me"));

    // 2. Bad signature on wire ATS_SETUP -> ATS_EC_KEY_SIG_ERRORS_TYPE_ID (71).
    let port_sig = free_udp_port();
    let chan_sig = format!("aeron:udp?endpoint=127.0.0.1:{port_sig}");
    spy.corrupt_next_ats_setup_sig.store(true, Ordering::Release);
    let _p_bad_sig = tx_cli.add_publication(&chan_sig, 4002).unwrap();
    let s_bad_sig = rx_cli.add_subscription(&chan_sig, 4002).unwrap();
    assert!(wait_until(Duration::from_secs(3), || {
        read_ats_counter(&rx_cli.counters_reader(), ATS_EC_KEY_SIG_ERRORS_TYPE_ID).unwrap_or(0) >= 1
    }));
    assert!(!s_bad_sig.is_connected());

    // 3. Unknown peer identity -> ATS_RSA_KEY_UNKNOWN_TYPE_ID (70).
    let port_unk = free_udp_port();
    let sk_stranger = IdentityPrivateKey::generate_ml_dsa_87();
    let (stranger_drv, stranger_dir) = launch_ats_driver(
        "stranger",
        AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_stranger, vec![pk_rx]).unwrap(),
        |c| c,
    );
    let stranger_cli = connect_client(&stranger_dir);
    let chan_unk = format!("aeron:udp?endpoint=127.0.0.1:{port_unk}");
    let _p_unk = stranger_cli.add_publication(&chan_unk, 4003).unwrap();
    let s_unk = rx_cli.add_subscription(&chan_unk, 4003).unwrap();
    assert!(wait_until(Duration::from_secs(3), || {
        read_ats_counter(&rx_cli.counters_reader(), ATS_RSA_KEY_UNKNOWN_TYPE_ID).unwrap_or(0) >= 1
    }));
    assert!(!s_unk.is_connected());

    drop(s_unk);
    drop(_p_unk);
    drop(s_bad_sig);
    drop(_p_bad_sig);
    drop(sub_hdl);
    drop(pub_hdl);
    drop(stranger_cli);
    drop(tx_cli);
    drop(rx_cli);
    drop(stranger_drv);
    drop(tx_drv);
    drop(rx_drv);
}

#[test]
fn ats_06_manual_mdc_shared_and_unicast_rekeying_and_mismatch() {
    let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
    let sk_rx1 = IdentityPrivateKey::generate_ml_dsa_87();
    let sk_rx1_clone = sk_rx1.clone();
    let sk_rx2 = IdentityPrivateKey::generate_ml_dsa_87();
    let pk_tx = sk_tx.public_key();
    let pk_rx1 = sk_rx1.public_key();
    let pk_rx2 = sk_rx2.public_key();

    let (tx_drv, tx_dir) = launch_ats_driver(
        "mdc-tx",
        AtsConfig::from_keys(
            AtsSecurityMode::Hybrid,
            sk_tx,
            vec![pk_rx1.clone(), pk_rx2.clone()],
        )
        .unwrap(),
        |c| {
            c.set_image_liveness_timeout_ns(150_000_000)
                .set_publication_linger_timeout_ns(150_000_000)
        },
    );
    let (rx1_drv, rx1_dir) = launch_ats_driver(
        "mdc-rx1",
        AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx1, vec![pk_tx.clone()]).unwrap(),
        |c| {
            c.set_image_liveness_timeout_ns(150_000_000)
                .set_publication_linger_timeout_ns(150_000_000)
        },
    );
    let (rx2_drv, rx2_dir) = launch_ats_driver(
        "mdc-rx2",
        AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx2, vec![pk_tx.clone()]).unwrap(),
        |c| c,
    );

    let tx_cli = connect_client(&tx_dir);
    let rx1_cli = connect_client(&rx1_dir);
    let rx2_cli = connect_client(&rx2_dir);

    // 1. Manual MDC (`control-mode=manual` + 2 `add_destination` receivers).
    let ctrl_port = free_udp_port();
    let dst_port1 = free_udp_port();
    let dst_port2 = free_udp_port();
    let pub_mdc = tx_cli
        .add_publication(
            &format!("aeron:udp?control=127.0.0.1:{ctrl_port}|control-mode=manual"),
            5001,
        )
        .unwrap();
    pub_mdc
        .add_destination(&format!("aeron:udp?endpoint=127.0.0.1:{dst_port1}"))
        .unwrap();
    pub_mdc
        .add_destination(&format!("aeron:udp?endpoint=127.0.0.1:{dst_port2}"))
        .unwrap();
    // ATS-10: Mismatched explicit `ats=false` on ATS-enabled MDC publication destination is rejected.
    assert!(
        pub_mdc
            .add_destination("aeron:udp?endpoint=127.0.0.1:41999|ats=false")
            .is_err()
    );

    let sub1 = rx1_cli
        .add_subscription(&format!("aeron:udp?endpoint=127.0.0.1:{dst_port1}"), 5001)
        .unwrap();
    let sub2 = rx2_cli
        .add_subscription(&format!("aeron:udp?endpoint=127.0.0.1:{dst_port2}"), 5001)
        .unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_mdc.is_connected() && sub1.is_connected() && sub2.is_connected()
    }));

    assert!(wait_until(Duration::from_secs(3), || {
        pub_mdc.offer(b"mdc-secret-broadcast").is_ok()
    }));
    let (mut got1, mut got2) = (Vec::new(), Vec::new());
    assert!(wait_until(Duration::from_secs(3), || {
        sub1.poll(|buf, _| got1.extend_from_slice(buf), 4);
        sub2.poll(|buf, _| got2.extend_from_slice(buf), 4);
        !got1.is_empty() && !got2.is_empty()
    }));
    assert_eq!(got1, b"mdc-secret-broadcast");
    assert_eq!(got2, b"mdc-secret-broadcast");

    // 2. Unicast re-keying on endpoint closing + identity mismatch (counter 73) on hijack attempt.
    let rekey_port = free_udp_port();
    let chan_rk = format!("aeron:udp?endpoint=127.0.0.1:{rekey_port}");
    let (rk_rx1_drv, rk_rx1_dir) = launch_ats_driver(
        "rk-rx1",
        AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx1_clone.clone(), vec![pk_tx.clone()])
            .unwrap(),
        |c| c,
    );
    let rk_rx1_cli = connect_client(&rk_rx1_dir);
    let pub_rk = tx_cli.add_publication(&chan_rk, 5002).unwrap();
    let sub_rk1 = rk_rx1_cli.add_subscription(&chan_rk, 5002).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_rk.is_connected() && sub_rk1.is_connected()
    }));
    assert!(wait_until(Duration::from_secs(3), || pub_rk.offer(b"before-rekey").is_ok()));
    let mut rk_buf1 = Vec::new();
    assert!(wait_until(Duration::from_secs(3), || {
        sub_rk1.poll(|buf, _| rk_buf1.extend_from_slice(buf), 4);
        !rk_buf1.is_empty()
    }));
    assert_eq!(rk_buf1, b"before-rekey");

    // Shut down rx1 endpoint & reopen a new endpoint with same identity (new ephemeral keys) -> triggers re-key (72).
    drop(sub_rk1);
    drop(rk_rx1_cli);
    drop(rk_rx1_drv);

    let (rk_rx1b_drv, rk_rx1b_dir) = launch_ats_driver(
        "rk-rx1b",
        AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx1_clone, vec![pk_tx]).unwrap(),
        |c| c,
    );
    let rk_rx1b_cli = connect_client(&rk_rx1b_dir);
    let sub_rk2 = rk_rx1b_cli.add_subscription(&chan_rk, 5002).unwrap();
    assert!(wait_until(Duration::from_secs(5), || sub_rk2.is_connected()));
    assert!(
        read_ats_counter(&tx_cli.counters_reader(), ATS_UNICAST_RE_KEYINGS_TYPE_ID).unwrap_or(0)
            >= 1
    );
    assert!(wait_until(Duration::from_secs(3), || pub_rk.offer(b"after-rekey").is_ok()));
    let mut rk_buf2 = Vec::new();
    assert!(wait_until(Duration::from_secs(3), || {
        sub_rk2.poll(|buf, _| rk_buf2.extend_from_slice(buf), 4);
        rk_buf2 == b"after-rekey"
    }));

    // Close rx1b endpoint so rx2 (a different trusted peer) can bind rekey_port and attempt unicast hijack -> counter 73!
    drop(sub_rk2);
    drop(rk_rx1b_cli);
    drop(rk_rx1b_drv);
    let _sub_hijack = rx2_cli.add_subscription(&chan_rk, 5002).unwrap();
    assert!(wait_until(Duration::from_secs(3), || {
        read_ats_counter(
            &tx_cli.counters_reader(),
            ATS_UNICAST_RE_KEYING_RSA_KEY_MISMATCH_TYPE_ID,
        )
        .unwrap_or(0)
            >= 1
    }));

    drop(_sub_hijack);
    drop(pub_rk);
    drop(sub2);
    drop(sub1);
    drop(pub_mdc);
    drop(rx2_cli);
    drop(rx1_cli);
    drop(tx_cli);
    drop(rx2_drv);
    drop(rx1_drv);
    drop(tx_drv);
}
