use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aeron_client::{Aeron, Context as ClientContext};
use aeron_common::concurrent::counters::COUNTER_VALUE_LENGTH;
use aeron_common::concurrent::{AlignedBuffer, AtomicCounter};
use aeron_common::logbuffer::descriptor::TERM_MIN_LENGTH;
use aeron_common::protocol::{ResponseSetupFrame, RSP_SETUP_HEADER_LENGTH};
use aeron_driver::congestion_control::{CongestionControl, CubicCongestionControl};
use aeron_driver::flow_control::create_flow_control;
use aeron_driver::ipc_publication::{advance_untethered_subscriptions, SubscriberPosition, TetherState};
use aeron_driver::loss_detector::{FeedbackDelayGenerator, OptimalMulticastDelayGenerator};
use aeron_driver::transport::linux::{
    split_gro_buffer, AfXdpConfig, IoUringConfig, UmemRingDescriptor,
};
use aeron_driver::transport::normalize_transport_name;
use aeron_driver::udp_channel::UdpChannel;
use aeron_driver::{Context as DriverContext, MediaDriver, ThreadingMode};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn unique_dir(name: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "aeron-driver-parity-{name}-{}-{n}",
        std::process::id()
    ))
}

fn free_udp_port() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral UDP port");
    sock.local_addr().unwrap().port()
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    pred()
}

#[test]
fn parity_01_default_termination_validator_denies_and_custom_enforces_token() {
    let dir = unique_dir("term-deny");
    let ctx = DriverContext::new()
        .set_aeron_dir(&dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .small_buffers();
    let mut driver = MediaDriver::launch(ctx).unwrap();
    Aeron::request_driver_termination(&dir, b"anything").unwrap();
    std::thread::sleep(Duration::from_millis(80));
    assert!(
        !driver.is_terminated(),
        "default validator must deny termination"
    );
    driver.close();
    let _ = std::fs::remove_dir_all(&dir);

    let dir2 = unique_dir("term-custom");
    let ctx2 = DriverContext::new()
        .set_aeron_dir(&dir2)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .small_buffers()
        .set_termination_validator(Arc::new(|_, tok| tok == b"secret"));
    let mut driver2 = MediaDriver::launch(ctx2).unwrap();
    Aeron::request_driver_termination(&dir2, b"wrong").unwrap();
    std::thread::sleep(Duration::from_millis(80));
    assert!(!driver2.is_terminated());
    Aeron::request_driver_termination(&dir2, b"secret").unwrap();
    assert!(wait_until(Duration::from_secs(2), || driver2.is_terminated()));
    driver2.close();
    let _ = std::fs::remove_dir_all(&dir2);
}

#[test]
fn parity_02_warn_if_directories_exist_preserves_existing_dir_without_cnc() {
    let dir = unique_dir("warn-preserve");
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("keep-me.txt");
    std::fs::write(&marker, b"important").unwrap();

    let ctx = DriverContext::new()
        .set_aeron_dir(&dir)
        .set_dir_delete_on_start(false)
        .set_dir_delete_on_shutdown(false)
        .set_warn_if_directories_exist(true)
        .small_buffers();
    let mut driver = MediaDriver::launch(ctx).unwrap();
    assert!(marker.exists(), "existing non-cnc file must not be deleted");
    assert_eq!(std::fs::read(&marker).unwrap(), b"important");
    driver.close();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn parity_03_flow_control_validation_and_empty_group_tag_slash_syntax() {
    for fc in ["min", "max", "tagged"] {
        let ch = UdpChannel::parse(&format!("aeron:udp?endpoint=127.0.0.1:40123|fc={fc}")).unwrap();
        assert!(
            create_flow_control(&ch, 5_000_000_000).is_err(),
            "unicast must reject multicast fc={fc}"
        );
    }

    let unknown = UdpChannel::parse("aeron:udp?endpoint=224.0.1.1:40123|fc=min,bogus:1").unwrap();
    assert!(create_flow_control(&unknown, 5_000_000_000).is_err());

    let mcast = UdpChannel::parse("aeron:udp?endpoint=224.0.1.1:40123|fc=min,g:/3").unwrap();
    let mut fc = create_flow_control(&mcast, 5_000_000_000).unwrap();
    fc.initialize(1, TERM_MIN_LENGTH, 16);
    assert!(!fc.has_required_receivers());
    for i in 1..=3i64 {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, i as u8)), 40000);
        fc.on_status_message(1, 0, 32768, i, Some(999), addr, 32768, 0, 1_000);
    }
    assert!(
        fc.has_required_receivers(),
        "fc=min,g:/3 should accept 3 receivers regardless of group tag"
    );

    let mdc_dyn = UdpChannel::parse("aeron:udp?control=127.0.0.1:40123|fc=max").unwrap();
    assert!(create_flow_control(&mdc_dyn, 5_000_000_000).is_ok());

    let mdc_man = UdpChannel::parse("aeron:udp?control-mode=manual|fc=min").unwrap();
    assert!(create_flow_control(&mdc_man, 5_000_000_000).is_ok());
}

#[test]
fn parity_04_mdc_receiver_without_explicit_mode_binds_ephemeral_and_connects() {
    let dir = unique_dir("mdc-dyn-rx");
    let dctx = DriverContext::new()
        .set_aeron_dir(&dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .set_threading_mode(ThreadingMode::Shared)
        .small_buffers();
    let mut driver = MediaDriver::launch(dctx).unwrap();

    let ctrl_port = free_udp_port();
    let pub_ch = format!("aeron:udp?control=127.0.0.1:{ctrl_port}|control-mode=dynamic");
    let sub_ch = format!("aeron:udp?control=127.0.0.1:{ctrl_port}");

    let client = Aeron::connect(ClientContext::new().set_aeron_dir(&dir)).unwrap();
    let pub_hdl = client.add_publication(&pub_ch, 1001).unwrap();
    let sub_hdl = client.add_subscription(&sub_ch, 1001).unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        pub_hdl.is_connected() && sub_hdl.is_connected()
    }));

    assert!(pub_hdl.offer(b"mdc-ok").is_ok());
    let mut received = Vec::new();
    assert!(wait_until(Duration::from_secs(5), || {
        sub_hdl.poll(|d, _| received.push(d.to_vec()), 4);
        !received.is_empty()
    }));
    assert_eq!(received[0], b"mdc-ok");

    drop(sub_hdl);
    drop(pub_hdl);
    client.close();
    driver.close();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn parity_05_untethered_state_machine_and_zero_linger_transition() {
    let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 3);
    let (pos_untether, pos_tether, pos_zero_linger) = unsafe {
        (
            AtomicCounter::new(vals.as_atomic_buffer(), 0).unwrap(),
            AtomicCounter::new(vals.as_atomic_buffer(), 1).unwrap(),
            AtomicCounter::new(vals.as_atomic_buffer(), 2).unwrap(),
        )
    };
    pos_untether.set(0);
    pos_tether.set(100);
    pos_zero_linger.set(0);

    let mut subs = vec![
        SubscriberPosition::new(1, pos_untether, false, true, 0),
        SubscriberPosition::new(2, pos_tether, true, true, 0),
    ];

    // Window full at 32768, t=1_000 -> exceeds window_limit_timeout=500 -> Active -> Linger
    let tr1 = advance_untethered_subscriptions(&mut subs, 32768, 16384, 1_000, 500, 700, 900);
    assert_eq!(tr1, 1);
    assert_eq!(subs[0].state, TetherState::Linger);
    assert_eq!(subs[1].state, TetherState::Active); // tethered untouched

    // t=1_800 -> exceeds linger=700 -> Linger -> Resting
    let tr2 = advance_untethered_subscriptions(&mut subs, 40000, 16384, 1_800, 500, 700, 900);
    assert_eq!(tr2, 1);
    assert_eq!(subs[0].state, TetherState::Resting);

    // t=2_800 -> exceeds resting=900 with rejoin=true -> Resting -> Active & caught up to 48000
    let tr3 = advance_untethered_subscriptions(&mut subs, 48000, 16384, 2_800, 500, 700, 900);
    assert_eq!(tr3, 1);
    assert_eq!(subs[0].state, TetherState::Active);
    assert_eq!(subs[0].position.get(), 48000);

    // Explicit linger_timeout_ns = 0 transitions Active directly to Resting
    let mut zero_sub = vec![SubscriberPosition::new(3, pos_zero_linger, false, false, 0)];
    let tr4 = advance_untethered_subscriptions(&mut zero_sub, 32768, 16384, 1_000, 500, 0, 900);
    assert_eq!(tr4, 1);
    assert_eq!(zero_sub[0].state, TetherState::Resting);
}

#[test]
fn parity_untethered_per_subscription_timeout_overrides() {
    let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 3);
    let (pos_fast_to, pos_slow_to, pos_default) = unsafe {
        (
            AtomicCounter::new(vals.as_atomic_buffer(), 0).unwrap(),
            AtomicCounter::new(vals.as_atomic_buffer(), 1).unwrap(),
            AtomicCounter::new(vals.as_atomic_buffer(), 2).unwrap(),
        )
    };
    pos_fast_to.set(0);
    pos_slow_to.set(0);
    pos_default.set(0);

    let mut subs = vec![
        SubscriberPosition::new(10, pos_fast_to, false, true, 0).with_untethered_timeouts(
            Some(100),
            Some(50),
            Some(100),
        ),
        SubscriberPosition::new(11, pos_slow_to, false, true, 0).with_untethered_timeouts(
            Some(2_000),
            Some(2_000),
            Some(2_000),
        ),
        SubscriberPosition::new(12, pos_default, false, true, 0),
    ];

    // t=150: fast override hits win=100 -> Linger; default(500) and slow(2000) stay Active.
    assert_eq!(
        advance_untethered_subscriptions(&mut subs, 32768, 16384, 150, 500, 700, 900),
        1
    );
    assert_eq!(subs[0].state, TetherState::Linger);
    assert_eq!(subs[1].state, TetherState::Active);
    assert_eq!(subs[2].state, TetherState::Active);

    // t=210: fast hits linger=50 -> Resting.
    assert_eq!(
        advance_untethered_subscriptions(&mut subs, 36000, 16384, 210, 500, 700, 900),
        1
    );
    assert_eq!(subs[0].state, TetherState::Resting);

    // t=550: fast hits resting=100 -> Active (caught up); default hits win=500 -> Linger; slow stays Active.
    assert_eq!(
        advance_untethered_subscriptions(&mut subs, 48000, 16384, 550, 500, 700, 900),
        2
    );
    assert_eq!(subs[0].state, TetherState::Active);
    assert_eq!(subs[0].position.get(), 48000);
    assert_eq!(subs[1].state, TetherState::Active);
    assert_eq!(subs[2].state, TetherState::Linger);
}

#[test]
fn parity_06_07_rfc8312_cubic_and_multicast_delay_bounds() {
    let term_len = TERM_MIN_LENGTH * 4;
    let mtu = 1408usize;
    let init = 16 * mtu;
    let mut cubic = CubicCongestionControl::new(term_len, mtu, init);
    assert_eq!(cubic.initial_window_length(), init);

    // Loss reduces window (~0.7x aligned) and forces SM
    let out_loss1 = cubic.on_track_rebuild(1_000_000, 0, 0, 0, 0, 0, true);
    assert!(out_loss1.force_status_message);
    assert!(out_loss1.receiver_window_length < init);
    assert!(out_loss1.receiver_window_length >= mtu);

    // Grow across RTT windows via cubic curve
    let mut prev_w = out_loss1.receiver_window_length;
    for step in 1..=20i64 {
        let out = cubic.on_track_rebuild(
            1_000_000 + step * 50_000_000,
            step * 1024,
            0,
            step * 1024,
            (step - 1) * 1024,
            step * 1024,
            false,
        );
        assert!(out.receiver_window_length <= term_len / 2);
        prev_w = prev_w.max(out.receiver_window_length);
    }
    assert!(prev_w > out_loss1.receiver_window_length);

    // Nonnenmacher-Biersack multicast delay stays within [0, max_backoff_ns]
    let max_b = 100_000_000u64;
    let mut delay_gen = OptimalMulticastDelayGenerator::new(max_b, 16);
    for _ in 0..1000 {
        let d = delay_gen.generate_delay();
        assert!(d >= 0 && d <= max_b as i64, "delay {d} out of bounds");
    }
}

#[test]
fn parity_08_response_setup_wire_and_channel_mode() {
    let mut buf = [0u8; RSP_SETUP_HEADER_LENGTH];
    let rsp = ResponseSetupFrame {
        session_id: 10,
        stream_id: 20,
        response_session_id: 30,
    };
    rsp.encode(&mut buf);
    assert_eq!(ResponseSetupFrame::decode(&buf), Some(rsp));

    let ch = UdpChannel::parse("aeron:udp?control-mode=response").unwrap();
    assert!(ch.is_response_control_mode());
}

#[test]
fn parity_09_linux_transport_units_and_protocol_agnostic_contract() {
    let mut chunks = Vec::new();
    let count = split_gro_buffer(b"aaaabbbbcc", 4, |seg| chunks.push(seg.to_vec()));
    assert_eq!(count, 3);
    assert_eq!(chunks, vec![b"aaaa".to_vec(), b"bbbb".to_vec(), b"cc".to_vec()]);
    assert_eq!(split_gro_buffer(&[], 4, |_| {}), 0);

    let uring_ok = IoUringConfig::default();
    assert!(uring_ok.validate().is_ok());
    let mut uring_bad = uring_ok;
    uring_bad.ring_entries = 1000; // not power of 2
    assert!(uring_bad.validate().is_err());

    let mut xdp_cfg = AfXdpConfig::default();
    assert!(xdp_cfg.validate().is_err()); // empty interface
    xdp_cfg.interface = "eth0".into();
    assert!(xdp_cfg.validate().is_ok());
    xdp_cfg.frame_size = 1024;
    assert!(xdp_cfg.validate().is_err());

    let mut ring = UmemRingDescriptor::new(4).unwrap();
    assert_eq!(ring.free_entries(), 4);
    let b1 = ring.reserve(3).unwrap();
    for i in 0..3u32 {
        ring.write_addr(b1, i, (i as u64 + 1) * 4096);
    }
    ring.submit(3);
    assert_eq!(ring.peek(8), 3);
    assert_eq!(ring.read_addr(0), 4096);
    ring.release(2);
    // Reserve 3 across wraparound boundary
    let b2 = ring.reserve(3).unwrap();
    ring.write_addr(b2, 0, 999);
    ring.submit(3);
    assert_eq!(ring.available(), 4);

    assert_eq!(normalize_transport_name("udp-gso").unwrap(), "udp-gso");
    assert_eq!(normalize_transport_name("gso").unwrap(), "udp-gso");
    assert_eq!(normalize_transport_name("io_uring").unwrap(), "io_uring");
    assert_eq!(normalize_transport_name("af_xdp").unwrap(), "af_xdp");

    let linux_src = include_str!("../src/transport/linux.rs");
    assert!(
        !linux_src.contains("HDR_TYPE_"),
        "linux.rs must remain strictly protocol-agnostic without HDR_TYPE_* branching"
    );
}
