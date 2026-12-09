use std::cell::RefCell;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aeron_client::{
    Aeron, CncFile, Context as ClientContext, ControlledAction, ControlledFragmentAssembler,
    FragmentAssembler, OfferError,
};
use aeron_common::cnc::{cnc_file_path, create_to_driver_buffer};
use aeron_common::command::{CorrelatedMessage, CLIENT_KEEPALIVE, CORRELATED_LENGTH};
use aeron_common::concurrent::counters::{RECORD_ALLOCATED, RECORD_RECLAIMED};
use aeron_common::concurrent::ring_buffer::ManyToOneRingBuffer;
use aeron_common::counters::{
    SYSTEM_COUNTER_ID_LOSS_GAP_FILLS, SYSTEM_COUNTER_ID_NAK_MESSAGES_SENT,
    SYSTEM_COUNTER_ID_PUBLICATIONS_REVOKED, SYSTEM_COUNTER_ID_RETRANSMITS_SENT,
    SYSTEM_COUNTER_ID_UNBLOCKED_COMMANDS,
};
use aeron_common::MappedFile;
use aeron_common::error::{AeronError, ErrorCode};
use aeron_common::logbuffer::descriptor::{
    is_publication_revoked, LOG_MAX_RESEND_OFFSET, LOG_RECEIVER_WINDOW_LENGTH_OFFSET,
    LOG_UNTETHERED_LINGER_TIMEOUT_NS_OFFSET, TERM_MIN_LENGTH,
};
use aeron_common::logbuffer::LogBuffers;
use aeron_common::protocol::{DATA_HEADER_LENGTH, HDR_TYPE_DATA};
use aeron_driver::system_counters::SYSTEM_COUNTER_COUNT;
use aeron_driver::{Context as DriverContext, LossGenerator, MediaDriver, ThreadingMode};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn unique_test_dir(name: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "aeron-rust-it-{name}-{}-{id}",
        std::process::id()
    ))
}

fn free_udp_port() -> u16 {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral port");
    sock.local_addr().unwrap().port()
}

fn launch_test_driver(name: &str, mode: ThreadingMode) -> (MediaDriver, PathBuf) {
    let dir = unique_test_dir(name);
    let ctx = DriverContext::new()
        .set_aeron_dir(&dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .set_threading_mode(mode)
        .small_buffers();
    let driver = MediaDriver::launch(ctx).expect("launch MediaDriver");
    (driver, dir)
}

fn connect_client(dir: &PathBuf) -> Aeron {
    let ctx = ClientContext::new()
        .set_aeron_dir(dir)
        .set_idle_sleep_duration_ns(1_000_000)
        .set_driver_timeout_ms(5_000);
    Aeron::connect(ctx).expect("connect Aeron client")
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    pred()
}

struct DropOnceDataLoss {
    drop_after_offset: i32,
    dropped: AtomicBool,
}

impl DropOnceDataLoss {
    fn new(drop_after_offset: i32) -> Self {
        Self {
            drop_after_offset,
            dropped: AtomicBool::new(false),
        }
    }
}

impl LossGenerator for DropOnceDataLoss {
    fn should_drop_frame(
        &self,
        _address: SocketAddr,
        header_type: i16,
        _term_id: i32,
        term_offset: i32,
        length: usize,
    ) -> bool {
        if header_type == HDR_TYPE_DATA
            && length > DATA_HEADER_LENGTH
            && term_offset >= self.drop_after_offset
        {
            return !self.dropped.swap(true, Ordering::AcqRel);
        }
        false
    }
}

#[test]
fn test_01_ipc_concurrent_and_exclusive_round_trip() {
    let (driver, dir) = launch_test_driver("t01", ThreadingMode::Dedicated);
    let client_a = Arc::new(connect_client(&dir));
    let client_b = Arc::new(connect_client(&dir));

    // Exclusive publication round-trip
    let sub_ex = client_b.add_subscription("aeron:ipc", 1001).unwrap();
    let mut pub_ex = client_a.add_exclusive_publication("aeron:ipc", 1001).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_ex.is_connected() && sub_ex.is_connected()
    }));

    for i in 0u32..50 {
        let msg = i.to_le_bytes();
        assert!(wait_until(Duration::from_secs(2), || pub_ex.offer(&msg).is_ok()));
    }

    let mut ex_received = Vec::new();
    assert!(wait_until(Duration::from_secs(5), || {
        sub_ex.poll(
            |data, _hdr| {
                ex_received.push(u32::from_le_bytes(data.try_into().unwrap()));
            },
            16,
        );
        ex_received.len() == 50
    }));
    assert_eq!(ex_received, (0u32..50).collect::<Vec<_>>());

    // Multi-threaded concurrent publication round-trip
    let sub_c = client_b.add_subscription("aeron:ipc", 1002).unwrap();
    let pub_c = client_a.add_publication("aeron:ipc", 1002).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_c.is_connected() && sub_c.is_connected()
    }));

    let mut handles = Vec::new();
    for tid in 0u32..4 {
        let p = Arc::clone(&pub_c);
        handles.push(std::thread::spawn(move || {
            for seq in 0u32..25 {
                let val = (tid << 16) | seq;
                let bytes = val.to_le_bytes();
                loop {
                    match p.offer(&bytes) {
                        Ok(_) => break,
                        Err(OfferError::BackPressured) | Err(OfferError::AdminAction) => {
                            std::thread::yield_now();
                        }
                        Err(e) => panic!("unexpected offer err: {e:?}"),
                    }
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let mut concurrent_msgs = Vec::new();
    assert!(wait_until(Duration::from_secs(5), || {
        sub_c.poll(
            |data, _hdr| {
                concurrent_msgs.push(u32::from_le_bytes(data.try_into().unwrap()));
            },
            32,
        );
        concurrent_msgs.len() == 100
    }));
    concurrent_msgs.sort();
    let mut expected = Vec::new();
    for tid in 0u32..4 {
        for seq in 0u32..25 {
            expected.push((tid << 16) | seq);
        }
    }
    expected.sort();
    assert_eq!(concurrent_msgs, expected);

    drop(sub_c);
    drop(pub_c);
    drop(sub_ex);
    drop(pub_ex);
    drop(client_b);
    drop(client_a);
    drop(driver);
}

#[test]
fn test_02_ipc_try_claim_commit_abort_and_drop_auto_abort() {
    let (_driver, dir) = launch_test_driver("t02", ThreadingMode::Dedicated);
    let client = connect_client(&dir);

    let sub = client.add_subscription("aeron:ipc", 1003).unwrap();
    let mut pub_ex = client.add_exclusive_publication("aeron:ipc", 1003).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_ex.is_connected() && sub.is_connected()
    }));

    // 1. Committed claim
    {
        let (_, mut claim) = pub_ex.try_claim(8).unwrap();
        unsafe { claim.data_mut() }.copy_from_slice(b"msg-one!");
        claim.commit();
    }
    // 2. Explicitly aborted claim
    {
        let (_, claim) = pub_ex.try_claim(8).unwrap();
        claim.abort();
    }
    // 3. Dropped uncommitted claim -> RAII Drop auto-aborts to padding so stream stays unblocked
    {
        let (_, mut claim) = pub_ex.try_claim(8).unwrap();
        unsafe { claim.data_mut() }.copy_from_slice(b"dropped!");
    }
    // 4. Subsequent committed claim
    {
        let (_, mut claim) = pub_ex.try_claim(8).unwrap();
        unsafe { claim.data_mut() }.copy_from_slice(b"msg-two!");
        claim.commit();
    }

    let mut received = Vec::new();
    assert!(wait_until(Duration::from_secs(5), || {
        sub.poll(|data, _| received.push(data.to_vec()), 10);
        received.len() == 2
    }));
    assert_eq!(received[0], b"msg-one!");
    assert_eq!(received[1], b"msg-two!");
}

#[test]
fn test_03_ipc_fragmented_messages_assembler() {
    let (_driver, dir) = launch_test_driver("t03", ThreadingMode::Dedicated);
    let client = connect_client(&dir);

    let sub = client.add_subscription("aeron:ipc", 1004).unwrap();
    let mut pub_ex = client.add_exclusive_publication("aeron:ipc", 1004).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_ex.is_connected() && sub.is_connected()
    }));

    // Exceed default MTU (1408B) so publication splits into multiple fragments
    let payload_a: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
    let payload_b: Vec<u8> = (0..6200).map(|i| ((i * 7) % 253) as u8).collect();

    assert!(wait_until(Duration::from_secs(2), || pub_ex.offer(&payload_a).is_ok()));
    assert!(wait_until(Duration::from_secs(2), || pub_ex.offer(&payload_b).is_ok()));

    let received = RefCell::new(Vec::new());
    let mut assembler = FragmentAssembler::new(|data, _hdr| {
        received.borrow_mut().push(data.to_vec());
    });
    assert!(wait_until(Duration::from_secs(5), || {
        sub.poll(|data, hdr| assembler.on_fragment(data, hdr), 16);
        received.borrow().len() == 2
    }));
    assert_eq!(received.borrow()[0], payload_a);
    assert_eq!(received.borrow()[1], payload_b);

    // ControlledFragmentAssembler test
    assert!(wait_until(Duration::from_secs(2), || pub_ex.offer(&payload_a).is_ok()));
    let c_received = RefCell::new(Vec::new());
    let mut c_assembler = ControlledFragmentAssembler::new(|data, _hdr| {
        c_received.borrow_mut().push(data.to_vec());
        ControlledAction::Continue
    });
    assert!(wait_until(Duration::from_secs(5), || {
        sub.controlled_poll(|data, hdr| c_assembler.on_fragment(data, hdr), 16);
        c_received.borrow().len() == 1
    }));
    assert_eq!(c_received.borrow()[0], payload_a);
}

#[test]
fn test_04_ipc_multi_term_rotation() {
    let (_driver, dir) = launch_test_driver("t04", ThreadingMode::Dedicated);
    let client = connect_client(&dir);

    let sub = client.add_subscription("aeron:ipc", 1005).unwrap();
    let mut pub_ex = client.add_exclusive_publication("aeron:ipc", 1005).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_ex.is_connected() && sub.is_connected()
    }));

    // small_buffers() uses TERM_MIN_LENGTH = 64KB; publish > 4 terms (> 256KB)
    let total_bytes_target = (TERM_MIN_LENGTH * 4) + 8192;
    let chunk = vec![0xABu8; 1024];
    let total_msgs = total_bytes_target / chunk.len();
    let mut sent = 0usize;
    let mut recv = 0usize;

    let mut payload_buf = vec![0u8; 1024];
    let deadline = Instant::now() + Duration::from_secs(10);
    while recv < total_msgs && Instant::now() < deadline {
        if sent < total_msgs {
            payload_buf[..8].copy_from_slice(&(sent as u64).to_le_bytes());
            if pub_ex.offer(&payload_buf).is_ok() {
                sent += 1;
            }
        }
        sub.poll(
            |data, _hdr| {
                let idx = u64::from_le_bytes(data[..8].try_into().unwrap()) as usize;
                assert_eq!(idx, recv);
                recv += 1;
            },
            32,
        );
    }

    assert_eq!(recv, total_msgs);
    assert!(pub_ex.position() > (TERM_MIN_LENGTH * 4) as i64);
}

#[test]
fn test_05_ipc_controlled_poll_actions() {
    let (_driver, dir) = launch_test_driver("t05", ThreadingMode::Dedicated);
    let client = connect_client(&dir);

    let sub = client.add_subscription("aeron:ipc", 1006).unwrap();
    let mut pub_ex = client.add_exclusive_publication("aeron:ipc", 1006).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_ex.is_connected() && sub.is_connected()
    }));

    for i in 0u32..4 {
        let bytes = i.to_le_bytes();
        assert!(pub_ex.offer(&bytes).is_ok());
    }

    let mut seen = Vec::new();
    let mut aborted_once = false;
    assert!(wait_until(Duration::from_secs(5), || {
        sub.controlled_poll(
            |data, _| {
                let v = u32::from_le_bytes(data.try_into().unwrap());
                seen.push(v);
                match v {
                    0 => ControlledAction::Commit,
                    1 if !aborted_once => {
                        aborted_once = true;
                        ControlledAction::Abort
                    }
                    1 => ControlledAction::Break,
                    2 => ControlledAction::Continue,
                    _ => ControlledAction::Commit,
                }
            },
            10,
        );
        seen.last() == Some(&3)
    }));

    // 0 committed -> 1 aborted (redelivered) -> 1 broken (next msg after break is 2!) -> 2 -> 3
    assert_eq!(seen, vec![0, 1, 1, 2, 3]);
}

#[test]
fn test_06_udp_unicast_round_trip_fragmentation_and_rotation() {
    let (_driver, dir) = launch_test_driver("t06", ThreadingMode::Dedicated);
    let client = connect_client(&dir);
    let port = free_udp_port();
    let ch = format!("aeron:udp?endpoint=127.0.0.1:{port}");

    let sub = client.add_subscription(&ch, 2001).unwrap();
    let mut pub_ex = client.add_exclusive_publication(&ch, 2001).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_ex.is_connected() && sub.is_connected()
    }));

    // Concurrent UDP + fragmented + multi-term rotation (> 2 * 64KB, exercising 32B UDP PAD frames)
    let big_msg: Vec<u8> = (0..4000).map(|i| (i % 199) as u8).collect();
    assert!(wait_until(Duration::from_secs(3), || pub_ex.offer(&big_msg).is_ok()));

    let got_big = RefCell::new(None);
    let mut asm = FragmentAssembler::new(|d, _| *got_big.borrow_mut() = Some(d.to_vec()));
    assert!(wait_until(Duration::from_secs(5), || {
        sub.poll(|d, h| asm.on_fragment(d, h), 16);
        got_big.borrow().is_some()
    }));
    assert_eq!(got_big.into_inner().unwrap(), big_msg);

    // Term rotation over UDP (~2.5 * 64KB with near-end-of-term PAD frame!)
    let mut sent = 0usize;
    let mut recv = 0usize;
    let msg_count = 160usize;
    let payload = vec![0x5Au8; 1000];
    let mut buf = payload.clone();
    let deadline = Instant::now() + Duration::from_secs(10);
    while recv < msg_count && Instant::now() < deadline {
        if sent < msg_count {
            buf[..8].copy_from_slice(&(sent as u64).to_le_bytes());
            if pub_ex.offer(&buf).is_ok() {
                sent += 1;
            }
        }
        sub.poll(
            |d, _| {
                let v = u64::from_le_bytes(d[..8].try_into().unwrap()) as usize;
                assert_eq!(v, recv);
                recv += 1;
            },
            16,
        );
    }
    assert_eq!(recv, msg_count);
}

#[test]
fn test_07_udp_packet_loss_nak_recovery_and_unreliable_gap_fill() {
    // Part A: Reliable NAK + Retransmit recovery
    {
        let dir = unique_test_dir("t07a");
        let loss_gen = Arc::new(DropOnceDataLoss::new(0));
        let d_ctx = DriverContext::new()
            .set_aeron_dir(&dir)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .set_send_loss_generator(loss_gen)
            .small_buffers();
        let driver = MediaDriver::launch(d_ctx).unwrap();
        let client = connect_client(&dir);
        let port = free_udp_port();
        let ch = format!("aeron:udp?endpoint=127.0.0.1:{port}");

        let sub = client.add_subscription(&ch, 2002).unwrap();
        let mut pub_ex = client.add_exclusive_publication(&ch, 2002).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            pub_ex.is_connected() && sub.is_connected()
        }));

        for i in 0u32..16 {
            let bytes = i.to_le_bytes();
            assert!(wait_until(Duration::from_secs(2), || pub_ex.offer(&bytes).is_ok()));
        }

        let mut received = Vec::new();
        assert!(wait_until(Duration::from_secs(5), || {
            sub.poll(
                |d, _| received.push(u32::from_le_bytes(d.try_into().unwrap())),
                32,
            );
            received.len() == 16
        }));
        assert_eq!(received, (0u32..16).collect::<Vec<_>>());

        let naks_sent = driver
            .counters_reader()
            .get_counter_value(SYSTEM_COUNTER_ID_NAK_MESSAGES_SENT)
            .unwrap();
        let retransmits = driver
            .counters_reader()
            .get_counter_value(SYSTEM_COUNTER_ID_RETRANSMITS_SENT)
            .unwrap();
        assert!(naks_sent > 0, "expected NAK_MESSAGES_SENT > 0, got {naks_sent}");
        assert!(
            retransmits > 0,
            "expected RETRANSMITS_SENT > 0, got {retransmits}"
        );
    }

    // Part B: Unreliable gap-fill (`reliable=false`)
    {
        let dir = unique_test_dir("t07b");
        // Drop a middle frame (`term_offset >= 64`) once so frame 0 sets initial pos and frame >= 1 gaps
        let loss_gen = Arc::new(DropOnceDataLoss::new(64));
        let d_ctx = DriverContext::new()
            .set_aeron_dir(&dir)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .set_send_loss_generator(loss_gen)
            .small_buffers();
        let driver = MediaDriver::launch(d_ctx).unwrap();
        let client = connect_client(&dir);
        let port = free_udp_port();
        let ch_pub = format!("aeron:udp?endpoint=127.0.0.1:{port}");
        let ch_sub = format!("aeron:udp?endpoint=127.0.0.1:{port}|reliable=false");

        let sub = client.add_subscription(&ch_sub, 2003).unwrap();
        let mut pub_ex = client.add_exclusive_publication(&ch_pub, 2003).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            pub_ex.is_connected() && sub.is_connected()
        }));

        for i in 0u32..10 {
            let bytes = [i as u8; 1024];
            assert!(wait_until(Duration::from_secs(2), || pub_ex.offer(&bytes).is_ok()));
            std::thread::sleep(Duration::from_millis(5));
        }

        let mut received = Vec::new();
        assert!(wait_until(Duration::from_secs(5), || {
            sub.poll(|d, _| received.push(d[0]), 32);
            received.contains(&9)
        }));
        assert!(received.len() < 10 && !received.is_empty());
        let gap_fills = driver
            .counters_reader()
            .get_counter_value(SYSTEM_COUNTER_ID_LOSS_GAP_FILLS)
            .unwrap();
        assert!(gap_fills > 0, "expected LOSS_GAP_FILLS > 0, got {gap_fills}");
    }
}

#[test]
fn test_08_udp_spy_with_ssc() {
    let (_driver, dir) = launch_test_driver("t08", ThreadingMode::Dedicated);
    let client = connect_client(&dir);
    let port = free_udp_port();
    let ch_pub = format!("aeron:udp?endpoint=127.0.0.1:{port}|ssc=true");
    let ch_spy = format!("aeron-spy:aeron:udp?endpoint=127.0.0.1:{port}");

    let spy_sub = client.add_subscription(&ch_spy, 3001).unwrap();
    let mut pub_ex = client.add_exclusive_publication(&ch_pub, 3001).unwrap();

    // Even with NO network subscriber, ssc=true marks publisher connected for spy
    assert!(wait_until(Duration::from_secs(5), || {
        pub_ex.is_connected() && spy_sub.is_connected()
    }));

    for i in 0u32..12 {
        assert!(pub_ex.offer(&i.to_le_bytes()).is_ok());
    }

    let mut received = Vec::new();
    assert!(wait_until(Duration::from_secs(5), || {
        spy_sub.poll(
            |d, _| received.push(u32::from_le_bytes(d.try_into().unwrap())),
            16,
        );
        received.len() == 12
    }));
    assert_eq!(received, (0u32..12).collect::<Vec<_>>());
}

#[test]
fn test_09_udp_mdc_manual_destinations() {
    let (_driver, dir) = launch_test_driver("t09", ThreadingMode::Dedicated);
    let client = connect_client(&dir);

    let ctrl_port = free_udp_port();
    let dest1_port = free_udp_port();
    let dest2_port = free_udp_port();

    let pub_ch = format!("aeron:udp?control=127.0.0.1:{ctrl_port}|control-mode=manual");
    let dest1_ch = format!("aeron:udp?endpoint=127.0.0.1:{dest1_port}");
    let dest2_ch = format!("aeron:udp?endpoint=127.0.0.1:{dest2_port}");

    let sub1 = client.add_subscription(&dest1_ch, 4001).unwrap();
    let sub2 = client.add_subscription(&dest2_ch, 4001).unwrap();
    let mut pub_mdc = client.add_exclusive_publication(&pub_ch, 4001).unwrap();

    let dest1_reg = pub_mdc.add_destination(&dest1_ch).unwrap();
    let dest2_reg = pub_mdc.add_destination(&dest2_ch).unwrap();
    let _ = dest1_reg;

    assert!(wait_until(Duration::from_secs(5), || {
        pub_mdc.is_connected() && sub1.is_connected() && sub2.is_connected()
    }));

    assert!(wait_until(Duration::from_secs(2), || pub_mdc.offer(b"hello-mdc-1").is_ok()));

    let mut r1 = Vec::new();
    let mut r2 = Vec::new();
    assert!(wait_until(Duration::from_secs(5), || {
        sub1.poll(|d, _| r1.push(d.to_vec()), 8);
        sub2.poll(|d, _| r2.push(d.to_vec()), 8);
        r1.len() == 1 && r2.len() == 1
    }));
    assert_eq!(r1[0], b"hello-mdc-1");
    assert_eq!(r2[0], b"hello-mdc-1");

    // Remove destination 1 by URI channel, destination 2 stays active
    pub_mdc.remove_destination(&dest1_ch).unwrap();
    std::thread::sleep(Duration::from_millis(20));

    assert!(wait_until(Duration::from_secs(2), || pub_mdc.offer(b"hello-mdc-2").is_ok()));
    assert!(wait_until(Duration::from_secs(5), || {
        sub2.poll(|d, _| r2.push(d.to_vec()), 8);
        r2.len() == 2
    }));
    std::thread::sleep(Duration::from_millis(30));
    sub1.poll(|d, _| r1.push(d.to_vec()), 8);
    assert_eq!(r1.len(), 1);

    // Remove destination 2 by registration id
    pub_mdc.remove_destination_by_id(dest2_reg).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    if pub_mdc.offer(b"hello-mdc-3").is_ok() {
        std::thread::sleep(Duration::from_millis(30));
        sub2.poll(|d, _| r2.push(d.to_vec()), 8);
        assert_eq!(r2.len(), 2);
    }
}

#[test]
fn test_10_counters_and_cnc_file_inspection() {
    let dir = unique_test_dir("t10");
    let d_ctx = DriverContext::new()
        .set_aeron_dir(&dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .set_counter_free_to_reuse_timeout_ns(1_000_000_000)
        .small_buffers();
    let _driver = MediaDriver::launch(d_ctx).unwrap();

    let cnc = CncFile::open(&dir).unwrap();
    assert_eq!(cnc.cnc_version(), aeron_common::cnc::CNC_VERSION);
    let reader = cnc.counters_reader().unwrap();
    for id in 0..SYSTEM_COUNTER_COUNT as i32 {
        assert_eq!(
            reader.get_counter_state(id).unwrap(),
            RECORD_ALLOCATED,
            "system counter {id} should be allocated"
        );
    }

    let dyn_id;
    let stat_id;
    {
        let client1 = connect_client(&dir);
        let c_dyn = client1.add_counter(500, b"k1", "dynamic-c").unwrap();
        c_dyn.set(42);
        dyn_id = c_dyn.id();
        assert_eq!(reader.get_counter_value(dyn_id).unwrap(), 42);
        std::mem::forget(c_dyn); // simulate client closing without explicit counter.close()

        let c_stat = client1
            .add_static_counter(501, b"k2", "static-c", 9999)
            .unwrap();
        c_stat.set(777);
        stat_id = c_stat.id();
        client1.close();
    }

    // Conductor reclaims client1's dynamic counter on CLIENT_CLOSE, while static counter persists
    assert!(wait_until(Duration::from_secs(5), || {
        reader.get_counter_state(dyn_id).unwrap() == RECORD_RECLAIMED
    }));
    assert_eq!(reader.get_counter_state(stat_id).unwrap(), RECORD_ALLOCATED);
    assert_eq!(reader.get_counter_value(stat_id).unwrap(), 777);

    // Re-requesting static counter with same (type_id, registration_id) returns the same counter_id
    let client2 = connect_client(&dir);
    let c_stat2 = client2
        .add_static_counter(501, b"k2", "static-c", 9999)
        .unwrap();
    assert_eq!(c_stat2.id(), stat_id);
    assert_eq!(c_stat2.get(), 777);
}

#[test]
fn test_11_all_four_threading_modes() {
    for mode in [
        ThreadingMode::Dedicated,
        ThreadingMode::SharedNetwork,
        ThreadingMode::Shared,
    ] {
        let (_driver, dir) = launch_test_driver("t11", mode);
        let client = connect_client(&dir);
        let sub = client.add_subscription("aeron:ipc", 5001).unwrap();
        let mut pub_ex = client.add_exclusive_publication("aeron:ipc", 5001).unwrap();
        assert!(wait_until(Duration::from_secs(5), || {
            pub_ex.is_connected() && sub.is_connected()
        }));
        assert!(pub_ex.offer(b"mode-ok").is_ok());
        let mut got = None;
        assert!(wait_until(Duration::from_secs(5), || {
            sub.poll(|d, _| got = Some(d.to_vec()), 4);
            got.is_some()
        }));
        assert_eq!(got.unwrap(), b"mode-ok");
    }

    // Invoker mode (driver + client both driven explicitly)
    {
        let (mut driver, dir) = launch_test_driver("t11inv", ThreadingMode::Invoker);
        driver.do_work().unwrap();

        let client_ctx = ClientContext::new()
            .set_aeron_dir(&dir)
            .set_use_conductor_agent_invoker(true)
            .set_driver_timeout_ms(5_000);
        let client = Aeron::connect(client_ctx).unwrap();

        let sub_reg = client.async_add_subscription("aeron:ipc", 5002).unwrap();
        let pub_reg = client
            .async_add_exclusive_publication("aeron:ipc", 5002)
            .unwrap();

        let mut sub_opt = None;
        let mut pub_opt = None;
        let deadline = Instant::now() + Duration::from_secs(5);
        while (sub_opt.is_none() || pub_opt.is_none()) && Instant::now() < deadline {
            driver.do_work().unwrap();
            client.conductor_do_work();
            if sub_opt.is_none() {
                sub_opt = sub_reg.poll().unwrap();
            }
            if pub_opt.is_none() {
                pub_opt = pub_reg.poll().unwrap();
            }
        }
        let sub = sub_opt.expect("invoker sub ready");
        let mut pub_ex = pub_opt.expect("invoker pub ready");

        assert!(wait_until(Duration::from_secs(5), || {
            driver.do_work().unwrap();
            client.conductor_do_work();
            pub_ex.is_connected() && sub.is_connected()
        }));

        assert!(pub_ex.offer(b"invoker-ok").is_ok());
        let mut got = None;
        assert!(wait_until(Duration::from_secs(5), || {
            driver.do_work().unwrap();
            client.conductor_do_work();
            sub.poll(|d, _| got = Some(d.to_vec()), 4);
            got.is_some()
        }));
        assert_eq!(got.unwrap(), b"invoker-ok");
    }
}

#[test]
fn test_12_upstream_head_parity_2292_to_2296_and_revoke() {
    let (driver, dir) = launch_test_driver("t12", ThreadingMode::Dedicated);
    let client = connect_client(&dir);
    let port = free_udp_port();

    // #2295: max_resend defaults to context (16) and respects custom URI `max-resend=8`
    let pub_def = client.add_exclusive_publication("aeron:ipc", 6001).unwrap();
    let def_log_path = dir
        .join("publications")
        .join(format!("{}.logbuffer", pub_def.registration_id()));
    let def_logs = LogBuffers::open_existing(&def_log_path, false).unwrap();
    assert_eq!(def_logs.meta_data().get_int(LOG_MAX_RESEND_OFFSET), 16);

    // #2292 & #2295: untethered-linger-timeout=0 preserved (not NULL_VALUE) & max-resend=8
    let mut pub_custom = client
        .add_exclusive_publication("aeron:ipc?untethered-linger-timeout=0|max-resend=8", 6002)
        .unwrap();
    let custom_path = dir
        .join("publications")
        .join(format!("{}.logbuffer", pub_custom.registration_id()));
    let custom_logs = LogBuffers::open_existing(&custom_path, false).unwrap();
    assert_eq!(custom_logs.meta_data().get_int(LOG_MAX_RESEND_OFFSET), 8);
    let linger_val = unsafe {
        std::ptr::read_unaligned(
            custom_logs
                .meta_data()
                .as_ptr()
                .add(LOG_UNTETHERED_LINGER_TIMEOUT_NS_OFFSET) as *const i64,
        )
    };
    assert_eq!(linger_val, 0);

    // #2296: image receiver_window_length capped at term_length / 2 (65536 / 2 = 32768)
    let sub_ch = format!("aeron:udp?endpoint=127.0.0.1:{port}|rcv-wnd=131072");
    let pub_ch = format!("aeron:udp?endpoint=127.0.0.1:{port}");
    let avail_img_corr = Arc::new(AtomicU64::new(0));
    let avail_clone = Arc::clone(&avail_img_corr);
    let sub_udp = client
        .add_subscription_with_handlers(
            &sub_ch,
            6003,
            Some(Arc::new(move |img| {
                avail_clone.store(img.correlation_id() as u64, Ordering::Release);
            })),
            None,
        )
        .unwrap();
    let pub_udp = client.add_exclusive_publication(&pub_ch, 6003).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_udp.is_connected() && sub_udp.is_connected() && avail_img_corr.load(Ordering::Acquire) != 0
    }));
    let img_corr = avail_img_corr.load(Ordering::Acquire) as i64;
    let img_log_path = dir.join("images").join(format!("{img_corr}.logbuffer"));
    let img_logs = LogBuffers::open_existing(&img_log_path, false).unwrap();
    assert_eq!(
        img_logs.meta_data().get_int(LOG_RECEIVER_WINDOW_LENGTH_OFFSET),
        (TERM_MIN_LENGTH / 2) as i32
    );

    // #2293: clashing subscription check with tags
    let port2 = free_udp_port();
    let _sub_tag100 = client
        .add_subscription(&format!("aeron:udp?endpoint=127.0.0.1:{port2}|tags=100|reliable=true"), 6004)
        .unwrap();
    let err_untagged = client.add_subscription(
        &format!("aeron:udp?endpoint=127.0.0.1:{port2}|reliable=false"),
        6004,
    );
    assert!(matches!(
        err_untagged,
        Err(AeronError::Registration {
            error_code: ErrorCode::InvalidChannel,
            ..
        })
    ));
    let err_same_tag = client.add_subscription(
        &format!("aeron:udp?endpoint=127.0.0.1:{port2}|tags=100|reliable=false"),
        6004,
    );
    assert!(matches!(
        err_same_tag,
        Err(AeronError::Registration {
            error_code: ErrorCode::InvalidChannel,
            ..
        })
    ));
    let _sub_tag101 = client
        .add_subscription(
            &format!("aeron:udp?endpoint=127.0.0.1:{port2}|tags=101|reliable=false"),
            6004,
        )
        .unwrap();

    // #2294: partial subscription position parameters rejected with InvalidChannel
    let err_pos = client.add_subscription(
        &format!("aeron:udp?endpoint=127.0.0.1:{port2}|init-term-id=1"),
        6005,
    );
    assert!(matches!(
        err_pos,
        Err(AeronError::Registration {
            error_code: ErrorCode::InvalidChannel,
            ..
        })
    ));

    // revoke() on IPC publication propagates revocation flag & increments PUBLICATIONS_REVOKED
    let sub_ipc = client.add_subscription("aeron:ipc", 6002).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_custom.is_connected() && sub_ipc.is_connected()
    }));
    assert!(pub_custom.offer(b"before-revoke").is_ok());
    let img_ipc = sub_ipc.image_at_index(0).unwrap();
    assert!(!img_ipc.is_publication_revoked());
    pub_custom.revoke().unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        img_ipc.is_publication_revoked()
            && driver
                .counters_reader()
                .get_counter_value(SYSTEM_COUNTER_ID_PUBLICATIONS_REVOKED)
                .unwrap()
                > 0
    }));
    assert!(is_publication_revoked(custom_logs.meta_data()));
}

#[test]
fn driver_does_not_unblock_live_claim_before_liveness_timeout() {
    let dir = unique_test_dir("unblock-grace");
    let ctx = DriverContext::new()
        .set_aeron_dir(&dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .set_threading_mode(ThreadingMode::Shared)
        .set_timer_interval_ns(1_000_000)
        .set_client_liveness_timeout_ns(250_000_000)
        .small_buffers();
    let driver = MediaDriver::launch(ctx).expect("launch MediaDriver");
    let counters = driver.counters_reader();

    // Let idle timer ticks pass beyond liveness timeout to ensure idle state refreshes the timer.
    std::thread::sleep(Duration::from_millis(300));

    let cnc = MappedFile::map_existing(cnc_file_path(&dir), false).expect("map cnc.dat");
    let to_driver = ManyToOneRingBuffer::new(create_to_driver_buffer(unsafe {
        cnc.as_atomic_buffer()
    }))
    .expect("to_driver ring");

    // 1. Live in-flight claim committed within client liveness timeout must not be unblocked.
    let claim = to_driver
        .try_claim(CLIENT_KEEPALIVE, CORRELATED_LENGTH)
        .expect("try_claim")
        .expect("claim slot");
    let corr_id = to_driver.next_correlation_id();
    CorrelatedMessage {
        client_id: 999_001,
        correlation_id: corr_id,
    }
    .encode(claim.raw_buffer(), claim.offset());
    std::thread::sleep(Duration::from_millis(40));
    assert!(claim.commit());
    assert!(wait_until(Duration::from_secs(2), || {
        to_driver.consumer_position() == to_driver.producer_position()
    }));
    assert_eq!(
        counters
            .get_counter_value(SYSTEM_COUNTER_ID_UNBLOCKED_COMMANDS)
            .unwrap(),
        0
    );

    // 2. Abandoned claim left past client liveness timeout is unblocked.
    let stale_claim = to_driver
        .try_claim(CLIENT_KEEPALIVE, CORRELATED_LENGTH)
        .expect("try_claim stale")
        .expect("stale claim slot");
    std::mem::forget(stale_claim);
    assert!(wait_until(Duration::from_secs(2), || {
        counters
            .get_counter_value(SYSTEM_COUNTER_ID_UNBLOCKED_COMMANDS)
            .unwrap()
            >= 1
    }));
}
