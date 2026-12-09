use std::cell::Cell;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aeron_client::{
    Aeron, Context as ClientContext, FragmentAssembler,
};
use aeron_common::cnc::read_loss_report_buffer;
use aeron_common::counters::{
    SYSTEM_COUNTER_ID_LOSS_GAP_FILLS, SYSTEM_COUNTER_ID_NAK_MESSAGES_RECEIVED,
    SYSTEM_COUNTER_ID_NAK_MESSAGES_SENT, SYSTEM_COUNTER_ID_RETRANSMITS_SENT,
    SYSTEM_COUNTER_ID_UNBLOCKED_PUBLICATIONS,
};
use aeron_common::error::AeronError;
use aeron_common::protocol::{
    HDR_TYPE_DATA, HDR_TYPE_NAK, HDR_TYPE_PAD, HDR_TYPE_SETUP, HDR_TYPE_SM,
};
use aeron_common::MappedFile;
use aeron_driver::LossGenerator;
use aeron_system_tests::{
    alloc_udp_ports, launch_driver, make_seq_payload, offer_retry_concurrent,
    offer_retry_exclusive, read_system_counter, verify_seq_payload, wait_until, TestDir,
};

struct DropOncePerDataKey {
    min_offset: i32,
    max_drops: usize,
    seen: Mutex<HashSet<(i32, i32)>>,
}

impl DropOncePerDataKey {
    fn new(min_offset: i32, max_drops: usize) -> Self {
        Self {
            min_offset,
            max_drops,
            seen: Mutex::new(HashSet::new()),
        }
    }
}

impl LossGenerator for DropOncePerDataKey {
    fn should_drop_frame(
        &self,
        _addr: SocketAddr,
        htype: i16,
        term_id: i32,
        term_offset: i32,
        _len: usize,
    ) -> bool {
        if htype != HDR_TYPE_DATA || term_offset < self.min_offset {
            return false;
        }
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen.len() >= self.max_drops {
            return false;
        }
        seen.insert((term_id, term_offset))
    }
}

struct TermBoundaryLoss {
    high_offset_threshold: i32,
    seen_data: Mutex<HashSet<(i32, i32)>>,
    dropped_high_offset: AtomicBool,
    dropped_pad: AtomicBool,
}

impl TermBoundaryLoss {
    fn new(high_offset_threshold: i32) -> Self {
        Self {
            high_offset_threshold,
            seen_data: Mutex::new(HashSet::new()),
            dropped_high_offset: AtomicBool::new(false),
            dropped_pad: AtomicBool::new(false),
        }
    }
}

impl LossGenerator for TermBoundaryLoss {
    fn should_drop_frame(
        &self,
        _addr: SocketAddr,
        htype: i16,
        term_id: i32,
        term_offset: i32,
        _len: usize,
    ) -> bool {
        if htype == HDR_TYPE_PAD && !self.dropped_pad.swap(true, Ordering::AcqRel) {
            return true;
        }
        if htype != HDR_TYPE_DATA {
            return false;
        }
        if term_offset >= self.high_offset_threshold
            && !self.dropped_high_offset.swap(true, Ordering::AcqRel)
        {
            return true;
        }
        let mut seen = self.seen_data.lock().unwrap_or_else(|e| e.into_inner());
        if seen.len() < 4 && term_offset >= 1024 && term_offset % 4096 == 0 {
            return seen.insert((term_id, term_offset));
        }
        false
    }
}

struct ControlAndDataLoss {
    drop_setup: AtomicU64,
    drop_sm: AtomicU64,
    drop_nak: AtomicU64,
    dropped_data: AtomicBool,
}

impl ControlAndDataLoss {
    fn new(setups: u64, sms: u64, naks: u64) -> Self {
        Self {
            drop_setup: AtomicU64::new(setups),
            drop_sm: AtomicU64::new(sms),
            drop_nak: AtomicU64::new(naks),
            dropped_data: AtomicBool::new(false),
        }
    }

    fn dec_if_nonzero(counter: &AtomicU64) -> bool {
        let mut cur = counter.load(Ordering::Relaxed);
        while cur > 0 {
            match counter.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
        false
    }
}

impl LossGenerator for ControlAndDataLoss {
    fn should_drop_frame(
        &self,
        _addr: SocketAddr,
        htype: i16,
        _term_id: i32,
        term_offset: i32,
        _len: usize,
    ) -> bool {
        match htype {
            HDR_TYPE_SETUP => Self::dec_if_nonzero(&self.drop_setup),
            HDR_TYPE_SM => Self::dec_if_nonzero(&self.drop_sm),
            HDR_TYPE_NAK => Self::dec_if_nonzero(&self.drop_nak),
            HDR_TYPE_DATA if term_offset >= 1024 => !self.dropped_data.swap(true, Ordering::AcqRel),
            _ => false,
        }
    }
}

struct SeededLossGen {
    state: Mutex<u64>,
    target_type: i16,
    min_offset: i32,
    remaining_drops: AtomicU64,
}

impl SeededLossGen {
    fn new(seed: u64, target_type: i16, min_offset: i32, max_drops: u64) -> Self {
        Self {
            state: Mutex::new(seed),
            target_type,
            min_offset,
            remaining_drops: AtomicU64::new(max_drops),
        }
    }
}

impl LossGenerator for SeededLossGen {
    fn should_drop_frame(
        &self,
        _addr: SocketAddr,
        htype: i16,
        _term_id: i32,
        term_offset: i32,
        _len: usize,
    ) -> bool {
        if htype != self.target_type || (htype == HDR_TYPE_DATA && term_offset < self.min_offset) {
            return false;
        }
        let drop_it = {
            let mut x = self.state.lock().unwrap_or_else(|e| e.into_inner());
            *x ^= *x << 13;
            *x ^= *x >> 7;
            *x ^= *x << 17;
            (*x).wrapping_rem(5) == 0
        };
        if !drop_it {
            return false;
        }
        ControlAndDataLoss::dec_if_nonzero(&self.remaining_drops)
    }
}

struct PermanentSingleSlotLoss {
    min_offset: i32,
    locked_slot: Mutex<Option<(i32, i32)>>,
}

impl PermanentSingleSlotLoss {
    fn new(min_offset: i32) -> Self {
        Self {
            min_offset,
            locked_slot: Mutex::new(None),
        }
    }
}

impl LossGenerator for PermanentSingleSlotLoss {
    fn should_drop_frame(
        &self,
        _addr: SocketAddr,
        htype: i16,
        term_id: i32,
        term_offset: i32,
        _len: usize,
    ) -> bool {
        if htype != HDR_TYPE_DATA || term_offset < self.min_offset {
            return false;
        }
        let mut slot = self.locked_slot.lock().unwrap_or_else(|e| e.into_inner());
        let target = *slot.get_or_insert((term_id, term_offset));
        (term_id, term_offset) == target
    }
}

#[test]
fn single_and_burst_data_loss_nak_recovery() {
    let tmp = TestDir::new("fi_burst");
    let port = alloc_udp_ports(1)[0];
    let loss = Arc::new(DropOncePerDataKey::new(0, 6));

    let drv_tx = launch_driver(&tmp.sub("tx"), |c| c.set_send_loss_generator(loss));
    let drv_rx = launch_driver(&tmp.sub("rx"), |c| c);
    let tx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("tx"))).unwrap();
    let rx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("rx"))).unwrap();

    let chan = format!("aeron:udp?endpoint=127.0.0.1:{port}");
    let mut pub_ = tx_cli.add_exclusive_publication(&chan, 2001).unwrap();
    let sub = rx_cli.add_subscription(&chan, 2001).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_.is_connected() && sub.is_connected()
    }));

    let mut sent = 0usize;
    let mut recv = 0usize;
    let total = 32usize;
    assert!(wait_until(Duration::from_secs(8), || {
        if sent < total && pub_.offer(&make_seq_payload(sent as u64, 512)).is_ok() {
            sent += 1;
        }
        sub.poll(
            |d, _| {
                verify_seq_payload(d, recv as u64, 512);
                recv += 1;
            },
            16,
        );
        recv == total
    }));

    assert!(read_system_counter(&rx_cli, SYSTEM_COUNTER_ID_NAK_MESSAGES_SENT) > 0);
    assert!(read_system_counter(&tx_cli, SYSTEM_COUNTER_ID_NAK_MESSAGES_RECEIVED) > 0);
    assert!(read_system_counter(&tx_cli, SYSTEM_COUNTER_ID_RETRANSMITS_SENT) > 0);

    // Verify receiver loss-report.dat captured at least one entry.
    let loss_path = tmp.sub("rx").join("loss-report.dat");
    let mapped = MappedFile::map_existing(&loss_path, true).expect("map loss-report.dat");
    // SAFETY: mapped outlives buf, maps read-only, and read_loss_report_buffer only performs reads.
    let buf = unsafe { mapped.as_atomic_buffer() };
    let mut entries = 0usize;
    read_loss_report_buffer(buf, |_, _, _, _, _, _, _, _| entries += 1);
    assert!(entries >= 1, "expected >= 1 loss-report entry, got {entries}");

    drop(sub);
    drop(pub_);
    drop(rx_cli);
    drop(tx_cli);
    drop(drv_rx);
    drop(drv_tx);
}

#[test]
fn multi_gap_and_cross_term_boundary_loss_recovery() {
    let tmp = TestDir::new("fi_term");
    let port = alloc_udp_ports(1)[0];
    let loss = Arc::new(TermBoundaryLoss::new(63_000));

    let _drv_tx = launch_driver(&tmp.sub("tx"), |c| c.set_send_loss_generator(loss));
    let _drv_rx = launch_driver(&tmp.sub("rx"), |c| c);
    let tx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("tx"))).unwrap();
    let rx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("rx"))).unwrap();

    let chan = format!("aeron:udp?endpoint=127.0.0.1:{port}");
    let mut pub_ = tx_cli.add_exclusive_publication(&chan, 2002).unwrap();
    let sub = rx_cli.add_subscription(&chan, 2002).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_.is_connected() && sub.is_connected()
    }));

    let mut sent = 0usize;
    let mut recv = 0usize;
    let total = 120usize;
    assert!(wait_until(Duration::from_secs(12), || {
        if sent < total && pub_.offer(&make_seq_payload(sent as u64, 1000)).is_ok() {
            sent += 1;
        }
        sub.poll(
            |d, _| {
                verify_seq_payload(d, recv as u64, 1000);
                recv += 1;
            },
            16,
        );
        recv == total
    }));
}

#[test]
fn control_frame_loss_setup_sm_and_nak_recovery() {
    let tmp = TestDir::new("fi_ctrl");
    let port = alloc_udp_ports(1)[0];
    let tx_loss = Arc::new(ControlAndDataLoss::new(2, 0, 0));
    let rx_loss = Arc::new(ControlAndDataLoss::new(0, 3, 1));

    let _drv_tx = launch_driver(&tmp.sub("tx"), |c| c.set_send_loss_generator(tx_loss));
    let _drv_rx = launch_driver(&tmp.sub("rx"), |c| c.set_send_loss_generator(rx_loss));
    let tx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("tx"))).unwrap();
    let rx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("rx"))).unwrap();

    let chan = format!("aeron:udp?endpoint=127.0.0.1:{port}");
    let mut pub_ = tx_cli.add_exclusive_publication(&chan, 2003).unwrap();
    let sub = rx_cli.add_subscription(&chan, 2003).unwrap();
    assert!(wait_until(Duration::from_secs(8), || {
        pub_.is_connected() && sub.is_connected()
    }));

    let mut sent = 0usize;
    let mut recv = 0usize;
    let total = 40usize;
    assert!(wait_until(Duration::from_secs(10), || {
        if sent < total && pub_.offer(&make_seq_payload(sent as u64, 256)).is_ok() {
            sent += 1;
        }
        sub.poll(
            |d, _| {
                verify_seq_payload(d, recv as u64, 256);
                recv += 1;
            },
            16,
        );
        recv == total
    }));
}

#[test]
fn seeded_random_bidirectional_loss_with_fragmented_payloads() {
    let tmp = TestDir::new("fi_rand");
    let port = alloc_udp_ports(1)[0];
    let tx_loss = Arc::new(SeededLossGen::new(0xA320_1550_DEAD_BEEF, HDR_TYPE_DATA, 0, 20));
    let rx_loss = Arc::new(SeededLossGen::new(0xCAFE_BABE_1550_0001, HDR_TYPE_SM, 0, 8));

    let _drv_tx = launch_driver(&tmp.sub("tx"), |c| c.set_send_loss_generator(tx_loss));
    let _drv_rx = launch_driver(&tmp.sub("rx"), |c| c.set_send_loss_generator(rx_loss));
    let tx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("tx"))).unwrap();
    let rx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("rx"))).unwrap();

    let chan = format!("aeron:udp?endpoint=127.0.0.1:{port}");
    let mut pub_ = tx_cli.add_exclusive_publication(&chan, 2004).unwrap();
    let sub = rx_cli.add_subscription(&chan, 2004).unwrap();
    assert!(wait_until(Duration::from_secs(8), || {
        pub_.is_connected() && sub.is_connected()
    }));

    let total = 30usize;
    let mut sent = 0usize;
    let recv = Cell::new(0usize);
    let mut asm = FragmentAssembler::new(|d, _| {
        let cur = recv.get();
        let expected_len = if (cur & 1) == 0 { 128 } else { 3000 };
        verify_seq_payload(d, cur as u64, expected_len);
        recv.set(cur + 1);
    });
    assert!(wait_until(Duration::from_secs(12), || {
        if sent < total {
            let len = if (sent & 1) == 0 { 128 } else { 3000 };
            if pub_.offer(&make_seq_payload(sent as u64, len)).is_ok() {
                sent += 1;
            }
        }
        sub.poll(|d, h| asm.on_fragment(d, h), 16);
        recv.get() == total
    }));
}

#[test]
fn unreliable_subscription_gap_fill_advances_past_loss() {
    let tmp = TestDir::new("fi_unrel");
    let port = alloc_udp_ports(1)[0];
    let loss = Arc::new(PermanentSingleSlotLoss::new(256));

    let _drv_tx = launch_driver(&tmp.sub("tx"), |c| c);
    let _drv_rx = launch_driver(&tmp.sub("rx"), |c| c.set_receive_loss_generator(loss));
    let tx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("tx"))).unwrap();
    let rx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("rx"))).unwrap();

    let pub_ch = format!("aeron:udp?endpoint=127.0.0.1:{port}");
    let sub_ch = format!("aeron:udp?endpoint=127.0.0.1:{port}|reliable=false");
    let mut pub_ = tx_cli.add_exclusive_publication(&pub_ch, 2005).unwrap();
    let sub = rx_cli.add_subscription(&sub_ch, 2005).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_.is_connected() && sub.is_connected()
    }));

    let mut received = Vec::new();
    for seq in 0..16u64 {
        offer_retry_exclusive(
            &mut pub_,
            &make_seq_payload(seq, 1024),
            Duration::from_secs(5),
        );
        std::thread::sleep(Duration::from_millis(5));
        sub.poll(
            |d, _| received.push(u64::from_le_bytes(d[..8].try_into().unwrap())),
            16,
        );
    }

    assert!(wait_until(Duration::from_secs(5), || {
        sub.poll(
            |d, _| received.push(u64::from_le_bytes(d[..8].try_into().unwrap())),
            16,
        );
        read_system_counter(&rx_cli, SYSTEM_COUNTER_ID_LOSS_GAP_FILLS) >= 1
            && received.contains(&15)
    }));
    assert!(received.len() < 16, "expected dropped packet to remain skipped");
}

#[test]
fn driver_timeout_notifies_client_error_handler_on_shutdown() {
    let tmp = TestDir::new("fi_timeout");
    let aeron_dir = tmp.sub("drv");
    let mut drv = launch_driver(&aeron_dir, |c| c);

    let timed_out = Arc::new(AtomicBool::new(false));
    let to_c = Arc::clone(&timed_out);
    let _cli = Aeron::connect(
        ClientContext::new()
            .set_aeron_dir(&aeron_dir)
            .set_driver_timeout_ms(500)
            .set_error_handler(Arc::new(move |err| {
                if matches!(err, AeronError::DriverTimeout(_)) {
                    to_c.store(true, Ordering::Release);
                }
            })),
    )
    .unwrap();

    drv.close();
    assert!(wait_until(Duration::from_secs(5), || {
        timed_out.load(Ordering::Acquire)
    }));
}

#[test]
fn slow_consumer_untethered_window_limit_and_rejoin() {
    let tmp = TestDir::new("fi_untethered");
    let port = alloc_udp_ports(1)[0];

    let _drv_tx = launch_driver(&tmp.sub("tx"), |c| c);
    let _drv_rx = launch_driver(&tmp.sub("rx"), |c| c);
    let tx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("tx"))).unwrap();
    let rx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("rx"))).unwrap();

    let base_ch = format!("aeron:udp?endpoint=127.0.0.1:{port}");
    let slow_ch = format!(
        "{base_ch}|tether=false|rejoin=true|untethered-window-limit-timeout=50ms|untethered-linger-timeout=20ms|untethered-resting-timeout=50ms"
    );
    let sub_fast = rx_cli.add_subscription(&base_ch, 2006).unwrap();
    let sub_slow = rx_cli.add_subscription(&slow_ch, 2006).unwrap();
    let mut pub_ = tx_cli.add_exclusive_publication(&base_ch, 2006).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_.is_connected() && sub_fast.is_connected() && sub_slow.is_connected()
    }));

    // Initial receiver window is 32 KB: deliver 70 x 1 KB (> 64 KB term) without polling sub_slow.
    let mut sent = 0u64;
    let mut fast_recv = 0u64;
    let total = 70u64;
    assert!(wait_until(Duration::from_secs(10), || {
        if sent < total && pub_.offer(&make_seq_payload(sent, 1000)).is_ok() {
            sent += 1;
        }
        sub_fast.poll(
            |d, _| {
                verify_seq_payload(d, fast_recv, 1000);
                fast_recv += 1;
            },
            16,
        );
        fast_recv == total
    }));

    let mut next_seq = total;
    let mut last_send = std::time::Instant::now() - Duration::from_millis(25);
    let mut slow_rejoined = false;
    assert!(wait_until(Duration::from_secs(5), || {
        if last_send.elapsed() >= Duration::from_millis(20)
            && pub_.offer(&make_seq_payload(next_seq, 1000)).is_ok()
        {
            next_seq += 1;
            last_send = std::time::Instant::now();
        }
        sub_fast.poll(
            |d, _| {
                verify_seq_payload(d, fast_recv, 1000);
                fast_recv += 1;
            },
            16,
        );
        sub_slow.poll(
            |d, _| {
                let seq = u64::from_le_bytes(d[..8].try_into().unwrap());
                if seq >= total {
                    slow_rejoined = true;
                }
            },
            16,
        );
        slow_rejoined
    }));
}

#[test]
fn publication_unblock_on_stalled_uncommitted_claim() {
    let tmp = TestDir::new("fi_unblock");
    let port = alloc_udp_ports(1)[0];

    let _drv_tx = launch_driver(&tmp.sub("tx"), |c| {
        c.set_publication_unblock_timeout_ns(200_000_000)
    });
    let _drv_rx = launch_driver(&tmp.sub("rx"), |c| c);
    let tx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("tx"))).unwrap();
    let rx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("rx"))).unwrap();

    let chan = format!("aeron:udp?endpoint=127.0.0.1:{port}");
    let pub_ = tx_cli.add_publication(&chan, 2007).unwrap();
    let sub = rx_cli.add_subscription(&chan, 2007).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_.is_connected() && sub.is_connected()
    }));

    // Leak an uncommitted BufferClaim to stall the term tail until conductor unblocks it.
    assert!(wait_until(Duration::from_secs(5), || {
        if let Ok((_, leaked_claim)) = pub_.try_claim(64) {
            std::mem::forget(leaked_claim);
            true
        } else {
            false
        }
    }));

    offer_retry_concurrent(&pub_, &make_seq_payload(99, 128), Duration::from_secs(5));

    let mut received = Vec::new();
    assert!(wait_until(Duration::from_secs(6), || {
        sub.poll(|d, _| received.push(d.to_vec()), 8);
        read_system_counter(&tx_cli, SYSTEM_COUNTER_ID_UNBLOCKED_PUBLICATIONS) >= 1
            && received.len() == 1
    }));
    verify_seq_payload(&received[0], 99, 128);
}
