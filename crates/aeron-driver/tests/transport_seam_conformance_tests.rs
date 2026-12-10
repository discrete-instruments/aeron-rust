#[cfg(any(feature = "efvi", feature = "vma"))]
use std::alloc::{GlobalAlloc, Layout, System};
#[cfg(any(feature = "efvi", feature = "vma"))]
use std::cell::Cell;
#[cfg(any(feature = "efvi", feature = "vma"))]
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::net::UdpSocket;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(feature = "efvi", feature = "vma"))]
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(all(feature = "efvi", feature = "vma", feature = "ats"))]
use aeron_ats::{AtsConfig, IdentityPrivateKey};
use aeron_client::{Aeron, Context as ClientContext};
#[cfg(all(feature = "efvi", feature = "vma", feature = "ats"))]
use aeron_common::ats::{AtsSecurityMode, ATS_INTERCEPTOR_SYMBOL_NAME};
#[cfg(any(feature = "efvi", feature = "vma"))]
use aeron_common::clock::SystemEpochClock;
#[cfg(any(feature = "efvi", feature = "vma"))]
use aeron_common::concurrent::counters::{
    COUNTER_METADATA_LENGTH, COUNTER_VALUE_LENGTH, RECORD_ALLOCATED,
};
#[cfg(any(feature = "efvi", feature = "vma"))]
use aeron_common::concurrent::{AlignedBuffer, CountersManager, CountersReader};
#[cfg(feature = "efvi")]
use aeron_common::counters::{
    EF_VI_PORT_INFO_TYPE_ID, EF_VI_RX_BYTES_TYPE_ID, EF_VI_RX_DISCARD_TYPE_ID,
    EF_VI_RX_INVALID_TYPE_ID, EF_VI_RX_PKTS_TYPE_ID, EF_VI_TRANSPORT_TYPE_ID,
    EF_VI_TX_BYTES_TYPE_ID, EF_VI_TX_EAGAIN_TYPE_ID, EF_VI_TX_ERROR_TYPE_ID,
    EF_VI_TX_NOBUFS_TYPE_ID, EF_VI_TX_PKTS_TYPE_ID,
};
#[cfg(feature = "vma")]
use aeron_common::counters::{
    VMA_RX_DATA_COPY_BYTES_TYPE_ID, VMA_RX_ZERO_COPY_BYTES_TYPE_ID, VMA_TRANSPORTS_TYPE_ID,
};
#[cfg(any(feature = "efvi", feature = "vma"))]
use aeron_common::properties::PropertyStore;
#[cfg(feature = "efvi")]
use aeron_common::protocol::{
    DATA_HEADER_LENGTH, ERR_HEADER_LENGTH, HDR_TYPE_ATS_SM, HDR_TYPE_DATA, HDR_TYPE_ERR,
    HDR_TYPE_NAK, HDR_TYPE_RSP_SETUP, HDR_TYPE_RTTM, HDR_TYPE_SM, NAK_HEADER_LENGTH,
    RSP_SETUP_HEADER_LENGTH, RTTM_HEADER_LENGTH, SM_HEADER_LENGTH,
};
#[cfg(feature = "efvi")]
use aeron_driver::transport::{should_forward_to_sender, CounterAlloc};
use aeron_driver::transport::{Transport, UdpSocketTransport};
#[cfg(feature = "vma")]
use aeron_driver::ThreadingMode;
use aeron_driver::{Context as DriverContext, MediaDriver};

#[cfg(feature = "efvi")]
use aeron_driver::transport::efvi::{
    EfviConfig, EfviDevice, EfviInitStep, EfviRuntime, MockEfviDevice,
};
#[cfg(all(feature = "efvi", feature = "vma", feature = "ats"))]
use aeron_driver::transport::efvi::MockEfviSwitch;
#[cfg(feature = "vma")]
use aeron_driver::transport::vma::{MockVmaHub, VmaConfig, VmaRxMode, VmaRuntime};

#[cfg(any(feature = "efvi", feature = "vma"))]
struct CountingAlloc;

#[cfg(any(feature = "efvi", feature = "vma"))]
thread_local! {
    static ALLOC_TRACKING: Cell<bool> = const { Cell::new(false) };
    static ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
}

#[cfg(any(feature = "efvi", feature = "vma"))]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_TRACKING.with(|t| {
            if t.get() {
                ALLOC_COUNT.with(|c| c.set(c.get() + 1));
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[cfg(any(feature = "efvi", feature = "vma"))]
#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

#[cfg(any(feature = "efvi", feature = "vma"))]
fn measure_allocs<R>(f: impl FnOnce() -> R) -> (R, usize) {
    ALLOC_COUNT.with(|c| c.set(0));
    ALLOC_TRACKING.with(|t| t.set(true));
    let res = f();
    ALLOC_TRACKING.with(|t| t.set(false));
    (res, ALLOC_COUNT.with(|c| c.get()))
}

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_dir(name: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("aeron-seam-it-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[cfg(all(feature = "efvi", feature = "vma"))]
fn free_udp_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
}

#[cfg(any(feature = "efvi", feature = "vma"))]
fn make_counters_manager(
    max_counters: usize,
) -> (AlignedBuffer, AlignedBuffer, CountersManager, CountersReader) {
    let meta = AlignedBuffer::with_capacity(max_counters * COUNTER_METADATA_LENGTH);
    let vals = AlignedBuffer::with_capacity(max_counters * COUNTER_VALUE_LENGTH);
    let cm = unsafe {
        CountersManager::new(
            meta.as_atomic_buffer(),
            vals.as_atomic_buffer(),
            Arc::new(SystemEpochClock),
            0,
        )
    }
    .unwrap();
    let rdr = unsafe { CountersReader::new(meta.as_atomic_buffer(), vals.as_atomic_buffer()) }.unwrap();
    (meta, vals, cm, rdr)
}

#[cfg(any(feature = "efvi", feature = "vma"))]
fn all_allocated_counter_types(reader: &CountersReader) -> Vec<i32> {
    let mut types = Vec::new();
    for id in 0..=reader.max_counter_id() {
        if reader.get_counter_state(id).ok() == Some(RECORD_ALLOCATED) {
            if let Ok(t) = reader.get_counter_type_id(id) {
                types.push(t);
            }
        }
    }
    types
}

#[cfg(feature = "vma")]
fn counter_value_by_type(reader: &CountersReader, type_id: i32) -> Option<i64> {
    for id in 0..=reader.max_counter_id() {
        if reader.get_counter_state(id).ok() == Some(RECORD_ALLOCATED)
            && reader.get_counter_type_id(id).ok() == Some(type_id)
        {
            return reader.get_counter_value(id).ok();
        }
    }
    None
}

#[cfg(feature = "efvi")]
fn counter_value_by_type_efvi(reader: &CountersReader, type_id: i32) -> Option<i64> {
    for id in 0..=reader.max_counter_id() {
        if reader.get_counter_state(id).ok() == Some(RECORD_ALLOCATED)
            && reader.get_counter_type_id(id).ok() == Some(type_id)
        {
            return reader.get_counter_value(id).ok();
        }
    }
    None
}

#[cfg(feature = "efvi")]
fn counter_label_by_type(reader: &CountersReader, type_id: i32) -> Option<String> {
    for id in 0..=reader.max_counter_id() {
        if reader.get_counter_state(id).ok() == Some(RECORD_ALLOCATED)
            && reader.get_counter_type_id(id).ok() == Some(type_id)
        {
            return reader.get_counter_label(id).ok();
        }
    }
    None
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

fn connect_client(dir: &PathBuf) -> Aeron {
    Aeron::connect(
        ClientContext::new()
            .set_aeron_dir(dir)
            .set_idle_sleep_duration_ns(500_000)
            .set_driver_timeout_ms(5_000),
    )
    .expect("connect client")
}

#[cfg(feature = "efvi")]
fn stamp_hdr(buf: &mut [u8], htype: i16) {
    let flen = buf.len() as i32;
    buf[0..4].copy_from_slice(&flen.to_le_bytes());
    buf[6..8].copy_from_slice(&htype.to_le_bytes());
}

fn assert_transport_contract(
    expected_name: &'static str,
    sender: &mut dyn Transport,
    receiver: &mut dyn Transport,
    pump_rx: &mut dyn FnMut(),
) {
    assert_eq!(sender.name(), expected_name);
    assert_eq!(receiver.name(), expected_name);
    assert!(sender.mtu() >= 576);
    assert!(receiver.mtu() >= 576);
    assert_ne!(sender.local_addr().port(), 0);

    let dest = receiver.local_addr();
    let msg1 = b"conformance-msg-1";
    let msg2 = b"conformance-msg-2";
    assert_eq!(sender.send(msg1, dest), msg1.len());
    assert_eq!(sender.send(msg2, dest), msg2.len());

    let mut received: Vec<Vec<u8>> = Vec::new();
    assert!(wait_until(Duration::from_secs(2), || {
        pump_rx();
        receiver.poll_recv(&mut |data, _| received.push(data.to_vec()));
        received.len() == 2
    }));
    assert_eq!(received[0], msg1);
    assert_eq!(received[1], msg2);

    sender.close();
    sender.close(); // idempotent close
    assert_eq!(sender.send(msg1, dest), 0);
    receiver.close();
    receiver.close();
}

#[test]
fn seam_01_udp_reference_conformance_and_no_hdr_type_in_providers() {
    let sock_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock_a.set_nonblocking(true).unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock_b.set_nonblocking(true).unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let mut t_a = UdpSocketTransport::new(sock_a, addr_a, 1408, None, None, None);
    let mut t_b = UdpSocketTransport::new(sock_b, addr_b, 1408, None, None, None);
    assert_transport_contract("udp", &mut t_a, &mut t_b, &mut || {});

    // Verify 09 §7 invariant: no frame-type (`HDR_TYPE_`) branch exists inside any provider module.
    let vma_src = include_str!("../src/transport/vma.rs");
    let efvi_src = include_str!("../src/transport/efvi.rs");
    let dpdk_src = include_str!("../src/transport/dpdk/poller.rs");
    assert!(!vma_src.contains("HDR_TYPE_"), "vma.rs must not branch on HDR_TYPE_*");
    assert!(!efvi_src.contains("HDR_TYPE_"), "efvi.rs must not branch on HDR_TYPE_*");
    assert!(!dpdk_src.contains("HDR_TYPE_"), "dpdk/poller.rs must not branch on HDR_TYPE_*");

    // Verify unloaded provider fails with clean InvalidChannel on default/missing feature
    let dir = unique_dir("no-unknown");
    let drv = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&dir)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .small_buffers(),
    )
    .unwrap();
    let cli = connect_client(&dir);
    // Verify explicit errors for unimplemented/platform-specific transport names
    for prov in ["io_uring", "af_xdp", "unknown_prov"] {
        assert!(cli
            .add_publication(
                &format!("aeron:udp?endpoint=127.0.0.1:40999|transport={prov}"),
                1,
            )
            .is_err());
    }
    #[cfg(not(target_os = "linux"))]
    assert!(cli
        .add_publication("aeron:udp?endpoint=127.0.0.1:40999|transport=udp-gso", 1)
        .is_err());
    drop(cli);
    drop(drv);
}

#[cfg(feature = "vma")]
#[test]
fn seam_02_vma_conformance_zero_copy_split_and_zero_alloc() {
    // Config + env passthrough
    let mut store = PropertyStore::new();
    store.load_str(
        "aeron.vma.mtu=9000\n\
         aeron.vma.rx.queue.size=4096\n\
         aeron.vma.tx.queue.size=2048\n\
         aeron.vma.zero.copy.enabled=true\n",
    );
    let cfg = VmaConfig::from_property_store(&store).unwrap();
    assert_eq!(cfg.mtu, 9000);
    assert!(cfg.zero_copy_enabled);
    assert!(VmaConfig { mtu: 400, ..Default::default() }.validate().is_err());
    let _env_pass = VmaConfig::passthrough_env_vars();

    let (_m, _v, mut cm, rdr) = make_counters_manager(32);
    let hub = MockVmaHub::new(1500); // forces 9000 -> 1500 clamp
    let rt = VmaRuntime::open(cfg, Some(hub.factory()), &mut cm, (1, 2, 3)).unwrap();
    assert!(rt.ensure_single_port(0).is_ok());
    assert!(rt.ensure_single_port(1).is_err());

    let mut t_a = rt
        .create_transport(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41100)),
            9000,
            0x28,
            None,
        )
        .unwrap();
    let mut t_b = rt
        .create_transport(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41101)),
            1500,
            0,
            None,
        )
        .unwrap();

    // Only VMA counter IDs 61..=63 should be allocated
    let types = all_allocated_counter_types(&rdr);
    assert_eq!(
        types,
        vec![
            VMA_TRANSPORTS_TYPE_ID,
            VMA_RX_ZERO_COPY_BYTES_TYPE_ID,
            VMA_RX_DATA_COPY_BYTES_TYPE_ID
        ]
    );
    assert_eq!(counter_value_by_type(&rdr, VMA_TRANSPORTS_TYPE_ID), Some(2));
    assert_eq!(t_a.mtu(), 1500);

    // Zero-copy vs data-copy counter accuracy + zero heap allocs
    let dest = t_b.local_addr();
    let zc_payload = b"zero-copy-msg-payload";
    let copy_payload = b"data-copy-payload";

    // Warmup once
    assert_eq!(t_a.send(zc_payload, dest), zc_payload.len());
    let mut dummy = 0;
    t_b.poll_recv(&mut |_, _| dummy += 1);
    assert_eq!(dummy, 1);

    // Measure zero-copy then data-copy hot path allocs
    let ((s_n, r_n), allocs) = measure_allocs(|| {
        let s = t_a.send(zc_payload, dest);
        let mut r = 0usize;
        t_b.poll_recv(&mut |b, _| {
            r += b.len();
        });
        (s, r)
    });
    assert_eq!((s_n, r_n), (zc_payload.len(), zc_payload.len()));
    assert_eq!(allocs, 0, "VMA hot path allocated {allocs} times");

    // Back-pressure returns 0 cleanly
    hub.set_inject_backpressure(true);
    assert_eq!(t_a.send(zc_payload, dest), 0);
    hub.set_inject_backpressure(false);

    // Inject DataCopy packet and check 62 vs 63 split
    hub.set_forced_rx_mode(Some(VmaRxMode::DataCopy));
    assert!(hub.inject_datagram(dest, t_a.local_addr(), copy_payload, Some(VmaRxMode::DataCopy)));
    let mut got_copy = 0usize;
    t_b.poll_recv(&mut |b, _| got_copy = b.len());
    assert_eq!(got_copy, copy_payload.len());
    hub.set_forced_rx_mode(None);

    assert_eq!(
        counter_value_by_type(&rdr, VMA_RX_ZERO_COPY_BYTES_TYPE_ID),
        Some((zc_payload.len() * 2) as i64)
    );
    assert_eq!(
        counter_value_by_type(&rdr, VMA_RX_DATA_COPY_BYTES_TYPE_ID),
        Some(copy_payload.len() as i64)
    );

    // Generic Transport contract check on VMA
    assert_transport_contract("vma", t_a.as_mut(), t_b.as_mut(), &mut || {});
    assert_eq!(counter_value_by_type(&rdr, VMA_TRANSPORTS_TYPE_ID), Some(0));

    // Also test zero_copy_enabled = false forces DataCopy
    let (_m2, _v2, mut cm2, rdr2) = make_counters_manager(16);
    let hub2 = MockVmaHub::new(1500);
    let cfg_dc = VmaConfig {
        zero_copy_enabled: false,
        ..Default::default()
    };
    let rt2 = VmaRuntime::open(cfg_dc, Some(hub2.factory()), &mut cm2, (1, 2, 3)).unwrap();
    let mut dc_a = rt2
        .create_transport(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41200)),
            1500,
            0,
            None,
        )
        .unwrap();
    let mut dc_b = rt2
        .create_transport(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41201)),
            1500,
            0,
            None,
        )
        .unwrap();
    assert_eq!(dc_a.send(b"force-copy", dc_b.local_addr()), 10);
    dc_b.poll_recv(&mut |_, _| {});
    assert_eq!(counter_value_by_type(&rdr2, VMA_RX_ZERO_COPY_BYTES_TYPE_ID), Some(0));
    assert_eq!(counter_value_by_type(&rdr2, VMA_RX_DATA_COPY_BYTES_TYPE_ID), Some(10));

    dc_a.close();
    dc_b.close();
    rt2.close();
    rt2.release_counters(&mut cm2);
    rt.close();
    rt.release_counters(&mut cm);
    assert!(!all_allocated_counter_types(&rdr).contains(&VMA_TRANSPORTS_TYPE_ID));
}

#[cfg(feature = "efvi")]
#[test]
fn seam_03_efvi_conformance_raii_leaks_counters_and_zero_alloc() {
    // 1. Partial open failures across EVERY 5-stage step leak zero resources
    for fail_step in [
        EfviInitStep::DriverHandle,
        EfviInitStep::ProtectionDomain,
        EfviInitStep::VirtualInterface,
        EfviInitStep::Memreg,
        EfviInitStep::Filter,
    ] {
        let (_m, _v, mut cm, _rdr) = make_counters_manager(32);
        let dev = Arc::new(MockEfviDevice::new(0, [0x02, 0xEF, 0, 0, 0, 1], 1500));
        dev.set_fail_at_step(Some(fail_step));
        let dev_c = Arc::clone(&dev);
        let res = EfviRuntime::open(
            EfviConfig::default(),
            Some(Arc::new(move |_| Ok(Arc::clone(&dev_c) as Arc<dyn EfviDevice>))),
            &mut cm,
            (4, 5, 6),
        );
        assert!(res.is_err(), "expected failure at step {fail_step:?}");
        assert_eq!(
            dev.live_counts(),
            (0, 0, 0, 0, 0),
            "resource leak after partial failure at {fail_step:?}"
        );
    }

    // 2. Config parsing, queue & MTU clamping, counter IDs 50..=60 + affinity label
    let mut store = PropertyStore::new();
    store.load_str(
        "aeron.efvi.local.ipv4.address=127.0.0.1\n\
         aeron.efvi.gateway.ipv4.address=10.0.0.254\n\
         aeron.efvi.mtu=9000\n\
         aeron.efvi.tx.queue.size=8192\n\
         aeron.efvi.rx.queue.size=8192\n\
         aeron.efvi.port.id=0\n\
         aeron.efvi.sender.rx.ring.buffer.size=131840\n\
         aeron.efvi.mempool.cache.size=512\n\
         aeron.efvi.mempool.per.queue=true\n",
    );
    let cfg = EfviConfig::from_property_store(&store).unwrap();
    assert_eq!(cfg.tx_queue_size, 8192);
    assert!(cfg.mempool_per_queue);

    let (_m, _v, mut cm, rdr) = make_counters_manager(32);
    let dev = Arc::new(MockEfviDevice::new(0, [0x02, 0xEF, 0, 0, 0, 1], 1500).with_queue_limits(512, 1024));
    let dev_c = Arc::clone(&dev);
    let rt = EfviRuntime::open(
        cfg,
        Some(Arc::new(move |_| Ok(Arc::clone(&dev_c) as Arc<dyn EfviDevice>))),
        &mut cm,
        (7, 8, 9),
    )
    .unwrap();
    assert_eq!(dev.live_counts(), (1, 1, 1, 1, 1));
    assert_eq!(rt.effective_mtu(), 1500);
    assert_eq!(rt.effective_tx_queue_size(), 512);
    assert_eq!(rt.effective_rx_queue_size(), 1024);

    let sender_port = 51100u16;
    let recv_port = 42100u16;
    let mut t_snd = rt
        .create_send_transport(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, sender_port)),
            1500,
            0x20,
            64,
            Some(8),
            &mut cm,
            None,
        )
        .unwrap();
    let mut t_rcv = rt
        .create_receive_transport(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, recv_port)),
            1500,
            64,
            Some(9),
            &mut cm,
            None,
        )
        .unwrap();

    // Check reserved counter IDs 50..=60 and affinity labels
    let types = all_allocated_counter_types(&rdr);
    for id in 50..=60 {
        assert!(types.contains(&id), "missing EF_VI counter type {id}");
    }
    assert!(!types.iter().any(|&t| !(50..=60).contains(&t)));
    let lbl50 = counter_label_by_type(&rdr, EF_VI_PORT_INFO_TYPE_ID).unwrap();
    assert!(lbl50.contains("affinity=7/8/9") && lbl50.contains("rx: 1/1024 tx: 1/512 1500"));
    let lbl51 = counter_label_by_type(&rdr, EF_VI_TRANSPORT_TYPE_ID).unwrap();
    assert!(lbl51.contains("affinity=8") || lbl51.contains("affinity=9"));

    // 3. Forwarding rule + Discard (55) vs Invalid (56) + TX pool/eagain/error (52/53/54)
    let mut sm = [0u8; SM_HEADER_LENGTH];
    stamp_hdr(&mut sm, HDR_TYPE_SM);
    let mut nak = [0u8; NAK_HEADER_LENGTH];
    stamp_hdr(&mut nak, HDR_TYPE_NAK);
    let mut err = [0u8; ERR_HEADER_LENGTH];
    stamp_hdr(&mut err, HDR_TYPE_ERR);
    let mut rttm = [0u8; RTTM_HEADER_LENGTH];
    stamp_hdr(&mut rttm, HDR_TYPE_RTTM);
    let mut rsp = [0u8; RSP_SETUP_HEADER_LENGTH];
    stamp_hdr(&mut rsp, HDR_TYPE_RSP_SETUP);
    let mut ats_sm = [0u8; SM_HEADER_LENGTH];
    stamp_hdr(&mut ats_sm, HDR_TYPE_ATS_SM);
    let mut data = [0u8; DATA_HEADER_LENGTH + 16];
    stamp_hdr(&mut data, HDR_TYPE_DATA);

    // Warmup
    let now_ns = 10_000_000_000i64;
    assert_eq!(t_rcv.send(&sm, t_snd.local_addr()), sm.len());
    rt.poll_rx(now_ns, should_forward_to_sender);
    let mut got_warm = 0;
    t_snd.poll_recv(&mut |_, _| got_warm += 1);
    assert_eq!(got_warm, 1);

    // Zero-alloc verification on hot path (all 6 control frames forwarded + non-control DATA discarded via 55)
    let mut raw = [0u8; 256];
    let (fwd_cnt, allocs) = measure_allocs(|| {
        for pkt in [&sm[..], &nak[..], &err[..], &rttm[..], &rsp[..], &ats_sm[..]] {
            let n = aeron_driver::transport::l2::encode_udp_ipv4_frame(
                &mut raw,
                [0x02, 0xEF, 0, 0, 0, 1],
                [0x02, 0xEF, 0, 0, 0, 1],
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::LOCALHOST,
                recv_port,
                sender_port,
                0,
                64,
                1,
                pkt,
            )
            .unwrap();
            dev.inject_rx_frame(&raw[..n]);
        }
        // Inject non-control DATA targeting sender -> EF_VI_RX_DISCARD (55)
        let n_bad = aeron_driver::transport::l2::encode_udp_ipv4_frame(
            &mut raw,
            [0x02, 0xEF, 0, 0, 0, 1],
            [0x02, 0xEF, 0, 0, 0, 1],
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            recv_port,
            sender_port,
            0,
            64,
            2,
            &data,
        )
        .unwrap();
        dev.inject_rx_frame(&raw[..n_bad]);

        rt.poll_rx(now_ns, should_forward_to_sender);
        let mut c = 0usize;
        t_snd.poll_recv(&mut |_, _| c += 1);
        c
    });
    assert_eq!(allocs, 0, "EF_VI hot path allocated {allocs} times");
    assert_eq!(fwd_cnt, 6);
    assert_eq!(counter_value_by_type_efvi(&rdr, EF_VI_RX_DISCARD_TYPE_ID), Some(1));

    // Malformed frame & bad IPv4 csum -> EF_VI_RX_INVALID (56)
    dev.inject_rx_frame(&[0xBB; 4]);
    dev.set_inject_corrupt_checksum(true);
    t_snd.send(&data, t_rcv.local_addr());
    dev.set_inject_corrupt_checksum(false);
    rt.poll_rx(now_ns, should_forward_to_sender);
    assert_eq!(counter_value_by_type_efvi(&rdr, EF_VI_RX_INVALID_TYPE_ID), Some(2));

    // NOBUFS (52), EAGAIN (53), TX_ERROR (54)
    rt.tx_pool().set_forced_empty(true);
    assert_eq!(t_snd.send(&data, t_rcv.local_addr()), 0);
    rt.tx_pool().set_forced_empty(false);
    assert_eq!(counter_value_by_type_efvi(&rdr, EF_VI_TX_NOBUFS_TYPE_ID), Some(1));

    dev.set_inject_eagain(true);
    assert_eq!(t_snd.send(&data, t_rcv.local_addr()), 0);
    dev.set_inject_eagain(false);
    assert_eq!(counter_value_by_type_efvi(&rdr, EF_VI_TX_EAGAIN_TYPE_ID), Some(1));

    dev.set_inject_tx_error(true);
    assert_eq!(t_snd.send(&data, t_rcv.local_addr()), 0);
    dev.set_inject_tx_error(false);
    assert_eq!(counter_value_by_type_efvi(&rdr, EF_VI_TX_ERROR_TYPE_ID), Some(1));
    assert!(counter_value_by_type_efvi(&rdr, EF_VI_TX_PKTS_TYPE_ID).unwrap() > 0);
    assert!(counter_value_by_type_efvi(&rdr, EF_VI_TX_BYTES_TYPE_ID).unwrap() > 0);
    assert!(counter_value_by_type_efvi(&rdr, EF_VI_RX_PKTS_TYPE_ID).unwrap() > 0);
    assert!(counter_value_by_type_efvi(&rdr, EF_VI_RX_BYTES_TYPE_ID).unwrap() > 0);

    // Generic Transport contract check + full close & zero RAII leaks
    assert_transport_contract("efvi", t_snd.as_mut(), t_rcv.as_mut(), &mut || {
        rt.poll_rx(now_ns, should_forward_to_sender);
    });
    // Dropping handles resets EF_VI_TRANSPORT_TYPE_ID to 0
    drop(t_snd);
    drop(t_rcv);
    for id in 0..=rdr.max_counter_id() {
        if rdr.get_counter_state(id).ok() == Some(RECORD_ALLOCATED)
            && rdr.get_counter_type_id(id).ok() == Some(EF_VI_TRANSPORT_TYPE_ID)
        {
            assert_eq!(rdr.get_counter_value(id).ok(), Some(0));
        }
    }
    rt.close();
    rt.release_counters(&mut cm);
    assert_eq!(dev.live_counts(), (0, 0, 0, 0, 0));
    assert!(all_allocated_counter_types(&rdr).is_empty());

    // Fail-open CounterAlloc degradation test
    let (_tm, _tv, mut tiny_cm, _trdr) = make_counters_manager(2);
    let mut ca = CounterAlloc::new();
    assert!(ca.alloc_or_degrade(&mut tiny_cm, 50, b"1", "c1").is_some());
    assert!(ca.alloc_or_degrade(&mut tiny_cm, 51, b"2", "c2").is_some());
    assert!(ca.alloc_or_degrade(&mut tiny_cm, 52, b"3", "c3").is_none());
    assert!(ca.is_degraded());
}

#[cfg(all(feature = "efvi", feature = "vma"))]
#[test]
fn seam_04_single_bypass_invariant_coexistence_and_ats_over_efvi_and_vma() {
    // 1. Two bypass providers configured simultaneously on one driver -> Configuration error
    let bad_dir = unique_dir("two-bypass");
    let res = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&bad_dir)
            .set_threading_mode(ThreadingMode::Dedicated)
            .set_conductor_cpu_affinity(Some(1))
            .set_sender_cpu_affinity(Some(2))
            .set_receiver_cpu_affinity(Some(3))
            .set_efvi_config(EfviConfig::default())
            .set_vma_config(VmaConfig::default()),
    );
    assert!(res.is_err());

    // 2. Non-DEDICATED or missing affinity refused for both EF_VI and VMA
    for prov in ["efvi", "vma"] {
        let d = unique_dir(&format!("inv-{prov}"));
        assert!(MediaDriver::launch(
            DriverContext::new()
                .set_aeron_dir(&d)
                .set_threading_mode(ThreadingMode::Shared)
                .set_default_transport_provider(prov),
        )
        .is_err());
    }

    // 3. Coexistence: UDP + EF_VI on one driver (explicit factory required, no silent mock fallback)
    let udp_port = free_udp_port();
    let dir_efvi = unique_dir("coex-efvi");
    let coex_dev = Arc::new(MockEfviDevice::new(0, [0x02, 0xEF, 0, 0, 0, 1], 1500));
    let coex_dev_c = Arc::clone(&coex_dev);
    let drv_efvi = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&dir_efvi)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Dedicated)
            .set_conductor_cpu_affinity(Some(1))
            .set_sender_cpu_affinity(Some(2))
            .set_receiver_cpu_affinity(Some(3))
            .set_default_transport_provider("udp")
            .set_efvi_config(EfviConfig::default())
            .set_efvi_device_factory(Arc::new(move |_| {
                Ok(Arc::clone(&coex_dev_c) as Arc<dyn EfviDevice>)
            })),
    )
    .unwrap();
    let cli_e = connect_client(&dir_efvi);
    assert!(cli_e
        .add_publication("aeron:udp?endpoint=[::1]:40123|transport=efvi", 1)
        .is_err());
    assert!(cli_e
        .add_publication("aeron:udp?endpoint=224.0.1.1:40123|transport=efvi", 1)
        .is_err());
    assert!(cli_e
        .add_publication("aeron:udp?endpoint=127.0.0.1:40123|transport=efvi|port-id=99", 1)
        .is_err());
    // Unicast bypass MDC + MDS endpoint destination validation
    let mdc_pub = cli_e
        .add_publication("aeron:udp?control=127.0.0.1:42210|control-mode=manual|transport=efvi", 13)
        .unwrap();
    assert!(mdc_pub
        .add_destination("aeron:udp?endpoint=[::1]:42211")
        .is_err());
    assert!(mdc_pub
        .add_destination("aeron:udp?endpoint=127.0.0.1:42211|transport=udp")
        .is_err());
    assert!(mdc_pub
        .add_destination("aeron:udp?endpoint=127.0.0.1:42211|transport=efvi")
        .is_ok());
    let mds_sub = cli_e
        .add_subscription("aeron:udp?control-mode=manual|transport=efvi", 14)
        .unwrap();
    assert!(mds_sub
        .add_destination("aeron:udp?endpoint=127.0.0.1:42212|transport=udp")
        .is_err());
    assert!(mds_sub
        .add_destination("aeron:udp?endpoint=127.0.0.1:42212|transport=efvi")
        .is_ok());
    drop(mdc_pub);
    drop(mds_sub);

    // Manual control-mode WITH explicit endpoint still binds primary EF_VI receive transport
    let mds_explicit_ch = "aeron:udp?endpoint=127.0.0.1:42215|control-mode=manual|transport=efvi";
    let mds_exp_sub = cli_e.add_subscription(mds_explicit_ch, 15).unwrap();
    let mds_exp_pub = cli_e
        .add_publication("aeron:udp?endpoint=127.0.0.1:42215|transport=efvi", 15)
        .unwrap();
    assert!(wait_until(Duration::from_secs(3), || {
        mds_exp_pub.is_connected() && mds_exp_sub.is_connected()
    }));
    let (mut sent_exp, mut got_exp) = (false, false);
    assert!(wait_until(Duration::from_secs(2), || {
        if !sent_exp && mds_exp_pub.offer(b"mds-explicit-ok").is_ok() {
            sent_exp = true;
        }
        mds_exp_sub.poll(
            |b, _| {
                if b == b"mds-explicit-ok" {
                    got_exp = true;
                }
            },
            8,
        );
        got_exp
    }));
    drop(mds_exp_pub);
    drop(mds_exp_sub);

    let u_ch = format!("aeron:udp?endpoint=127.0.0.1:{udp_port}|transport=udp");
    let e_ch = "aeron:udp?endpoint=127.0.0.1:42200|transport=efvi";
    let pe_u = cli_e.add_publication(&u_ch, 11).unwrap();
    let se_u = cli_e.add_subscription(&u_ch, 11).unwrap();
    let pe_e = cli_e.add_publication(e_ch, 12).unwrap();
    let se_e = cli_e.add_subscription(e_ch, 12).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pe_u.is_connected() && se_u.is_connected() && pe_e.is_connected() && se_e.is_connected()
    }));
    let (mut su, mut se, mut gu, mut ge) = (false, false, false, false);
    assert!(wait_until(Duration::from_secs(3), || {
        if !su && pe_u.offer(b"udp-ok").is_ok() { su = true; }
        if !se && pe_e.offer(b"efvi-ok").is_ok() { se = true; }
        se_u.poll(|b, _| if b == b"udp-ok" { gu = true; }, 8);
        se_e.poll(|b, _| if b == b"efvi-ok" { ge = true; }, 8);
        gu && ge
    }));
    drop(pe_u);
    drop(se_u);
    drop(pe_e);
    drop(se_e);
    drop(cli_e);
    drop(drv_efvi);

#[cfg(all(feature = "efvi", feature = "vma", feature = "ats"))]
    {
    // 4. Hybrid PQC ATS live roundtrip over BOTH MockEfviSwitch (mtu=9000) and MockVmaHub (mtu=9000)
    let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
    let sk_rx = IdentityPrivateKey::generate_ml_dsa_87();
    let pk_tx = sk_tx.public_key();
    let pk_rx = sk_rx.public_key();

    // 4a. EF_VI ATS roundtrip
    let ef_sw = MockEfviSwitch::new();
    let ep_a = ef_sw.add_port(0, [0x02, 0xEF, 0, 0, 0, 0xA1], 9000);
    let ep_b = ef_sw.add_port(1, [0x02, 0xEF, 0, 0, 0, 0xB2], 9000);
    let cfg_ea = EfviConfig {
        src_ipv4: Ipv4Addr::new(10, 2, 0, 1),
        src_mac: [0x02, 0xEF, 0, 0, 0, 0xA1],
        mtu: 9000,
        ..Default::default()
    };
    let cfg_eb = EfviConfig {
        src_ipv4: Ipv4Addr::new(10, 2, 0, 2),
        src_mac: [0x02, 0xEF, 0, 0, 0, 0xB2],
        mtu: 9000,
        ..Default::default()
    };
    let da = unique_dir("efvi-ats-a");
    let db = unique_dir("efvi-ats-b");
    let drv_ea = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&da)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Dedicated)
            .set_conductor_cpu_affinity(Some(1))
            .set_sender_cpu_affinity(Some(2))
            .set_receiver_cpu_affinity(Some(3))
            .set_outgoing_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
            .set_incoming_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
            .set_ats_config(
                AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_tx.clone(), vec![pk_rx.clone()])
                    .unwrap(),
            )
            .set_default_transport_provider("efvi")
            .set_efvi_config(cfg_ea)
            .set_efvi_device_factory(Arc::new(move |_| Ok(Arc::clone(&ep_a) as Arc<dyn EfviDevice>))),
    )
    .unwrap();
    let drv_eb = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&db)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Dedicated)
            .set_conductor_cpu_affinity(Some(4))
            .set_sender_cpu_affinity(Some(5))
            .set_receiver_cpu_affinity(Some(6))
            .set_outgoing_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
            .set_incoming_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
            .set_ats_config(
                AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx.clone(), vec![pk_tx.clone()])
                    .unwrap(),
            )
            .set_default_transport_provider("efvi")
            .set_efvi_config(cfg_eb)
            .set_efvi_device_factory(Arc::new(move |_| Ok(Arc::clone(&ep_b) as Arc<dyn EfviDevice>))),
    )
    .unwrap();
    let ce_a = connect_client(&da);
    let ce_b = connect_client(&db);
    let ch_efvi_ats = "aeron:udp?endpoint=10.2.0.2:42300|ats=true|transport=efvi";
    let pea = ce_a.add_publication(ch_efvi_ats, 41).unwrap();
    let seb = ce_b.add_subscription(ch_efvi_ats, 41).unwrap();
    assert!(wait_until(Duration::from_secs(5), || pea.is_connected() && seb.is_connected()));
    let (mut sent_ea, mut got_ea) = (false, false);
    assert!(wait_until(Duration::from_secs(3), || {
        if !sent_ea && pea.offer(b"ATS_OVER_EFVI_OK").is_ok() { sent_ea = true; }
        seb.poll(|b, _| if b == b"ATS_OVER_EFVI_OK" { got_ea = true; }, 8);
        got_ea
    }));
    drop(pea);
    drop(seb);
    drop(ce_a);
    drop(ce_b);
    drop(drv_ea);
    drop(drv_eb);

    // 4b. VMA ATS roundtrip
    let vma_hub = MockVmaHub::new(9000);
    let vma_cfg_a = VmaConfig {
        src_ipv4: Ipv4Addr::new(10, 3, 0, 1),
        mtu: 9000,
        ..Default::default()
    };
    let vma_cfg_b = VmaConfig {
        src_ipv4: Ipv4Addr::new(10, 3, 0, 2),
        mtu: 9000,
        ..Default::default()
    };
    let dva = unique_dir("vma-ats-a");
    let dvb = unique_dir("vma-ats-b");
    let drv_va = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&dva)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Dedicated)
            .set_conductor_cpu_affinity(Some(1))
            .set_sender_cpu_affinity(Some(2))
            .set_receiver_cpu_affinity(Some(3))
            .set_outgoing_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
            .set_incoming_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
            .set_ats_config(AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_tx, vec![pk_rx]).unwrap())
            .set_default_transport_provider("vma")
            .set_vma_config(vma_cfg_a)
            .set_vma_socket_factory(vma_hub.factory()),
    )
    .unwrap();
    let drv_vb = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&dvb)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Dedicated)
            .set_conductor_cpu_affinity(Some(4))
            .set_sender_cpu_affinity(Some(5))
            .set_receiver_cpu_affinity(Some(6))
            .set_outgoing_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
            .set_incoming_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
            .set_ats_config(AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx, vec![pk_tx]).unwrap())
            .set_default_transport_provider("vma")
            .set_vma_config(vma_cfg_b)
            .set_vma_socket_factory(vma_hub.factory()),
    )
    .unwrap();
    let cva = connect_client(&dva);
    let cvb = connect_client(&dvb);
    let ch_vma_ats = "aeron:udp?endpoint=10.3.0.2:43300|ats=true|transport=vma";
    let pva = cva.add_publication(ch_vma_ats, 51).unwrap();
    let svb = cvb.add_subscription(ch_vma_ats, 51).unwrap();
    assert!(wait_until(Duration::from_secs(5), || pva.is_connected() && svb.is_connected()));
    let (mut sent_va, mut got_va) = (false, false);
    assert!(wait_until(Duration::from_secs(3), || {
        if !sent_va && pva.offer(b"ATS_OVER_VMA_OK").is_ok() { sent_va = true; }
        svb.poll(|b, _| if b == b"ATS_OVER_VMA_OK" { got_va = true; }, 8);
        got_va
    }));

    drop(pva);
    drop(svb);
    drop(cva);
    drop(cvb);
    drop(drv_va);
    drop(drv_vb);
    }
}

#[cfg(feature = "efvi")]
#[test]
fn seam_05_efvi_no_silent_mock_dma_alignment_and_queued_arp() {
    // 1. None device_factory fails loudly
    let (_m, _v, mut cm, _rdr) = make_counters_manager(32);
    assert!(EfviRuntime::open(EfviConfig::default(), None, &mut cm, (1, 2, 3)).is_err());

    // 2. Config rejects invalid src_ipv4 and rx_ring_size
    assert!(EfviConfig {
        src_ipv4: Ipv4Addr::UNSPECIFIED,
        ..Default::default()
    }
    .validate()
    .is_err());
    assert!(EfviConfig {
        src_ipv4: Ipv4Addr::BROADCAST,
        ..Default::default()
    }
    .validate()
    .is_err());
    assert!(EfviConfig {
        rx_ring_size: usize::MAX,
        ..Default::default()
    }
    .validate()
    .is_err());

    // 3. Page-aligned DMA backing + RX-queued ARP reply flushed by poll_sender_rx
    let sw = aeron_driver::transport::efvi::MockEfviSwitch::new();
    let mac_a = [0x02, 0xEF, 0, 0, 0, 0x21];
    let mac_b = [0x02, 0xEF, 0, 0, 0, 0x22];
    let dev_a = sw.add_port(0, mac_a, 1500);
    let dev_b = sw.add_port(1, mac_b, 1500);

    let cfg_a = EfviConfig {
        src_ipv4: Ipv4Addr::new(10, 8, 0, 1),
        src_mac: mac_a,
        ..Default::default()
    };
    let dev_a_c = Arc::clone(&dev_a);
    let rt_a = EfviRuntime::open(
        cfg_a,
        Some(Arc::new(move |_| Ok(Arc::clone(&dev_a_c) as Arc<dyn EfviDevice>))),
        &mut cm,
        (1, 2, 3),
    )
    .unwrap();
    let (ptr_addr, dma_len) = rt_a.dma_backing_info();
    let page_sz = agrona::io_util::IoUtil::page_size().max(4096);
    assert_eq!(ptr_addr % page_sz, 0, "DMA ptr must be page-aligned");
    assert_eq!(dma_len % page_sz, 0, "DMA len must be page multiple");

    // Peer B sends ARP request for A (10.8.0.1)
    let mut arp_req = [0u8; 64];
    let req_len = aeron_driver::transport::l2::encode_arp_frame(
        &mut arp_req,
        [0xFF; 6],
        mac_b,
        aeron_driver::transport::l2::ArpPacket {
            oper: aeron_driver::transport::l2::ARP_OP_REQUEST,
            sha: mac_b,
            spa: Ipv4Addr::new(10, 8, 0, 2),
            tha: [0; 6],
            tpa: Ipv4Addr::new(10, 8, 0, 1),
        },
    )
    .unwrap();
    assert_eq!(dev_b.transmit(&arp_req[..req_len]), aeron_driver::transport::efvi::EfviTxResult::Sent);

    // poll_rx queues the reply rather than transmitting directly from Receiver thread
    assert_eq!(rt_a.poll_rx(100, should_forward_to_sender), 1);
    let mut tmp = [
        aeron_driver::transport::efvi::EfviRxSlot::new(),
        aeron_driver::transport::efvi::EfviRxSlot::new(),
    ];
    assert_eq!(dev_b.poll_events(&mut tmp), 0);
    // Sender thread flushes queued ARP reply
    assert_eq!(rt_a.poll_sender_rx(101), 1);
    assert_eq!(dev_b.poll_events(&mut tmp), 1);
    rt_a.close();
}

#[cfg(feature = "vma")]
#[test]
fn seam_06_vma_validation_and_clamped_mtu() {
    assert!(VmaConfig {
        src_ipv4: Ipv4Addr::UNSPECIFIED,
        ..Default::default()
    }
    .validate()
    .is_err());
    assert!(VmaConfig {
        src_ipv4: Ipv4Addr::new(224, 0, 0, 1),
        ..Default::default()
    }
    .validate()
    .is_err());

    let hub = MockVmaHub::new(1472);
    let cfg = VmaConfig {
        src_ipv4: Ipv4Addr::LOCALHOST,
        mtu: 9000,
        ..Default::default()
    };
    let dir = unique_dir("vma-clamped");
    let drv = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&dir)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Dedicated)
            .set_conductor_cpu_affinity(Some(1))
            .set_sender_cpu_affinity(Some(2))
            .set_receiver_cpu_affinity(Some(3))
            .set_default_transport_provider("vma")
            .set_vma_config(cfg)
            .set_vma_socket_factory(hub.factory()),
    )
    .unwrap();
    let cli = connect_client(&dir);
    let p = cli
        .add_publication("aeron:udp?endpoint=127.0.0.1:43900|mtu=8192|transport=vma", 77)
        .unwrap();
    assert!(p.max_payload_length() <= 1472);
    drop(p);
    drop(cli);
    drop(drv);
}
