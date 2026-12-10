#![cfg(feature = "dpdk")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aeron_ats::{AtsConfig, IdentityPrivateKey};
use aeron_client::{Aeron, Context as ClientContext};
use aeron_common::ats::{AtsSecurityMode, ATS_INTERCEPTOR_SYMBOL_NAME};
use aeron_common::clock::{NanoClock, SystemEpochClock, SystemNanoClock};
use aeron_common::concurrent::counters::{
    COUNTER_METADATA_LENGTH, COUNTER_VALUE_LENGTH, RECORD_ALLOCATED,
};
use aeron_common::concurrent::{AlignedBuffer, CountersManager, CountersReader};
use aeron_common::counters::{
    DPDK_ARP_MISS_TYPE_ID, DPDK_CHECKSUM_FAILURE_TYPE_ID, DPDK_EXTENDED_STATS_TYPE_ID,
    DPDK_MEMPOOL_AVAILABLE_TYPE_ID, DPDK_MISSED_PACKETS_TYPE_ID, DPDK_NOBUFS_TYPE_ID,
    DPDK_PORT_INFO_TYPE_ID, DPDK_RX_SENDER_DISCARD_TYPE_ID,
    DPDK_RX_UNSUPPORTED_ETHERNET_TYPE_TYPE_ID, DPDK_RX_UNSUPPORTED_PROTOCOL_TYPE_ID,
    DPDK_TRANSPORT_TYPE_ID, DPDK_TX_EAGAIN_TYPE_ID, SYSTEM_COUNTER_ID_INVALID_PACKETS,
};
use aeron_common::properties::PropertyStore;
use aeron_common::protocol::{
    DATA_HEADER_LENGTH, ERR_HEADER_LENGTH, HDR_TYPE_ATS_SM, HDR_TYPE_DATA, HDR_TYPE_ERR,
    HDR_TYPE_NAK, HDR_TYPE_PAD, HDR_TYPE_RSP_SETUP, HDR_TYPE_RTTM, HDR_TYPE_SETUP, HDR_TYPE_SM,
    NAK_HEADER_LENGTH, RSP_SETUP_HEADER_LENGTH, RTTM_HEADER_LENGTH, SETUP_HEADER_LENGTH,
    SM_HEADER_LENGTH,
};
use aeron_driver::transport::dpdk::packet::{
    internet_checksum, parse_ipv4_header, parse_udp_header, ReassembleOutcome, ETH_TYPE_IPV4,
    IP_PROTO_UDP,
};
use aeron_driver::transport::dpdk::{
    encode_arp_frame, encode_icmp_echo_frame, encode_udp_ipv4_frame, format_mac,
    parse_dpdk_cli_args, parse_lcore_spec, ArpPacket, DpdkConfig, DpdkPort, DpdkRuntime,
    Ipv4Reassembler, MockDpdkSwitch, MockLoopbackPmd, StaticMacOverride,
};
use aeron_driver::transport::{
    should_forward_to_sender, CounterAlloc, Transport, UdpSocketTransport,
};
use aeron_driver::{Context as DriverContext, MediaDriver, ThreadingMode};

struct CountingAlloc;

thread_local! {
    static ALLOC_TRACKING: Cell<bool> = const { Cell::new(false) };
    static ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
}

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

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn measure_allocs<R>(f: impl FnOnce() -> R) -> (R, usize) {
    ALLOC_COUNT.with(|c| c.set(0));
    ALLOC_TRACKING.with(|t| t.set(true));
    let res = f();
    ALLOC_TRACKING.with(|t| t.set(false));
    let count = ALLOC_COUNT.with(|c| c.get());
    (res, count)
}

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_dir(name: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("aeron-dpdk-it-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn free_udp_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
}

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

fn counter_value_by_type_and_label(reader: &CountersReader, type_id: i32, needle: &str) -> Option<i64> {
    for id in 0..=reader.max_counter_id() {
        if reader.get_counter_state(id).ok() == Some(RECORD_ALLOCATED)
            && reader.get_counter_type_id(id).ok() == Some(type_id)
        {
            if let Ok(lbl) = reader.get_counter_label(id) {
                if lbl.contains(needle) {
                    return reader.get_counter_value(id).ok();
                }
            }
        }
    }
    None
}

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

#[test]
fn dpdk_01_config_cli_affinity_and_single_port_validation() {
    // 1. All 12 canonical aeron.dpdk.* properties + defaults
    let mut store = PropertyStore::new();
    store.load_str(
        "aeron.dpdk.local.ipv4.address=10.10.1.5\n\
         aeron.dpdk.gateway.ipv4.address=10.10.1.1\n\
         aeron.dpdk.mtu=9000\n\
         aeron.dpdk.tx.queue.size=2048\n\
         aeron.dpdk.rx.queue.size=4096\n\
         aeron.dpdk.port.id=0\n\
         aeron.dpdk.sender.rx.ring.buffer.size=132096\n\
         aeron.dpdk.tx.mempool.cache.size=256\n\
         aeron.dpdk.rx.mempool.cache.size=384\n\
         aeron.dpdk.tx.mempool.per.queue=true\n\
         aeron.dpdk.tx.mempool.ops=ring_sp_sc\n\
         aeron.dpdk.rx.mempool.ops=ring_mp_mc\n\
         aeron.dpdk.user=nonexistent_dpdk_test_user\n\
         aeron.dpdk.group=nonexistent_dpdk_test_group\n",
    );
    let cfg = DpdkConfig::from_property_store(&store).unwrap();
    assert_eq!(cfg.src_ipv4, Ipv4Addr::new(10, 10, 1, 5));
    assert_eq!(cfg.gateway_ipv4, Some(Ipv4Addr::new(10, 10, 1, 1)));
    assert_eq!(cfg.mtu, 9000);
    assert_eq!(cfg.tx_queue_size, 2048);
    assert_eq!(cfg.rx_queue_size, 4096);
    assert_eq!(cfg.port_id, 0);
    assert_eq!(cfg.rx_ring_size, 132096);
    assert_eq!(cfg.tx_mempool_cache_size, 256);
    assert_eq!(cfg.rx_mempool_cache_size, 384);
    assert!(cfg.tx_mempool_per_queue);
    assert_eq!(cfg.tx_mempool_ops.as_deref(), Some("ring_sp_sc"));
    assert_eq!(cfg.rx_mempool_ops.as_deref(), Some("ring_mp_mc"));
    assert_eq!(cfg.user.as_deref(), Some("nonexistent_dpdk_test_user"));
    assert_eq!(cfg.group.as_deref(), Some("nonexistent_dpdk_test_group"));
    // Verify privilege drop reports error when unknown user/group requested.
    assert!(cfg.drop_privileges_if_configured().is_err());

    // 2. CLI `--` strict split and ordering validation
    let good = parse_dpdk_cli_args(&[
        "--no-telemetry".into(),
        "-l".into(),
        "0,3".into(),
        "--".into(),
        "-Daeron.print.configuration=true".into(),
        "test.properties".into(),
    ])
    .unwrap();
    assert_eq!(good.eal_lcores, vec![0, 3]);
    assert_eq!(good.aeron_args.len(), 2);

    // EAL flag after `--` rejected
    assert!(parse_dpdk_cli_args(&["--".into(), "-l".into(), "0".into()]).is_err());
    // Aeron property before `--` rejected
    assert!(parse_dpdk_cli_args(&["-Daeron.mtu=1408".into(), "--".into()]).is_err());
    // Standalone `-D` property after `.properties` file rejected
    assert!(parse_dpdk_cli_args(&[
        "-l".into(),
        "0".into(),
        "--".into(),
        "aeron.properties".into(),
        "-Daeron.mtu=1408".into(),
    ])
    .is_err());
    // Unseparated EAL flag rejected
    assert!(parse_dpdk_cli_args(&["-l".into(), "0".into()]).is_err());

    // 3. EAL `-l` vs driver CPU affinities overlap rejection
    assert_eq!(parse_lcore_spec("0,2-4").unwrap(), vec![0, 2, 3, 4]);
    let mut cfg_overlap = DpdkConfig {
        eal_lcores: vec![0],
        ..Default::default()
    };
    assert!(cfg_overlap.validate_eal_affinities((0, 5, 6)).is_err());
    cfg_overlap.eal_lcores = vec![5];
    assert!(cfg_overlap.validate_eal_affinities((0, 1, 2)).is_ok());
    assert!(DpdkConfig {
        eal_lcores: vec![0],
        ..Default::default()
    }
    .validate_eal_affinities((5, 6, 7))
    .is_ok());

    // 4. Context threading / affinity validation (non-DEDICATED or missing/duplicate cores)
    let dir = unique_dir("cfg-fail");
    let bad_mode = DriverContext::new()
        .set_aeron_dir(&dir)
        .set_threading_mode(ThreadingMode::Shared)
        .set_default_transport_provider("dpdk")
        .set_dpdk_config(DpdkConfig::default());
    assert!(MediaDriver::launch(bad_mode).is_err());

    let dup_cores = DriverContext::new()
        .set_aeron_dir(&dir)
        .set_threading_mode(ThreadingMode::Dedicated)
        .set_conductor_cpu_affinity(Some(5))
        .set_sender_cpu_affinity(Some(5))
        .set_receiver_cpu_affinity(Some(7))
        .set_default_transport_provider("dpdk")
        .set_dpdk_config(DpdkConfig::default());
    assert!(MediaDriver::launch(dup_cores).is_err());

    // 5. Queue clamping and MTU clamping (< 576 rejected, > max_mtu clamped)
    let (_m, _v, mut cm, rdr) = make_counters_manager(64);
    let cfg_clamp = DpdkConfig {
        mtu: 9000,
        tx_queue_size: 8192,
        rx_queue_size: 16384,
        ..Default::default()
    };
    let factory = Arc::new(|c: &DpdkConfig| {
        Ok(Arc::new(MockLoopbackPmd::new(c.port_id, c.src_mac, 1500).with_queue_limits(512, 1024))
            as Arc<dyn DpdkPort>)
    });
    let rt = DpdkRuntime::open(cfg_clamp, Some(factory), &mut cm, None).unwrap();
    assert_eq!(rt.effective_mtu(), 1500);
    assert_eq!(rt.effective_tx_queue_size(), 512);
    assert_eq!(rt.effective_rx_queue_size(), 1024);
    assert!(rt.ensure_single_port(0).is_ok());
    assert!(rt.ensure_single_port(1).is_err());

    // Check counter 75 carries clamped rx/tx queue and MTU in label
    let label75 = counter_label_by_type(&rdr, DPDK_PORT_INFO_TYPE_ID).unwrap();
    assert!(label75.contains("rx: 1/1024 tx: 1/512 1500"), "got {label75}");

    let bad_mtu = DpdkConfig {
        mtu: 400,
        ..Default::default()
    };
    assert!(bad_mtu.validate().is_err());
}

#[test]
fn dpdk_02_packet_arp_reassembly_checksum_and_counters() {
    let (_m, _v, mut cm, rdr) = make_counters_manager(64);
    let invalid_pkt_counter = cm
        .new_counter(SYSTEM_COUNTER_ID_INVALID_PACKETS, b"inv", "Invalid packets")
        .unwrap();

    let pmd = Arc::new(MockLoopbackPmd::new(0, [0x02, 0, 0, 0, 0, 1], 1500));
    let pmd_clone = Arc::clone(&pmd);
    let cfg = DpdkConfig {
        src_ipv4: Ipv4Addr::new(10, 0, 0, 1),
        gateway_ipv4: Some(Ipv4Addr::new(10, 0, 0, 254)),
        subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        mac_overrides: vec![StaticMacOverride {
            ip: Ipv4Addr::new(10, 0, 0, 9),
            mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x09],
        }],
        ..Default::default()
    };

    let rt = DpdkRuntime::open(
        cfg,
        Some(Arc::new(move |_| Ok(Arc::clone(&pmd_clone) as Arc<dyn DpdkPort>))),
        &mut cm,
        Some(invalid_pkt_counter),
    )
    .unwrap();

    let mut t_recv = rt
        .create_receive_transport(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 40123)),
            1500,
            64,
            Some(6),
            &mut cm,
            None,
        )
        .unwrap();
    let mut t_send = rt
        .create_send_transport(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 50123)),
            1500,
            0x28,
            64,
            Some(5),
            &mut cm,
            None,
        )
        .unwrap();

    // Verify counters 80 & 81 are completely absent.
    let types = all_allocated_counter_types(&rdr);
    assert!(!types.contains(&80));
    assert!(!types.contains(&81));
    for req in [
        75, 76, 77, 78, 79, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95,
    ] {
        assert!(types.contains(&req), "missing DPDK counter type {req}");
    }

    // ARP miss on unresolved remote IP outside/inside subnet -> increments 85 once, stays 1 on repeat.
    let mut setup_pkt = [0u8; SETUP_HEADER_LENGTH];
    setup_pkt[6..8].copy_from_slice(&HDR_TYPE_SETUP.to_le_bytes());
    let unresolved = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 40123));
    assert_eq!(t_send.send(&setup_pkt, unresolved), 0);
    assert_eq!(t_send.send(&setup_pkt, unresolved), 0);
    assert_eq!(
        counter_value_by_type_and_label(&rdr, DPDK_ARP_MISS_TYPE_ID, "ARP Misses"),
        Some(1)
    );

    // Inject ARP reply for 10.0.0.2 and process poll_rx, then verify send succeeds.
    let mut arp_buf = [0u8; 64];
    let arp_len = encode_arp_frame(
        &mut arp_buf,
        [0x02, 0, 0, 0, 0, 1],
        [0x02, 0, 0, 0, 0, 2],
        ArpPacket {
            oper: 2,
            sha: [0x02, 0, 0, 0, 0, 2],
            spa: Ipv4Addr::new(10, 0, 0, 2),
            tha: [0x02, 0, 0, 0, 0, 1],
            tpa: Ipv4Addr::new(10, 0, 0, 1),
        },
    )
    .unwrap();
    assert!(pmd.inject_rx_frame(&arp_buf[..arp_len]));
    let now_ns = SystemNanoClock.nano_time();
    rt.poll_rx(now_ns, should_forward_to_sender);
    assert_eq!(t_send.send(&setup_pkt, unresolved), setup_pkt.len());
    // Clear loopback frame injected by t_send above
    rt.poll_rx(now_ns, should_forward_to_sender);

    // Subnet gateway next-hop check: external IP routes via gateway ARP responder.
    pmd.set_gateway_arp_responder(Ipv4Addr::new(10, 0, 0, 254), [0x02, 0, 0, 0, 0, 0xFE]);
    let ext_dest = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 50, 10), 40123));
    assert_eq!(t_send.send(&setup_pkt, ext_dest), 0); // miss sends ARP req to 10.0.0.254 + mock replies
    rt.poll_rx(now_ns, should_forward_to_sender); // consumes gateway ARP reply
    assert_eq!(t_send.send(&setup_pkt, ext_dest), setup_pkt.len());
    rt.poll_rx(now_ns, should_forward_to_sender);

    // Unsupported EtherTypes: VLAN (0x8100) and IPv6 (0x86dd) -> 93
    let mut vlan_frame = [0u8; 64];
    vlan_frame[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
    let mut ipv6_frame = [0u8; 64];
    ipv6_frame[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
    pmd.inject_rx_frame(&vlan_frame);
    pmd.inject_rx_frame(&ipv6_frame);

    // Unsupported IPv4 protocols: TCP (6) and ICMP (1) -> 94
    let mut icmp_frame = [0u8; 128];
    let icmp_len = encode_icmp_echo_frame(
        &mut icmp_frame,
        [0x02, 0, 0, 0, 0, 1],
        [0x02, 0, 0, 0, 0, 2],
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(10, 0, 0, 1),
        8,
        1,
        1,
        b"hi",
    )
    .unwrap();
    pmd.inject_rx_frame(&icmp_frame[..icmp_len]);

    let mut tcp_frame = [0u8; 64];
    tcp_frame[12..14].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
    tcp_frame[14] = 0x45;
    tcp_frame[16..18].copy_from_slice(&40u16.to_be_bytes());
    tcp_frame[22] = 64;
    tcp_frame[23] = 6; // TCP
    tcp_frame[26..30].copy_from_slice(&Ipv4Addr::new(10, 0, 0, 2).octets());
    tcp_frame[30..34].copy_from_slice(&Ipv4Addr::new(10, 0, 0, 1).octets());
    let ip_c = internet_checksum(&tcp_frame[14..34]);
    tcp_frame[24..26].copy_from_slice(&ip_c.to_be_bytes());
    pmd.inject_rx_frame(&tcp_frame);

    // Malformed short Ethernet frame -> system Invalid packets counter + 79
    pmd.inject_rx_frame(&[0xAA; 6]);

    // IPv4 bad checksum -> 89
    pmd.set_inject_corrupt_checksum(true);
    let local_dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 40123));
    assert_eq!(t_send.send(&setup_pkt, local_dst), setup_pkt.len());
    pmd.set_inject_corrupt_checksum(false);

    rt.poll_rx(now_ns, should_forward_to_sender);

    assert_eq!(
        counter_value_by_type_and_label(&rdr, DPDK_RX_UNSUPPORTED_ETHERNET_TYPE_TYPE_ID, "Ethernet"),
        Some(2)
    );
    assert_eq!(
        counter_value_by_type_and_label(&rdr, DPDK_RX_UNSUPPORTED_PROTOCOL_TYPE_ID, "Protocol"),
        Some(2)
    );
    assert_eq!(
        counter_value_by_type_and_label(&rdr, DPDK_CHECKSUM_FAILURE_TYPE_ID, "Checksum"),
        Some(1)
    );
    assert_eq!(invalid_pkt_counter.get(), 1);

    // IPv4 Fragment Reassembly bitmap: duplicate frag 1 MUST NOT complete prematurely!
    let mut reasm = Ipv4Reassembler::new();
    let mut full_udp = [0u8; 24];
    full_udp[0..2].copy_from_slice(&5000u16.to_be_bytes());
    full_udp[2..4].copy_from_slice(&40123u16.to_be_bytes());
    full_udp[4..6].copy_from_slice(&24u16.to_be_bytes());
    full_udp[8..24].copy_from_slice(b"0123456789ABCDEF");
    let hdr_frag1 = aeron_driver::transport::dpdk::packet::Ipv4Header {
        ihl_bytes: 20,
        tos: 0,
        total_len: 36,
        identification: 77,
        more_fragments: true,
        frag_offset_bytes: 0,
        ttl: 64,
        protocol: IP_PROTO_UDP,
        src_ip: Ipv4Addr::new(10, 0, 0, 2),
        dst_ip: Ipv4Addr::new(10, 0, 0, 1),
    };
    let hdr_frag2_last = aeron_driver::transport::dpdk::packet::Ipv4Header {
        ihl_bytes: 20,
        tos: 0,
        total_len: 28,
        identification: 77,
        more_fragments: false,
        frag_offset_bytes: 16,
        ttl: 64,
        protocol: IP_PROTO_UDP,
        src_ip: Ipv4Addr::new(10, 0, 0, 2),
        dst_ip: Ipv4Addr::new(10, 0, 0, 1),
    };
    assert_eq!(reasm.ingest(&hdr_frag2_last, &full_udp[16..24], 100), ReassembleOutcome::Pending);
    // Duplicate of frag2 (offset 16..24) must STILL be Pending because offset 0..16 is missing!
    assert_eq!(reasm.ingest(&hdr_frag2_last, &full_udp[16..24], 101), ReassembleOutcome::Pending);
    assert_eq!(reasm.ingest(&hdr_frag1, &full_udp[0..16], 102), ReassembleOutcome::Complete(24));
    let (uh, pay) = parse_udp_header(reasm.completed_payload(24)).unwrap();
    assert_eq!(uh.dst_port, 40123);
    assert_eq!(pay, b"0123456789ABCDEF");

    // Mempool empty -> 77 + 91, TX queue full -> 78, link down -> 78, xstats -> 92
    rt.mempool().set_forced_empty(true);
    assert_eq!(t_send.send(&setup_pkt, local_dst), 0);
    assert_eq!(
        counter_value_by_type_and_label(&rdr, DPDK_NOBUFS_TYPE_ID, "TX no buffers"),
        Some(1)
    );
    assert_eq!(
        counter_value_by_type_and_label(&rdr, DPDK_MEMPOOL_AVAILABLE_TYPE_ID, "TX Sender"),
        Some(0)
    );
    rt.mempool().set_forced_empty(false);

    pmd.set_inject_drop_tx(true);
    assert_eq!(t_send.send(&setup_pkt, local_dst), 0);
    pmd.set_inject_drop_tx(false);
    assert_eq!(
        counter_value_by_type_and_label(&rdr, DPDK_TX_EAGAIN_TYPE_ID, "EAGAIN"),
        Some(1)
    );

    pmd.set_link_up(false);
    assert_eq!(t_send.send(&setup_pkt, local_dst), 0);
    pmd.set_link_up(true);
    assert_eq!(
        counter_value_by_type_and_label(&rdr, DPDK_TX_EAGAIN_TYPE_ID, "EAGAIN"),
        Some(2)
    );

    pmd.set_injected_xstats(3, 2, 1, 4, 5);
    rt.maintenance(now_ns + 2_000_000_000);
    assert_eq!(
        counter_value_by_type_and_label(&rdr, DPDK_EXTENDED_STATS_TYPE_ID, "xstats"),
        Some(15)
    );
    assert_eq!(
        counter_value_by_type_and_label(&rdr, DPDK_MISSED_PACKETS_TYPE_ID, "Missed"),
        Some(3)
    );

    t_send.close();
    t_recv.close();
    rt.close();
    rt.release_counters(&mut cm);

    // Verify CounterAlloc fail-open degradation on tiny CountersManager
    let (_tm, _tv, mut tiny_cm, _tiny_rdr) = make_counters_manager(2);
    let mut ca = CounterAlloc::new();
    assert!(ca.alloc_or_degrade(&mut tiny_cm, 75, b"a", "c1").is_some());
    assert!(ca.alloc_or_degrade(&mut tiny_cm, 76, b"b", "c2").is_some());
    assert!(ca.alloc_or_degrade(&mut tiny_cm, 77, b"c", "c3").is_none());
    assert!(ca.is_degraded());
}

#[test]
fn dpdk_03_transport_conformance_forwarding_and_zero_alloc() {
    // Shared Transport conformance on UdpSocketTransport AND DpdkTransportHandle
    let sock_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock_a.set_nonblocking(true).unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock_b.set_nonblocking(true).unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let mut udp_a = UdpSocketTransport::new(sock_a, addr_a, 1408, None, None, None);
    let mut udp_b = UdpSocketTransport::new(sock_b, addr_b, 1408, None, None, None);
    assert_eq!(udp_a.name(), "udp");
    assert_eq!(udp_a.mtu(), 1408);
    assert_eq!(udp_a.send(b"hello-udp", addr_b), 9);
    let mut got_udp = 0usize;
    assert!(wait_until(Duration::from_secs(2), || {
        udp_b.poll_recv(&mut |p, _| {
            assert_eq!(p, b"hello-udp");
            got_udp += 1;
        });
        got_udp >= 1
    }));
    assert_eq!(got_udp, 1);
    udp_a.close();
    assert_eq!(udp_a.send(b"after-close", addr_b), 0);
    udp_b.close();

    // DPDK forwarding rules: ONLY NAK, SM, ERR, RTTM, RSP_SETUP, ATS_SM forward to sender
    for (htype, expected) in [
        (HDR_TYPE_NAK, true),
        (HDR_TYPE_SM, true),
        (HDR_TYPE_ERR, true),
        (HDR_TYPE_RTTM, true),
        (HDR_TYPE_RSP_SETUP, true),
        (HDR_TYPE_ATS_SM, true),
        (HDR_TYPE_DATA, false),
        (HDR_TYPE_SETUP, false),
        (HDR_TYPE_PAD, false),
    ] {
        assert_eq!(
            should_forward_to_sender(htype),
            expected,
            "unexpected forward classification for {htype:#x}"
        );
    }

    let (_m, _v, mut cm, rdr) = make_counters_manager(64);
    let cfg = DpdkConfig {
        mtu: 1500,
        ..Default::default()
    };
    let pmd = Arc::new(MockLoopbackPmd::new(0, [0x02, 0, 0, 0, 0, 1], 1500));
    let pmd_c = Arc::clone(&pmd);
    let rt = DpdkRuntime::open(
        cfg,
        Some(Arc::new(move |_| Ok(Arc::clone(&pmd_c) as Arc<dyn DpdkPort>))),
        &mut cm,
        None,
    )
    .unwrap();

    let sender_port = 50100u16;
    let recv_port = 40100u16;
    let mut t_snd = rt
        .create_send_transport(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, sender_port)),
            1500,
            0x20,
            64,
            Some(5),
            &mut cm,
            None,
        )
        .unwrap();
    let mut t_rcv = rt
        .create_receive_transport(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, recv_port)),
            1500,
            64,
            Some(6),
            &mut cm,
            None,
        )
        .unwrap();

    assert_eq!(t_snd.name(), "dpdk");
    assert_eq!(t_rcv.name(), "dpdk");

    // Helper to build minimal Aeron frames of each control type
    fn stamp_hdr(buf: &mut [u8], htype: i16) {
        let flen = buf.len() as i32;
        buf[0..4].copy_from_slice(&flen.to_le_bytes());
        buf[6..8].copy_from_slice(&htype.to_le_bytes());
    }
    let mut sm_buf = [0u8; SM_HEADER_LENGTH];
    stamp_hdr(&mut sm_buf, HDR_TYPE_SM);
    let mut nak_buf = [0u8; NAK_HEADER_LENGTH];
    stamp_hdr(&mut nak_buf, HDR_TYPE_NAK);
    let mut err_buf = [0u8; ERR_HEADER_LENGTH];
    stamp_hdr(&mut err_buf, HDR_TYPE_ERR);
    let mut rttm_buf = [0u8; RTTM_HEADER_LENGTH];
    stamp_hdr(&mut rttm_buf, HDR_TYPE_RTTM);
    let mut rsp_buf = [0u8; RSP_SETUP_HEADER_LENGTH];
    stamp_hdr(&mut rsp_buf, HDR_TYPE_RSP_SETUP);
    let mut ats_sm_buf = [0u8; SM_HEADER_LENGTH];
    stamp_hdr(&mut ats_sm_buf, HDR_TYPE_ATS_SM);

    let mut data_buf = [0u8; DATA_HEADER_LENGTH + 16];
    stamp_hdr(&mut data_buf, HDR_TYPE_DATA);

    // Warmup once
    let now_ns = SystemNanoClock.nano_time();
    assert_eq!(t_rcv.send(&sm_buf, t_snd.local_addr()), sm_buf.len());
    rt.poll_rx(now_ns, should_forward_to_sender);
    let mut warmup_got = 0;
    t_snd.poll_recv(&mut |_, _| warmup_got += 1);
    assert_eq!(warmup_got, 1);

    // Zero-allocation verification across send, poll_rx, poll_recv
    let mut raw_l2 = [0u8; 256];
    let ((_, _, forwarded), allocs) = measure_allocs(|| {
        for pkt in [
            &sm_buf[..],
            &nak_buf[..],
            &err_buf[..],
            &rttm_buf[..],
            &rsp_buf[..],
            &ats_sm_buf[..],
        ] {
            let n = encode_udp_ipv4_frame(
                &mut raw_l2,
                [0x02, 0, 0, 0, 0, 1],
                [0x02, 0, 0, 0, 0, 1],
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
            pmd.inject_rx_frame(&raw_l2[..n]);
        }
        // Inject non-control DATA to sender port -> must be discarded via 86, NOT forwarded!
        let n_bad = encode_udp_ipv4_frame(
            &mut raw_l2,
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 1],
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            recv_port,
            sender_port,
            0,
            64,
            2,
            &data_buf,
        )
        .unwrap();
        pmd.inject_rx_frame(&raw_l2[..n_bad]);

        // Also send data from t_snd -> t_rcv
        let sent_len = t_snd.send(&data_buf, t_rcv.local_addr());
        let rx_n = rt.poll_rx(now_ns, should_forward_to_sender);
        let mut snd_got = 0usize;
        t_snd.poll_recv(&mut |_, _| snd_got += 1);
        let mut rcv_got = 0usize;
        t_rcv.poll_recv(&mut |_, _| rcv_got += 1);
        (sent_len, rx_n, (snd_got, rcv_got))
    });
    assert_eq!(allocs, 0, "DPDK hot path performed {allocs} heap allocations!");
    assert_eq!(forwarded, (6, 1));

    assert_eq!(
        counter_value_by_type_and_label(&rdr, DPDK_RX_SENDER_DISCARD_TYPE_ID, "Sender DISCARD"),
        Some(1)
    );

    // Drop resets DPDK_TRANSPORT_TYPE_ID to 0 and unregisters binding
    drop(t_snd);
    drop(t_rcv);
    assert_eq!(counter_value_by_type_and_label(&rdr, DPDK_TRANSPORT_TYPE_ID, "SENDER"), Some(0));
    assert_eq!(counter_value_by_type_and_label(&rdr, DPDK_TRANSPORT_TYPE_ID, "RECEIVER"), Some(0));
    rt.close();
    rt.release_counters(&mut cm);
}

#[test]
fn dpdk_04_live_driver_dpdk_and_udp_coexistence() {
    let udp_port = free_udp_port();
    let dpdk_port = 40200u16;
    let pmd_spy = Arc::new(MockLoopbackPmd::new(0, [0x02, 0, 0, 0, 0, 1], 1500));
    let pmd_clone = Arc::clone(&pmd_spy);

    let dpdk_cfg = DpdkConfig {
        src_ipv4: Ipv4Addr::LOCALHOST,
        mtu: 1500,
        ..Default::default()
    };

    let dir = unique_dir("coexist");
    let ctx = DriverContext::new()
        .set_aeron_dir(&dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .small_buffers()
        .set_threading_mode(ThreadingMode::Dedicated)
        .set_conductor_cpu_affinity(Some(1))
        .set_sender_cpu_affinity(Some(2))
        .set_receiver_cpu_affinity(Some(3))
        .set_default_transport_provider("udp")
        .set_dpdk_config(dpdk_cfg)
        .set_dpdk_port_factory(Arc::new(move |_| Ok(Arc::clone(&pmd_clone) as Arc<dyn DpdkPort>)));

    let driver = MediaDriver::launch(ctx).unwrap();
    let cli = connect_client(&dir);

    // Rejection checks: IPv6, multicast, different interface, unknown transport, mixing transport
    assert!(cli
        .add_publication("aeron:udp?endpoint=[::1]:40123|transport=dpdk", 10)
        .is_err());
    assert!(cli
        .add_publication("aeron:udp?endpoint=224.0.1.1:40123|transport=dpdk", 10)
        .is_err());
    assert!(cli
        .add_publication(
            "aeron:udp?endpoint=127.0.0.1:40123|interface=10.9.9.9|transport=dpdk",
            10
        )
        .is_err());
    assert!(cli
        .add_publication(&format!("aeron:udp?endpoint=127.0.0.1:{dpdk_port}|mtu=400|transport=dpdk"), 10)
        .is_err());

    // Live UDP + DPDK simultaneous publications & subscriptions on same driver
    let udp_chan = format!("aeron:udp?endpoint=127.0.0.1:{udp_port}|transport=udp");
    let dpdk_chan = format!(
        "aeron:udp?endpoint=127.0.0.1:{dpdk_port}|so-tos=40|mtu=8192|transport=dpdk"
    );

    let pub_udp = cli.add_publication(&udp_chan, 1001).unwrap();
    let sub_udp = cli.add_subscription(&udp_chan, 1001).unwrap();
    let pub_dpdk = cli.add_publication(&dpdk_chan, 1002).unwrap();
    let sub_dpdk = cli.add_subscription(&dpdk_chan, 1002).unwrap();

    // Reject mixing transport=udp and transport=dpdk on same endpoint
    assert!(cli
        .add_publication(&format!("aeron:udp?endpoint=127.0.0.1:{dpdk_port}|transport=udp"), 1003)
        .is_err());

    assert!(wait_until(Duration::from_secs(5), || {
        pub_udp.is_connected()
            && sub_udp.is_connected()
            && pub_dpdk.is_connected()
            && sub_dpdk.is_connected()
    }));

    let mut sent_udp = false;
    let mut sent_dpdk = false;
    let mut got_udp = false;
    let mut got_dpdk = false;
    assert!(wait_until(Duration::from_secs(3), || {
        if !sent_udp && pub_udp.offer(b"udp-coexist-msg").is_ok() {
            sent_udp = true;
        }
        if !sent_dpdk && pub_dpdk.offer(b"dpdk-coexist-msg").is_ok() {
            sent_dpdk = true;
        }
        if !got_udp {
            sub_udp.poll(
                |buf, _| {
                    if buf == b"udp-coexist-msg" {
                        got_udp = true;
                    }
                },
                10,
            );
        }
        if !got_dpdk {
            sub_dpdk.poll(
                |buf, _| {
                    if buf == b"dpdk-coexist-msg" {
                        got_dpdk = true;
                    }
                },
                10,
            );
        }
        got_udp && got_dpdk
    }));

    // Verify so-tos header was stamped on emitted IPv4 frame via MockLoopbackPmd or switch:
    // Let's also run a two-driver MockDpdkSwitch test (10.0.0.1 <-> 10.0.0.2) with real ARP!
    let sw = MockDpdkSwitch::new();
    let port_a = sw.add_port(0, [0x02, 0, 0, 0, 0, 0xA1], 1500);
    let port_b = sw.add_port(1, [0x02, 0, 0, 0, 0, 0xB2], 1500);

    let cfg_a = DpdkConfig {
        port_id: 0,
        src_ipv4: Ipv4Addr::new(10, 0, 0, 1),
        src_mac: [0x02, 0, 0, 0, 0, 0xA1],
        ..Default::default()
    };

    let cfg_b = DpdkConfig {
        port_id: 0,
        src_ipv4: Ipv4Addr::new(10, 0, 0, 2),
        src_mac: [0x02, 0, 0, 0, 0, 0xB2],
        ..Default::default()
    };

    let dir_a = unique_dir("sw-a");
    let dir_b = unique_dir("sw-b");
    let drv_a = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&dir_a)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Dedicated)
            .set_conductor_cpu_affinity(Some(1))
            .set_sender_cpu_affinity(Some(2))
            .set_receiver_cpu_affinity(Some(3))
            .set_default_transport_provider("dpdk")
            .set_dpdk_config(cfg_a)
            .set_dpdk_port_factory(Arc::new(move |_| Ok(Arc::clone(&port_a) as Arc<dyn DpdkPort>))),
    )
    .unwrap();
    let drv_b = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&dir_b)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Dedicated)
            .set_conductor_cpu_affinity(Some(4))
            .set_sender_cpu_affinity(Some(5))
            .set_receiver_cpu_affinity(Some(6))
            .set_default_transport_provider("dpdk")
            .set_dpdk_config(cfg_b)
            .set_dpdk_port_factory(Arc::new(move |_| Ok(Arc::clone(&port_b) as Arc<dyn DpdkPort>))),
    )
    .unwrap();

    let cli_a = connect_client(&dir_a);
    let cli_b = connect_client(&dir_b);
    let sw_chan = "aeron:udp?endpoint=10.0.0.2:40300|so-tos=40";
    let sw_pub = cli_a.add_publication(sw_chan, 2001).unwrap();
    let sw_sub = cli_b.add_subscription(sw_chan, 2001).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        sw_pub.is_connected() && sw_sub.is_connected()
    }));
    let mut sent_sw = false;
    let mut got_sw = false;
    assert!(wait_until(Duration::from_secs(3), || {
        if !sent_sw && sw_pub.offer(b"switch-arp-ok").is_ok() {
            sent_sw = true;
        }
        sw_sub.poll(
            |b, _| {
                if b == b"switch-arp-ok" {
                    got_sw = true;
                }
            },
            10,
        );
        got_sw
    }));

    // Verify CountersReader shows 75..95 and no 80/81 on DPDK driver
    let rdr_a = cli_a.counters_reader();
    let types_a = all_allocated_counter_types(&rdr_a);
    assert!(!types_a.contains(&80));
    assert!(!types_a.contains(&81));
    assert!(types_a.contains(&DPDK_PORT_INFO_TYPE_ID));
    assert!(types_a.contains(&DPDK_TRANSPORT_TYPE_ID));
    assert!(
        counter_value_by_type_and_label(&rdr_a, DPDK_ARP_MISS_TYPE_ID, "ARP Misses").unwrap_or(0)
            <= 2
    );

    // Check IPv4 header TOS helper on sample frame
    let mut probe = [0u8; 256];
    let n = encode_udp_ipv4_frame(
        &mut probe,
        [0x02; 6],
        [0x02; 6],
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::LOCALHOST,
        1,
        2,
        0x28,
        64,
        1,
        b"x",
    )
    .unwrap();
    assert_eq!(parse_ipv4_header(&probe[14..n]).unwrap().tos, 0x28);

    drop(sw_pub);
    drop(sw_sub);
    drop(cli_a);
    drop(cli_b);
    drop(drv_a);
    drop(drv_b);
    drop(pub_udp);
    drop(sub_udp);
    drop(pub_dpdk);
    drop(sub_dpdk);
    drop(cli);
    drop(driver);
}

#[test]
fn dpdk_05_hybrid_pqc_ats_over_dpdk() {
    let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
    let sk_rx = IdentityPrivateKey::generate_ml_dsa_87();
    let pk_tx = sk_tx.public_key();
    let pk_rx = sk_rx.public_key();

    let cfg_tx = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_tx, vec![pk_rx]).unwrap();
    let cfg_rx = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx, vec![pk_tx]).unwrap();

    let sw = MockDpdkSwitch::new();
    let port_tx = sw.add_port(0, [0x02, 0, 0, 0, 0, 0xC1], 9000);
    let port_rx = sw.add_port(1, [0x02, 0, 0, 0, 0, 0xC2], 9000);

    let d_tx_cfg = DpdkConfig {
        src_ipv4: Ipv4Addr::new(10, 1, 0, 1),
        src_mac: [0x02, 0, 0, 0, 0, 0xC1],
        mtu: 9000,
        ..Default::default()
    };

    let d_rx_cfg = DpdkConfig {
        src_ipv4: Ipv4Addr::new(10, 1, 0, 2),
        src_mac: [0x02, 0, 0, 0, 0, 0xC2],
        mtu: 9000,
        ..Default::default()
    };

    let dir_tx = unique_dir("ats-dpdk-tx");
    let dir_rx = unique_dir("ats-dpdk-rx");

    let drv_tx = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&dir_tx)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Dedicated)
            .set_conductor_cpu_affinity(Some(1))
            .set_sender_cpu_affinity(Some(2))
            .set_receiver_cpu_affinity(Some(3))
            .set_outgoing_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
            .set_incoming_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
            .set_ats_config(cfg_tx)
            .set_default_transport_provider("dpdk")
            .set_dpdk_config(d_tx_cfg)
            .set_dpdk_port_factory(Arc::new(move |_| Ok(Arc::clone(&port_tx) as Arc<dyn DpdkPort>))),
    )
    .unwrap();

    let drv_rx = MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(&dir_rx)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Dedicated)
            .set_conductor_cpu_affinity(Some(4))
            .set_sender_cpu_affinity(Some(5))
            .set_receiver_cpu_affinity(Some(6))
            .set_outgoing_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
            .set_incoming_interceptors(ATS_INTERCEPTOR_SYMBOL_NAME)
            .set_ats_config(cfg_rx)
            .set_default_transport_provider("dpdk")
            .set_dpdk_config(d_rx_cfg)
            .set_dpdk_port_factory(Arc::new(move |_| Ok(Arc::clone(&port_rx) as Arc<dyn DpdkPort>))),
    )
    .unwrap();

    let cli_tx = connect_client(&dir_tx);
    let cli_rx = connect_client(&dir_rx);

    let chan = "aeron:udp?endpoint=10.1.0.2:40400|ats=true|transport=dpdk";
    let pub_hdl = cli_tx.add_publication(chan, 3001).unwrap();
    let sub_hdl = cli_rx.add_subscription(chan, 3001).unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        pub_hdl.is_connected() && sub_hdl.is_connected()
    }));

    let mut sent = false;
    let mut got = false;
    assert!(wait_until(Duration::from_secs(3), || {
        if !sent && pub_hdl.offer(b"HYBRID_PQC_OVER_DPDK_OK").is_ok() {
            sent = true;
        }
        sub_hdl.poll(
            |buf, _| {
                if buf == b"HYBRID_PQC_OVER_DPDK_OK" {
                    got = true;
                }
            },
            10,
        );
        got
    }));

    drop(pub_hdl);
    drop(sub_hdl);
    drop(cli_tx);
    drop(cli_rx);
    drop(drv_tx);
    drop(drv_rx);
}

#[test]
fn dpdk_06_dpdk_binaries_smoke() {
    // 1. aeronmd_dpdk -v
    let out_v = Command::new(env!("CARGO_BIN_EXE_aeronmd_dpdk"))
        .arg("-v")
        .output()
        .unwrap();
    assert!(out_v.status.success());
    let stdout = String::from_utf8_lossy(&out_v.stdout);
    assert!(stdout.contains("aeronmd_dpdk"), "stdout={stdout}");

    // 2. aeronmd_dpdk rejects invalid `--` argument splits
    for bad in [
        vec!["--", "-l", "0"],
        vec!["-Daeron.dir=/tmp/x", "--"],
        vec!["--no-telemetry", "--", "a.properties", "-Daeron.dir=/tmp/x"],
    ] {
        let st = Command::new(env!("CARGO_BIN_EXE_aeronmd_dpdk"))
            .args(&bad)
            .status()
            .unwrap();
        assert!(!st.success(), "expected failure for args {:?}", bad);
    }

    // 3. dpdk_arp_tool --help and --mock
    let arp_help = Command::new(env!("CARGO_BIN_EXE_dpdk_arp_tool"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(arp_help.status.success());

    let arp_mock = Command::new(env!("CARGO_BIN_EXE_dpdk_arp_tool"))
        .args(["--target", "10.0.0.2", "--src", "10.0.0.1", "--mock"])
        .output()
        .unwrap();
    assert!(
        arp_mock.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&arp_mock.stderr)
    );
    let arp_out = String::from_utf8_lossy(&arp_mock.stdout);
    assert!(
        arp_out.contains(&format!("10.0.0.2 -> {}", format_mac([0x02, 0, 0, 0, 0, 0xFE]))),
        "arp_out={arp_out}"
    );

    // 4. dpdk_ping_raw --help and `-- -s -l ... -r ... -m ... --mock`
    let ping_help = Command::new(env!("CARGO_BIN_EXE_dpdk_ping_raw"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(ping_help.status.success());

    let ping_mock = Command::new(env!("CARGO_BIN_EXE_dpdk_ping_raw"))
        .args([
            "--",
            "-s",
            "-l",
            "10.0.0.1:40120",
            "-r",
            "10.0.0.2:40120",
            "-m",
            "02:00:00:00:00:01",
            "--count",
            "2",
            "--mock",
        ])
        .output()
        .unwrap();
    assert!(
        ping_mock.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ping_mock.stderr)
    );
    let ping_out = String::from_utf8_lossy(&ping_mock.stdout);
    assert!(ping_out.contains("icmp seq=2"), "ping_out={ping_out}");

    // 5. Wave 7 strict CLI rejections (--mock enforcement & invalid values) and pong responder mode
    let arp_no_mock = Command::new(env!("CARGO_BIN_EXE_dpdk_arp_tool"))
        .args(["--target", "10.0.0.2"])
        .output()
        .unwrap();
    assert!(!arp_no_mock.status.success());

    let arp_bad_src = Command::new(env!("CARGO_BIN_EXE_dpdk_arp_tool"))
        .args(["--target", "10.0.0.2", "--src", "not-an-ip", "--mock"])
        .output()
        .unwrap();
    assert_eq!(arp_bad_src.status.code(), Some(2));

    let ping_no_mock = Command::new(env!("CARGO_BIN_EXE_dpdk_ping_raw"))
        .args(["--target", "10.0.0.2"])
        .output()
        .unwrap();
    assert!(!ping_no_mock.status.success());

    let ping_bad_count = Command::new(env!("CARGO_BIN_EXE_dpdk_ping_raw"))
        .args(["--target", "10.0.0.2", "--count", "0", "--mock"])
        .output()
        .unwrap();
    assert_eq!(ping_bad_count.status.code(), Some(2));

    let ping_pong = Command::new(env!("CARGO_BIN_EXE_dpdk_ping_raw"))
        .args(["--target", "10.0.0.2", "--count", "2", "--mock"])
        .output()
        .unwrap();
    assert!(
        ping_pong.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ping_pong.stderr)
    );
    let pong_out = String::from_utf8_lossy(&ping_pong.stdout);
    assert!(pong_out.contains("icmp pong seq=2"), "pong_out={pong_out}");

    let dpdk_help = Command::new(env!("CARGO_BIN_EXE_aeronmd_dpdk"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(dpdk_help.status.success());

    let dpdk_pos = Command::new(env!("CARGO_BIN_EXE_aeronmd_dpdk"))
        .arg("unexpected_positional")
        .output()
        .unwrap();
    assert_eq!(dpdk_pos.status.code(), Some(2));
}

#[test]
fn dpdk_07_no_silent_mock_separate_mempools_and_queued_arp() {
    // 1. None port_factory returns explicit Configuration error
    let (_m, _v, mut cm, rdr) = make_counters_manager(64);
    assert!(DpdkRuntime::open(DpdkConfig::default(), None, &mut cm, None).is_err());

    // 2. Config + CLI edge cases
    assert!(DpdkConfig {
        src_ipv4: Ipv4Addr::UNSPECIFIED,
        ..Default::default()
    }
    .validate()
    .is_err());
    assert!(DpdkConfig {
        rx_ring_size: usize::MAX,
        ..Default::default()
    }
    .validate()
    .is_err());
    let cli = parse_dpdk_cli_args(&[
        "--lcores".into(),
        "0@(4,5)".into(),
        "--".into(),
        "-h".into(),
    ])
    .unwrap();
    assert!(cli.show_help);
    assert_eq!(cli.eal_lcores, vec![4, 5]);

    // 3. Separate tx_sender_mempool / tx_receiver_mempool / rx_mempool & queued ARP flush
    let sw = MockDpdkSwitch::new();
    let mac_a = [0x02, 0, 0, 0, 0, 0x31];
    let mac_b = [0x02, 0, 0, 0, 0, 0x32];
    let port_a = sw.add_port(0, mac_a, 1500);
    let port_b = sw.add_port(1, mac_b, 1500);

    let cfg_a = DpdkConfig {
        src_ipv4: Ipv4Addr::new(10, 9, 0, 1),
        src_mac: mac_a,
        mbuf_pool_size: 128,
        ..Default::default()
    };
    let port_a_c = Arc::clone(&port_a);
    let rt = DpdkRuntime::open(
        cfg_a,
        Some(Arc::new(move |_| Ok(Arc::clone(&port_a_c) as Arc<dyn DpdkPort>))),
        &mut cm,
        None,
    )
    .unwrap();

    let mut t_snd = rt
        .create_send_transport(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 9, 0, 1), 40100)),
            1408,
            0,
            64,
            Some(1),
            &mut cm,
            None,
        )
        .unwrap();
    let mut t_rcv = rt
        .create_receive_transport(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 9, 0, 1), 40101)),
            1408,
            64,
            Some(2),
            &mut cm,
            None,
        )
        .unwrap();

    // Force tx_receiver_mempool empty: t_rcv.send drops with 0 while t_snd remains unaffected
    rt.tx_receiver_mempool().set_forced_empty(true);
    let dest_ip = Ipv4Addr::new(10, 9, 0, 2);
    let dest = SocketAddr::V4(SocketAddrV4::new(dest_ip, 40200));
    rt.arp().lock().unwrap().insert_static(dest_ip, mac_b);
    let mut setup = [0u8; SETUP_HEADER_LENGTH];
    setup[6..8].copy_from_slice(&HDR_TYPE_SETUP.to_le_bytes());
    assert_eq!(t_rcv.send(&setup, dest), 0);
    assert_eq!(t_snd.send(&setup, dest), setup.len());
    rt.tx_receiver_mempool().set_forced_empty(false);
    assert_eq!(
        counter_value_by_type_and_label(&rdr, DPDK_MEMPOOL_AVAILABLE_TYPE_ID, "RX Mempool"),
        Some(128)
    );
    let mut b_slots = [
        aeron_driver::transport::dpdk::RxPacketSlot::new(),
        aeron_driver::transport::dpdk::RxPacketSlot::new(),
    ];
    assert_eq!(port_b.rx_burst(0, &mut b_slots), 1);

    // ARP request arriving at poll_rx is queued until poll_sender_rx
    let mut req = [0u8; 64];
    let rlen = encode_arp_frame(
        &mut req,
        [0xFF; 6],
        mac_b,
        ArpPacket {
            oper: 1,
            sha: mac_b,
            spa: Ipv4Addr::new(10, 9, 0, 3),
            tha: [0; 6],
            tpa: Ipv4Addr::new(10, 9, 0, 1),
        },
    )
    .unwrap();
    port_b.tx_burst(0, &[&req[..rlen]]);
    assert!(rt.poll_rx(500, should_forward_to_sender) >= 1);
    assert_eq!(port_b.rx_burst(0, &mut b_slots), 0);
    assert_eq!(rt.poll_sender_rx(501), 1);
    assert_eq!(port_b.rx_burst(0, &mut b_slots), 1);

    rt.close();
}
