#![cfg_attr(feature = "libfuzzer", no_main)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use aeron_common::clock::SystemEpochClock;
use aeron_common::concurrent::counters::{COUNTER_METADATA_LENGTH, COUNTER_VALUE_LENGTH};
use aeron_common::concurrent::{AlignedBuffer, AtomicBuffer, CountersManager};
use aeron_common::counters::{
    SYSTEM_COUNTER_ID_BYTES_CURRENTLY_MAPPED, SYSTEM_COUNTER_ID_BYTES_RECEIVED,
    SYSTEM_COUNTER_ID_INVALID_PACKETS,
};
use aeron_common::error::ErrorCode;
use aeron_common::logbuffer::descriptor::TERM_MIN_LENGTH;
use aeron_common::protocol::{
    decode_socket_addr, is_frame_valid, parse_option_headers, DataHeader, ErrorFrame, NakFrame,
    ResolutionEntry, ResponseSetupFrame, RttMeasurementFrame, SetupFrame, StatusMessageFrame,
    CURRENT_VERSION, DATA_HEADER_LENGTH, DATA_UNFRAGMENTED, HDR_TYPE_DATA, HDR_TYPE_PAD,
    RES_TYPE_NAME_TO_IP4_MD, SETUP_HEADER_LENGTH, SM_HEADER_LENGTH,
};
use aeron_driver::congestion_control::StaticWindowCongestionControl;
use aeron_driver::context::Context;
use aeron_driver::loss_detector::{LossDetector, StaticFeedbackDelayGenerator};
use aeron_driver::loss_report::LossReport;
use aeron_driver::publication_image::{PublicationImageConductor, PublicationImageReceiver};
use aeron_driver::raw_log::FileStoreLogFactory;
use aeron_driver::system_counters::SystemCounters;
use aeron_driver::transport::ReceiveChannelEndpoint;
use aeron_driver::udp_channel::UdpChannel;

struct ImageHarness {
    _cond: PublicationImageConductor,
    rx: PublicationImageReceiver,
    _meta: Box<AlignedBuffer>,
    _vals: Box<AlignedBuffer>,
    dir: PathBuf,
    calls: u64,
}

impl Drop for ImageHarness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

static IMG_SEQ: AtomicU64 = AtomicU64::new(0);

impl ImageHarness {
    fn new() -> Self {
        let id = IMG_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "aeron-fuzz-img-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let meta = Box::new(AlignedBuffer::with_capacity(COUNTER_METADATA_LENGTH * 128));
        let vals = Box::new(AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 128));
        let mut cmgr = unsafe {
            CountersManager::new(
                meta.as_atomic_buffer(),
                vals.as_atomic_buffer(),
                Arc::new(SystemEpochClock),
                0,
            )
        }
        .unwrap();
        let sys = SystemCounters::new(&mut cmgr).unwrap();
        let mapped_bytes = sys.get(SYSTEM_COUNTER_ID_BYTES_CURRENTLY_MAPPED);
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
        let bytes_rx = sys.get(SYSTEM_COUNTER_ID_BYTES_RECEIVED);
        let invalid_pkts = sys.get(SYSTEM_COUNTER_ID_INVALID_PACKETS);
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

        let (cond, mut rx) = PublicationImageConductor::create_pair(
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

        Self {
            _cond: cond,
            rx,
            _meta: meta,
            _vals: vals,
            dir,
            calls: 0,
        }
    }
}

static HARNESS: OnceLock<Mutex<ImageHarness>> = OnceLock::new();

fn fuzz_one(data: &[u8]) {
    let _ = is_frame_valid(data);
    let _ = SetupFrame::decode(data);
    let _ = StatusMessageFrame::decode(data);
    let _ = NakFrame::decode(data);
    let _ = ErrorFrame::decode(data);
    let _ = RttMeasurementFrame::decode(data);
    let _ = ResponseSetupFrame::decode(data);
    let _ = parse_option_headers(data);

    // Unaligned read-only AtomicBuffer slice view
    if data.len() > 1 {
        let unaligned = &data[1..];
        let ab = unsafe { AtomicBuffer::from_slice(unaligned) };
        if unaligned.len() >= DATA_HEADER_LENGTH {
            let _ = DataHeader::decode(ab, 0);
        }
        let _ = ResolutionEntry::entry_length_in(ab, 0, unaligned.len());
        let _ = ResolutionEntry::decode(ab, 0, unaligned.len());
    }

    // 8-byte aligned AtomicBuffer view
    let words = data.len().div_ceil(8).max(1);
    let mut backing = vec![0u64; words];
    let raw = unsafe {
        std::slice::from_raw_parts_mut(backing.as_mut_ptr() as *mut u8, words * 8)
    };
    raw[..data.len()].copy_from_slice(data);
    let ab = unsafe { AtomicBuffer::from_slice(&raw[..data.len()]) };
    if data.len() >= DATA_HEADER_LENGTH {
        let _ = DataHeader::decode(ab, 0);
    }
    let _ = ResolutionEntry::entry_length_in(ab, 0, data.len());
    let _ = ResolutionEntry::decode(ab, 0, data.len());

    let addr_type = data.first().map(|&b| (b % 5) as i16 - 1).unwrap_or(0);
    let port = data
        .get(1..3)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .unwrap_or(0);
    let mut ip_bytes = [0u8; 16];
    let n = data.len().min(16);
    ip_bytes[..n].copy_from_slice(&data[..n]);
    let _ = decode_socket_addr(addr_type, port, &ip_bytes);

    // PublicationImageReceiver UDP reassembly (matching production `is_frame_valid` pre-filter)
    if is_frame_valid(data) {
        let harness = HARNESS.get_or_init(|| Mutex::new(ImageHarness::new()));
        let mut h = harness.lock().unwrap();
        h.calls += 1;
        if h.calls % 2048 == 0 {
            *h = ImageHarness::new();
        }
        let now_ns = 10_000 + (h.calls as i64) * 1_000;
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40124);
        h.rx.insert_packet(data, src, 0, now_ns);
        if (data[0] & 0x0F) == 0 {
            let _ = h.rx.track_rebuild(now_ns);
        }
    }
}

fn build_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();

    let mut setup = [0u8; SETUP_HEADER_LENGTH];
    SetupFrame {
        flags: 0,
        term_offset: 0,
        session_id: 10,
        stream_id: 1001,
        initial_term_id: 1,
        active_term_id: 1,
        term_length: TERM_MIN_LENGTH as i32,
        mtu_length: 1408,
        ttl: 0,
    }
    .encode(&mut setup);
    seeds.push(setup.to_vec());

    let mut data_pkt = vec![0u8; 64];
    let dab = unsafe { AtomicBuffer::from_mut_slice(&mut data_pkt) };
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
    seeds.push(data_pkt);

    let mut pad_pkt = vec![0u8; 32];
    let pab = unsafe { AtomicBuffer::from_mut_slice(&mut pad_pkt) };
    DataHeader {
        frame_length: 64,
        version: CURRENT_VERSION,
        flags: DATA_UNFRAGMENTED,
        header_type: HDR_TYPE_PAD,
        term_offset: 64,
        session_id: 10,
        stream_id: 1001,
        term_id: 1,
        reserved_value: 0,
    }
    .encode(pab, 0);
    seeds.push(pad_pkt);

    let mut sm = vec![0u8; SM_HEADER_LENGTH];
    StatusMessageFrame {
        flags: 0,
        session_id: 10,
        stream_id: 1001,
        consumption_term_id: 1,
        consumption_term_offset: 0,
        receiver_window: 32768,
        receiver_id: 42,
        group_tag: None,
    }
    .encode(&mut sm);
    seeds.push(sm);

    let mut err = vec![0u8; 64];
    let elen = ErrorFrame {
        flags: 0,
        session_id: 10,
        stream_id: 1001,
        receiver_id: 1,
        group_tag: 0,
        error_code: ErrorCode::GenericError,
        error_message: "err".to_string(),
    }
    .encode(&mut err);
    err.truncate(elen);
    seeds.push(err);

    let mut res = vec![0u8; 32];
    let rab = unsafe { AtomicBuffer::from_mut_slice(&mut res) };
    ResolutionEntry {
        res_type: RES_TYPE_NAME_TO_IP4_MD,
        res_flags: 0,
        udp_port: 40123,
        age_in_ms: 10,
        address: [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        name: "host".to_string(),
    }
    .encode(rab, 0);
    seeds.push(res);

    seeds
}

#[cfg(not(feature = "libfuzzer"))]
fn main() {
    let _ = HARNESS.set(Mutex::new(ImageHarness::new()));
    aeron_fuzz::run_target("udp_wire_frames", build_seeds(), &[], 2048, fuzz_one);
}

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz_one(data);
});
