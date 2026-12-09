use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use aeron_archive::codecs as arch;
use aeron_ats::crypto::{parse_private_key_pem, parse_public_keys_pem};
use aeron_ats::session::decode_plain_setup_from_ats_into;
use aeron_ats::{AtsChannelInterceptor, AtsConfig, IdentityPrivateKey};
use aeron_cluster::codecs as clus;
use aeron_common::ats::{AtsHeaderSet, AtsSecurityMode};
use aeron_common::bitutil::{parse_duration_ns, parse_size};
use aeron_common::channel_uri::ChannelUri;
use aeron_common::clock::SystemEpochClock;
use aeron_common::command::*;
use aeron_common::concurrent::{AlignedBuffer, AtomicBuffer, CountersManager};
use aeron_common::interceptor::{
    ChannelInterceptor, InterceptorEndpointKind, TransportMetadata,
};
use aeron_common::properties::PropertyStore;
use aeron_common::protocol::{
    decode_socket_addr, parse_option_headers, DataHeader, ErrorFrame, NakFrame, ResolutionEntry,
    ResponseSetupFrame, RttMeasurementFrame, SetupFrame, StatusMessageFrame, DATA_HEADER_LENGTH,
    HDR_TYPE_ATS_DATA, HDR_TYPE_ATS_SETUP, HDR_TYPE_ATS_SM, HDR_TYPE_DATA, HDR_TYPE_ERR,
    HDR_TYPE_NAK, HDR_TYPE_PAD, HDR_TYPE_RTTM, HDR_TYPE_SETUP, HDR_TYPE_SM, SETUP_HEADER_LENGTH,
    SM_HEADER_LENGTH,
};
use aeron_sequencer::codecs as seqc;
use sbe_domain_mapper_core::schema::parse_schema_xml;

const DEFAULT_SEED: u64 = 0x4A45_524F_4E5F_465A;
const DEFAULT_ITERS: usize = 5_000;

fn fuzz_iters() -> usize {
    std::env::var("AERON_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|n| n.max(100))
        .unwrap_or(DEFAULT_ITERS)
}

fn fuzz_seed(salt: u64) -> u64 {
    let base = std::env::var("AERON_FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_SEED);
    base ^ salt.wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

struct FuzzPrng(u64);

impl FuzzPrng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn fill_random_bytes(&mut self, max_len: usize, out: &mut Vec<u8>) {
        out.clear();
        let len = self.next_usize(max_len + 1);
        out.resize(len, 0);
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
    }

    fn mutate_from_seeds(&mut self, seeds: &[&[u8]], max_len: usize, out: &mut Vec<u8>) {
        out.clear();
        if seeds.is_empty() || self.next_usize(3) == 0 {
            self.fill_random_bytes(max_len, out);
            return;
        }
        let base = seeds[self.next_usize(seeds.len())];
        out.extend_from_slice(base);
        if out.len() > max_len {
            out.truncate(max_len);
        }
        let mutations = 1 + self.next_usize(4);
        for _ in 0..mutations {
            match self.next_usize(5) {
                0 if !out.is_empty() => {
                    let idx = self.next_usize(out.len());
                    let bit = 1u8 << (self.next_usize(8) as u32);
                    out[idx] ^= bit;
                }
                1 if !out.is_empty() => {
                    let idx = self.next_usize(out.len());
                    out[idx] = self.next_u64() as u8;
                }
                2 => {
                    let new_len = self.next_usize(out.len() + 1);
                    out.truncate(new_len);
                }
                3 if out.len() < max_len => {
                    let extra = self.next_usize((max_len - out.len()).min(32) + 1);
                    for _ in 0..extra {
                        out.push(self.next_u64() as u8);
                    }
                }
                4 if out.len() >= 4 => {
                    const INTERESTING_I32: [i32; 7] =
                        [0, -1, 1, 8, 32, i32::MIN, i32::MAX];
                    let pos = self.next_usize(out.len() - 3);
                    let val = INTERESTING_I32[self.next_usize(INTERESTING_I32.len())];
                    out[pos..pos + 4].copy_from_slice(&val.to_le_bytes());
                }
                _ => {}
            }
        }
    }
}

fn with_aligned_ab(bytes: &[u8], f: impl FnOnce(AtomicBuffer, usize)) {
    let words = bytes.len().div_ceil(8).max(1);
    let mut backing = vec![0u64; words];
    let raw = unsafe {
        std::slice::from_raw_parts_mut(backing.as_mut_ptr() as *mut u8, words * 8)
    };
    raw[..bytes.len()].copy_from_slice(bytes);
    let ab = unsafe { AtomicBuffer::from_slice(&raw[..bytes.len()]) };
    f(ab, bytes.len());
}

#[test]
fn fuzz_protocol_frames_and_options() {
    let mut rng = FuzzPrng::new(fuzz_seed(1));
    let mut valid_setup = [0u8; SETUP_HEADER_LENGTH];
    SetupFrame {
        flags: 0,
        term_offset: 0,
        session_id: 1,
        stream_id: 2,
        initial_term_id: 3,
        active_term_id: 3,
        term_length: 65536,
        mtu_length: 1408,
        ttl: 0,
    }
    .encode(&mut valid_setup);
    let mut valid_sm = vec![0u8; SM_HEADER_LENGTH];
    StatusMessageFrame {
        flags: 0,
        session_id: 1,
        stream_id: 2,
        consumption_term_id: 3,
        consumption_term_offset: 64,
        receiver_window: 32768,
        receiver_id: 99,
        group_tag: None,
    }
    .encode(&mut valid_sm);

    let seeds: [&[u8]; 3] = [
        &valid_setup,
        &valid_sm,
        &[8, 0, 1, 0, 1, 2, 3, 4],
    ];
    let mut buf = Vec::with_capacity(512);
    for _ in 0..fuzz_iters() {
        rng.mutate_from_seeds(&seeds, 512, &mut buf);
        let _ = SetupFrame::decode(&buf);
        let _ = StatusMessageFrame::decode(&buf);
        let _ = NakFrame::decode(&buf);
        let _ = ErrorFrame::decode(&buf);
        let _ = RttMeasurementFrame::decode(&buf);
        let _ = ResponseSetupFrame::decode(&buf);
        let _ = parse_option_headers(&buf);

        with_aligned_ab(&buf, |ab, len| {
            if len >= DATA_HEADER_LENGTH {
                let _ = DataHeader::decode(ab, 0);
            }
            let _ = ResolutionEntry::decode(ab, 0, len);
        });

        let addr_type = (rng.next_u64() % 5) as i16 - 1;
        let port = rng.next_u64() as u16;
        let mut raw_ip = [0u8; 16];
        let copy_n = buf.len().min(16);
        raw_ip[..copy_n].copy_from_slice(&buf[..copy_n]);
        let _ = decode_socket_addr(addr_type, port, &raw_ip);
    }
}

fn encode_cmd(len: usize, f: impl FnOnce(AtomicBuffer)) -> Vec<u8> {
    let words = len.div_ceil(8).max(1);
    let mut backing = vec![0u64; words];
    let raw = unsafe {
        std::slice::from_raw_parts_mut(backing.as_mut_ptr() as *mut u8, words * 8)
    };
    let ab = unsafe { AtomicBuffer::from_mut_slice(&mut raw[..len]) };
    f(ab);
    raw[..len].to_vec()
}

#[test]
fn fuzz_control_commands() {
    let mut rng = FuzzPrng::new(fuzz_seed(2));
    let pub_msg = PublicationMessage {
        client_id: 1,
        correlation_id: 2,
        stream_id: 1001,
        channel: "aeron:ipc".to_string(),
    };
    let pub_seed = encode_cmd(PublicationMessage::encoded_length(&pub_msg.channel), |ab| {
        pub_msg.encode(ab, 0);
    });
    let sc_msg = StaticCounterMessage {
        client_id: 1,
        correlation_id: 2,
        registration_id: 3,
        type_id: 10,
        key: vec![1, 2, 3, 4],
        label: "fuzz-ctr".to_string(),
    };
    let sc_seed = encode_cmd(
        StaticCounterMessage::encoded_length(sc_msg.key.len(), sc_msg.label.len()),
        |ab| {
            sc_msg.encode(ab, 0);
        },
    );
    let err_msg = ErrorResponse {
        offending_command_correlation_id: 99,
        error_code: aeron_common::error::ErrorCode::GenericError,
        error_message: "bad command".to_string(),
    };
    let err_seed = encode_cmd(ErrorResponse::encoded_length(&err_msg.error_message), |ab| {
        err_msg.encode(ab, 0);
    });
    let pub_err_msg = PublicationErrorFrame {
        registration_id: 1,
        destination_registration_id: 2,
        session_id: 3,
        stream_id: 4,
        receiver_id: 5,
        group_tag: 6,
        source_address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40123),
        error_code: aeron_common::error::ErrorCode::GenericError,
        error_message: "pub err".to_string(),
    };
    let pub_err_seed = encode_cmd(
        PublicationErrorFrame::encoded_length(&pub_err_msg.error_message),
        |ab| {
            pub_err_msg.encode(ab, 0);
        },
    );

    let seeds: [&[u8]; 4] = [&pub_seed, &sc_seed, &err_seed, &pub_err_seed];
    let mut buf = Vec::with_capacity(512);
    for _ in 0..fuzz_iters() {
        rng.mutate_from_seeds(&seeds, 256, &mut buf);
        let msg_type = rng.next_u64() as i32;
        with_aligned_ab(&buf, |ab, len| {
            let _ = CorrelatedMessage::decode(ab, 0, len, msg_type);
            let _ = PublicationMessage::decode(ab, 0, len, msg_type);
            let _ = SubscriptionMessage::decode(ab, 0, len, msg_type);
            let _ = RemoveMessage::decode(ab, 0, len, msg_type);
            let _ = RemovePublicationMessage::decode(ab, 0, len, msg_type);
            let _ = DestinationMessage::decode(ab, 0, len, msg_type);
            let _ = DestinationByIdMessage::decode(ab, 0, len, msg_type);
            let _ = CounterMessage::decode(ab, 0, len, msg_type);
            let _ = StaticCounterMessage::decode(ab, 0, len, msg_type);
            let _ = TerminateDriverMessage::decode(ab, 0, len, msg_type);
            let _ = RejectImageMessage::decode(ab, 0, len, msg_type);
            let _ = GetNextAvailableSessionIdMessage::decode(ab, 0, len, msg_type);
            let _ = PublicationBuffersReady::decode(ab, 0, len);
            let _ = SubscriptionReady::decode(ab, 0, len);
            let _ = ImageBuffersReady::decode(ab, 0, len);
            let _ = ImageMessage::decode(ab, 0, len);
            let _ = ErrorResponse::decode(ab, 0, len);
            let _ = OperationSucceeded::decode(ab, 0, len);
            let _ = CounterUpdate::decode(ab, 0, len);
            let _ = CounterUpdate::decode_for(ab, 0, len, msg_type);
            let _ = ClientTimeout::decode(ab, 0, len);
            let _ = NextAvailableSessionIdResponse::decode(ab, 0, len);
            let _ = PublicationErrorFrame::decode(ab, 0, len);
        });
    }
}

#[test]
fn fuzz_uri_properties_and_duration() {
    let mut rng = FuzzPrng::new(fuzz_seed(3));
    let seeds: [&[u8]; 4] = [
        b"aeron:udp?endpoint=localhost:40123|mtu=1408|linger=500ms",
        b"aeron-spy:aeron:ipc?term-length=64k|eos=false",
        b"dir=C:\\\\Users\\\\runneradmin\\\\temp\nmulti=a \\\n  b\n",
        b"125ms",
    ];
    let mut buf = Vec::with_capacity(512);
    for _ in 0..fuzz_iters() {
        rng.mutate_from_seeds(&seeds, 512, &mut buf);
        let text = String::from_utf8_lossy(&buf);
        let _ = ChannelUri::parse(&text);
        let mut store = PropertyStore::new();
        store.load_str(&text);
        let _ = parse_duration_ns(&text);
        let _ = parse_size(&text);
    }
}

#[test]
fn fuzz_service_codecs() {
    let mut rng = FuzzPrng::new(fuzz_seed(4));
    let mut arch_seed = Vec::new();
    arch::ReplayRequest {
        control_session_id: 1,
        correlation_id: 2,
        recording_id: 3,
        position: 0,
        length: 64,
        replay_channel: "aeron:ipc".to_string(),
        replay_stream_id: 1001,
        file_io_max_length: 4096,
        replay_token: 0,
    }
    .encode(&mut arch_seed);
    let mut seq_seed = Vec::new();
    seqc::SequenceEntry {
        sequence_index: 1,
        leadership_term_id: 1,
        cluster_session_id: 2,
        client_id: 3,
        correlation_id: 4,
        message_id: 5,
        group_id: 6,
        timestamp: 7,
        payload: b"hello".to_vec(),
    }
    .encode(&mut seq_seed);
    let mut clus_seed = Vec::new();
    clus::SessionConnectRequest {
        correlation_id: 1,
        response_stream_id: 10,
        version: 1,
        response_channel: "aeron:ipc".to_string(),
        encoded_credentials: vec![1, 2, 3],
        client_info: "fuzz".to_string(),
    }
    .encode(&mut clus_seed);

    let seeds: [&[u8]; 3] = [&arch_seed, &seq_seed, &clus_seed];
    let mut buf = Vec::with_capacity(512);
    for _ in 0..fuzz_iters() {
        rng.mutate_from_seeds(&seeds, 512, &mut buf);
        let tid = rng.next_u64() as u16;

        let _ = arch::SbeMessageHeader::decode(&buf);
        let _ = arch::ControlResponse::decode(&buf);
        let _ = arch::Challenge::decode(&buf);
        let _ = arch::RecordingDescriptor::decode(&buf);
        let _ = arch::RecordingDescriptor::decode_body(&buf, tid as usize % 128);
        let _ = arch::RecordingSubscriptionDescriptor::decode(&buf);
        let _ = arch::RecordingSignalEvent::decode(&buf);
        let _ = arch::AuthConnectRequest::decode(&buf);
        let _ = arch::ChallengeResponse::decode(&buf);
        let _ = arch::CloseSessionRequest::decode(&buf);
        let _ = arch::KeepAliveRequest::decode(&buf);
        let _ = arch::Ping::decode(&buf);
        let _ = arch::ArchiveIdRequest::decode(&buf);
        let _ = arch::StartRecordingRequest::decode_v1(&buf);
        let _ = arch::StartRecordingRequest::decode_v2(&buf);
        let _ = arch::ExtendRecordingRequest::decode_v1(&buf);
        let _ = arch::ExtendRecordingRequest::decode_v2(&buf);
        let _ = arch::StopRecordingRequest::decode(&buf);
        let _ = arch::StopRecordingSubscriptionRequest::decode(&buf);
        let _ = arch::StopRecordingByIdentityRequest::decode(&buf);
        let _ = arch::ReplayRequest::decode(&buf);
        let _ = arch::BoundedReplayRequest::decode(&buf);
        let _ = arch::StopReplayRequest::decode(&buf);
        let _ = arch::ListRecordingsRequest::decode(&buf);
        let _ = arch::ListRecordingsForUriRequest::decode(&buf);
        let _ = arch::FindLastMatchingRecordingRequest::decode(&buf);
        let _ = arch::ListRecordingSubscriptionsRequest::decode(&buf);
        let _ = arch::RecordingIdRequest::decode(tid, &buf);
        let _ = arch::RecordingPositionValueRequest::decode(tid, &buf);
        let _ = arch::MigrateSegmentsRequest::decode(&buf);
        let _ = arch::UpdateChannelRequest::decode(&buf);
        let _ = arch::ReplicateRequest::decode_v1(&buf);
        let _ = arch::ReplicateRequest::decode_tagged(&buf);
        let _ = arch::ReplicateRequest::decode_v2(&buf);
        let _ = arch::RecordingStarted::decode(&buf);
        let _ = arch::RecordingProgress::decode(&buf);
        let _ = arch::RecordingStopped::decode(&buf);
        let _ = arch::CatalogHeader::decode(&buf);
        let _ = arch::RecordingDescriptorHeader::decode(&buf);
        let _ = arch::MarkFileHeader::decode(&buf);

        let _ = clus::SbeMessageHeader::decode(&buf);
        let _ = clus::SessionMessageHeader::decode(&buf);
        let _ = clus::SessionEvent::decode(&buf);
        let _ = clus::SessionConnectRequest::decode(&buf);
        let _ = clus::SessionCloseRequest::decode(&buf);
        let _ = clus::SessionKeepAlive::decode(&buf);
        let _ = clus::NewLeaderEvent::decode(&buf);
        let _ = clus::Challenge::decode(&buf);
        let _ = clus::ChallengeResponse::decode(&buf);
        let _ = clus::TimerEvent::decode(&buf);
        let _ = clus::SessionOpenEvent::decode(&buf);
        let _ = clus::SessionCloseEvent::decode(&buf);
        let _ = clus::ClusterActionRequest::decode(&buf);
        let _ = clus::NewLeadershipTermEvent::decode(&buf);
        let _ = clus::ClusterMembersExtendedResponse::decode(&buf);
        let _ = clus::MembershipChangeEvent::decode(&buf);
        let _ = clus::AdminRequest::decode(&buf);
        let _ = clus::AdminResponse::decode(&buf);
        let _ = clus::JoinLog::decode(&buf);
        let _ = clus::ClusterMembersResponse::decode(&buf);
        let _ = clus::NewLeadershipTerm::decode(&buf);
        let _ = clus::BackupQuery::decode(&buf);
        let _ = clus::BackupResponse::decode(&buf);
        let _ = clus::StandbySnapshot::decode(&buf);
        let _ = clus::ConsensusModuleSnapshot::decode(&buf);
        let _ = clus::ClusterMembersSnapshot::decode(&buf);
        let _ = clus::ClusterMarkFileHeader::decode(&buf);

        let _ = seqc::SeqSbeHeader::decode(&buf);
        let _ = seqc::SessionOpenMeta::decode_body(&buf);
        let _ = seqc::SequencerIngressMessageRef::decode_body(&buf);
        let _ = seqc::SequencerIngressMessage::decode_body(&buf);
        let _ = seqc::SequencerIngressMessage::decode(&buf);
        let _ = seqc::SequenceEntry::decode_body(&buf);
        let _ = seqc::SequenceEntry::decode(&buf);
        let _ = seqc::SequencerEgressResponse::decode_body(&buf);
        let _ = seqc::SequencerEgressResponse::decode(&buf);
        let _ = seqc::LinearizableReadRequest::decode_body(&buf);
        let _ = seqc::LinearizableReadResponse::decode_body(&buf);
        let _ = seqc::SequencerSnapshotBegin::decode_body(&buf);
        let _ = seqc::SequencerSessionSnapshot::decode_body(&buf);
        let _ = seqc::SequencerDedupSnapshot::decode_body(&buf);
        let _ = seqc::SequencerTimerSnapshot::decode_body(&buf);
        let _ = seqc::SequencerSnapshotEnd::decode_body(&buf);
    }
}

#[test]
fn fuzz_sbe_schema_xml() {
    let mut rng = FuzzPrng::new(fuzz_seed(5));
    let valid_xml = br#"<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="fuzz" id="1" version="0" byteOrder="littleEndian"><types><enum name="Side" encodingType="uint8"><validValue name="Buy">1</validValue></enum><composite name="Decimal"><type name="mantissa" primitiveType="int64"/></composite></types><sbe:message name="Order" id="10"><field name="id" id="1" type="uint64"/><field name="side" id="2" type="Side"/><data name="note" id="3" type="varStringEncoding"/></sbe:message></sbe:messageSchema>"#;
    let seeds: [&[u8]; 1] = [valid_xml];
    let mut buf = Vec::with_capacity(768);
    let mut msgs = BTreeMap::new();
    for _ in 0..fuzz_iters() {
        rng.mutate_from_seeds(&seeds, 768, &mut buf);
        let xml = String::from_utf8_lossy(&buf);
        msgs.clear();
        let _ = parse_schema_xml(&xml, &mut msgs);
    }
}

#[test]
fn fuzz_ats_decoders_and_incoming() {
    let mut rng = FuzzPrng::new(fuzz_seed(6));
    let sk = IdentityPrivateKey::generate_ml_dsa_87();
    let pk = sk.public_key();
    let cfg = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk, vec![pk]).unwrap();

    let meta_buf = AlignedBuffer::with_capacity(64 * 1024);
    let val_buf = AlignedBuffer::with_capacity(16 * 1024);
    let mut cm = CountersManager::new(
        unsafe { meta_buf.as_atomic_buffer() },
        unsafe { val_buf.as_atomic_buffer() },
        Arc::new(SystemEpochClock),
        0,
    )
    .unwrap();
    let ats = AtsChannelInterceptor::load(cfg, &mut cm).unwrap();

    let send_meta = TransportMetadata {
        endpoint_id: 1,
        kind: InterceptorEndpointKind::Send,
        channel_uri: "aeron:udp?endpoint=127.0.0.1:40100".to_string(),
        is_multicast: false,
        is_mdc: false,
        ats_enabled: true,
        has_explicit_control: false,
        remote_control: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40100),
        local_address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40101),
    };
    let recv_meta = TransportMetadata {
        kind: InterceptorEndpointKind::Receive,
        ..send_meta.clone()
    };
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40102);

    const FRAME_TYPES: [i16; 10] = [
        HDR_TYPE_PAD,
        HDR_TYPE_DATA,
        HDR_TYPE_NAK,
        HDR_TYPE_SM,
        HDR_TYPE_ERR,
        HDR_TYPE_SETUP,
        HDR_TYPE_RTTM,
        HDR_TYPE_ATS_DATA,
        HDR_TYPE_ATS_SETUP,
        HDR_TYPE_ATS_SM,
    ];

    let mut setup_seed = vec![0u8; SETUP_HEADER_LENGTH];
    SetupFrame {
        flags: 0,
        term_offset: 0,
        session_id: 1,
        stream_id: 2,
        initial_term_id: 3,
        active_term_id: 3,
        term_length: 65536,
        mtu_length: 1408,
        ttl: 0,
    }
    .encode((&mut setup_seed[..SETUP_HEADER_LENGTH]).try_into().unwrap());
    setup_seed[6..8].copy_from_slice(&HDR_TYPE_ATS_SETUP.to_le_bytes());
    setup_seed.extend_from_slice(&[8, 0, 1, 0, 0, 2, 0, 1]);

    let mut sm_seed = vec![0u8; SM_HEADER_LENGTH];
    StatusMessageFrame {
        flags: 0,
        session_id: 1,
        stream_id: 2,
        consumption_term_id: 3,
        consumption_term_offset: 0,
        receiver_window: 32768,
        receiver_id: 42,
        group_tag: None,
    }
    .encode(&mut sm_seed);
    sm_seed[6..8].copy_from_slice(&HDR_TYPE_ATS_SM.to_le_bytes());
    sm_seed.extend_from_slice(&[8, 0, 1, 0, 0, 2, 0, 1]);

    let seeds: [&[u8]; 2] = [&setup_seed, &sm_seed];
    let mut scratch = Vec::with_capacity(64);
    let mut buf = Vec::with_capacity(512);
    for iter in 0..fuzz_iters() {
        rng.mutate_from_seeds(&seeds, 512, &mut buf);
        let _ = AtsHeaderSet::decode(&buf);
        let _ = decode_plain_setup_from_ats_into(&buf, &mut scratch);

        let pem = String::from_utf8_lossy(&buf);
        let _ = parse_private_key_pem(&pem);
        let _ = parse_public_keys_pem(&pem);

        if buf.len() >= 8 && (iter & 1) == 0 {
            let ftype = FRAME_TYPES[iter % FRAME_TYPES.len()];
            buf[6..8].copy_from_slice(&ftype.to_le_bytes());
        }
        let meta = if (iter & 1) == 0 { &recv_meta } else { &send_meta };
        let _ = ats.on_incoming(meta, src, &buf, 1_000_000 + iter as i64);
    }
}
