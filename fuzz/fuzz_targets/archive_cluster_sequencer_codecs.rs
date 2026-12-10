#![cfg_attr(feature = "libfuzzer", no_main)]

use aeron_archive::codecs as arch;
use aeron_client::BufferBuilder;
use aeron_cluster::codecs as clus;
use aeron_sequencer::codecs as seqc;

fn fuzz_one(data: &[u8]) {
    if data.len() < 3 {
        return;
    }
    let sel = data[0] % 110;
    let u16_arg = u16::from_le_bytes([data[1], data[2]]);
    let body = &data[3..];

    match sel {
        // aeron-archive (40 decode entrypoints)
        0 => {
            let _ = arch::SbeMessageHeader::decode(body);
        }
        1 => {
            let _ = arch::ControlResponse::decode(body);
        }
        2 => {
            let _ = arch::Challenge::decode(body);
        }
        3 => {
            let _ = arch::RecordingDescriptor::decode(body);
        }
        4 => {
            let _ = arch::RecordingDescriptor::decode_body(body, (u16_arg as usize) % 256);
        }
        5 => {
            let _ = arch::RecordingSubscriptionDescriptor::decode(body);
        }
        6 => {
            let _ = arch::RecordingSignalEvent::decode(body);
        }
        7 => {
            let _ = arch::AuthConnectRequest::decode(body);
        }
        8 => {
            let _ = arch::ChallengeResponse::decode(body);
        }
        9 => {
            let _ = arch::CloseSessionRequest::decode(body);
        }
        10 => {
            let _ = arch::KeepAliveRequest::decode(body);
        }
        11 => {
            let _ = arch::Ping::decode(body);
        }
        12 => {
            let _ = arch::ArchiveIdRequest::decode(body);
        }
        13 => {
            let _ = arch::StartRecordingRequest::decode_v1(body);
        }
        14 => {
            let _ = arch::StartRecordingRequest::decode_v2(body);
        }
        15 => {
            let _ = arch::ExtendRecordingRequest::decode_v1(body);
        }
        16 => {
            let _ = arch::ExtendRecordingRequest::decode_v2(body);
        }
        17 => {
            let _ = arch::StopRecordingRequest::decode(body);
        }
        18 => {
            let _ = arch::StopRecordingSubscriptionRequest::decode(body);
        }
        19 => {
            let _ = arch::StopRecordingByIdentityRequest::decode(body);
        }
        20 => {
            let _ = arch::ReplayRequest::decode(body);
        }
        21 => {
            let _ = arch::BoundedReplayRequest::decode(body);
        }
        22 => {
            let _ = arch::StopReplayRequest::decode(body);
        }
        23 => {
            let _ = arch::ListRecordingsRequest::decode(body);
        }
        24 => {
            let _ = arch::ListRecordingsForUriRequest::decode(body);
        }
        25 => {
            let _ = arch::FindLastMatchingRecordingRequest::decode(body);
        }
        26 => {
            let _ = arch::ListRecordingSubscriptionsRequest::decode(body);
        }
        27 => {
            let _ = arch::RecordingIdRequest::decode(u16_arg, body);
        }
        28 => {
            let _ = arch::RecordingPositionValueRequest::decode(u16_arg, body);
        }
        29 => {
            let _ = arch::MigrateSegmentsRequest::decode(body);
        }
        30 => {
            let _ = arch::UpdateChannelRequest::decode(body);
        }
        31 => {
            let _ = arch::ReplicateRequest::decode_v1(body);
        }
        32 => {
            let _ = arch::ReplicateRequest::decode_tagged(body);
        }
        33 => {
            let _ = arch::ReplicateRequest::decode_v2(body);
        }
        34 => {
            let _ = arch::RecordingStarted::decode(body);
        }
        35 => {
            let _ = arch::RecordingProgress::decode(body);
        }
        36 => {
            let _ = arch::RecordingStopped::decode(body);
        }
        37 => {
            let _ = arch::CatalogHeader::decode(body);
        }
        38 => {
            let _ = arch::RecordingDescriptorHeader::decode(body);
        }
        39 => {
            let _ = arch::MarkFileHeader::decode(body);
        }

        // aeron-cluster (52 decode entrypoints)
        40 => {
            let _ = clus::SbeMessageHeader::decode(body);
        }
        41 => {
            let _ = clus::SessionMessageHeader::decode(body);
        }
        42 => {
            let _ = clus::SessionEvent::decode(body);
        }
        43 => {
            let _ = clus::SessionConnectRequest::decode(body);
        }
        44 => {
            let _ = clus::SessionCloseRequest::decode(body);
        }
        45 => {
            let _ = clus::SessionKeepAlive::decode(body);
        }
        46 => {
            let _ = clus::NewLeaderEvent::decode(body);
        }
        47 => {
            let _ = clus::Challenge::decode(body);
        }
        48 => {
            let _ = clus::ChallengeResponse::decode(body);
        }
        49 => {
            let _ = clus::TimerEvent::decode(body);
        }
        50 => {
            let _ = clus::SessionOpenEvent::decode(body);
        }
        51 => {
            let _ = clus::SessionCloseEvent::decode(body);
        }
        52 => {
            let _ = clus::ClusterActionRequest::decode(body);
        }
        53 => {
            let _ = clus::NewLeadershipTermEvent::decode(body);
        }
        54 => {
            let _ = clus::ClusterMembersExtendedResponse::decode(body);
        }
        55 => {
            let _ = clus::MembershipChangeEvent::decode(body);
        }
        56 => {
            let _ = clus::AdminRequest::decode(body);
        }
        57 => {
            let _ = clus::AdminResponse::decode(body);
        }
        58 => {
            let _ = clus::CloseSession::decode(body);
        }
        59 => {
            let _ = clus::ScheduleTimer::decode(body);
        }
        60 => {
            let _ = clus::CancelTimer::decode(body);
        }
        61 => {
            let _ = clus::ServiceAck::decode(body);
        }
        62 => {
            let _ = clus::ClusterMembersQuery::decode(body);
        }
        63 => {
            let _ = clus::JoinLog::decode(body);
        }
        64 => {
            let _ = clus::ClusterMembersResponse::decode(body);
        }
        65 => {
            let _ = clus::ServiceTerminationPosition::decode(body);
        }
        66 => {
            let _ = clus::RequestServiceAck::decode(body);
        }
        67 => {
            let _ = clus::CanvassPosition::decode(body);
        }
        68 => {
            let _ = clus::RequestVote::decode(body);
        }
        69 => {
            let _ = clus::Vote::decode(body);
        }
        70 => {
            let _ = clus::NewLeadershipTerm::decode(body);
        }
        71 => {
            let _ = clus::AppendPosition::decode(body);
        }
        72 => {
            let _ = clus::CommitPosition::decode(body);
        }
        73 => {
            let _ = clus::CatchupPosition::decode(body);
        }
        74 => {
            let _ = clus::StopCatchup::decode(body);
        }
        75 => {
            let _ = clus::TerminationPosition::decode(body);
        }
        76 => {
            let _ = clus::TerminationAck::decode(body);
        }
        77 => {
            let _ = clus::BackupQuery::decode(body);
        }
        78 => {
            let _ = clus::BackupResponse::decode(body);
        }
        79 => {
            let _ = clus::HeartbeatRequest::decode(body);
        }
        80 => {
            let _ = clus::HeartbeatResponse::decode(body);
        }
        81 => {
            let _ = clus::StandbySnapshot::decode(body);
        }
        82 => {
            let _ = clus::TransitionNode::decode(body);
        }
        83 => {
            let _ = clus::SnapshotMarker::decode(body);
        }
        84 => {
            let _ = clus::ClientSessionSnapshot::decode(body);
        }
        85 => {
            let _ = clus::ClusterSessionSnapshot::decode(body);
        }
        86 => {
            let _ = clus::TimerSnapshot::decode(body);
        }
        87 => {
            let _ = clus::ConsensusModuleSnapshot::decode(body);
        }
        88 => {
            let _ = clus::PendingMessageTrackerSnapshot::decode(body);
        }
        89 => {
            let _ = clus::ClusterMembersSnapshot::decode(body);
        }
        90 => {
            let _ = clus::ClusterMarkFileHeader::decode(body);
        }
        91 => {
            let _ = clus::NodeStateMessageHeader::decode(body);
        }

        // aeron-sequencer (16 decode entrypoints)
        92 => {
            let _ = seqc::SeqSbeHeader::decode(body);
        }
        93 => {
            let _ = seqc::SessionOpenMeta::decode_body(body);
        }
        94 => {
            let _ = seqc::SequencerIngressMessageRef::decode_body(body);
        }
        95 => {
            let _ = seqc::SequencerIngressMessage::decode_body(body);
        }
        96 => {
            let _ = seqc::SequencerIngressMessage::decode(body);
        }
        97 => {
            let _ = seqc::SequenceEntry::decode_body(body);
        }
        98 => {
            let _ = seqc::SequenceEntry::decode(body);
        }
        99 => {
            let _ = seqc::SequencerEgressResponse::decode_body(body);
        }
        100 => {
            let _ = seqc::SequencerEgressResponse::decode(body);
        }
        101 => {
            let _ = seqc::LinearizableReadRequest::decode_body(body);
        }
        102 => {
            let _ = seqc::LinearizableReadResponse::decode_body(body);
        }
        103 => {
            let _ = seqc::SequencerSnapshotBegin::decode_body(body);
        }
        104 => {
            let _ = seqc::SequencerSessionSnapshot::decode_body(body);
        }
        105 => {
            let _ = seqc::SequencerDedupSnapshot::decode_body(body);
        }
        106 => {
            let _ = seqc::SequencerTimerSnapshot::decode_body(body);
        }
        107 => {
            let _ = seqc::SequencerSnapshotEnd::decode_body(body);
        }

        // BufferBuilder fragment-assembly primitive (bounded)
        _ => {
            let mut bb = BufferBuilder::with_max_message_length(0, 4096);
            for chunk in body.chunks(32) {
                let prev = bb.limit();
                if bb.append_checked(chunk) && (chunk.first().copied().unwrap_or(0) & 1) != 0 {
                    bb.set_limit(prev);
                }
            }
            bb.reset();
        }
    }
}

fn wrap(sel: u8, arg: u16, payload: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + payload.len());
    out.push(sel);
    out.extend_from_slice(&arg.to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

fn build_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();

    let mut replay = Vec::new();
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
    .encode(&mut replay);
    seeds.push(wrap(20, 0, replay));

    let mut auth = Vec::new();
    arch::AuthConnectRequest {
        correlation_id: 1,
        response_stream_id: 10,
        version: 12,
        response_channel: "aeron:ipc".to_string(),
        encoded_credentials: vec![1, 2, 3],
        client_info: "fuzz".to_string(),
    }
    .encode(&mut auth);
    seeds.push(wrap(7, 0, auth));

    let mut conn = Vec::new();
    clus::SessionConnectRequest {
        correlation_id: 1,
        response_stream_id: 10,
        version: 1,
        response_channel: "aeron:ipc".to_string(),
        encoded_credentials: vec![1, 2, 3],
        client_info: "fuzz".to_string(),
    }
    .encode(&mut conn);
    seeds.push(wrap(43, 0, conn));

    let mut ext = Vec::new();
    clus::ClusterMembersExtendedResponse {
        correlation_id: 1,
        current_time_ns: 2,
        leader_member_id: 0,
        member_id: 1,
        active_members: vec![clus::MemberStatusEntry {
            leadership_term_id: 1,
            log_position: 128,
            time_of_last_append_ns: 1000,
            member_id: 0,
            ingress_endpoint: "127.0.0.1:9000".to_string(),
            consensus_endpoint: "127.0.0.1:9001".to_string(),
            log_endpoint: "127.0.0.1:9002".to_string(),
            catchup_endpoint: "127.0.0.1:9003".to_string(),
            archive_endpoint: "127.0.0.1:9004".to_string(),
        }],
        passive_members: Vec::new(),
    }
    .encode(&mut ext);
    seeds.push(wrap(54, 0, ext));

    let mut seq = Vec::new();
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
    .encode(&mut seq);
    seeds.push(wrap(98, 0, seq));

    seeds
}

#[cfg(not(feature = "libfuzzer"))]
fn main() {
    aeron_fuzz::run_target(
        "archive_cluster_sequencer_codecs",
        build_seeds(),
        &[],
        2048,
        fuzz_one,
    );
}

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz_one(data);
});
