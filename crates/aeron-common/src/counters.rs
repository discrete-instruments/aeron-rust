use std::net::{IpAddr, SocketAddr};

use crate::bitutil::{NULL_VALUE, SIZE_OF_INT, SIZE_OF_LONG};
use crate::channel_uri::ChannelUri;
use crate::concurrent::counters::{
    metadata_offset, AtomicCounter, CountersReader, COUNTER_KEY_OFFSET, COUNTER_MAX_KEY_LENGTH,
    RECORD_ALLOCATED, RECORD_UNUSED,
};
use crate::concurrent::{AtomicBuffer, DirectBuffer, UnsafeBufferRef};
use crate::error::Result;

// System counter IDs (0..=45)
pub const SYSTEM_COUNTER_ID_BYTES_SENT: i32 = 0;
pub const SYSTEM_COUNTER_ID_BYTES_RECEIVED: i32 = 1;
pub const SYSTEM_COUNTER_ID_RECEIVER_PROXY_FAILS: i32 = 2;
pub const SYSTEM_COUNTER_ID_SENDER_PROXY_FAILS: i32 = 3;
pub const SYSTEM_COUNTER_ID_CONDUCTOR_PROXY_FAILS: i32 = 4;
pub const SYSTEM_COUNTER_ID_NAK_MESSAGES_SENT: i32 = 5;
pub const SYSTEM_COUNTER_ID_NAK_MESSAGES_RECEIVED: i32 = 6;
pub const SYSTEM_COUNTER_ID_STATUS_MESSAGES_SENT: i32 = 7;
pub const SYSTEM_COUNTER_ID_STATUS_MESSAGES_RECEIVED: i32 = 8;
pub const SYSTEM_COUNTER_ID_HEARTBEATS_SENT: i32 = 9;
pub const SYSTEM_COUNTER_ID_HEARTBEATS_RECEIVED: i32 = 10;
pub const SYSTEM_COUNTER_ID_RETRANSMITS_SENT: i32 = 11;
pub const SYSTEM_COUNTER_ID_FLOW_CONTROL_UNDER_RUNS: i32 = 12;
pub const SYSTEM_COUNTER_ID_FLOW_CONTROL_OVER_RUNS: i32 = 13;
pub const SYSTEM_COUNTER_ID_INVALID_PACKETS: i32 = 14;
pub const SYSTEM_COUNTER_ID_ERRORS: i32 = 15;
pub const SYSTEM_COUNTER_ID_SHORT_SENDS: i32 = 16;
pub const SYSTEM_COUNTER_ID_FREE_FAILS: i32 = 17;
pub const SYSTEM_COUNTER_ID_SENDER_FLOW_CONTROL_LIMITS: i32 = 18;
pub const SYSTEM_COUNTER_ID_UNBLOCKED_PUBLICATIONS: i32 = 19;
pub const SYSTEM_COUNTER_ID_UNBLOCKED_COMMANDS: i32 = 20;
pub const SYSTEM_COUNTER_ID_POSSIBLE_TTL_ASYMMETRY: i32 = 21;
pub const SYSTEM_COUNTER_ID_CONTROLLABLE_IDLE_STRATEGY: i32 = 22;
pub const SYSTEM_COUNTER_ID_LOSS_GAP_FILLS: i32 = 23;
pub const SYSTEM_COUNTER_ID_CLIENT_TIMEOUTS: i32 = 24;
pub const SYSTEM_COUNTER_ID_RESOLUTION_CHANGES: i32 = 25;
pub const SYSTEM_COUNTER_ID_CONDUCTOR_MAX_CYCLE_TIME: i32 = 26;
pub const SYSTEM_COUNTER_ID_CONDUCTOR_CYCLE_TIME_THRESHOLD_EXCEEDED: i32 = 27;
pub const SYSTEM_COUNTER_ID_SENDER_MAX_CYCLE_TIME: i32 = 28;
pub const SYSTEM_COUNTER_ID_SENDER_CYCLE_TIME_THRESHOLD_EXCEEDED: i32 = 29;
pub const SYSTEM_COUNTER_ID_RECEIVER_MAX_CYCLE_TIME: i32 = 30;
pub const SYSTEM_COUNTER_ID_RECEIVER_CYCLE_TIME_THRESHOLD_EXCEEDED: i32 = 31;
pub const SYSTEM_COUNTER_ID_NAME_RESOLVER_MAX_TIME: i32 = 32;
pub const SYSTEM_COUNTER_ID_NAME_RESOLVER_TIME_THRESHOLD_EXCEEDED: i32 = 33;
pub const SYSTEM_COUNTER_ID_AERON_VERSION: i32 = 34;
pub const SYSTEM_COUNTER_ID_BYTES_CURRENTLY_MAPPED: i32 = 35;
pub const SYSTEM_COUNTER_ID_RETRANSMITTED_BYTES: i32 = 36;
pub const SYSTEM_COUNTER_ID_RETRANSMIT_OVERFLOW: i32 = 37;
pub const SYSTEM_COUNTER_ID_ERROR_FRAMES_RECEIVED: i32 = 38;
pub const SYSTEM_COUNTER_ID_ERROR_FRAMES_SENT: i32 = 39;
pub const SYSTEM_COUNTER_ID_PUBLICATIONS_REVOKED: i32 = 40;
pub const SYSTEM_COUNTER_ID_PUBLICATION_IMAGES_REVOKED: i32 = 41;
pub const SYSTEM_COUNTER_ID_IMAGES_REJECTED: i32 = 42;
pub const SYSTEM_COUNTER_ID_CONTROL_PROTOCOL_VERSION: i32 = 43;
pub const SYSTEM_COUNTER_ID_STATUS_MESSAGES_REJECTED: i32 = 44;
pub const SYSTEM_COUNTER_ID_NATIVE_RESOURCE_AGENT_PROXY_FAILS: i32 = 45;

// Driver counter type IDs
pub const DRIVER_SYSTEM_COUNTER_TYPE_ID: i32 = 0;
pub const DRIVER_PUBLISHER_LIMIT_TYPE_ID: i32 = 1;
pub const DRIVER_SENDER_POSITION_TYPE_ID: i32 = 2;
pub const DRIVER_RECEIVER_HWM_TYPE_ID: i32 = 3;
pub const DRIVER_SUBSCRIPTION_POSITION_TYPE_ID: i32 = 4;
pub const DRIVER_RECEIVER_POSITION_TYPE_ID: i32 = 5;
pub const DRIVER_SEND_CHANNEL_STATUS_TYPE_ID: i32 = 6;
pub const DRIVER_RECEIVE_CHANNEL_STATUS_TYPE_ID: i32 = 7;
pub const DRIVER_SENDER_LIMIT_TYPE_ID: i32 = 9;
pub const DRIVER_PER_IMAGE_TYPE_ID: i32 = 10;
pub const DRIVER_CLIENT_HEARTBEAT_TIMESTAMP_TYPE_ID: i32 = 11;
pub const DRIVER_PUBLISHER_POSITION_TYPE_ID: i32 = 12;
pub const DRIVER_SENDER_BPE_TYPE_ID: i32 = 13;
pub const DRIVER_LOCAL_SOCKADDR_TYPE_ID: i32 = 14;
pub const DRIVER_NAME_RESOLVER_NEIGHBORS_COUNTER_TYPE_ID: i32 = 15;
pub const DRIVER_NAME_RESOLVER_CACHE_ENTRIES_COUNTER_TYPE_ID: i32 = 16;
pub const DRIVER_FC_NUM_RECEIVERS_TYPE_ID: i32 = 17;
pub const DRIVER_CHANNEL_NUM_DESTINATIONS_TYPE_ID: i32 = 18;
pub const DRIVER_SENDER_NAKS_RECEIVED_TYPE_ID: i32 = 19;
pub const DRIVER_RECEIVER_NAKS_SENT_TYPE_ID: i32 = 20;
pub const DRIVER_NAME_RESOLVER_BOOTSTRAP_NEIGHBOR_COUNTER_TYPE_ID: i32 = 21;

pub const PUBLISHER_LIMIT_NAME: &str = "pub-lmt";
pub const SENDER_POSITION_NAME: &str = "snd-pos";
pub const RECEIVER_HWM_NAME: &str = "rcv-hwm";
pub const SUBSCRIPTION_POSITION_NAME: &str = "sub-pos";
pub const RECEIVER_POSITION_NAME: &str = "rcv-pos";
pub const SEND_CHANNEL_STATUS_NAME: &str = "snd-channel";
pub const RECEIVE_CHANNEL_STATUS_NAME: &str = "rcv-channel";
pub const SENDER_LIMIT_NAME: &str = "snd-lmt";
pub const CLIENT_HEARTBEAT_TIMESTAMP_NAME: &str = "client-heartbeat";
pub const PUBLISHER_POSITION_NAME_CONCURRENT: &str = "pub-pos (concurrent)";
pub const PUBLISHER_POSITION_NAME_EXCLUSIVE: &str = "pub-pos (exclusive)";
pub const SENDER_BPE_NAME: &str = "snd-bpe";
pub const RCV_LOCAL_SOCKADDR_NAME: &str = "rcv-local-sockaddr";
pub const SND_LOCAL_SOCKADDR_NAME: &str = "snd-local-sockaddr";
pub const CHANNEL_MDC_NUM_DESTINATIONS_NAME: &str = "mdc-num-dest";
pub const SENDER_NAKS_RECEIVED_NAME: &str = "snd-naks-received";
pub const RECEIVER_NAKS_SENT_NAME: &str = "rcv-naks-sent";

// Archive counter type IDs
pub const ARCHIVE_RECORDING_POSITION_TYPE_ID: i32 = 100;
pub const ARCHIVE_ERROR_COUNT_TYPE_ID: i32 = 101;
pub const ARCHIVE_CONTROL_SESSIONS_TYPE_ID: i32 = 102;
pub const ARCHIVE_MAX_CYCLE_TIME_TYPE_ID: i32 = 103;
pub const ARCHIVE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID: i32 = 104;
pub const ARCHIVE_RECORDER_MAX_WRITE_TIME_TYPE_ID: i32 = 105;
pub const ARCHIVE_RECORDER_TOTAL_WRITE_BYTES_TYPE_ID: i32 = 106;
pub const ARCHIVE_RECORDER_TOTAL_WRITE_TIME_TYPE_ID: i32 = 107;
pub const ARCHIVE_REPLAYER_MAX_READ_TIME_TYPE_ID: i32 = 108;
pub const ARCHIVE_REPLAYER_TOTAL_READ_BYTES_TYPE_ID: i32 = 109;
pub const ARCHIVE_REPLAYER_TOTAL_READ_TIME_TYPE_ID: i32 = 110;
pub const ARCHIVE_RECORDING_SESSION_COUNT_TYPE_ID: i32 = 111;
pub const ARCHIVE_REPLAY_SESSION_COUNT_TYPE_ID: i32 = 112;
pub const ARCHIVE_CONTROL_SESSION_TYPE_ID: i32 = 113;
pub const PERSISTENT_SUBSCRIPTION_STATE_TYPE_ID: i32 = 114;
pub const PERSISTENT_SUBSCRIPTION_JOIN_DIFFERENCE_TYPE_ID: i32 = 115;
pub const PERSISTENT_SUBSCRIPTION_LIVE_LEFT_COUNT_TYPE_ID: i32 = 116;
pub const PERSISTENT_SUBSCRIPTION_LIVE_JOINED_COUNT_TYPE_ID: i32 = 117;
pub const NODE_CONTROL_TOGGLE_TYPE_ID: i32 = 233;

// Cluster counter type IDs
pub const CLUSTER_CONSENSUS_MODULE_STATE_TYPE_ID: i32 = 200;
pub const CLUSTER_NODE_ROLE_TYPE_ID: i32 = 201;
pub const CLUSTER_CONTROL_TOGGLE_TYPE_ID: i32 = 202;
pub const CLUSTER_COMMIT_POSITION_TYPE_ID: i32 = 203;
pub const CLUSTER_RECOVERY_STATE_TYPE_ID: i32 = 204;
pub const CLUSTER_SNAPSHOT_COUNTER_TYPE_ID: i32 = 205;
pub const CLUSTER_ELECTION_STATE_TYPE_ID: i32 = 207;
pub const CLUSTER_BACKUP_STATE_TYPE_ID: i32 = 208;
pub const CLUSTER_BACKUP_LIVE_LOG_POSITION_TYPE_ID: i32 = 209;
pub const CLUSTER_BACKUP_QUERY_DEADLINE_TYPE_ID: i32 = 210;
pub const CLUSTER_BACKUP_ERROR_COUNT_TYPE_ID: i32 = 211;
pub const CLUSTER_CONSENSUS_MODULE_ERROR_COUNT_TYPE_ID: i32 = 212;
pub const CLUSTER_CLIENT_TIMEOUT_COUNT_TYPE_ID: i32 = 213;
pub const CLUSTER_INVALID_REQUEST_COUNT_TYPE_ID: i32 = 214;
pub const CLUSTER_CLUSTERED_SERVICE_ERROR_COUNT_TYPE_ID: i32 = 215;
pub const CLUSTER_MAX_CYCLE_TIME_TYPE_ID: i32 = 216;
pub const CLUSTER_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID: i32 = 217;
pub const CLUSTER_CLUSTERED_SERVICE_MAX_CYCLE_TIME_TYPE_ID: i32 = 218;
pub const CLUSTER_CLUSTERED_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID: i32 = 219;
pub const CLUSTER_STANDBY_STATE_TYPE_ID: i32 = 220;
pub const CLUSTER_STANDBY_ERROR_COUNT_TYPE_ID: i32 = 221;
pub const CLUSTER_STANDBY_HEARTBEAT_RESPONSE_COUNT_TYPE_ID: i32 = 222;
pub const CLUSTER_STANDBY_CONTROL_TOGGLE_TYPE_ID: i32 = 223;
pub const CLUSTER_TRANSITION_MODULE_STATE_TYPE_ID: i32 = 224;
pub const CLUSTER_TRANSITION_MODULE_ERROR_COUNT_TYPE_ID: i32 = 226;
pub const CLUSTER_ELECTION_COUNT_TYPE_ID: i32 = 238;
pub const CLUSTER_LEADERSHIP_TERM_ID_TYPE_ID: i32 = 239;
pub const CLUSTER_BACKUP_SNAPSHOT_RETRIEVE_COUNT_TYPE_ID: i32 = 240;
pub const CLUSTER_SESSION_TYPE_ID: i32 = 241;
pub const CLUSTER_CLUSTERED_SERVICE_LOG_POSITION_TYPE_ID: i32 = 242;

// EF_VI kernel-bypass counter type IDs (50..=60)
pub const EF_VI_PORT_INFO_TYPE_ID: i32 = 50;
pub const EF_VI_TRANSPORT_TYPE_ID: i32 = 51;
pub const EF_VI_TX_NOBUFS_TYPE_ID: i32 = 52;
pub const EF_VI_TX_EAGAIN_TYPE_ID: i32 = 53;
pub const EF_VI_TX_ERROR_TYPE_ID: i32 = 54;
pub const EF_VI_RX_DISCARD_TYPE_ID: i32 = 55;
pub const EF_VI_RX_INVALID_TYPE_ID: i32 = 56;
pub const EF_VI_RX_PKTS_TYPE_ID: i32 = 57;
pub const EF_VI_RX_BYTES_TYPE_ID: i32 = 58;
pub const EF_VI_TX_PKTS_TYPE_ID: i32 = 59;
pub const EF_VI_TX_BYTES_TYPE_ID: i32 = 60;

// VMA kernel-bypass counter type IDs (61..=63)
pub const VMA_TRANSPORTS_TYPE_ID: i32 = 61;
pub const VMA_RX_ZERO_COPY_BYTES_TYPE_ID: i32 = 62;
pub const VMA_RX_DATA_COPY_BYTES_TYPE_ID: i32 = 63;

// ATS extension counter type IDs (65..=74; legacy pre-1.49.2 used 70..=79 on read paths)
pub const ATS_TRANSPORTS_TYPE_ID: i32 = 65;
pub const ATS_DISCARDS_NON_ATS_TYPE_ID: i32 = 66;
pub const ATS_BYTES_ENCRYPTED_TYPE_ID: i32 = 67;
pub const ATS_BYTES_DECRYPTED_TYPE_ID: i32 = 68;
pub const ATS_AEAD_ERRORS_TYPE_ID: i32 = 69;
pub const ATS_RSA_KEY_UNKNOWN_TYPE_ID: i32 = 70;
pub const ATS_EC_KEY_SIG_ERRORS_TYPE_ID: i32 = 71;
pub const ATS_UNICAST_RE_KEYINGS_TYPE_ID: i32 = 72;
pub const ATS_UNICAST_RE_KEYING_RSA_KEY_MISMATCH_TYPE_ID: i32 = 73;
pub const ATS_DROPPED_SM_TYPE_ID: i32 = 74;
pub const ATS_LEGACY_TYPE_ID_MIN: i32 = 70;
pub const ATS_LEGACY_TYPE_ID_MAX: i32 = 79;

/// Identifies pre-1.49.2 shifted ATS counters (`70..=79`) using their label so modern ATS
/// counters (`70..=74`) and DPDK counters (`75..=76`) are not misclassified.
pub fn is_legacy_ats_counter(type_id: i32, label: &str) -> bool {
    if !(ATS_LEGACY_TYPE_ID_MIN..=ATS_LEGACY_TYPE_ID_MAX).contains(&type_id) {
        return false;
    }
    let lower = label.to_ascii_lowercase();
    if !lower.contains("ats") {
        return false;
    }
    match type_id {
        70 => lower.contains("transport"),
        71 => lower.contains("discard"),
        72 => lower.contains("encrypt"),
        73 => lower.contains("decrypt"),
        74 => lower.contains("aead"),
        75..=79 => true,
        _ => false,
    }
}

// DPDK kernel-bypass extension counter type IDs (80 & 81 removed in 1.48.0, never reuse)
pub const DPDK_PORT_INFO_TYPE_ID: i32 = 75;
pub const DPDK_TRANSPORT_TYPE_ID: i32 = 76;
pub const DPDK_NOBUFS_TYPE_ID: i32 = 77;
pub const DPDK_TX_EAGAIN_TYPE_ID: i32 = 78;
pub const DPDK_ERROR_TYPE_ID: i32 = 79;
pub const DPDK_PKTS_TYPE_ID: i32 = 82;
pub const DPDK_BYTES_TYPE_ID: i32 = 83;
pub const DPDK_MISSED_PACKETS_TYPE_ID: i32 = 84;
pub const DPDK_ARP_MISS_TYPE_ID: i32 = 85;
pub const DPDK_RX_SENDER_DISCARD_TYPE_ID: i32 = 86;
pub const DPDK_POLLER_TYPE_ID: i32 = 87;
pub const DPDK_QUEUE_DROP_COUNT_TYPE_ID: i32 = 88;
pub const DPDK_CHECKSUM_FAILURE_TYPE_ID: i32 = 89;
pub const DPDK_FRAGMENTED_PACKETS_TYPE_ID: i32 = 90;
pub const DPDK_MEMPOOL_AVAILABLE_TYPE_ID: i32 = 91;
pub const DPDK_EXTENDED_STATS_TYPE_ID: i32 = 92;
pub const DPDK_RX_UNSUPPORTED_ETHERNET_TYPE_TYPE_ID: i32 = 93;
pub const DPDK_RX_UNSUPPORTED_PROTOCOL_TYPE_ID: i32 = 94;
pub const DPDK_RX_RECEIVER_DISCARD_TYPE_ID: i32 = 95;

// Cluster Standby / Transition / Snapshot duration counter type IDs (225 removed in 1.50.0)
pub const CLUSTER_STANDBY_MAX_CYCLE_TIME_TYPE_ID: i32 = 227;
pub const CLUSTER_STANDBY_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID: i32 = 228;
pub const TRANSITION_MODULE_MAX_CYCLE_TIME_TYPE_ID: i32 = 229;
pub const TRANSITION_MODULE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID: i32 = 230;
pub const CLUSTER_STANDBY_SOURCE_MEMBER_ID_TYPE_ID: i32 = 231;
pub const CLUSTER_STANDBY_SNAPSHOT_COUNTER_TYPE_ID: i32 = 232;
pub const CLUSTER_TOTAL_MAX_SNAPSHOT_DURATION_TYPE_ID: i32 = 234;
pub const CLUSTER_TOTAL_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID: i32 = 235;
pub const CLUSTERED_SERVICE_MAX_SNAPSHOT_DURATION_TYPE_ID: i32 = 236;
pub const CLUSTERED_SERVICE_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID: i32 = 237;

// Transport Selector counter type IDs
pub const SELECTOR_CLIENTS_COUNTER_TYPE_ID: i32 = 300;
pub const SELECTOR_SUBSCRIPTIONS_COUNTER_TYPE_ID: i32 = 301;
pub const SELECTOR_MAX_CYCLE_TIME_TYPE_ID: i32 = 302;
pub const SELECTOR_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID: i32 = 303;

// Cluster Sequencer counter type IDs (500..=570; 506, 527..=530, 532..=534 intentionally unused)
pub const SEQUENCER_INDEX_COUNTER_TYPE_ID: i32 = 500;
pub const SEQUENCER_GROUP_HWM_COUNTER_TYPE_ID: i32 = 501;
pub const SEQUENCER_SESSION_GREATEST_MESSAGE_ID_COUNTER_TYPE_ID: i32 = 502;
pub const SEQUENCER_SESSION_MESSAGES_COUNTER_TYPE_ID: i32 = 503;
pub const SEQUENCER_SESSION_GREATEST_MESSAGE_TIMESTAMP_COUNTER_TYPE_ID: i32 = 504;
pub const SEQUENCER_CLIENT_SNAPSHOT_ID_COUNTER_TYPE_ID: i32 = 505;
pub const SEQUENCER_APPLICATION_SEQUENCE_INDEX_COUNTER_TYPE_ID: i32 = 507;
pub const SEQUENCER_APPLICATION_STATE_COUNTER_TYPE_ID: i32 = 508;
pub const SEQUENCER_APPLICATION_ERROR_COUNT_TYPE_ID: i32 = 509;
pub const SEQUENCER_APPLICATION_MAX_SERVICE_TIME_TYPE_ID: i32 = 510;
pub const SEQUENCER_APPLICATION_SERVICE_TIME_THRESHOLD_EXCEEDED_COUNT_TYPE_ID: i32 = 511;
pub const SEQUENCER_APPLICATION_INTERVAL_SERVICE_TIME_TYPE_ID: i32 = 512;
pub const SEQUENCER_APPLICATION_INTERVAL_MAX_SERVICE_TIME_TYPE_ID: i32 = 513;
pub const SEQUENCER_APPLICATION_INTERVAL_TOTAL_INVOCATIONS_TYPE_ID: i32 = 514;
pub const SEQUENCER_APPLICATION_SNAPSHOT_LOAD_TIME_TYPE_ID: i32 = 515;
pub const SEQUENCER_APPLICATION_SNAPSHOT_STORE_TIME_TYPE_ID: i32 = 516;
pub const SEQUENCER_APPLICATION_TAKE_SNAPSHOT_FAILURES_TYPE_ID: i32 = 517;
pub const SEQUENCER_APPLICATION_TAKE_SNAPSHOT_COUNT_TYPE_ID: i32 = 518;
pub const SEQUENCER_APPLICATION_SESSION_ID_TYPE_ID: i32 = 519;
pub const SEQUENCER_REPLAY_INDEX_MIN_SEQUENCE_INDEX_COUNTER_TYPE_ID: i32 = 520;
pub const SEQUENCER_REPLAY_INDEX_MIN_SEQUENCE_LOG_POSITION_COUNTER_TYPE_ID: i32 = 521;
pub const SEQUENCER_REPLAY_INDEX_MAX_SEQUENCE_INDEX_COUNTER_TYPE_ID: i32 = 522;
pub const SEQUENCER_REPLAY_INDEX_MAX_SEQUENCE_LOG_POSITION_COUNTER_TYPE_ID: i32 = 523;
pub const SEQUENCER_REPLAY_INDEX_INITIAL_SEQUENCE_INDEX_COUNTER_TYPE_ID: i32 = 524;
pub const SEQUENCER_REPLAY_INDEX_INITIAL_SEQUENCE_LOG_POSITION_COUNTER_TYPE_ID: i32 = 525;
pub const SEQUENCER_APPLICATION_GREATEST_COMMITTED_MESSAGE_ID_COUNTER_TYPE_ID: i32 = 526;
pub const SEQUENCER_REPLAY_SERVICE_SESSION_COUNT_TYPE_ID: i32 = 531;
pub const SEQUENCER_REPLAY_SERVICE_INDEXED_TERM_COUNT_TYPE_ID: i32 = 535;
pub const SEQUENCER_REPLAY_SERVICE_TOTAL_TERM_COUNT_TYPE_ID: i32 = 536;
pub const SEQUENCER_REPLAY_SERVICE_REPLAY_JOB_TYPE_ID: i32 = 537;
pub const SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_STORE_OPERATIONS_COUNTER_TYPE_ID: i32 = 538;
pub const SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_LOAD_OPERATIONS_COUNTER_TYPE_ID: i32 = 539;
pub const SEQUENCER_SNAPSHOT_SERVICE_REPLICATING_COUNT_TYPE_ID: i32 = 540;
pub const SEQUENCER_APPLICATION_LAST_READ_TIMESTAMP_COUNTER_TYPE_ID: i32 = 541;
pub const SEQUENCER_REPLAY_CLIENT_LOG_REPLAY_SEQUENCE_INDEX_TYPE_ID: i32 = 542;
pub const SEQUENCER_REPLAY_SERVICE_STATE_TYPE_ID: i32 = 543;
pub const SEQUENCER_SNAPSHOT_SERVICE_STATE_TYPE_ID: i32 = 544;
pub const SEQUENCER_REPLAY_SERVICE_MAX_CYCLE_TIME_COUNTER_TYPE_ID: i32 = 545;
pub const SEQUENCER_REPLAY_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID: i32 = 546;
pub const SEQUENCER_SNAPSHOT_SERVICE_MAX_CYCLE_TIME_COUNTER_TYPE_ID: i32 = 547;
pub const SEQUENCER_SNAPSHOT_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID: i32 = 548;
pub const SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_SESSIONS_COUNTER_TYPE_ID: i32 = 549;
pub const SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_ADMIN_OPERATIONS_COUNTER_TYPE_ID: i32 = 550;
pub const SEQUENCER_SNAPSHOT_SERVICE_QUEUED_OPERATIONS_TYPE_ID: i32 = 551;
pub const SEQUENCER_SNAPSHOT_SERVICE_STORE_ERROR_COUNT_TYPE_ID: i32 = 552;
pub const SEQUENCER_SNAPSHOT_SERVICE_LOAD_ERROR_COUNT_TYPE_ID: i32 = 553;
pub const SEQUENCER_SNAPSHOT_SERVICE_LIST_ERROR_COUNT_TYPE_ID: i32 = 554;
pub const SEQUENCER_SNAPSHOT_SERVICE_ADMIN_ERROR_COUNT_TYPE_ID: i32 = 555;
pub const SEQUENCER_SNAPSHOT_SERVICE_STORAGE_MODULE_ERROR_COUNT_TYPE_ID: i32 = 556;
pub const SEQUENCER_APPLICATION_SNAPSHOT_LAST_STORED_SEQUENCE_INDEX_TYPE_ID: i32 = 557;
pub const SEQUENCER_APPLICATION_SNAPSHOT_LAST_LOADED_SEQUENCE_INDEX_TYPE_ID: i32 = 558;
pub const SEQUENCER_APPLICATION_SNAPSHOT_ACTIVITY_STATE_TYPE_ID: i32 = 559;
pub const SEQUENCER_APPLICATION_SNAPSHOT_LOAD_ERROR_COUNT_TYPE_ID: i32 = 560;
pub const SEQUENCER_SNAPSHOT_SERVICE_TOTAL_STORE_OPERATIONS_COUNTER_TYPE_ID: i32 = 561;
pub const SEQUENCER_SNAPSHOT_SERVICE_TOTAL_LOAD_OPERATIONS_COUNTER_TYPE_ID: i32 = 562;
pub const SEQUENCER_SNAPSHOT_SERVICE_TOTAL_LIST_OPERATIONS_COUNTER_TYPE_ID: i32 = 563;
pub const SEQUENCER_SNAPSHOT_SERVICE_TOTAL_FIND_LATEST_OPERATIONS_COUNTER_TYPE_ID: i32 = 564;
pub const SEQUENCER_SNAPSHOT_SERVICE_TOTAL_ADMIN_OPERATIONS_COUNTER_TYPE_ID: i32 = 565;
pub const SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_LIST_OPERATIONS_COUNTER_TYPE_ID: i32 = 566;
pub const SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_FIND_LATEST_OPERATIONS_COUNTER_TYPE_ID: i32 = 567;
pub const SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_DESCRIBE_OPERATIONS_COUNTER_TYPE_ID: i32 = 568;
pub const SEQUENCER_SNAPSHOT_SERVICE_TOTAL_DESCRIBE_OPERATIONS_COUNTER_TYPE_ID: i32 = 569;
pub const SEQUENCER_SNAPSHOT_SERVICE_DESCRIBE_ERROR_COUNT_TYPE_ID: i32 = 570;

pub const COUNTER_MAX_CLIENT_NAME_LENGTH: usize = 100;

/// Channel endpoint status counter values.
pub struct ChannelEndpointStatus;

impl ChannelEndpointStatus {
    pub const INITIALIZING: i64 = 0;
    pub const ERRORED: i64 = -1;
    pub const ACTIVE: i64 = 1;
    pub const CLOSING: i64 = 2;
    pub const NO_ID_ALLOCATED: i32 = NULL_VALUE;
}

/// Encodes `aeron_stream_position_counter_key_layout_t`.
pub fn encode_stream_position_key(
    registration_id: i64,
    session_id: i32,
    stream_id: i32,
    channel: &str,
) -> Vec<u8> {
    let header_len = SIZE_OF_LONG + 3 * SIZE_OF_INT; // 20 bytes
    let max_chan = COUNTER_MAX_KEY_LENGTH - header_len;
    let chan_bytes = channel.as_bytes();
    let copy_len = chan_bytes.len().min(max_chan);
    let mut buf = vec![0u8; header_len + copy_len];
    let ab = unsafe { AtomicBuffer::from_mut_slice(&mut buf) };
    ab.put_long(0, registration_id);
    ab.put_int(8, session_id);
    ab.put_int(12, stream_id);
    ab.put_int(16, copy_len as i32);
    ab.put_bytes(20, &chan_bytes[..copy_len]);
    buf
}

/// Encodes `aeron_channel_endpoint_status_key_layout_t`.
pub fn encode_channel_endpoint_status_key(channel: &str) -> Vec<u8> {
    let max_chan = COUNTER_MAX_KEY_LENGTH - SIZE_OF_INT;
    let chan_bytes = channel.as_bytes();
    let copy_len = chan_bytes.len().min(max_chan);
    let mut buf = vec![0u8; SIZE_OF_INT + copy_len];
    let ab = unsafe { AtomicBuffer::from_mut_slice(&mut buf) };
    ab.put_int(0, copy_len as i32);
    ab.put_bytes(4, &chan_bytes[..copy_len]);
    buf
}

/// Encodes `aeron_heartbeat_timestamp_key_layout_t`.
pub fn encode_heartbeat_timestamp_key(registration_id: i64) -> [u8; 8] {
    registration_id.to_le_bytes()
}

/// Encodes `aeron_local_sockaddr_key_layout_t`.
pub fn encode_local_sockaddr_key(channel_status_id: i32, addr: SocketAddr) -> Vec<u8> {
    let addr_str = format_socket_addr_for_counter(addr);
    let header_len = 2 * SIZE_OF_INT;
    let max_str = COUNTER_MAX_KEY_LENGTH - header_len;
    let bytes = addr_str.as_bytes();
    let copy_len = bytes.len().min(max_str);
    let mut buf = vec![0u8; header_len + copy_len];
    let ab = unsafe { AtomicBuffer::from_mut_slice(&mut buf) };
    ab.put_int(0, channel_status_id);
    ab.put_int(4, copy_len as i32);
    ab.put_bytes(8, &bytes[..copy_len]);
    buf
}

pub fn format_socket_addr_for_counter(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(v4) => format!("{v4}:{}", addr.port()),
        IpAddr::V6(v6) => format!("[{v6}]:{}", addr.port()),
    }
}

fn parse_local_sockaddr_key(key_buf: UnsafeBufferRef<'_>, channel_status_id: i32) -> Option<String> {
    if key_buf.capacity() < 2 * SIZE_OF_INT
        || key_buf.get_i32_order(0, agrona::buffer::ByteOrder::LittleEndian) != channel_status_id
    {
        return None;
    }
    let len = key_buf.get_i32_order(SIZE_OF_INT, agrona::buffer::ByteOrder::LittleEndian);
    if len <= 0
        || (2 * SIZE_OF_INT + len as usize) > COUNTER_MAX_KEY_LENGTH.min(key_buf.capacity())
    {
        return None;
    }
    let len_u = len as usize;
    let slice = &key_buf.as_slice()[2 * SIZE_OF_INT..2 * SIZE_OF_INT + len_u];
    std::str::from_utf8(slice).ok().map(str::to_string)
}

/// Looks up the active driver-allocated bound socket address (`DRIVER_LOCAL_SOCKADDR_TYPE_ID = 14`)
/// associated with `channel_status_id`.
pub fn find_local_sockaddr(reader: &CountersReader, channel_status_id: i32) -> Option<String> {
    if channel_status_id < 0 {
        return None;
    }
    let mut found = None;
    reader.for_each_with_type_id(DRIVER_LOCAL_SOCKADDR_TYPE_ID, |id, key_buf, _| {
        if found.is_none()
            && reader.get_counter_value(id).ok() == Some(ChannelEndpointStatus::ACTIVE)
        {
            found = parse_local_sockaddr_key(key_buf, channel_status_id);
        }
    });
    found
}

/// Returns all active bound socket addresses (`ChannelEndpointStatus::ACTIVE`) for `channel_status_id`.
pub fn find_local_sockaddrs(reader: &CountersReader, channel_status_id: i32) -> Vec<String> {
    let mut out = Vec::new();
    if channel_status_id < 0 {
        return out;
    }
    reader.for_each_with_type_id(DRIVER_LOCAL_SOCKADDR_TYPE_ID, |id, key_buf, _| {
        if reader.get_counter_value(id).ok() == Some(ChannelEndpointStatus::ACTIVE) {
            if let Some(addr) = parse_local_sockaddr_key(key_buf, channel_status_id) {
                out.push(addr);
            }
        }
    });
    out
}

/// Read-only view of an Aeron counter matching `io.aeron.status.ReadableCounter`.
#[derive(Clone)]
pub struct ReadableCounter {
    reader: CountersReader,
    counter_id: i32,
    registration_id: i64,
}

impl ReadableCounter {
    pub fn new(reader: CountersReader, counter_id: i32) -> Result<Self> {
        let registration_id = reader.get_counter_registration_id(counter_id)?;
        let _ = AtomicCounter::new(reader.values_buffer(), counter_id)?;
        Ok(Self {
            reader,
            counter_id,
            registration_id,
        })
    }

    #[inline]
    pub fn counter_id(&self) -> i32 {
        self.counter_id
    }

    #[inline]
    pub fn registration_id(&self) -> i64 {
        self.registration_id
    }

    #[inline]
    pub fn get(&self) -> i64 {
        self.reader.get_counter_value(self.counter_id).unwrap_or(0)
    }

    #[inline]
    pub fn state(&self) -> i32 {
        self.reader
            .get_counter_state(self.counter_id)
            .unwrap_or(RECORD_UNUSED)
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.state() != RECORD_ALLOCATED
            || self
                .reader
                .get_counter_registration_id(self.counter_id)
                .ok()
                != Some(self.registration_id)
    }

    pub fn label(&self) -> Result<String> {
        self.reader.get_counter_label(self.counter_id)
    }
}

/// Lookup helpers matching `io.aeron.status.HeartbeatTimestamp`.
pub struct HeartbeatTimestamp;

impl HeartbeatTimestamp {
    pub fn find_counter_id_by_registration_id(
        reader: &CountersReader,
        counter_type_id: i32,
        registration_id: i64,
    ) -> i32 {
        let meta = reader.metadata_buffer();
        for id in 0..=reader.max_counter_id() {
            let state = reader.get_counter_state(id).unwrap_or(RECORD_UNUSED);
            if state == RECORD_UNUSED {
                break;
            }
            if state == RECORD_ALLOCATED && reader.get_counter_type_id(id).ok() == Some(counter_type_id)
            {
                let key_off = metadata_offset(id) + COUNTER_KEY_OFFSET;
                if meta.get_long(key_off) == registration_id {
                    return id;
                }
            }
        }
        NULL_VALUE
    }

    pub fn is_active(
        reader: &CountersReader,
        counter_id: i32,
        counter_type_id: i32,
        registration_id: i64,
    ) -> bool {
        if counter_id < 0 || reader.get_counter_state(counter_id).ok() != Some(RECORD_ALLOCATED) {
            return false;
        }
        if reader.get_counter_type_id(counter_id).ok() != Some(counter_type_id) {
            return false;
        }
        let key_off = metadata_offset(counter_id) + COUNTER_KEY_OFFSET;
        reader.metadata_buffer().get_long(key_off) == registration_id
    }
}

/// Resolves an ephemeral `:0` endpoint in `raw_channel` using `find_local_sockaddr`.
pub fn resolve_wildcard_channel(
    reader: &CountersReader,
    channel_status_id: i32,
    raw_channel: &str,
) -> String {
    if !raw_channel.contains(":0") {
        return raw_channel.to_string();
    }
    let Some(bound) = find_local_sockaddr(reader, channel_status_id) else {
        return raw_channel.to_string();
    };
    if let Ok(mut uri) = ChannelUri::parse(raw_channel) {
        if uri.replace_endpoint_wildcard_port(&bound).is_ok() {
            return uri.to_string();
        }
    }
    raw_channel.to_string()
}
