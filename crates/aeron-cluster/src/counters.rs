use aeron_client::{Aeron, Counter};
use aeron_common::bitutil::{AERON_VERSION_TXT, NULL_VALUE, NULL_VALUE_I64, SIZE_OF_INT, SIZE_OF_LONG};
use aeron_common::concurrent::counters::{
    metadata_offset, AtomicCounter, CountersReader, COUNTER_KEY_OFFSET, COUNTER_MAX_KEY_LENGTH,
    RECORD_ALLOCATED, RECORD_UNUSED,
};
use aeron_common::counters::{
    CLUSTERED_SERVICE_MAX_SNAPSHOT_DURATION_TYPE_ID,
    CLUSTERED_SERVICE_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID,
    CLUSTER_CLIENT_TIMEOUT_COUNT_TYPE_ID,
    CLUSTER_CLUSTERED_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
    CLUSTER_CLUSTERED_SERVICE_ERROR_COUNT_TYPE_ID,
    CLUSTER_CLUSTERED_SERVICE_LOG_POSITION_TYPE_ID,
    CLUSTER_CLUSTERED_SERVICE_MAX_CYCLE_TIME_TYPE_ID,
    CLUSTER_COMMIT_POSITION_TYPE_ID, CLUSTER_CONSENSUS_MODULE_ERROR_COUNT_TYPE_ID,
    CLUSTER_CONSENSUS_MODULE_STATE_TYPE_ID, CLUSTER_CONTROL_TOGGLE_TYPE_ID,
    CLUSTER_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID, CLUSTER_ELECTION_COUNT_TYPE_ID,
    CLUSTER_ELECTION_STATE_TYPE_ID, CLUSTER_INVALID_REQUEST_COUNT_TYPE_ID,
    CLUSTER_LEADERSHIP_TERM_ID_TYPE_ID, CLUSTER_MAX_CYCLE_TIME_TYPE_ID, CLUSTER_NODE_ROLE_TYPE_ID,
    CLUSTER_RECOVERY_STATE_TYPE_ID, CLUSTER_SNAPSHOT_COUNTER_TYPE_ID,
    CLUSTER_STANDBY_CONTROL_TOGGLE_TYPE_ID,
    CLUSTER_STANDBY_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID, CLUSTER_STANDBY_ERROR_COUNT_TYPE_ID,
    CLUSTER_STANDBY_HEARTBEAT_RESPONSE_COUNT_TYPE_ID, CLUSTER_STANDBY_MAX_CYCLE_TIME_TYPE_ID,
    CLUSTER_STANDBY_SNAPSHOT_COUNTER_TYPE_ID, CLUSTER_STANDBY_SOURCE_MEMBER_ID_TYPE_ID,
    CLUSTER_STANDBY_STATE_TYPE_ID, CLUSTER_TOTAL_MAX_SNAPSHOT_DURATION_TYPE_ID,
    CLUSTER_TOTAL_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID,
    CLUSTER_TRANSITION_MODULE_ERROR_COUNT_TYPE_ID, CLUSTER_TRANSITION_MODULE_STATE_TYPE_ID,
    TRANSITION_MODULE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
    TRANSITION_MODULE_MAX_CYCLE_TIME_TYPE_ID,
};

use crate::error::{ClusterError, Result};

pub const NULL_COUNTER_ID: i32 = NULL_VALUE;

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterRole {
    Follower = 0,
    Candidate = 1,
    Leader = 2,
}

impl ClusterRole {
    pub fn from_i64(code: i64) -> Self {
        match code {
            1 => Self::Candidate,
            2 => Self::Leader,
            _ => Self::Follower,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Follower => "FOLLOWER",
            Self::Candidate => "CANDIDATE",
            Self::Leader => "LEADER",
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElectionState {
    Init = 0,
    Canvass = 1,
    Nominate = 2,
    CandidateBallot = 3,
    FollowerBallot = 4,
    LeaderLogReplication = 5,
    LeaderReplay = 6,
    LeaderInit = 7,
    LeaderReady = 8,
    FollowerLogReplication = 9,
    FollowerReplay = 10,
    FollowerCatchupInit = 11,
    FollowerCatchupAwait = 12,
    FollowerCatchup = 13,
    FollowerLogInit = 14,
    FollowerLogAwait = 15,
    FollowerReady = 16,
    Closed = 17,
}

impl ElectionState {
    pub fn from_i64(code: i64) -> Self {
        match code {
            0 => Self::Init,
            1 => Self::Canvass,
            2 => Self::Nominate,
            3 => Self::CandidateBallot,
            4 => Self::FollowerBallot,
            5 => Self::LeaderLogReplication,
            6 => Self::LeaderReplay,
            7 => Self::LeaderInit,
            8 => Self::LeaderReady,
            9 => Self::FollowerLogReplication,
            10 => Self::FollowerReplay,
            11 => Self::FollowerCatchupInit,
            12 => Self::FollowerCatchupAwait,
            13 => Self::FollowerCatchup,
            14 => Self::FollowerLogInit,
            15 => Self::FollowerLogAwait,
            16 => Self::FollowerReady,
            17 => Self::Closed,
            _ => Self::Init,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Init => "INIT",
            Self::Canvass => "CANVASS",
            Self::Nominate => "NOMINATE",
            Self::CandidateBallot => "CANDIDATE_BALLOT",
            Self::FollowerBallot => "FOLLOWER_BALLOT",
            Self::LeaderLogReplication => "LEADER_LOG_REPLICATION",
            Self::LeaderReplay => "LEADER_REPLAY",
            Self::LeaderInit => "LEADER_INIT",
            Self::LeaderReady => "LEADER_READY",
            Self::FollowerLogReplication => "FOLLOWER_LOG_REPLICATION",
            Self::FollowerReplay => "FOLLOWER_REPLAY",
            Self::FollowerCatchupInit => "FOLLOWER_CATCHUP_INIT",
            Self::FollowerCatchupAwait => "FOLLOWER_CATCHUP_AWAIT",
            Self::FollowerCatchup => "FOLLOWER_CATCHUP",
            Self::FollowerLogInit => "FOLLOWER_LOG_INIT",
            Self::FollowerLogAwait => "FOLLOWER_LOG_AWAIT",
            Self::FollowerReady => "FOLLOWER_READY",
            Self::Closed => "CLOSED",
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsensusModuleState {
    Init = 0,
    Active = 1,
    Suspended = 2,
    Snapshot = 3,
    Quitting = 4,
    Terminating = 5,
    Closed = 6,
}

impl ConsensusModuleState {
    pub fn from_i64(code: i64) -> Self {
        match code {
            1 => Self::Active,
            2 => Self::Suspended,
            3 => Self::Snapshot,
            4 => Self::Quitting,
            5 => Self::Terminating,
            6 => Self::Closed,
            _ => Self::Init,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Init => "INIT",
            Self::Active => "ACTIVE",
            Self::Suspended => "SUSPENDED",
            Self::Snapshot => "SNAPSHOT",
            Self::Quitting => "QUITTING",
            Self::Terminating => "TERMINATING",
            Self::Closed => "CLOSED",
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToggleState {
    Inactive = 0,
    Neutral = 1,
    Suspend = 2,
    Resume = 3,
    Snapshot = 4,
    Shutdown = 5,
    Abort = 6,
    StandbySnapshot = 7,
}

impl ToggleState {
    pub fn from_i64(code: i64) -> Self {
        match code {
            1 => Self::Neutral,
            2 => Self::Suspend,
            3 => Self::Resume,
            4 => Self::Snapshot,
            5 => Self::Shutdown,
            6 => Self::Abort,
            7 => Self::StandbySnapshot,
            _ => Self::Inactive,
        }
    }

    pub fn toggle(self, counter: &AtomicCounter) -> bool {
        if self == Self::Resume && counter.get() == Self::Suspend as i64 {
            return counter.cas(Self::Suspend as i64, Self::Resume as i64);
        }
        counter.cas(Self::Neutral as i64, self as i64)
    }

    #[inline]
    pub fn reset(counter: &AtomicCounter) {
        counter.set(Self::Neutral as i64);
    }

    #[inline]
    pub fn activate(counter: &AtomicCounter) {
        counter.set(Self::Neutral as i64);
    }

    #[inline]
    pub fn deactivate(counter: &AtomicCounter) {
        counter.set(Self::Inactive as i64);
    }
}

/// Recovery state counter (type 204) key layout and lookup helpers.
pub struct RecoveryState;

impl RecoveryState {
    pub const TYPE_ID: i32 = CLUSTER_RECOVERY_STATE_TYPE_ID;
    pub const LEADERSHIP_TERM_ID_OFFSET: usize = 0;
    pub const LOG_POSITION_OFFSET: usize = SIZE_OF_LONG;
    pub const TIMESTAMP_OFFSET: usize = 2 * SIZE_OF_LONG;
    pub const CLUSTER_ID_OFFSET: usize = 3 * SIZE_OF_LONG;
    pub const SERVICE_COUNT_OFFSET: usize = Self::CLUSTER_ID_OFFSET + SIZE_OF_INT;
    pub const SNAPSHOT_RECORDING_IDS_OFFSET: usize = Self::SERVICE_COUNT_OFFSET + SIZE_OF_INT;

    pub fn allocate(
        aeron: &Aeron,
        leadership_term_id: i64,
        log_position: i64,
        timestamp: i64,
        cluster_id: i32,
        snapshot_recording_ids: &[i64],
    ) -> Result<Counter> {
        let key_len = Self::SNAPSHOT_RECORDING_IDS_OFFSET + snapshot_recording_ids.len() * SIZE_OF_LONG;
        if key_len > COUNTER_MAX_KEY_LENGTH {
            return Err(ClusterError::Configuration(format!(
                "RecoveryState key length {key_len} exceeds max {COUNTER_MAX_KEY_LENGTH}"
            )));
        }
        let mut key = Vec::with_capacity(key_len);
        key.extend_from_slice(&leadership_term_id.to_le_bytes());
        key.extend_from_slice(&log_position.to_le_bytes());
        key.extend_from_slice(&timestamp.to_le_bytes());
        key.extend_from_slice(&cluster_id.to_le_bytes());
        key.extend_from_slice(&(snapshot_recording_ids.len() as i32).to_le_bytes());
        for &rec_id in snapshot_recording_ids {
            key.extend_from_slice(&rec_id.to_le_bytes());
        }
        let label = format!(
            "Cluster recovery: leadershipTermId={leadership_term_id} logPosition={log_position} clusterId={cluster_id}"
        );
        Ok(aeron.add_counter(Self::TYPE_ID, &key, &label)?)
    }

    pub fn find_counter_id(reader: &CountersReader, cluster_id: i32) -> i32 {
        let meta = reader.metadata_buffer();
        for id in 0..=reader.max_counter_id() {
            let state = reader.get_counter_state(id).unwrap_or(RECORD_UNUSED);
            if state == RECORD_ALLOCATED && reader.get_counter_type_id(id).ok() == Some(Self::TYPE_ID)
            {
                let key_off = metadata_offset(id) + COUNTER_KEY_OFFSET;
                if meta.get_int(key_off + Self::CLUSTER_ID_OFFSET) == cluster_id {
                    return id;
                }
            } else if state == RECORD_UNUSED {
                break;
            }
        }
        NULL_COUNTER_ID
    }

    pub fn get_leadership_term_id(reader: &CountersReader, counter_id: i32) -> i64 {
        if reader.get_counter_state(counter_id).ok() == Some(RECORD_ALLOCATED)
            && reader.get_counter_type_id(counter_id).ok() == Some(Self::TYPE_ID)
        {
            return reader
                .metadata_buffer()
                .get_long(metadata_offset(counter_id) + COUNTER_KEY_OFFSET + Self::LEADERSHIP_TERM_ID_OFFSET);
        }
        NULL_VALUE_I64
    }

    pub fn get_log_position(reader: &CountersReader, counter_id: i32) -> i64 {
        if reader.get_counter_state(counter_id).ok() == Some(RECORD_ALLOCATED)
            && reader.get_counter_type_id(counter_id).ok() == Some(Self::TYPE_ID)
        {
            return reader
                .metadata_buffer()
                .get_long(metadata_offset(counter_id) + COUNTER_KEY_OFFSET + Self::LOG_POSITION_OFFSET);
        }
        NULL_VALUE_I64
    }

    pub fn get_timestamp(reader: &CountersReader, counter_id: i32) -> i64 {
        if reader.get_counter_state(counter_id).ok() == Some(RECORD_ALLOCATED)
            && reader.get_counter_type_id(counter_id).ok() == Some(Self::TYPE_ID)
        {
            return reader
                .metadata_buffer()
                .get_long(metadata_offset(counter_id) + COUNTER_KEY_OFFSET + Self::TIMESTAMP_OFFSET);
        }
        NULL_VALUE_I64
    }

    pub fn get_service_count(reader: &CountersReader, counter_id: i32) -> i32 {
        if reader.get_counter_state(counter_id).ok() == Some(RECORD_ALLOCATED)
            && reader.get_counter_type_id(counter_id).ok() == Some(Self::TYPE_ID)
        {
            return reader
                .metadata_buffer()
                .get_int(metadata_offset(counter_id) + COUNTER_KEY_OFFSET + Self::SERVICE_COUNT_OFFSET);
        }
        0
    }

    pub fn get_snapshot_recording_id(
        reader: &CountersReader,
        counter_id: i32,
        service_id: i32,
    ) -> i64 {
        if reader.get_counter_state(counter_id).ok() != Some(RECORD_ALLOCATED)
            || reader.get_counter_type_id(counter_id).ok() != Some(Self::TYPE_ID)
        {
            return NULL_VALUE_I64;
        }
        let count = Self::get_service_count(reader, counter_id);
        if service_id < 0 || service_id >= count {
            return NULL_VALUE_I64;
        }
        reader.metadata_buffer().get_long(
            metadata_offset(counter_id)
                + COUNTER_KEY_OFFSET
                + Self::SNAPSHOT_RECORDING_IDS_OFFSET
                + (service_id as usize * SIZE_OF_LONG),
        )
    }
}

pub fn find_cluster_counter_id(reader: &CountersReader, type_id: i32, cluster_id: i32) -> i32 {
    let meta = reader.metadata_buffer();
    for id in 0..=reader.max_counter_id() {
        let state = reader.get_counter_state(id).unwrap_or(RECORD_UNUSED);
        if state == RECORD_ALLOCATED && reader.get_counter_type_id(id).ok() == Some(type_id) {
            let key_off = metadata_offset(id) + COUNTER_KEY_OFFSET;
            if meta.get_int(key_off) == cluster_id {
                return id;
            }
        } else if state == RECORD_UNUSED {
            break;
        }
    }
    NULL_COUNTER_ID
}

pub fn find_service_counter_id(
    reader: &CountersReader,
    type_id: i32,
    cluster_id: i32,
    service_id: i32,
) -> i32 {
    let meta = reader.metadata_buffer();
    for id in 0..=reader.max_counter_id() {
        let state = reader.get_counter_state(id).unwrap_or(RECORD_UNUSED);
        if state == RECORD_ALLOCATED && reader.get_counter_type_id(id).ok() == Some(type_id) {
            let key_off = metadata_offset(id) + COUNTER_KEY_OFFSET;
            if meta.get_int(key_off) == cluster_id
                && meta.get_int(key_off + SIZE_OF_INT) == service_id
            {
                return id;
            }
        } else if state == RECORD_UNUSED {
            break;
        }
    }
    NULL_COUNTER_ID
}

/// Consensus Module operational counters keyed by `clusterId`.
pub struct ClusterCounters {
    pub module_state: Counter,
    pub node_role: Counter,
    pub control_toggle: Counter,
    pub commit_position: Counter,
    pub snapshot_counter: Counter,
    pub election_state: Counter,
    pub error_count: Counter,
    pub client_timeout_count: Counter,
    pub invalid_request_count: Counter,
    pub max_cycle_time: Counter,
    pub cycle_time_exceeded: Counter,
    pub election_count: Counter,
    pub leadership_term_id: Counter,
    pub max_snapshot_duration: Counter,
    pub snapshot_duration_exceeded: Counter,
    pub standby_snapshots_received: Option<Counter>,
}

impl ClusterCounters {
    pub fn allocate(aeron: &Aeron, cluster_id: i32, accept_standby_snapshots: bool) -> Result<Self> {
        let key = cluster_id.to_le_bytes();
        let suffix = format!(" - clusterId={cluster_id}");
        let alloc = |type_id: i32, name: &str| -> Result<Counter> {
            Ok(aeron.add_counter(type_id, &key, &format!("{name}{suffix}"))?)
        };
        let ver = aeron_common::bitutil::format_version_info(AERON_VERSION_TXT, "rust-1.55.0");
        let error_count = aeron.add_counter(
            CLUSTER_CONSENSUS_MODULE_ERROR_COUNT_TYPE_ID,
            &key,
            &format!("Cluster Errors{suffix} {ver}"),
        )?;

        let standby_snapshots_received = if accept_standby_snapshots {
            Some(alloc(
                CLUSTER_STANDBY_SNAPSHOT_COUNTER_TYPE_ID,
                "Cluster standby snapshots received",
            )?)
        } else {
            None
        };

        Ok(Self {
            module_state: alloc(CLUSTER_CONSENSUS_MODULE_STATE_TYPE_ID, "Consensus Module state")?,
            node_role: alloc(CLUSTER_NODE_ROLE_TYPE_ID, "Cluster node role")?,
            control_toggle: alloc(CLUSTER_CONTROL_TOGGLE_TYPE_ID, "Cluster control toggle")?,
            commit_position: alloc(CLUSTER_COMMIT_POSITION_TYPE_ID, "Cluster commit-pos")?,
            snapshot_counter: alloc(CLUSTER_SNAPSHOT_COUNTER_TYPE_ID, "Cluster snapshot count")?,
            election_state: alloc(CLUSTER_ELECTION_STATE_TYPE_ID, "Cluster election state")?,
            error_count,
            client_timeout_count: alloc(
                CLUSTER_CLIENT_TIMEOUT_COUNT_TYPE_ID,
                "Cluster client timeout count",
            )?,
            invalid_request_count: alloc(
                CLUSTER_INVALID_REQUEST_COUNT_TYPE_ID,
                "Cluster invalid request count",
            )?,
            max_cycle_time: alloc(CLUSTER_MAX_CYCLE_TIME_TYPE_ID, "Consensus Module max cycle time in ns")?,
            cycle_time_exceeded: alloc(
                CLUSTER_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
                "Consensus Module cycle time threshold exceeded",
            )?,
            election_count: alloc(CLUSTER_ELECTION_COUNT_TYPE_ID, "Cluster election count")?,
            leadership_term_id: alloc(
                CLUSTER_LEADERSHIP_TERM_ID_TYPE_ID,
                "Cluster leadership term id",
            )?,
            max_snapshot_duration: alloc(
                CLUSTER_TOTAL_MAX_SNAPSHOT_DURATION_TYPE_ID,
                "Consensus Module total max snapshot duration in ns",
            )?,
            snapshot_duration_exceeded: alloc(
                CLUSTER_TOTAL_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID,
                "Consensus Module total snapshot duration threshold exceeded",
            )?,
            standby_snapshots_received,
        })
    }
}

/// Clustered Service Container operational counters keyed by `clusterId` + `serviceId`.
pub struct ServiceCounters {
    pub error_count: Counter,
    pub max_cycle_time: Counter,
    pub cycle_time_exceeded: Counter,
    pub max_snapshot_duration: Counter,
    pub snapshot_duration_exceeded: Counter,
    pub log_position: Counter,
}

impl ServiceCounters {
    pub fn allocate(aeron: &Aeron, cluster_id: i32, service_id: i32) -> Result<Self> {
        let mut key = [0u8; 8];
        key[0..4].copy_from_slice(&cluster_id.to_le_bytes());
        key[4..8].copy_from_slice(&service_id.to_le_bytes());
        let suffix = format!(" - clusterId={cluster_id} serviceId={service_id}");
        let ver = aeron_common::bitutil::format_version_info(AERON_VERSION_TXT, "rust-1.55.0");
        Ok(Self {
            error_count: aeron.add_counter(
                CLUSTER_CLUSTERED_SERVICE_ERROR_COUNT_TYPE_ID,
                &key,
                &format!("ClusteredService Errors{suffix} {ver}"),
            )?,
            max_cycle_time: aeron.add_counter(
                CLUSTER_CLUSTERED_SERVICE_MAX_CYCLE_TIME_TYPE_ID,
                &key,
                &format!("ClusteredService max cycle time in ns{suffix}"),
            )?,
            cycle_time_exceeded: aeron.add_counter(
                CLUSTER_CLUSTERED_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
                &key,
                &format!("ClusteredService cycle time exceeded{suffix}"),
            )?,
            max_snapshot_duration: aeron.add_counter(
                CLUSTERED_SERVICE_MAX_SNAPSHOT_DURATION_TYPE_ID,
                &key,
                &format!("ClusteredService max snapshot duration in ns{suffix}"),
            )?,
            snapshot_duration_exceeded: aeron.add_counter(
                CLUSTERED_SERVICE_SNAPSHOT_DURATION_THRESHOLD_EXCEEDED_TYPE_ID,
                &key,
                &format!("ClusteredService snapshot duration threshold exceeded{suffix}"),
            )?,
            log_position: aeron.add_counter(
                CLUSTER_CLUSTERED_SERVICE_LOG_POSITION_TYPE_ID,
                &key,
                &format!("ClusteredService log position{suffix}"),
            )?,
        })
    }
}

/// Operational counters allocated by `ClusterStandby` (distinct labels from `ClusterCounters`).
pub struct StandbyCounters {
    pub standby_state: Counter,
    pub error_count: Counter,
    pub heartbeat_responses: Counter,
    pub control_toggle: Counter,
    pub max_cycle_time: Counter,
    pub cycle_time_exceeded: Counter,
    pub source_member_id: Counter,
}

impl StandbyCounters {
    pub fn allocate(aeron: &Aeron, cluster_id: i32, member_id: i32) -> Result<Self> {
        let mut key = [0u8; 8];
        key[0..4].copy_from_slice(&cluster_id.to_le_bytes());
        key[4..8].copy_from_slice(&member_id.to_le_bytes());
        let suffix = format!(" - clusterId={cluster_id} memberId={member_id}");
        let ver = aeron_common::bitutil::format_version_info(AERON_VERSION_TXT, "rust-1.55.0");
        let alloc = |type_id: i32, name: &str| -> Result<Counter> {
            Ok(aeron.add_counter(type_id, &key, &format!("{name}{suffix}"))?)
        };
        Ok(Self {
            standby_state: alloc(CLUSTER_STANDBY_STATE_TYPE_ID, "Cluster Standby state")?,
            error_count: aeron.add_counter(
                CLUSTER_STANDBY_ERROR_COUNT_TYPE_ID,
                &key,
                &format!("Cluster Standby Errors{suffix} {ver}"),
            )?,
            heartbeat_responses: alloc(
                CLUSTER_STANDBY_HEARTBEAT_RESPONSE_COUNT_TYPE_ID,
                "Cluster Standby heartbeat responses",
            )?,
            control_toggle: alloc(
                CLUSTER_STANDBY_CONTROL_TOGGLE_TYPE_ID,
                "Cluster Standby control toggle",
            )?,
            max_cycle_time: alloc(
                CLUSTER_STANDBY_MAX_CYCLE_TIME_TYPE_ID,
                "Cluster Standby max cycle time in ns",
            )?,
            cycle_time_exceeded: alloc(
                CLUSTER_STANDBY_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
                "Cluster Standby cycle time threshold exceeded",
            )?,
            source_member_id: alloc(
                CLUSTER_STANDBY_SOURCE_MEMBER_ID_TYPE_ID,
                "Cluster Standby source member id",
            )?,
        })
    }
}

/// Operational counters allocated by `TransitionModule` (type IDs 224, 226, 229, 230; skips removed 225).
pub struct TransitionModuleCounters {
    pub transition_state: Counter,
    pub error_count: Counter,
    pub max_cycle_time: Counter,
    pub cycle_time_exceeded: Counter,
}

impl TransitionModuleCounters {
    pub fn allocate(aeron: &Aeron, cluster_id: i32, member_id: i32) -> Result<Self> {
        let mut key = [0u8; 8];
        key[0..4].copy_from_slice(&cluster_id.to_le_bytes());
        key[4..8].copy_from_slice(&member_id.to_le_bytes());
        let suffix = format!(" - clusterId={cluster_id} memberId={member_id}");
        let ver = aeron_common::bitutil::format_version_info(AERON_VERSION_TXT, "rust-1.55.0");
        let alloc = |type_id: i32, name: &str| -> Result<Counter> {
            Ok(aeron.add_counter(type_id, &key, &format!("{name}{suffix}"))?)
        };
        Ok(Self {
            transition_state: alloc(
                CLUSTER_TRANSITION_MODULE_STATE_TYPE_ID,
                "Transition Module state",
            )?,
            error_count: aeron.add_counter(
                CLUSTER_TRANSITION_MODULE_ERROR_COUNT_TYPE_ID,
                &key,
                &format!("Transition Module Errors{suffix} {ver}"),
            )?,
            max_cycle_time: alloc(
                TRANSITION_MODULE_MAX_CYCLE_TIME_TYPE_ID,
                "Transition Module max cycle time in ns",
            )?,
            cycle_time_exceeded: alloc(
                TRANSITION_MODULE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
                "Transition Module cycle time threshold exceeded",
            )?,
        })
    }
}
