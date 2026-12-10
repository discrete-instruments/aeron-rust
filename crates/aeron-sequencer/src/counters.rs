use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use aeron_client::{Aeron, Counter};
use aeron_common::counters::{
    SEQUENCER_APPLICATION_ERROR_COUNT_TYPE_ID,
    SEQUENCER_APPLICATION_GREATEST_COMMITTED_MESSAGE_ID_COUNTER_TYPE_ID,
    SEQUENCER_APPLICATION_INTERVAL_MAX_SERVICE_TIME_TYPE_ID,
    SEQUENCER_APPLICATION_INTERVAL_SERVICE_TIME_TYPE_ID,
    SEQUENCER_APPLICATION_INTERVAL_TOTAL_INVOCATIONS_TYPE_ID,
    SEQUENCER_APPLICATION_LAST_READ_TIMESTAMP_COUNTER_TYPE_ID,
    SEQUENCER_APPLICATION_MAX_SERVICE_TIME_TYPE_ID,
    SEQUENCER_APPLICATION_SEQUENCE_INDEX_COUNTER_TYPE_ID,
    SEQUENCER_APPLICATION_SERVICE_TIME_THRESHOLD_EXCEEDED_COUNT_TYPE_ID,
    SEQUENCER_APPLICATION_SESSION_ID_TYPE_ID, SEQUENCER_APPLICATION_SNAPSHOT_ACTIVITY_STATE_TYPE_ID,
    SEQUENCER_APPLICATION_SNAPSHOT_LAST_LOADED_SEQUENCE_INDEX_TYPE_ID,
    SEQUENCER_APPLICATION_SNAPSHOT_LAST_STORED_SEQUENCE_INDEX_TYPE_ID,
    SEQUENCER_APPLICATION_SNAPSHOT_LOAD_ERROR_COUNT_TYPE_ID,
    SEQUENCER_APPLICATION_SNAPSHOT_LOAD_TIME_TYPE_ID,
    SEQUENCER_APPLICATION_SNAPSHOT_STORE_TIME_TYPE_ID, SEQUENCER_APPLICATION_STATE_COUNTER_TYPE_ID,
    SEQUENCER_APPLICATION_TAKE_SNAPSHOT_COUNT_TYPE_ID,
    SEQUENCER_APPLICATION_TAKE_SNAPSHOT_FAILURES_TYPE_ID,
    SEQUENCER_CLIENT_SNAPSHOT_ID_COUNTER_TYPE_ID, SEQUENCER_GROUP_HWM_COUNTER_TYPE_ID,
    SEQUENCER_INDEX_COUNTER_TYPE_ID,
    SEQUENCER_REPLAY_CLIENT_LOG_REPLAY_SEQUENCE_INDEX_TYPE_ID,
    SEQUENCER_REPLAY_INDEX_INITIAL_SEQUENCE_INDEX_COUNTER_TYPE_ID,
    SEQUENCER_REPLAY_INDEX_INITIAL_SEQUENCE_LOG_POSITION_COUNTER_TYPE_ID,
    SEQUENCER_REPLAY_INDEX_MAX_SEQUENCE_INDEX_COUNTER_TYPE_ID,
    SEQUENCER_REPLAY_INDEX_MAX_SEQUENCE_LOG_POSITION_COUNTER_TYPE_ID,
    SEQUENCER_REPLAY_INDEX_MIN_SEQUENCE_INDEX_COUNTER_TYPE_ID,
    SEQUENCER_REPLAY_INDEX_MIN_SEQUENCE_LOG_POSITION_COUNTER_TYPE_ID,
    SEQUENCER_REPLAY_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
    SEQUENCER_REPLAY_SERVICE_INDEXED_TERM_COUNT_TYPE_ID,
    SEQUENCER_REPLAY_SERVICE_MAX_CYCLE_TIME_COUNTER_TYPE_ID,
    SEQUENCER_REPLAY_SERVICE_REPLAY_JOB_TYPE_ID, SEQUENCER_REPLAY_SERVICE_SESSION_COUNT_TYPE_ID,
    SEQUENCER_REPLAY_SERVICE_STATE_TYPE_ID, SEQUENCER_REPLAY_SERVICE_TOTAL_TERM_COUNT_TYPE_ID,
    SEQUENCER_SESSION_GREATEST_MESSAGE_ID_COUNTER_TYPE_ID,
    SEQUENCER_SESSION_GREATEST_MESSAGE_TIMESTAMP_COUNTER_TYPE_ID,
    SEQUENCER_SESSION_MESSAGES_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_ADMIN_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_DESCRIBE_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_FIND_LATEST_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_LIST_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_LOAD_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_SESSIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_STORE_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_ADMIN_ERROR_COUNT_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_DESCRIBE_ERROR_COUNT_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_LIST_ERROR_COUNT_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_LOAD_ERROR_COUNT_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_MAX_CYCLE_TIME_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_QUEUED_OPERATIONS_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_REPLICATING_COUNT_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_STATE_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_STORAGE_MODULE_ERROR_COUNT_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_STORE_ERROR_COUNT_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_TOTAL_ADMIN_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_TOTAL_DESCRIBE_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_TOTAL_FIND_LATEST_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_TOTAL_LIST_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_TOTAL_LOAD_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_TOTAL_STORE_OPERATIONS_COUNTER_TYPE_ID,
};

use crate::{Result, SequencerError};

/// Counter type IDs explicitly reserved/unassigned in Aeron `500..=570` (`08` §12).
pub const UNASSIGNED_COUNTER_TYPE_IDS: &[i32] = &[506, 527, 528, 529, 530, 532, 533, 534];

/// Complete list of all 63 Sequencer counter type IDs in `aeron-common`.
pub const ALL_SEQUENCER_COUNTER_TYPE_IDS: &[i32] = &[
    SEQUENCER_INDEX_COUNTER_TYPE_ID,
    SEQUENCER_GROUP_HWM_COUNTER_TYPE_ID,
    SEQUENCER_SESSION_GREATEST_MESSAGE_ID_COUNTER_TYPE_ID,
    SEQUENCER_SESSION_MESSAGES_COUNTER_TYPE_ID,
    SEQUENCER_SESSION_GREATEST_MESSAGE_TIMESTAMP_COUNTER_TYPE_ID,
    SEQUENCER_CLIENT_SNAPSHOT_ID_COUNTER_TYPE_ID,
    SEQUENCER_APPLICATION_SEQUENCE_INDEX_COUNTER_TYPE_ID,
    SEQUENCER_APPLICATION_STATE_COUNTER_TYPE_ID,
    SEQUENCER_APPLICATION_ERROR_COUNT_TYPE_ID,
    SEQUENCER_APPLICATION_MAX_SERVICE_TIME_TYPE_ID,
    SEQUENCER_APPLICATION_SERVICE_TIME_THRESHOLD_EXCEEDED_COUNT_TYPE_ID,
    SEQUENCER_APPLICATION_INTERVAL_SERVICE_TIME_TYPE_ID,
    SEQUENCER_APPLICATION_INTERVAL_MAX_SERVICE_TIME_TYPE_ID,
    SEQUENCER_APPLICATION_INTERVAL_TOTAL_INVOCATIONS_TYPE_ID,
    SEQUENCER_APPLICATION_SNAPSHOT_LOAD_TIME_TYPE_ID,
    SEQUENCER_APPLICATION_SNAPSHOT_STORE_TIME_TYPE_ID,
    SEQUENCER_APPLICATION_TAKE_SNAPSHOT_FAILURES_TYPE_ID,
    SEQUENCER_APPLICATION_TAKE_SNAPSHOT_COUNT_TYPE_ID,
    SEQUENCER_APPLICATION_SESSION_ID_TYPE_ID,
    SEQUENCER_REPLAY_INDEX_MIN_SEQUENCE_INDEX_COUNTER_TYPE_ID,
    SEQUENCER_REPLAY_INDEX_MIN_SEQUENCE_LOG_POSITION_COUNTER_TYPE_ID,
    SEQUENCER_REPLAY_INDEX_MAX_SEQUENCE_INDEX_COUNTER_TYPE_ID,
    SEQUENCER_REPLAY_INDEX_MAX_SEQUENCE_LOG_POSITION_COUNTER_TYPE_ID,
    SEQUENCER_REPLAY_INDEX_INITIAL_SEQUENCE_INDEX_COUNTER_TYPE_ID,
    SEQUENCER_REPLAY_INDEX_INITIAL_SEQUENCE_LOG_POSITION_COUNTER_TYPE_ID,
    SEQUENCER_APPLICATION_GREATEST_COMMITTED_MESSAGE_ID_COUNTER_TYPE_ID,
    SEQUENCER_REPLAY_SERVICE_SESSION_COUNT_TYPE_ID,
    SEQUENCER_REPLAY_SERVICE_INDEXED_TERM_COUNT_TYPE_ID,
    SEQUENCER_REPLAY_SERVICE_TOTAL_TERM_COUNT_TYPE_ID,
    SEQUENCER_REPLAY_SERVICE_REPLAY_JOB_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_STORE_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_LOAD_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_REPLICATING_COUNT_TYPE_ID,
    SEQUENCER_APPLICATION_LAST_READ_TIMESTAMP_COUNTER_TYPE_ID,
    SEQUENCER_REPLAY_CLIENT_LOG_REPLAY_SEQUENCE_INDEX_TYPE_ID,
    SEQUENCER_REPLAY_SERVICE_STATE_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_STATE_TYPE_ID,
    SEQUENCER_REPLAY_SERVICE_MAX_CYCLE_TIME_COUNTER_TYPE_ID,
    SEQUENCER_REPLAY_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_MAX_CYCLE_TIME_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_SESSIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_ADMIN_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_QUEUED_OPERATIONS_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_STORE_ERROR_COUNT_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_LOAD_ERROR_COUNT_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_LIST_ERROR_COUNT_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_ADMIN_ERROR_COUNT_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_STORAGE_MODULE_ERROR_COUNT_TYPE_ID,
    SEQUENCER_APPLICATION_SNAPSHOT_LAST_STORED_SEQUENCE_INDEX_TYPE_ID,
    SEQUENCER_APPLICATION_SNAPSHOT_LAST_LOADED_SEQUENCE_INDEX_TYPE_ID,
    SEQUENCER_APPLICATION_SNAPSHOT_ACTIVITY_STATE_TYPE_ID,
    SEQUENCER_APPLICATION_SNAPSHOT_LOAD_ERROR_COUNT_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_TOTAL_STORE_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_TOTAL_LOAD_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_TOTAL_LIST_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_TOTAL_FIND_LATEST_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_TOTAL_ADMIN_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_LIST_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_FIND_LATEST_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_DESCRIBE_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_TOTAL_DESCRIBE_OPERATIONS_COUNTER_TYPE_ID,
    SEQUENCER_SNAPSHOT_SERVICE_DESCRIBE_ERROR_COUNT_TYPE_ID,
];

#[derive(Clone)]
enum CounterBacking {
    Local(Arc<AtomicI64>),
    Aeron(Arc<Counter>),
}

/// Thin counter wrapper backed either by an `aeron_client::Counter` or an atomic stand-in.
#[derive(Clone)]
pub struct SeqCounter {
    pub type_id: i32,
    backing: CounterBacking,
}

impl SeqCounter {
    pub fn local(type_id: i32) -> Self {
        Self {
            type_id,
            backing: CounterBacking::Local(Arc::new(AtomicI64::new(0))),
        }
    }

    pub fn allocate(aeron: &Aeron, type_id: i32, key: &[u8], label: &str) -> Result<Self> {
        let counter = aeron
            .add_counter(type_id, key, label)
            .map_err(|e| SequencerError::Aeron(e.to_string()))?;
        Ok(Self {
            type_id,
            backing: CounterBacking::Aeron(Arc::new(counter)),
        })
    }

    #[inline]
    pub fn aeron_counter_id(&self) -> Option<i32> {
        match &self.backing {
            CounterBacking::Aeron(c) => Some(c.id()),
            CounterBacking::Local(_) => None,
        }
    }

    #[inline]
    pub fn get(&self) -> i64 {
        match &self.backing {
            CounterBacking::Local(a) => a.load(Ordering::Acquire),
            CounterBacking::Aeron(c) => c.atomic().get(),
        }
    }

    #[inline]
    pub fn set(&self, val: i64) {
        match &self.backing {
            CounterBacking::Local(a) => a.store(val, Ordering::Release),
            CounterBacking::Aeron(c) => c.atomic().set_ordered(val),
        }
    }

    #[inline]
    pub fn increment(&self) -> i64 {
        match &self.backing {
            CounterBacking::Local(a) => a.fetch_add(1, Ordering::AcqRel).wrapping_add(1),
            CounterBacking::Aeron(c) => c.atomic().increment().wrapping_add(1),
        }
    }

    #[inline]
    pub fn add(&self, delta: i64) -> i64 {
        match &self.backing {
            CounterBacking::Local(a) => a.fetch_add(delta, Ordering::AcqRel).wrapping_add(delta),
            CounterBacking::Aeron(c) => c.atomic().get_and_add(delta).wrapping_add(delta),
        }
    }

    #[inline]
    pub fn update_max(&self, candidate: i64) {
        match &self.backing {
            CounterBacking::Aeron(c) => {
                let _ = c.atomic().propose_max(candidate);
            }
            CounterBacking::Local(a) => {
                let mut cur = a.load(Ordering::Acquire);
                while candidate > cur {
                    match a.compare_exchange_weak(cur, candidate, Ordering::AcqRel, Ordering::Acquire)
                    {
                        Ok(_) => break,
                        Err(actual) => cur = actual,
                    }
                }
            }
        }
    }
}

/// Per-session sequencer counters (`502..=504`).
#[derive(Clone)]
pub struct SessionCounters {
    pub greatest_message_id: SeqCounter,
    pub messages: SeqCounter,
    pub greatest_message_timestamp: SeqCounter,
}

impl SessionCounters {
    pub fn allocate(
        aeron: &Aeron,
        cluster_id: i32,
        member_id: i32,
        session_id: i64,
    ) -> Result<Self> {
        let mut key = Vec::with_capacity(16);
        key.extend_from_slice(&cluster_id.to_le_bytes());
        key.extend_from_slice(&member_id.to_le_bytes());
        key.extend_from_slice(&session_id.to_le_bytes());
        Ok(Self {
            greatest_message_id: SeqCounter::allocate(
                aeron,
                SEQUENCER_SESSION_GREATEST_MESSAGE_ID_COUNTER_TYPE_ID,
                &key,
                &format!(
                    "sequencer-session-greatest-msg-id: clusterId={cluster_id} memberId={member_id} sessionId={session_id}"
                ),
            )?,
            messages: SeqCounter::allocate(
                aeron,
                SEQUENCER_SESSION_MESSAGES_COUNTER_TYPE_ID,
                &key,
                &format!(
                    "sequencer-session-messages: clusterId={cluster_id} memberId={member_id} sessionId={session_id}"
                ),
            )?,
            greatest_message_timestamp: SeqCounter::allocate(
                aeron,
                SEQUENCER_SESSION_GREATEST_MESSAGE_TIMESTAMP_COUNTER_TYPE_ID,
                &key,
                &format!(
                    "sequencer-session-greatest-msg-ts: clusterId={cluster_id} memberId={member_id} sessionId={session_id}"
                ),
            )?,
        })
    }

    pub fn local() -> Self {
        Self {
            greatest_message_id: SeqCounter::local(
                SEQUENCER_SESSION_GREATEST_MESSAGE_ID_COUNTER_TYPE_ID,
            ),
            messages: SeqCounter::local(SEQUENCER_SESSION_MESSAGES_COUNTER_TYPE_ID),
            greatest_message_timestamp: SeqCounter::local(
                SEQUENCER_SESSION_GREATEST_MESSAGE_TIMESTAMP_COUNTER_TYPE_ID,
            ),
        }
    }
}

/// Core consensus-side sequencer counters (`500..=505`, `526`).
#[derive(Clone)]
pub struct SequencerCounters {
    pub index: SeqCounter,
    pub group_hwm: SeqCounter,
    pub session_greatest_message_id: SeqCounter,
    pub session_messages: SeqCounter,
    pub session_greatest_message_timestamp: SeqCounter,
    pub client_snapshot_id: SeqCounter,
    pub greatest_committed_message_id: SeqCounter,
}

impl SequencerCounters {
    pub fn allocate(aeron: &Aeron, cluster_id: i32, member_id: i32) -> Result<Self> {
        let key = cluster_id.to_le_bytes();
        Ok(Self {
            index: SeqCounter::allocate(
                aeron,
                SEQUENCER_INDEX_COUNTER_TYPE_ID,
                &key,
                &format!("sequencer-index: clusterId={cluster_id} memberId={member_id}"),
            )?,
            group_hwm: SeqCounter::allocate(
                aeron,
                SEQUENCER_GROUP_HWM_COUNTER_TYPE_ID,
                &key,
                &format!("sequencer-group-hwm: clusterId={cluster_id} memberId={member_id}"),
            )?,
            session_greatest_message_id: SeqCounter::allocate(
                aeron,
                SEQUENCER_SESSION_GREATEST_MESSAGE_ID_COUNTER_TYPE_ID,
                &key,
                &format!("sequencer-session-greatest-msg-id: clusterId={cluster_id}"),
            )?,
            session_messages: SeqCounter::allocate(
                aeron,
                SEQUENCER_SESSION_MESSAGES_COUNTER_TYPE_ID,
                &key,
                &format!("sequencer-session-messages: clusterId={cluster_id}"),
            )?,
            session_greatest_message_timestamp: SeqCounter::allocate(
                aeron,
                SEQUENCER_SESSION_GREATEST_MESSAGE_TIMESTAMP_COUNTER_TYPE_ID,
                &key,
                &format!("sequencer-session-greatest-msg-ts: clusterId={cluster_id}"),
            )?,
            client_snapshot_id: SeqCounter::allocate(
                aeron,
                SEQUENCER_CLIENT_SNAPSHOT_ID_COUNTER_TYPE_ID,
                &key,
                &format!("sequencer-client-snapshot-id: clusterId={cluster_id}"),
            )?,
            greatest_committed_message_id: SeqCounter::allocate(
                aeron,
                SEQUENCER_APPLICATION_GREATEST_COMMITTED_MESSAGE_ID_COUNTER_TYPE_ID,
                &key,
                &format!("sequencer-app-greatest-committed-msg-id: clusterId={cluster_id}"),
            )?,
        })
    }

    pub fn local() -> Self {
        Self {
            index: SeqCounter::local(SEQUENCER_INDEX_COUNTER_TYPE_ID),
            group_hwm: SeqCounter::local(SEQUENCER_GROUP_HWM_COUNTER_TYPE_ID),
            session_greatest_message_id: SeqCounter::local(
                SEQUENCER_SESSION_GREATEST_MESSAGE_ID_COUNTER_TYPE_ID,
            ),
            session_messages: SeqCounter::local(SEQUENCER_SESSION_MESSAGES_COUNTER_TYPE_ID),
            session_greatest_message_timestamp: SeqCounter::local(
                SEQUENCER_SESSION_GREATEST_MESSAGE_TIMESTAMP_COUNTER_TYPE_ID,
            ),
            client_snapshot_id: SeqCounter::local(SEQUENCER_CLIENT_SNAPSHOT_ID_COUNTER_TYPE_ID),
            greatest_committed_message_id: SeqCounter::local(
                SEQUENCER_APPLICATION_GREATEST_COMMITTED_MESSAGE_ID_COUNTER_TYPE_ID,
            ),
        }
    }

    pub fn local_group_hwm() -> SeqCounter {
        SeqCounter::local(SEQUENCER_GROUP_HWM_COUNTER_TYPE_ID)
    }

    pub fn allocate_group_hwm(
        aeron: &Aeron,
        cluster_id: i32,
        member_id: i32,
        group_id: i64,
    ) -> Result<SeqCounter> {
        let mut key = Vec::with_capacity(16);
        key.extend_from_slice(&cluster_id.to_le_bytes());
        key.extend_from_slice(&member_id.to_le_bytes());
        key.extend_from_slice(&group_id.to_le_bytes());
        SeqCounter::allocate(
            aeron,
            SEQUENCER_GROUP_HWM_COUNTER_TYPE_ID,
            &key,
            &format!(
                "sequencer-group-hwm: clusterId={cluster_id} memberId={member_id} groupId={group_id}"
            ),
        )
    }
}

/// Snapshot Service counters (`538..=540`, `544`, `547..=556`, `561..=570`).
#[derive(Clone)]
pub struct SnapshotServiceCounters {
    pub active_store_ops: SeqCounter,
    pub active_load_ops: SeqCounter,
    pub replicating_count: SeqCounter,
    pub service_state: SeqCounter,
    pub max_cycle_time: SeqCounter,
    pub cycle_time_threshold_exceeded: SeqCounter,
    pub active_sessions: SeqCounter,
    pub active_admin_ops: SeqCounter,
    pub queued_operations: SeqCounter,
    pub store_error_count: SeqCounter,
    pub load_error_count: SeqCounter,
    pub list_error_count: SeqCounter,
    pub admin_error_count: SeqCounter,
    pub storage_module_error_count: SeqCounter,
    pub total_store_ops: SeqCounter,
    pub total_load_ops: SeqCounter,
    pub total_list_ops: SeqCounter,
    pub total_find_latest_ops: SeqCounter,
    pub total_admin_ops: SeqCounter,
    pub active_list_ops: SeqCounter,
    pub active_find_latest_ops: SeqCounter,
    pub active_describe_ops: SeqCounter,
    pub total_describe_ops: SeqCounter,
    pub describe_error_count: SeqCounter,
}

impl Default for SnapshotServiceCounters {
    fn default() -> Self {
        Self::new()
    }
}

fn alloc_cluster_counter(
    aeron: &Aeron,
    type_id: i32,
    key: &[u8; 4],
    cluster_id: i32,
    prefix: &str,
) -> Result<SeqCounter> {
    SeqCounter::allocate(aeron, type_id, key, &format!("{prefix}: clusterId={cluster_id}"))
}

impl SnapshotServiceCounters {
    pub fn allocate(aeron: &Aeron, cluster_id: i32) -> Result<Self> {
        let key = cluster_id.to_le_bytes();
        let alloc = |type_id, prefix| alloc_cluster_counter(aeron, type_id, &key, cluster_id, prefix);
        Ok(Self {
            active_store_ops: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_STORE_OPERATIONS_COUNTER_TYPE_ID,
                "sequencer-snapshot-active-store-ops",
            )?,
            active_load_ops: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_LOAD_OPERATIONS_COUNTER_TYPE_ID,
                "sequencer-snapshot-active-load-ops",
            )?,
            replicating_count: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_REPLICATING_COUNT_TYPE_ID,
                "sequencer-snapshot-replicating-count",
            )?,
            service_state: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_STATE_TYPE_ID,
                "sequencer-snapshot-service-state",
            )?,
            max_cycle_time: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_MAX_CYCLE_TIME_COUNTER_TYPE_ID,
                "sequencer-snapshot-max-cycle-time",
            )?,
            cycle_time_threshold_exceeded: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
                "sequencer-snapshot-cycle-threshold-exceeded",
            )?,
            active_sessions: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_SESSIONS_COUNTER_TYPE_ID,
                "sequencer-snapshot-active-sessions",
            )?,
            active_admin_ops: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_ADMIN_OPERATIONS_COUNTER_TYPE_ID,
                "sequencer-snapshot-active-admin-ops",
            )?,
            queued_operations: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_QUEUED_OPERATIONS_TYPE_ID,
                "sequencer-snapshot-queued-ops",
            )?,
            store_error_count: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_STORE_ERROR_COUNT_TYPE_ID,
                "sequencer-snapshot-store-errors",
            )?,
            load_error_count: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_LOAD_ERROR_COUNT_TYPE_ID,
                "sequencer-snapshot-load-errors",
            )?,
            list_error_count: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_LIST_ERROR_COUNT_TYPE_ID,
                "sequencer-snapshot-list-errors",
            )?,
            admin_error_count: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_ADMIN_ERROR_COUNT_TYPE_ID,
                "sequencer-snapshot-admin-errors",
            )?,
            storage_module_error_count: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_STORAGE_MODULE_ERROR_COUNT_TYPE_ID,
                "sequencer-snapshot-storage-errors",
            )?,
            total_store_ops: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_TOTAL_STORE_OPERATIONS_COUNTER_TYPE_ID,
                "sequencer-snapshot-total-store-ops",
            )?,
            total_load_ops: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_TOTAL_LOAD_OPERATIONS_COUNTER_TYPE_ID,
                "sequencer-snapshot-total-load-ops",
            )?,
            total_list_ops: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_TOTAL_LIST_OPERATIONS_COUNTER_TYPE_ID,
                "sequencer-snapshot-total-list-ops",
            )?,
            total_find_latest_ops: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_TOTAL_FIND_LATEST_OPERATIONS_COUNTER_TYPE_ID,
                "sequencer-snapshot-total-find-latest-ops",
            )?,
            total_admin_ops: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_TOTAL_ADMIN_OPERATIONS_COUNTER_TYPE_ID,
                "sequencer-snapshot-total-admin-ops",
            )?,
            active_list_ops: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_LIST_OPERATIONS_COUNTER_TYPE_ID,
                "sequencer-snapshot-active-list-ops",
            )?,
            active_find_latest_ops: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_FIND_LATEST_OPERATIONS_COUNTER_TYPE_ID,
                "sequencer-snapshot-active-find-latest-ops",
            )?,
            active_describe_ops: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_DESCRIBE_OPERATIONS_COUNTER_TYPE_ID,
                "sequencer-snapshot-active-describe-ops",
            )?,
            total_describe_ops: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_TOTAL_DESCRIBE_OPERATIONS_COUNTER_TYPE_ID,
                "sequencer-snapshot-total-describe-ops",
            )?,
            describe_error_count: alloc(
                SEQUENCER_SNAPSHOT_SERVICE_DESCRIBE_ERROR_COUNT_TYPE_ID,
                "sequencer-snapshot-describe-errors",
            )?,
        })
    }

    pub fn new() -> Self {
        Self {
            active_store_ops: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_STORE_OPERATIONS_COUNTER_TYPE_ID,
            ),
            active_load_ops: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_LOAD_OPERATIONS_COUNTER_TYPE_ID,
            ),
            replicating_count: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_REPLICATING_COUNT_TYPE_ID,
            ),
            service_state: SeqCounter::local(SEQUENCER_SNAPSHOT_SERVICE_STATE_TYPE_ID),
            max_cycle_time: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_MAX_CYCLE_TIME_COUNTER_TYPE_ID,
            ),
            cycle_time_threshold_exceeded: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
            ),
            active_sessions: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_SESSIONS_COUNTER_TYPE_ID,
            ),
            active_admin_ops: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_ADMIN_OPERATIONS_COUNTER_TYPE_ID,
            ),
            queued_operations: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_QUEUED_OPERATIONS_TYPE_ID,
            ),
            store_error_count: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_STORE_ERROR_COUNT_TYPE_ID,
            ),
            load_error_count: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_LOAD_ERROR_COUNT_TYPE_ID,
            ),
            list_error_count: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_LIST_ERROR_COUNT_TYPE_ID,
            ),
            admin_error_count: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_ADMIN_ERROR_COUNT_TYPE_ID,
            ),
            storage_module_error_count: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_STORAGE_MODULE_ERROR_COUNT_TYPE_ID,
            ),
            total_store_ops: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_TOTAL_STORE_OPERATIONS_COUNTER_TYPE_ID,
            ),
            total_load_ops: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_TOTAL_LOAD_OPERATIONS_COUNTER_TYPE_ID,
            ),
            total_list_ops: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_TOTAL_LIST_OPERATIONS_COUNTER_TYPE_ID,
            ),
            total_find_latest_ops: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_TOTAL_FIND_LATEST_OPERATIONS_COUNTER_TYPE_ID,
            ),
            total_admin_ops: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_TOTAL_ADMIN_OPERATIONS_COUNTER_TYPE_ID,
            ),
            active_list_ops: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_LIST_OPERATIONS_COUNTER_TYPE_ID,
            ),
            active_find_latest_ops: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_FIND_LATEST_OPERATIONS_COUNTER_TYPE_ID,
            ),
            active_describe_ops: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_ACTIVE_DESCRIBE_OPERATIONS_COUNTER_TYPE_ID,
            ),
            total_describe_ops: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_TOTAL_DESCRIBE_OPERATIONS_COUNTER_TYPE_ID,
            ),
            describe_error_count: SeqCounter::local(
                SEQUENCER_SNAPSHOT_SERVICE_DESCRIBE_ERROR_COUNT_TYPE_ID,
            ),
        }
    }
}

/// Replay Service counters (`520..=525`, `531`, `535..=537`, `542..=543`, `545..=546`).
#[derive(Clone)]
pub struct ReplayServiceCounters {
    pub min_sequence_index: SeqCounter,
    pub min_log_position: SeqCounter,
    pub max_sequence_index: SeqCounter,
    pub max_log_position: SeqCounter,
    pub initial_sequence_index: SeqCounter,
    pub initial_log_position: SeqCounter,
    pub active_sessions: SeqCounter,
    pub indexed_term_count: SeqCounter,
    pub total_term_count: SeqCounter,
    pub replay_job_id: SeqCounter,
    pub client_read_sequence_index: SeqCounter,
    pub service_state: SeqCounter,
    pub max_cycle_time: SeqCounter,
    pub cycle_time_threshold_exceeded: SeqCounter,
}

impl Default for ReplayServiceCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayServiceCounters {
    pub fn allocate(aeron: &Aeron, cluster_id: i32) -> Result<Self> {
        let key = cluster_id.to_le_bytes();
        let alloc = |type_id, prefix| alloc_cluster_counter(aeron, type_id, &key, cluster_id, prefix);
        Ok(Self {
            min_sequence_index: alloc(
                SEQUENCER_REPLAY_INDEX_MIN_SEQUENCE_INDEX_COUNTER_TYPE_ID,
                "sequencer-replay-min-seq",
            )?,
            min_log_position: alloc(
                SEQUENCER_REPLAY_INDEX_MIN_SEQUENCE_LOG_POSITION_COUNTER_TYPE_ID,
                "sequencer-replay-min-pos",
            )?,
            max_sequence_index: alloc(
                SEQUENCER_REPLAY_INDEX_MAX_SEQUENCE_INDEX_COUNTER_TYPE_ID,
                "sequencer-replay-max-seq",
            )?,
            max_log_position: alloc(
                SEQUENCER_REPLAY_INDEX_MAX_SEQUENCE_LOG_POSITION_COUNTER_TYPE_ID,
                "sequencer-replay-max-pos",
            )?,
            initial_sequence_index: alloc(
                SEQUENCER_REPLAY_INDEX_INITIAL_SEQUENCE_INDEX_COUNTER_TYPE_ID,
                "sequencer-replay-initial-seq",
            )?,
            initial_log_position: alloc(
                SEQUENCER_REPLAY_INDEX_INITIAL_SEQUENCE_LOG_POSITION_COUNTER_TYPE_ID,
                "sequencer-replay-initial-pos",
            )?,
            active_sessions: alloc(
                SEQUENCER_REPLAY_SERVICE_SESSION_COUNT_TYPE_ID,
                "sequencer-replay-active-sessions",
            )?,
            indexed_term_count: alloc(
                SEQUENCER_REPLAY_SERVICE_INDEXED_TERM_COUNT_TYPE_ID,
                "sequencer-replay-indexed-terms",
            )?,
            total_term_count: alloc(
                SEQUENCER_REPLAY_SERVICE_TOTAL_TERM_COUNT_TYPE_ID,
                "sequencer-replay-total-terms",
            )?,
            replay_job_id: alloc(
                SEQUENCER_REPLAY_SERVICE_REPLAY_JOB_TYPE_ID,
                "sequencer-replay-job-id",
            )?,
            client_read_sequence_index: alloc(
                SEQUENCER_REPLAY_CLIENT_LOG_REPLAY_SEQUENCE_INDEX_TYPE_ID,
                "sequencer-replay-client-read-seq",
            )?,
            service_state: alloc(
                SEQUENCER_REPLAY_SERVICE_STATE_TYPE_ID,
                "sequencer-replay-service-state",
            )?,
            max_cycle_time: alloc(
                SEQUENCER_REPLAY_SERVICE_MAX_CYCLE_TIME_COUNTER_TYPE_ID,
                "sequencer-replay-max-cycle-time",
            )?,
            cycle_time_threshold_exceeded: alloc(
                SEQUENCER_REPLAY_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
                "sequencer-replay-cycle-threshold-exceeded",
            )?,
        })
    }

    pub fn new() -> Self {
        Self {
            min_sequence_index: SeqCounter::local(
                SEQUENCER_REPLAY_INDEX_MIN_SEQUENCE_INDEX_COUNTER_TYPE_ID,
            ),
            min_log_position: SeqCounter::local(
                SEQUENCER_REPLAY_INDEX_MIN_SEQUENCE_LOG_POSITION_COUNTER_TYPE_ID,
            ),
            max_sequence_index: SeqCounter::local(
                SEQUENCER_REPLAY_INDEX_MAX_SEQUENCE_INDEX_COUNTER_TYPE_ID,
            ),
            max_log_position: SeqCounter::local(
                SEQUENCER_REPLAY_INDEX_MAX_SEQUENCE_LOG_POSITION_COUNTER_TYPE_ID,
            ),
            initial_sequence_index: SeqCounter::local(
                SEQUENCER_REPLAY_INDEX_INITIAL_SEQUENCE_INDEX_COUNTER_TYPE_ID,
            ),
            initial_log_position: SeqCounter::local(
                SEQUENCER_REPLAY_INDEX_INITIAL_SEQUENCE_LOG_POSITION_COUNTER_TYPE_ID,
            ),
            active_sessions: SeqCounter::local(SEQUENCER_REPLAY_SERVICE_SESSION_COUNT_TYPE_ID),
            indexed_term_count: SeqCounter::local(
                SEQUENCER_REPLAY_SERVICE_INDEXED_TERM_COUNT_TYPE_ID,
            ),
            total_term_count: SeqCounter::local(SEQUENCER_REPLAY_SERVICE_TOTAL_TERM_COUNT_TYPE_ID),
            replay_job_id: SeqCounter::local(SEQUENCER_REPLAY_SERVICE_REPLAY_JOB_TYPE_ID),
            client_read_sequence_index: SeqCounter::local(
                SEQUENCER_REPLAY_CLIENT_LOG_REPLAY_SEQUENCE_INDEX_TYPE_ID,
            ),
            service_state: SeqCounter::local(SEQUENCER_REPLAY_SERVICE_STATE_TYPE_ID),
            max_cycle_time: SeqCounter::local(
                SEQUENCER_REPLAY_SERVICE_MAX_CYCLE_TIME_COUNTER_TYPE_ID,
            ),
            cycle_time_threshold_exceeded: SeqCounter::local(
                SEQUENCER_REPLAY_SERVICE_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
            ),
        }
    }
}

/// Application-side Sequencer counters (`507..=519`, `526`, `541`, `557..=560`).
#[derive(Clone)]
pub struct ApplicationCounters {
    pub sequence_index: SeqCounter,
    pub state: SeqCounter,
    pub error_count: SeqCounter,
    pub max_service_time: SeqCounter,
    pub service_time_threshold_exceeded_count: SeqCounter,
    pub interval_service_time: SeqCounter,
    pub interval_max_service_time: SeqCounter,
    pub interval_total_invocations: SeqCounter,
    pub snapshot_load_time_ms: SeqCounter,
    pub snapshot_store_time_ms: SeqCounter,
    pub take_snapshot_failures: SeqCounter,
    pub take_snapshot_count: SeqCounter,
    pub session_id: SeqCounter,
    pub greatest_committed_message_id: SeqCounter,
    pub last_read_timestamp: SeqCounter,
    pub snapshot_last_stored_sequence_index: SeqCounter,
    pub snapshot_last_loaded_sequence_index: SeqCounter,
    pub snapshot_activity_state: SeqCounter,
    pub snapshot_load_error_count: SeqCounter,
}

impl Default for ApplicationCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl ApplicationCounters {
    pub fn allocate(aeron: &Aeron, cluster_id: i32) -> Result<Self> {
        let key = cluster_id.to_le_bytes();
        let alloc = |type_id, prefix| alloc_cluster_counter(aeron, type_id, &key, cluster_id, prefix);
        Ok(Self {
            sequence_index: alloc(
                SEQUENCER_APPLICATION_SEQUENCE_INDEX_COUNTER_TYPE_ID,
                "sequencer-app-seq-index",
            )?,
            state: alloc(
                SEQUENCER_APPLICATION_STATE_COUNTER_TYPE_ID,
                "sequencer-app-state",
            )?,
            error_count: alloc(
                SEQUENCER_APPLICATION_ERROR_COUNT_TYPE_ID,
                "sequencer-app-errors",
            )?,
            max_service_time: alloc(
                SEQUENCER_APPLICATION_MAX_SERVICE_TIME_TYPE_ID,
                "sequencer-app-max-service-time",
            )?,
            service_time_threshold_exceeded_count: alloc(
                SEQUENCER_APPLICATION_SERVICE_TIME_THRESHOLD_EXCEEDED_COUNT_TYPE_ID,
                "sequencer-app-service-threshold-exceeded",
            )?,
            interval_service_time: alloc(
                SEQUENCER_APPLICATION_INTERVAL_SERVICE_TIME_TYPE_ID,
                "sequencer-app-interval-service-time",
            )?,
            interval_max_service_time: alloc(
                SEQUENCER_APPLICATION_INTERVAL_MAX_SERVICE_TIME_TYPE_ID,
                "sequencer-app-interval-max-service-time",
            )?,
            interval_total_invocations: alloc(
                SEQUENCER_APPLICATION_INTERVAL_TOTAL_INVOCATIONS_TYPE_ID,
                "sequencer-app-interval-invocations",
            )?,
            snapshot_load_time_ms: alloc(
                SEQUENCER_APPLICATION_SNAPSHOT_LOAD_TIME_TYPE_ID,
                "sequencer-app-snapshot-load-ms",
            )?,
            snapshot_store_time_ms: alloc(
                SEQUENCER_APPLICATION_SNAPSHOT_STORE_TIME_TYPE_ID,
                "sequencer-app-snapshot-store-ms",
            )?,
            take_snapshot_failures: alloc(
                SEQUENCER_APPLICATION_TAKE_SNAPSHOT_FAILURES_TYPE_ID,
                "sequencer-app-take-snapshot-failures",
            )?,
            take_snapshot_count: alloc(
                SEQUENCER_APPLICATION_TAKE_SNAPSHOT_COUNT_TYPE_ID,
                "sequencer-app-take-snapshot-count",
            )?,
            session_id: alloc(
                SEQUENCER_APPLICATION_SESSION_ID_TYPE_ID,
                "sequencer-app-session-id",
            )?,
            greatest_committed_message_id: alloc(
                SEQUENCER_APPLICATION_GREATEST_COMMITTED_MESSAGE_ID_COUNTER_TYPE_ID,
                "sequencer-app-greatest-committed-msg-id",
            )?,
            last_read_timestamp: alloc(
                SEQUENCER_APPLICATION_LAST_READ_TIMESTAMP_COUNTER_TYPE_ID,
                "sequencer-app-last-read-ts",
            )?,
            snapshot_last_stored_sequence_index: alloc(
                SEQUENCER_APPLICATION_SNAPSHOT_LAST_STORED_SEQUENCE_INDEX_TYPE_ID,
                "sequencer-app-snapshot-last-stored-seq",
            )?,
            snapshot_last_loaded_sequence_index: alloc(
                SEQUENCER_APPLICATION_SNAPSHOT_LAST_LOADED_SEQUENCE_INDEX_TYPE_ID,
                "sequencer-app-snapshot-last-loaded-seq",
            )?,
            snapshot_activity_state: alloc(
                SEQUENCER_APPLICATION_SNAPSHOT_ACTIVITY_STATE_TYPE_ID,
                "sequencer-app-snapshot-activity-state",
            )?,
            snapshot_load_error_count: alloc(
                SEQUENCER_APPLICATION_SNAPSHOT_LOAD_ERROR_COUNT_TYPE_ID,
                "sequencer-app-snapshot-load-errors",
            )?,
        })
    }

    pub fn new() -> Self {
        Self {
            sequence_index: SeqCounter::local(SEQUENCER_APPLICATION_SEQUENCE_INDEX_COUNTER_TYPE_ID),
            state: SeqCounter::local(SEQUENCER_APPLICATION_STATE_COUNTER_TYPE_ID),
            error_count: SeqCounter::local(SEQUENCER_APPLICATION_ERROR_COUNT_TYPE_ID),
            max_service_time: SeqCounter::local(SEQUENCER_APPLICATION_MAX_SERVICE_TIME_TYPE_ID),
            service_time_threshold_exceeded_count: SeqCounter::local(
                SEQUENCER_APPLICATION_SERVICE_TIME_THRESHOLD_EXCEEDED_COUNT_TYPE_ID,
            ),
            interval_service_time: SeqCounter::local(
                SEQUENCER_APPLICATION_INTERVAL_SERVICE_TIME_TYPE_ID,
            ),
            interval_max_service_time: SeqCounter::local(
                SEQUENCER_APPLICATION_INTERVAL_MAX_SERVICE_TIME_TYPE_ID,
            ),
            interval_total_invocations: SeqCounter::local(
                SEQUENCER_APPLICATION_INTERVAL_TOTAL_INVOCATIONS_TYPE_ID,
            ),
            snapshot_load_time_ms: SeqCounter::local(
                SEQUENCER_APPLICATION_SNAPSHOT_LOAD_TIME_TYPE_ID,
            ),
            snapshot_store_time_ms: SeqCounter::local(
                SEQUENCER_APPLICATION_SNAPSHOT_STORE_TIME_TYPE_ID,
            ),
            take_snapshot_failures: SeqCounter::local(
                SEQUENCER_APPLICATION_TAKE_SNAPSHOT_FAILURES_TYPE_ID,
            ),
            take_snapshot_count: SeqCounter::local(SEQUENCER_APPLICATION_TAKE_SNAPSHOT_COUNT_TYPE_ID),
            session_id: SeqCounter::local(SEQUENCER_APPLICATION_SESSION_ID_TYPE_ID),
            greatest_committed_message_id: SeqCounter::local(
                SEQUENCER_APPLICATION_GREATEST_COMMITTED_MESSAGE_ID_COUNTER_TYPE_ID,
            ),
            last_read_timestamp: SeqCounter::local(
                SEQUENCER_APPLICATION_LAST_READ_TIMESTAMP_COUNTER_TYPE_ID,
            ),
            snapshot_last_stored_sequence_index: SeqCounter::local(
                SEQUENCER_APPLICATION_SNAPSHOT_LAST_STORED_SEQUENCE_INDEX_TYPE_ID,
            ),
            snapshot_last_loaded_sequence_index: SeqCounter::local(
                SEQUENCER_APPLICATION_SNAPSHOT_LAST_LOADED_SEQUENCE_INDEX_TYPE_ID,
            ),
            snapshot_activity_state: SeqCounter::local(
                SEQUENCER_APPLICATION_SNAPSHOT_ACTIVITY_STATE_TYPE_ID,
            ),
            snapshot_load_error_count: SeqCounter::local(
                SEQUENCER_APPLICATION_SNAPSHOT_LOAD_ERROR_COUNT_TYPE_ID,
            ),
        }
    }
}
