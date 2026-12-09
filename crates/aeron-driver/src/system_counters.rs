use aeron_common::bitutil::{
    format_version_info, semantic_version_compose, AERON_VERSION_MAJOR, AERON_VERSION_MINOR,
    AERON_VERSION_PATCH, AERON_VERSION_TXT, NULL_VALUE_I64,
};
use aeron_common::command::CONTROL_PROTOCOL_SEMANTIC_VERSION;
use aeron_common::concurrent::{AtomicCounter, CountersManager};
use aeron_common::counters::*;
use aeron_common::error::Result;

pub const SYSTEM_COUNTER_COUNT: usize = 46;

pub struct SystemCounters {
    counters: Vec<AtomicCounter>,
}

impl SystemCounters {
    pub fn new(counters_manager: &mut CountersManager) -> Result<Self> {
        let ver_info = format_version_info(AERON_VERSION_TXT, "rust-1.55.0");
        let descriptors: [(i32, String); SYSTEM_COUNTER_COUNT] = [
            (SYSTEM_COUNTER_ID_BYTES_SENT, "Bytes sent".into()),
            (SYSTEM_COUNTER_ID_BYTES_RECEIVED, "Bytes received".into()),
            (
                SYSTEM_COUNTER_ID_RECEIVER_PROXY_FAILS,
                "Failed offers to ReceiverProxy".into(),
            ),
            (
                SYSTEM_COUNTER_ID_SENDER_PROXY_FAILS,
                "Failed offers to SenderProxy".into(),
            ),
            (
                SYSTEM_COUNTER_ID_CONDUCTOR_PROXY_FAILS,
                "Failed offers to DriverConductorProxy".into(),
            ),
            (SYSTEM_COUNTER_ID_NAK_MESSAGES_SENT, "NAKs sent".into()),
            (
                SYSTEM_COUNTER_ID_NAK_MESSAGES_RECEIVED,
                "NAKs received".into(),
            ),
            (
                SYSTEM_COUNTER_ID_STATUS_MESSAGES_SENT,
                "Status Messages sent".into(),
            ),
            (
                SYSTEM_COUNTER_ID_STATUS_MESSAGES_RECEIVED,
                "Status Messages received".into(),
            ),
            (SYSTEM_COUNTER_ID_HEARTBEATS_SENT, "Heartbeats sent".into()),
            (
                SYSTEM_COUNTER_ID_HEARTBEATS_RECEIVED,
                "Heartbeats received".into(),
            ),
            (
                SYSTEM_COUNTER_ID_RETRANSMITS_SENT,
                "Retransmits sent".into(),
            ),
            (
                SYSTEM_COUNTER_ID_FLOW_CONTROL_UNDER_RUNS,
                "Flow control under runs".into(),
            ),
            (
                SYSTEM_COUNTER_ID_FLOW_CONTROL_OVER_RUNS,
                "Flow control over runs".into(),
            ),
            (SYSTEM_COUNTER_ID_INVALID_PACKETS, "Invalid packets".into()),
            (SYSTEM_COUNTER_ID_ERRORS, format!("Errors: {ver_info}")),
            (SYSTEM_COUNTER_ID_SHORT_SENDS, "Short sends".into()),
            (
                SYSTEM_COUNTER_ID_FREE_FAILS,
                "Failed attempts to free log buffers".into(),
            ),
            (
                SYSTEM_COUNTER_ID_SENDER_FLOW_CONTROL_LIMITS,
                "Sender flow control limits, i.e. back-pressure events".into(),
            ),
            (
                SYSTEM_COUNTER_ID_UNBLOCKED_PUBLICATIONS,
                "Unblocked Publications".into(),
            ),
            (
                SYSTEM_COUNTER_ID_UNBLOCKED_COMMANDS,
                "Unblocked Control Commands".into(),
            ),
            (
                SYSTEM_COUNTER_ID_POSSIBLE_TTL_ASYMMETRY,
                "Possible TTL Asymmetry".into(),
            ),
            (
                SYSTEM_COUNTER_ID_CONTROLLABLE_IDLE_STRATEGY,
                "ControllableIdleStrategy status".into(),
            ),
            (SYSTEM_COUNTER_ID_LOSS_GAP_FILLS, "Loss gap fills".into()),
            (
                SYSTEM_COUNTER_ID_CLIENT_TIMEOUTS,
                "Client liveness timeouts".into(),
            ),
            (
                SYSTEM_COUNTER_ID_RESOLUTION_CHANGES,
                "Resolution changes".into(),
            ),
            (
                SYSTEM_COUNTER_ID_CONDUCTOR_MAX_CYCLE_TIME,
                "Conductor max cycle time doing its work in ns".into(),
            ),
            (
                SYSTEM_COUNTER_ID_CONDUCTOR_CYCLE_TIME_THRESHOLD_EXCEEDED,
                "Conductor work cycle exceeded threshold count".into(),
            ),
            (
                SYSTEM_COUNTER_ID_SENDER_MAX_CYCLE_TIME,
                "Sender max cycle time doing its work in ns".into(),
            ),
            (
                SYSTEM_COUNTER_ID_SENDER_CYCLE_TIME_THRESHOLD_EXCEEDED,
                "Sender work cycle exceeded threshold count".into(),
            ),
            (
                SYSTEM_COUNTER_ID_RECEIVER_MAX_CYCLE_TIME,
                "Receiver max cycle time doing its work in ns".into(),
            ),
            (
                SYSTEM_COUNTER_ID_RECEIVER_CYCLE_TIME_THRESHOLD_EXCEEDED,
                "Receiver work cycle exceeded threshold count".into(),
            ),
            (
                SYSTEM_COUNTER_ID_NAME_RESOLVER_MAX_TIME,
                "NameResolver max time in ns".into(),
            ),
            (
                SYSTEM_COUNTER_ID_NAME_RESOLVER_TIME_THRESHOLD_EXCEEDED,
                "NameResolver exceeded threshold count".into(),
            ),
            (
                SYSTEM_COUNTER_ID_AERON_VERSION,
                format!("Aeron software: {ver_info}"),
            ),
            (
                SYSTEM_COUNTER_ID_BYTES_CURRENTLY_MAPPED,
                "Bytes currently mapped".into(),
            ),
            (
                SYSTEM_COUNTER_ID_RETRANSMITTED_BYTES,
                "Retransmitted bytes".into(),
            ),
            (
                SYSTEM_COUNTER_ID_RETRANSMIT_OVERFLOW,
                "Retransmit Pool Overflow count".into(),
            ),
            (
                SYSTEM_COUNTER_ID_ERROR_FRAMES_RECEIVED,
                "Error Frames received".into(),
            ),
            (
                SYSTEM_COUNTER_ID_ERROR_FRAMES_SENT,
                "Error Frames sent".into(),
            ),
            (
                SYSTEM_COUNTER_ID_PUBLICATIONS_REVOKED,
                "Publications Revoked".into(),
            ),
            (
                SYSTEM_COUNTER_ID_PUBLICATION_IMAGES_REVOKED,
                "Publication Images Revoked".into(),
            ),
            (SYSTEM_COUNTER_ID_IMAGES_REJECTED, "Images rejected".into()),
            (
                SYSTEM_COUNTER_ID_CONTROL_PROTOCOL_VERSION,
                "Control protocol version".into(),
            ),
            (
                SYSTEM_COUNTER_ID_STATUS_MESSAGES_REJECTED,
                "Status Messages rejected".into(),
            ),
            (
                SYSTEM_COUNTER_ID_NATIVE_RESOURCE_AGENT_PROXY_FAILS,
                "Failed offers to NativeResourceAgentProxy".into(),
            ),
        ];

        let mut counters = Vec::with_capacity(SYSTEM_COUNTER_COUNT);
        for (id, label) in descriptors {
            let key = id.to_le_bytes();
            let counter =
                counters_manager.new_counter(DRIVER_SYSTEM_COUNTER_TYPE_ID, &key, &label)?;
            debug_assert_eq!(counter.id(), id);
            counters_manager.set_counter_registration_id(id, id as i64)?;
            counters_manager.set_counter_owner_id(id, NULL_VALUE_I64)?;
            counters.push(counter);
        }

        let aeron_ver =
            semantic_version_compose(AERON_VERSION_MAJOR, AERON_VERSION_MINOR, AERON_VERSION_PATCH);
        counters[SYSTEM_COUNTER_ID_AERON_VERSION as usize].set(aeron_ver as i64);
        counters[SYSTEM_COUNTER_ID_CONTROL_PROTOCOL_VERSION as usize]
            .set(CONTROL_PROTOCOL_SEMANTIC_VERSION as i64);

        Ok(Self { counters })
    }

    #[inline]
    pub fn get(&self, id: i32) -> AtomicCounter {
        self.counters[id as usize]
    }
}
