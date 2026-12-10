use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use aeron_common::bitutil::{
    is_aligned, parse_duration_ns, parse_size, randomised_int64, NULL_VALUE_I64,
};
use aeron_common::channel_uri::{
    validate_mtu_length, validate_subscription_position_params, ChannelUri, ATS_PARAM_NAME,
    CONGESTION_CONTROL_PARAM_NAME, EOS_PARAM_NAME, GROUP_TAG_PARAM_NAME, INITIAL_TERM_ID_PARAM_NAME,
    LINGER_PARAM_NAME, MAX_RESEND_PARAM_NAME, MTU_LENGTH_PARAM_NAME,
    PUBLICATION_WINDOW_LENGTH_PARAM_NAME, REJOIN_PARAM_NAME,
    RELIABLE_STREAM_PARAM_NAME, RESPONSE_CORRELATION_ID_PARAM_NAME, SESSION_ID_PARAM_NAME,
    SPARSE_PARAM_NAME, SPIES_SIMULATE_CONNECTION_PARAM_NAME,
    TERM_ID_PARAM_NAME, TERM_LENGTH_PARAM_NAME, TERM_OFFSET_PARAM_NAME, TETHER_PARAM_NAME,
    UNTETHERED_LINGER_TIMEOUT_PARAM_NAME, UNTETHERED_RESTING_TIMEOUT_PARAM_NAME,
    UNTETHERED_WINDOW_LIMIT_TIMEOUT_PARAM_NAME,
};
use aeron_common::clock::{EpochClock, NanoClock};
use aeron_common::interceptor::NotificationType;
use aeron_common::command::{
    CorrelatedMessage, CounterMessage, DestinationByIdMessage, DestinationMessage,
    GetNextAvailableSessionIdMessage, PublicationErrorFrame, PublicationMessage,
    RejectImageMessage, RemoveMessage, RemovePublicationMessage, StaticCounterMessage,
    SubscriptionMessage, TerminateDriverMessage, ADD_COUNTER, ADD_DESTINATION,
    ADD_EXCLUSIVE_PUBLICATION, ADD_PUBLICATION, ADD_RCV_DESTINATION, ADD_STATIC_COUNTER,
    ADD_SUBSCRIPTION, CLIENT_CLOSE, CLIENT_KEEPALIVE, GET_NEXT_AVAILABLE_SESSION_ID,
    REJECT_IMAGE, REMOVE_COUNTER, REMOVE_DESTINATION, REMOVE_DESTINATION_BY_ID,
    REMOVE_PUBLICATION, REMOVE_RCV_DESTINATION, REMOVE_SUBSCRIPTION, TERMINATE_DRIVER,
};
use aeron_common::concurrent::ring_buffer::ManyToOneRingBuffer;
use aeron_common::concurrent::{
    Agent, AtomicBuffer, AtomicCounter, CountersManager, DirectBuffer, DistinctErrorLog,
};
use agrona::concurrent::queues::LinkedMpscConsumer;
use aeron_common::counters::{
    encode_channel_endpoint_status_key, encode_heartbeat_timestamp_key, encode_stream_position_key,
    ChannelEndpointStatus, CLIENT_HEARTBEAT_TIMESTAMP_NAME, DRIVER_CLIENT_HEARTBEAT_TIMESTAMP_TYPE_ID,
    DRIVER_PUBLISHER_LIMIT_TYPE_ID, DRIVER_PUBLISHER_POSITION_TYPE_ID,
    DRIVER_RECEIVER_HWM_TYPE_ID, DRIVER_RECEIVER_NAKS_SENT_TYPE_ID,
    DRIVER_RECEIVER_POSITION_TYPE_ID, DRIVER_RECEIVE_CHANNEL_STATUS_TYPE_ID,
    DRIVER_SENDER_BPE_TYPE_ID, DRIVER_SENDER_LIMIT_TYPE_ID, DRIVER_SENDER_NAKS_RECEIVED_TYPE_ID,
    DRIVER_SENDER_POSITION_TYPE_ID, DRIVER_SEND_CHANNEL_STATUS_TYPE_ID,
    DRIVER_SUBSCRIPTION_POSITION_TYPE_ID, PUBLISHER_LIMIT_NAME,
    PUBLISHER_POSITION_NAME_CONCURRENT, PUBLISHER_POSITION_NAME_EXCLUSIVE,
    RECEIVE_CHANNEL_STATUS_NAME, RECEIVER_HWM_NAME, RECEIVER_NAKS_SENT_NAME,
    RECEIVER_POSITION_NAME, SENDER_BPE_NAME, SENDER_LIMIT_NAME, SENDER_NAKS_RECEIVED_NAME,
    SENDER_POSITION_NAME, SEND_CHANNEL_STATUS_NAME, SUBSCRIPTION_POSITION_NAME,
    SYSTEM_COUNTER_ID_FREE_FAILS, SYSTEM_COUNTER_ID_NAME_RESOLVER_MAX_TIME,
    SYSTEM_COUNTER_ID_NAME_RESOLVER_TIME_THRESHOLD_EXCEEDED,
};
use aeron_common::error::{AeronError, ErrorCode, Result};
use aeron_common::logbuffer::descriptor::{
    check_term_length, compute_position, position_bits_to_shift,
};
use std::net::SocketAddr;

use aeron_common::protocol::{
    ErrorFrame, ResponseSetupFrame, DATA_HEADER_LENGTH, ERR_HEADER_LENGTH,
    ERROR_MAX_TEXT_LENGTH, FRAME_ALIGNMENT, RSP_SETUP_HEADER_LENGTH,
};

use crate::congestion_control::create_congestion_control;
use crate::context::{
    publication_window_length, receiver_window_length, Context, NAK_MULTICAST_GROUP_SIZE_DEFAULT,
};
use crate::flow_control::create_flow_control;
use crate::interceptor::InterceptorChains;
use crate::ipc_publication::{IpcPublication, IpcPublicationParams, IpcPublicationState, SubscriberPosition};
use crate::loss_detector::{
    FeedbackDelayGenerator, LossDetector, OptimalMulticastDelayGenerator,
    StaticFeedbackDelayGenerator,
};
use crate::loss_report::LossReport;
use crate::network_publication::{
    NetworkPublicationConductor, NetworkPublicationParams, NetworkPublicationState,
};
use crate::proxies::{
    ClientProxy, ConductorCommand, ReceiverCommand, ReceiverProxy, SenderCommand, SenderProxy,
};
use crate::publication_image::{ImageState, PublicationImageConductor};
use crate::raw_log::{FileStoreLogFactory, MappedRawLog};
use crate::system_counters::SystemCounters;
use crate::transport::{ReceiveChannelEndpoint, SendChannelEndpoint, Transport};
use crate::udp_channel::UdpChannel;

const CONDUCTOR_COMMAND_LIMIT: usize = 16;

struct AeronClient {
    client_id: i64,
    client_liveness_timeout_ns: u64,
    reached_end_of_life: bool,
    closed_by_client: bool,
    heartbeat_status: AtomicCounter,
    time_of_last_keepalive_ms: i64,
}

#[derive(Clone, Copy)]
struct ClientPublicationRef {
    client_id: i64,
    registration_id: i64,
    publication_registration_id: i64,
    is_ipc: bool,
}

struct SubscriptionLink {
    registration_id: i64,
    client_id: i64,
    stream_id: i32,
    channel: String,
    session_id: Option<i32>,
    is_ipc: bool,
    is_spy: bool,
    is_tether: bool,
    is_rejoin: bool,
    is_reliable: bool,
    is_sparse: bool,
    group_tag: Option<i64>,
    tag_id: Option<i64>,
    is_response: bool,
    response_correlation_id: i64,
    nak_delay_ns: Option<u64>,
    untethered_window_limit_timeout_ns: Option<u64>,
    untethered_linger_timeout_ns: Option<i64>,
    untethered_resting_timeout_ns: Option<u64>,
    endpoint: Option<Arc<ReceiveChannelEndpoint>>,
    spy_channel: Option<UdpChannel>,
}

struct ClientCounterRecord {
    registration_id: i64,
    client_id: i64,
    counter_id: i32,
}

struct StaticCounterRecord {
    registration_id: i64,
    type_id: i32,
    counter_id: i32,
}

struct ManagedIpcPublication {
    pub_obj: IpcPublication,
    unavailable_sent: bool,
}

struct ManagedNetworkPublication {
    pub_obj: NetworkPublicationConductor,
    unavailable_sent: bool,
    free_counters_pending: bool,
}

struct ManagedPublicationImage {
    img_obj: PublicationImageConductor,
    unavailable_sent: bool,
}

/// Conductor agent managing clients, IPC/network publications, subscriptions,
/// publication images, counters, and buffer lifecycle.
pub struct DriverConductor {
    ctx: Arc<Context>,
    to_driver: ManyToOneRingBuffer,
    cmd_queue: LinkedMpscConsumer<ConductorCommand>,
    client_proxy: ClientProxy,
    sender_proxy: SenderProxy,
    receiver_proxy: ReceiverProxy,
    counters_manager: CountersManager,
    system_counters: SystemCounters,
    interceptors: Arc<InterceptorChains>,
    error_log: DistinctErrorLog,
    loss_report: Arc<LossReport>,
    log_factory: FileStoreLogFactory,
    epoch_clock: Arc<dyn EpochClock>,
    nano_clock: Arc<dyn NanoClock>,
    terminate_flag: Arc<AtomicBool>,

    next_session_id: i32,
    last_heartbeat_ms: i64,
    time_of_last_timer_check_ns: i64,
    last_consumer_command_position: i64,
    time_of_last_to_driver_position_change_ns: i64,
    cycle_threshold_ns: u64,
    cmd_bytes: Vec<u8>,
    cmd_meta: Vec<(i32, usize, usize)>,

    clients: Vec<AeronClient>,
    client_pub_refs: Vec<ClientPublicationRef>,
    ipc_publications: Vec<ManagedIpcPublication>,
    network_publications: Vec<ManagedNetworkPublication>,
    publication_images: Vec<ManagedPublicationImage>,
    subscriptions: Vec<SubscriptionLink>,
    send_endpoints: Vec<Arc<SendChannelEndpoint>>,
    receive_endpoints: Vec<Arc<ReceiveChannelEndpoint>>,
    client_counters: Vec<ClientCounterRecord>,
    static_counters: Vec<StaticCounterRecord>,

    conductor_max_cycle_time: AtomicCounter,
    conductor_cycle_exceeded: AtomicCounter,
    unblocked_commands: AtomicCounter,
    client_timeouts: AtomicCounter,
    errors_counter: AtomicCounter,
    images_rejected: AtomicCounter,
    error_frames_sent: AtomicCounter,
    error_frames_received: AtomicCounter,
    #[cfg(feature = "dpdk")]
    dpdk_runtime: Option<Arc<crate::transport::dpdk::DpdkRuntime>>,
    #[cfg(feature = "efvi")]
    efvi_runtime: Option<Arc<crate::transport::efvi::EfviRuntime>>,
    #[cfg(feature = "vma")]
    vma_runtime: Option<Arc<crate::transport::vma::VmaRuntime>>,
}

fn has_ats_param(uri: &ChannelUri) -> bool {
    uri.params()
        .keys()
        .any(|k| k.trim().eq_ignore_ascii_case(ATS_PARAM_NAME))
}

impl DriverConductor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ctx: Arc<Context>,
        to_driver: ManyToOneRingBuffer,
        cmd_queue: LinkedMpscConsumer<ConductorCommand>,
        client_proxy: ClientProxy,
        sender_proxy: SenderProxy,
        receiver_proxy: ReceiverProxy,
        counters_manager: CountersManager,
        system_counters: SystemCounters,
        interceptors: Arc<InterceptorChains>,
        error_log: DistinctErrorLog,
        loss_report: Arc<LossReport>,
        log_factory: FileStoreLogFactory,
        terminate_flag: Arc<AtomicBool>,
    ) -> Self {
        let epoch_clock = Arc::clone(ctx.epoch_clock());
        let nano_clock = Arc::clone(ctx.nano_clock());
        let now_ms = epoch_clock.time();
        let now_ns = nano_clock.nano_time();
        to_driver.consumer_heartbeat_time(now_ms);

        let conductor_max_cycle_time = system_counters.get(
            aeron_common::counters::SYSTEM_COUNTER_ID_CONDUCTOR_MAX_CYCLE_TIME,
        );
        let conductor_cycle_exceeded = system_counters.get(
            aeron_common::counters::SYSTEM_COUNTER_ID_CONDUCTOR_CYCLE_TIME_THRESHOLD_EXCEEDED,
        );
        let unblocked_commands = system_counters.get(
            aeron_common::counters::SYSTEM_COUNTER_ID_UNBLOCKED_COMMANDS,
        );
        let client_timeouts = system_counters.get(
            aeron_common::counters::SYSTEM_COUNTER_ID_CLIENT_TIMEOUTS,
        );
        let errors_counter = system_counters.get(
            aeron_common::counters::SYSTEM_COUNTER_ID_ERRORS,
        );
        let images_rejected = system_counters.get(
            aeron_common::counters::SYSTEM_COUNTER_ID_IMAGES_REJECTED,
        );
        let error_frames_sent = system_counters.get(
            aeron_common::counters::SYSTEM_COUNTER_ID_ERROR_FRAMES_SENT,
        );
        let error_frames_received = system_counters.get(
            aeron_common::counters::SYSTEM_COUNTER_ID_ERROR_FRAMES_RECEIVED,
        );

        let mut next_session_id = aeron_common::randomised_int32();
        if next_session_id == 0 {
            next_session_id = 1;
        }

        let last_consumer_command_position = to_driver.consumer_position();

        Self {
            cycle_threshold_ns: ctx.conductor_cycle_threshold_ns(),
            ctx,
            to_driver,
            cmd_queue,
            client_proxy,
            sender_proxy,
            receiver_proxy,
            counters_manager,
            system_counters,
            interceptors,
            error_log,
            loss_report,
            log_factory,
            epoch_clock,
            nano_clock,
            terminate_flag,
            next_session_id,
            last_heartbeat_ms: now_ms,
            time_of_last_timer_check_ns: now_ns,
            last_consumer_command_position,
            time_of_last_to_driver_position_change_ns: now_ns,
            cmd_bytes: Vec::with_capacity(4096),
            cmd_meta: Vec::with_capacity(CONDUCTOR_COMMAND_LIMIT),
            clients: Vec::new(),
            client_pub_refs: Vec::new(),
            ipc_publications: Vec::new(),
            network_publications: Vec::new(),
            publication_images: Vec::new(),
            subscriptions: Vec::new(),
            send_endpoints: Vec::new(),
            receive_endpoints: Vec::new(),
            client_counters: Vec::new(),
            static_counters: Vec::new(),
            conductor_max_cycle_time,
            conductor_cycle_exceeded,
            unblocked_commands,
            client_timeouts,
            errors_counter,
            images_rejected,
            error_frames_sent,
            error_frames_received,
            #[cfg(feature = "dpdk")]
            dpdk_runtime: None,
            #[cfg(feature = "efvi")]
            efvi_runtime: None,
            #[cfg(feature = "vma")]
            vma_runtime: None,
        }
    }

    #[cfg(feature = "dpdk")]
    pub(crate) fn set_dpdk_runtime(
        &mut self,
        dpdk_runtime: Option<Arc<crate::transport::dpdk::DpdkRuntime>>,
    ) {
        self.dpdk_runtime = dpdk_runtime;
    }

    #[cfg(feature = "efvi")]
    pub(crate) fn set_efvi_runtime(
        &mut self,
        efvi_runtime: Option<Arc<crate::transport::efvi::EfviRuntime>>,
    ) {
        self.efvi_runtime = efvi_runtime;
    }

    #[cfg(feature = "vma")]
    pub(crate) fn set_vma_runtime(
        &mut self,
        vma_runtime: Option<Arc<crate::transport::vma::VmaRuntime>>,
    ) {
        self.vma_runtime = vma_runtime;
    }

    fn record_error(&self, err: &AeronError) {
        self.errors_counter.increment();
        self.error_log
            .record(Self::map_error_code(err).value(), &err.to_string());
    }

    fn map_error_code(err: &AeronError) -> ErrorCode {
        match err {
            AeronError::InvalidChannel(_) => ErrorCode::InvalidChannel,
            AeronError::Registration { error_code, .. }
            | AeronError::ControlProtocol { error_code, .. } => *error_code,
            AeronError::IllegalArgument(_) => ErrorCode::InvalidChannel,
            _ => ErrorCode::GenericError,
        }
    }

    fn touch_client(&mut self, client_id: i64, now_ms: i64) {
        if let Some(client) = self.clients.iter_mut().find(|c| c.client_id == client_id) {
            client.time_of_last_keepalive_ms = now_ms;
            client.heartbeat_status.set_ordered(now_ms);
            return;
        }

        let key = encode_heartbeat_timestamp_key(client_id);
        let label = format!("{CLIENT_HEARTBEAT_TIMESTAMP_NAME}: {client_id}");
        if let Ok(counter) = self.counters_manager.new_counter(
            DRIVER_CLIENT_HEARTBEAT_TIMESTAMP_TYPE_ID,
            &key,
            &label,
        ) {
            let _ = self
                .counters_manager
                .set_counter_owner_id(counter.id(), client_id);
            let _ = self
                .counters_manager
                .set_counter_registration_id(counter.id(), client_id);
            counter.set_ordered(now_ms);
            self.clients.push(AeronClient {
                client_id,
                client_liveness_timeout_ns: self.ctx.client_liveness_timeout_ns(),
                reached_end_of_life: false,
                closed_by_client: false,
                heartbeat_status: counter,
                time_of_last_keepalive_ms: now_ms,
            });
        }
    }

    fn allocate_session_id(&mut self, stream_id: i32, requested: Option<i32>) -> i32 {
        if let Some(sid) = requested {
            return sid;
        }
        let low = self.ctx.publication_reserved_session_id_low();
        let high = self.ctx.publication_reserved_session_id_high();
        loop {
            let candidate = self.next_session_id;
            self.next_session_id = self.next_session_id.wrapping_add(1);
            if candidate >= low && candidate <= high {
                continue;
            }
            if candidate == 0 {
                continue;
            }
            let in_use = self
                .ipc_publications
                .iter()
                .any(|p| p.pub_obj.stream_id == stream_id && p.pub_obj.session_id == candidate)
                || self.network_publications.iter().any(|p| {
                    p.pub_obj.shared.stream_id == stream_id
                        && p.pub_obj.shared.session_id == candidate
                });
            if !in_use {
                return candidate;
            }
        }
    }

    fn process_ring_buffer_commands(&mut self, now_ns: i64, now_ms: i64) -> usize {
        let mut cmd_bytes = std::mem::take(&mut self.cmd_bytes);
        let mut cmd_meta = std::mem::take(&mut self.cmd_meta);
        cmd_bytes.clear();
        cmd_meta.clear();

        let count = self.to_driver.read(
            |msg_type_id, buf, offset, len| {
                let start = cmd_bytes.len();
                cmd_bytes.resize(start + len, 0);
                buf.get_bytes(offset, &mut cmd_bytes[start..start + len]);
                cmd_meta.push((msg_type_id, start, len));
            },
            CONDUCTOR_COMMAND_LIMIT,
        );

        for &(msg_type_id, start, len) in &cmd_meta {
            let ab = unsafe { AtomicBuffer::from_slice(&cmd_bytes[start..start + len]) };
            self.handle_client_command(msg_type_id, ab, len, now_ns, now_ms);
        }

        self.cmd_bytes = cmd_bytes;
        self.cmd_meta = cmd_meta;
        count
    }

    fn handle_client_command(
        &mut self,
        msg_type_id: i32,
        ab: AtomicBuffer,
        len: usize,
        now_ns: i64,
        now_ms: i64,
    ) {
        match msg_type_id {
            ADD_PUBLICATION | ADD_EXCLUSIVE_PUBLICATION => {
                let is_exclusive = msg_type_id == ADD_EXCLUSIVE_PUBLICATION;
                match PublicationMessage::decode(ab, 0, len, msg_type_id) {
                    Ok(msg) => {
                        self.touch_client(msg.client_id, now_ms);
                        let corr_id = msg.correlation_id;
                        if let Err(e) = self.on_add_publication(msg, is_exclusive, now_ns) {
                            self.record_error(&e);
                            self.client_proxy.on_error(
                                corr_id,
                                Self::map_error_code(&e),
                                &e.to_string(),
                            );
                        }
                    }
                    Err(e) => self.record_error(&e),
                }
            }
            REMOVE_PUBLICATION => {
                match RemovePublicationMessage::decode(ab, 0, len, msg_type_id) {
                    Ok(msg) => {
                        self.touch_client(msg.client_id, now_ms);
                        let corr_id = msg.correlation_id;
                        if let Err(e) = self.on_remove_publication(msg, now_ns) {
                            self.record_error(&e);
                            self.client_proxy.on_error(
                                corr_id,
                                Self::map_error_code(&e),
                                &e.to_string(),
                            );
                        }
                    }
                    Err(e) => self.record_error(&e),
                }
            }
            ADD_SUBSCRIPTION => match SubscriptionMessage::decode(ab, 0, len, msg_type_id) {
                Ok(msg) => {
                    self.touch_client(msg.client_id, now_ms);
                    let corr_id = msg.correlation_id;
                    if let Err(e) = self.on_add_subscription(msg, now_ns) {
                        self.record_error(&e);
                        self.client_proxy.on_error(
                            corr_id,
                            Self::map_error_code(&e),
                            &e.to_string(),
                        );
                    }
                }
                Err(e) => self.record_error(&e),
            },
            REMOVE_SUBSCRIPTION => match RemoveMessage::decode(ab, 0, len, msg_type_id) {
                Ok(msg) => {
                    self.touch_client(msg.client_id, now_ms);
                    let corr_id = msg.correlation_id;
                    if let Err(e) = self.on_remove_subscription(msg, now_ns) {
                        self.record_error(&e);
                        self.client_proxy.on_error(
                            corr_id,
                            Self::map_error_code(&e),
                            &e.to_string(),
                        );
                    }
                }
                Err(e) => self.record_error(&e),
            },
            CLIENT_KEEPALIVE => match CorrelatedMessage::decode(ab, 0, len, msg_type_id) {
                Ok(msg) => {
                    self.touch_client(msg.client_id, now_ms);
                }
                Err(e) => self.record_error(&e),
            },
            CLIENT_CLOSE => match CorrelatedMessage::decode(ab, 0, len, msg_type_id) {
                Ok(msg) => {
                    self.on_client_close(msg.client_id, now_ns);
                }
                Err(e) => self.record_error(&e),
            },
            ADD_DESTINATION => match DestinationMessage::decode(ab, 0, len, msg_type_id) {
                Ok(msg) => {
                    self.touch_client(msg.client_id, now_ms);
                    let corr_id = msg.correlation_id;
                    if let Err(e) = self.on_add_destination(msg) {
                        self.record_error(&e);
                        self.client_proxy.on_error(
                            corr_id,
                            Self::map_error_code(&e),
                            &e.to_string(),
                        );
                    }
                }
                Err(e) => self.record_error(&e),
            },
            REMOVE_DESTINATION => match DestinationMessage::decode(ab, 0, len, msg_type_id) {
                Ok(msg) => {
                    self.touch_client(msg.client_id, now_ms);
                    let corr_id = msg.correlation_id;
                    if let Err(e) = self.on_remove_destination(msg) {
                        self.record_error(&e);
                        self.client_proxy.on_error(
                            corr_id,
                            Self::map_error_code(&e),
                            &e.to_string(),
                        );
                    }
                }
                Err(e) => self.record_error(&e),
            },
            REMOVE_DESTINATION_BY_ID => {
                match DestinationByIdMessage::decode(ab, 0, len, msg_type_id) {
                    Ok(msg) => {
                        self.touch_client(msg.client_id, now_ms);
                        let corr_id = msg.correlation_id;
                        if let Err(e) = self.on_remove_destination_by_id(msg) {
                            self.record_error(&e);
                            self.client_proxy.on_error(
                                corr_id,
                                Self::map_error_code(&e),
                                &e.to_string(),
                            );
                        }
                    }
                    Err(e) => self.record_error(&e),
                }
            }
            ADD_RCV_DESTINATION => match DestinationMessage::decode(ab, 0, len, msg_type_id) {
                Ok(msg) => {
                    self.touch_client(msg.client_id, now_ms);
                    let corr_id = msg.correlation_id;
                    if let Err(e) = self.on_add_rcv_destination(msg) {
                        self.record_error(&e);
                        self.client_proxy.on_error(
                            corr_id,
                            Self::map_error_code(&e),
                            &e.to_string(),
                        );
                    }
                }
                Err(e) => self.record_error(&e),
            },
            REMOVE_RCV_DESTINATION => match DestinationMessage::decode(ab, 0, len, msg_type_id) {
                Ok(msg) => {
                    self.touch_client(msg.client_id, now_ms);
                    let corr_id = msg.correlation_id;
                    if let Err(e) = self.on_remove_rcv_destination(msg) {
                        self.record_error(&e);
                        self.client_proxy.on_error(
                            corr_id,
                            Self::map_error_code(&e),
                            &e.to_string(),
                        );
                    }
                }
                Err(e) => self.record_error(&e),
            },
            ADD_COUNTER => match CounterMessage::decode(ab, 0, len, msg_type_id) {
                Ok(msg) => {
                    self.touch_client(msg.client_id, now_ms);
                    let corr_id = msg.correlation_id;
                    if let Err(e) = self.on_add_counter(msg) {
                        self.record_error(&e);
                        self.client_proxy.on_error(
                            corr_id,
                            Self::map_error_code(&e),
                            &e.to_string(),
                        );
                    }
                }
                Err(e) => self.record_error(&e),
            },
            REMOVE_COUNTER => match RemoveMessage::decode(ab, 0, len, msg_type_id) {
                Ok(msg) => {
                    self.touch_client(msg.client_id, now_ms);
                    let corr_id = msg.correlation_id;
                    if let Err(e) = self.on_remove_counter(msg) {
                        self.record_error(&e);
                        self.client_proxy.on_error(
                            corr_id,
                            Self::map_error_code(&e),
                            &e.to_string(),
                        );
                    }
                }
                Err(e) => self.record_error(&e),
            },
            ADD_STATIC_COUNTER => match StaticCounterMessage::decode(ab, 0, len, msg_type_id) {
                Ok(msg) => {
                    self.touch_client(msg.client_id, now_ms);
                    let corr_id = msg.correlation_id;
                    if let Err(e) = self.on_add_static_counter(msg) {
                        self.record_error(&e);
                        self.client_proxy.on_error(
                            corr_id,
                            Self::map_error_code(&e),
                            &e.to_string(),
                        );
                    }
                }
                Err(e) => self.record_error(&e),
            },
            REJECT_IMAGE => match RejectImageMessage::decode(ab, 0, len, msg_type_id) {
                Ok(msg) => {
                    self.touch_client(msg.client_id, now_ms);
                    let corr_id = msg.correlation_id;
                    if let Err(e) = self.on_reject_image(msg, now_ns) {
                        self.record_error(&e);
                        self.client_proxy.on_error(
                            corr_id,
                            Self::map_error_code(&e),
                            &e.to_string(),
                        );
                    }
                }
                Err(e) => self.record_error(&e),
            },
            TERMINATE_DRIVER => match TerminateDriverMessage::decode(ab, 0, len, msg_type_id) {
                Ok(msg) => {
                    let allowed = self
                        .ctx
                        .termination_validator()
                        .map(|v| v(self.ctx.aeron_dir(), &msg.token))
                        .unwrap_or(false);
                    if allowed {
                        self.terminate_flag.store(true, Ordering::Release);
                        self.client_proxy.on_operation_succeeded(msg.correlation_id);
                    } else {
                        self.client_proxy.on_error(
                            msg.correlation_id,
                            ErrorCode::GenericError,
                            "driver termination rejected by validator",
                        );
                    }
                }
                Err(e) => self.record_error(&e),
            },
            GET_NEXT_AVAILABLE_SESSION_ID => {
                match GetNextAvailableSessionIdMessage::decode(ab, 0, len, msg_type_id) {
                    Ok(msg) => {
                        self.touch_client(msg.client_id, now_ms);
                        let sid = self.allocate_session_id(msg.stream_id, None);
                        self.client_proxy
                            .on_next_available_session_id(msg.correlation_id, sid);
                    }
                    Err(e) => self.record_error(&e),
                }
            }
            other => {
                let err = AeronError::ControlProtocol {
                    error_code: ErrorCode::UnknownCommandTypeId,
                    message: format!("unknown command type id: {other:#x}"),
                };
                self.record_error(&err);
            }
        }
    }

    fn on_add_publication(
        &mut self,
        msg: PublicationMessage,
        is_exclusive: bool,
        now_ns: i64,
    ) -> Result<()> {
        let uri = ChannelUri::parse(&msg.channel)?;
        if uri.is_spy() {
            return Err(AeronError::InvalidChannel(
                "publications cannot use aeron-spy prefix".into(),
            ));
        }

        if uri.is_ipc() {
            return self.add_ipc_publication(msg, &uri, is_exclusive, now_ns);
        }

        self.add_network_publication(msg, &uri, is_exclusive, now_ns)
    }

    fn add_ipc_publication(
        &mut self,
        msg: PublicationMessage,
        uri: &ChannelUri,
        is_exclusive: bool,
        now_ns: i64,
    ) -> Result<()> {
        if has_ats_param(uri) {
            return Err(AeronError::InvalidChannel(
                "ats channel parameter is not supported on IPC channels".into(),
            ));
        }
        let params = parse_ipc_publication_params(uri, &self.ctx)?;
        let requested_session_id = self.resolve_optional_session_id(uri)?;
        if params.has_position && !is_exclusive {
            return Err(AeronError::InvalidChannel(
                "initial-term-id/term-id/term-offset requires an exclusive publication".into(),
            ));
        }
        if is_exclusive {
            if let Some(req_sid) = requested_session_id {
                if self.ipc_publications.iter().any(|m| {
                    m.pub_obj.state == IpcPublicationState::Active
                        && m.pub_obj.stream_id == msg.stream_id
                        && m.pub_obj.session_id == req_sid
                }) {
                    return Err(AeronError::InvalidChannel(format!(
                        "session-id {req_sid} already in use on IPC stream {}",
                        msg.stream_id
                    )));
                }
            }
        }

        if !is_exclusive {
            let tag = params.entity_tag;
            if let Some(existing) = self.ipc_publications.iter_mut().find(|m| {
                !m.pub_obj.is_exclusive
                    && m.pub_obj.state == IpcPublicationState::Active
                    && m.pub_obj.stream_id == msg.stream_id
                    && (requested_session_id.is_none()
                        || requested_session_id == Some(m.pub_obj.session_id))
                    && ((tag != NULL_VALUE_I64 && m.pub_obj.tag == tag)
                        || m.pub_obj.channel == msg.channel)
            }) {
                existing.pub_obj.ref_count += 1;
                let reg_id = existing.pub_obj.registration_id;
                let session_id = existing.pub_obj.session_id;
                let stream_id = existing.pub_obj.stream_id;
                let pub_lmt_id = existing.pub_obj.pub_limit.id();
                let file_name = existing.pub_obj.raw_log.file_name().to_string();

                self.client_pub_refs.push(ClientPublicationRef {
                    client_id: msg.client_id,
                    registration_id: msg.correlation_id,
                    publication_registration_id: reg_id,
                    is_ipc: true,
                });
                self.client_proxy.on_publication_ready(
                    msg.correlation_id,
                    reg_id,
                    session_id,
                    stream_id,
                    pub_lmt_id,
                    ChannelEndpointStatus::NO_ID_ALLOCATED,
                    &file_name,
                    false,
                );
                return Ok(());
            }
        }

        let session_id = self.allocate_session_id(msg.stream_id, requested_session_id);
        let registration_id = msg.correlation_id;
        let pub_pos_key =
            encode_stream_position_key(registration_id, session_id, msg.stream_id, &msg.channel);
        let pos_name = if is_exclusive {
            PUBLISHER_POSITION_NAME_EXCLUSIVE
        } else {
            PUBLISHER_POSITION_NAME_CONCURRENT
        };
        let pub_pos = self.counters_manager.new_counter(
            DRIVER_PUBLISHER_POSITION_TYPE_ID,
            &pub_pos_key,
            &format!("{pos_name}: {registration_id} {session_id} {} {}", msg.stream_id, msg.channel),
        )?;
        let pub_limit = self.counters_manager.new_counter(
            DRIVER_PUBLISHER_LIMIT_TYPE_ID,
            &pub_pos_key,
            &format!("{PUBLISHER_LIMIT_NAME}: {registration_id} {session_id} {} {}", msg.stream_id, msg.channel),
        )?;
        let raw_log =
            self.log_factory
                .new_publication(registration_id, params.term_length, params.is_sparse)?;
        let file_name = raw_log.file_name().to_string();

        let mut ipc_pub = IpcPublication::new(
            registration_id,
            msg.channel.clone(),
            &self.ctx,
            session_id,
            msg.stream_id,
            pub_pos,
            pub_limit,
            raw_log,
            is_exclusive,
            &params,
            &self.system_counters,
            now_ns,
        );

        let join_pos = ipc_pub.join_position();
        let mut notifications = Vec::new();
        for sub in &mut self.subscriptions {
            if sub.is_ipc
                && !sub.is_spy
                && sub.stream_id == msg.stream_id
                && (sub.session_id.is_none() || sub.session_id == Some(session_id))
            {
                let sub_key = encode_stream_position_key(
                    registration_id,
                    session_id,
                    msg.stream_id,
                    &sub.channel,
                );
                let sub_pos = self.counters_manager.new_counter(
                    DRIVER_SUBSCRIPTION_POSITION_TYPE_ID,
                    &sub_key,
                    &format!(
                        "{SUBSCRIPTION_POSITION_NAME}: {registration_id} {session_id} {} {}",
                        msg.stream_id, sub.channel
                    ),
                )?;
                sub_pos.set_ordered(join_pos);
                let sub_pos_id = sub_pos.id();
                let _ = self
                    .counters_manager
                    .set_counter_owner_id(sub_pos_id, sub.client_id);
                let _ = self
                    .counters_manager
                    .set_counter_registration_id(sub_pos_id, sub.registration_id);
                ipc_pub.add_subscriber(
                    SubscriberPosition::new(
                        sub.registration_id,
                        sub_pos,
                        sub.is_tether,
                        sub.is_rejoin,
                        now_ns,
                    )
                    .with_untethered_timeouts(
                        sub.untethered_window_limit_timeout_ns,
                        sub.untethered_linger_timeout_ns,
                        sub.untethered_resting_timeout_ns,
                    ),
                );
                notifications.push((sub.registration_id, sub_pos_id));
            }
        }

        let pub_limit_id = ipc_pub.pub_limit.id();
        self.ipc_publications.push(ManagedIpcPublication {
            pub_obj: ipc_pub,
            unavailable_sent: false,
        });
        self.client_pub_refs.push(ClientPublicationRef {
            client_id: msg.client_id,
            registration_id: msg.correlation_id,
            publication_registration_id: registration_id,
            is_ipc: true,
        });

        self.client_proxy.on_publication_ready(
            msg.correlation_id,
            registration_id,
            session_id,
            msg.stream_id,
            pub_limit_id,
            ChannelEndpointStatus::NO_ID_ALLOCATED,
            &file_name,
            is_exclusive,
        );

        for (sub_reg_id, sub_pos_id) in notifications {
            self.client_proxy.on_available_image(
                registration_id,
                session_id,
                msg.stream_id,
                sub_reg_id,
                sub_pos_id,
                &file_name,
                "ipc",
            );
        }

        Ok(())
    }

    fn resolve_ats_enabled(&self, udp: &mut UdpChannel) -> Result<()> {
        if !self.interceptors.has_ats && udp.ats_param.is_some() {
            return Err(AeronError::InvalidChannel(
                "ats channel parameter requires ATS channel interceptor to be loaded".into(),
            ));
        }
        udp.ats_enabled = self.interceptors.has_ats && udp.ats_param.unwrap_or(true);
        Ok(())
    }

    fn resolve_transport_provider(&self, udp: &UdpChannel) -> Result<&'static str> {
        let raw = udp
            .transport_provider
            .as_deref()
            .unwrap_or_else(|| self.ctx.default_transport_provider());
        let selected = crate::transport::normalize_transport_name(raw)?;
        match selected {
            "udp" => Ok("udp"),
            "udp-gso" => {
                #[cfg(target_os = "linux")]
                {
                    Ok("udp-gso")
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Err(AeronError::InvalidChannel(
                        "udp-gso transport provider requires Linux".into(),
                    ))
                }
            }
            "io_uring" => Err(AeronError::InvalidChannel(
                "io_uring transport provider SQ/CQ ring datapath is not implemented yet; use 'udp' or 'udp-gso'".into(),
            )),
            "af_xdp" => Err(AeronError::InvalidChannel(
                "af_xdp transport provider UMEM/XSK ring datapath is not implemented yet; use 'udp' or 'udp-gso'".into(),
            )),
            #[cfg(feature = "dpdk")]
            "dpdk" => {
                if self.dpdk_runtime.is_some() {
                    Ok("dpdk")
                } else {
                    Err(AeronError::InvalidChannel(
                        "dpdk transport selected without initialized DPDK runtime".into(),
                    ))
                }
            }
            #[cfg(not(feature = "dpdk"))]
            "dpdk" => Err(AeronError::InvalidChannel(
                "dpdk transport provider is not compiled into this driver".into(),
            )),
            #[cfg(feature = "efvi")]
            "efvi" => {
                if self.efvi_runtime.is_some() {
                    Ok("efvi")
                } else {
                    Err(AeronError::InvalidChannel(
                        "efvi transport selected without initialized EF_VI runtime".into(),
                    ))
                }
            }
            #[cfg(not(feature = "efvi"))]
            "efvi" => Err(AeronError::InvalidChannel(
                "efvi transport provider is not compiled into this driver".into(),
            )),
            #[cfg(feature = "vma")]
            "vma" => {
                if self.vma_runtime.is_some() {
                    Ok("vma")
                } else {
                    Err(AeronError::InvalidChannel(
                        "vma transport selected without initialized VMA runtime".into(),
                    ))
                }
            }
            #[cfg(not(feature = "vma"))]
            "vma" => Err(AeronError::InvalidChannel(
                "vma transport provider is not compiled into this driver".into(),
            )),
            other => Err(AeronError::InvalidChannel(format!(
                "unknown transport provider '{other}'"
            ))),
        }
    }

    fn resolve_send_endpoint(&mut self, udp: &UdpChannel) -> Result<(Arc<SendChannelEndpoint>, bool)> {
        let req_provider = self.resolve_transport_provider(udp)?;
        if !udp.has_explicit_endpoint && !udp.has_explicit_control {
            if let Some(tag) = udp.tag_id {
                if let Some(existing) = self
                    .send_endpoints
                    .iter()
                    .find(|ep| ep.udp_channel.tag_id == Some(tag))
                {
                    if existing.transport_name() != req_provider {
                        return Err(AeronError::InvalidChannel(format!(
                            "cannot mix transport={} and transport={} on send channel {}",
                            existing.transport_name(), req_provider, udp.uri_str
                        )));
                    }
                    if existing.udp_channel.ats_enabled != udp.ats_enabled {
                        return Err(AeronError::InvalidChannel(format!(
                            "cannot mix ats={} and ats={} on send channel {}",
                            existing.udp_channel.ats_enabled, udp.ats_enabled, udp.uri_str
                        )));
                    }
                    return Ok((Arc::clone(existing), false));
                }
                return Err(AeronError::InvalidChannel(format!(
                    "no existing send channel found for tag={tag}: {}",
                    udp.uri_str
                )));
            }
        }

        if let Some(existing) = self
            .send_endpoints
            .iter()
            .find(|ep| ep.canonical_form() == udp.canonical_form)
        {
            if existing.transport_name() != req_provider {
                return Err(AeronError::InvalidChannel(format!(
                    "cannot mix transport={} and transport={} on send channel {}",
                    existing.transport_name(), req_provider, udp.uri_str
                )));
            }
            if existing.udp_channel.ats_enabled != udp.ats_enabled {
                return Err(AeronError::InvalidChannel(format!(
                    "cannot mix ats={} and ats={} on send channel {}",
                    existing.udp_channel.ats_enabled, udp.ats_enabled, udp.uri_str
                )));
            }
            return Ok((Arc::clone(existing), false));
        }

        let status_key = encode_channel_endpoint_status_key(&udp.uri_str);
        let status_indicator = self.counters_manager.new_counter(
            DRIVER_SEND_CHANNEL_STATUS_TYPE_ID,
            &status_key,
            &format!("{SEND_CHANNEL_STATUS_NAME}: {}", udp.uri_str),
        )?;
        let ep = self.build_send_endpoint(req_provider, udp, status_indicator)?;
        ep.set_error_handler(Arc::clone(self.ctx.error_handler()));
        self.interceptors
            .notify_transport(&ep.metadata, NotificationType::Add);
        self.send_endpoints.push(Arc::clone(&ep));
        self.sender_proxy
            .offer(SenderCommand::RegisterSendChannelEndpoint(Arc::clone(&ep)))?;
        Ok((ep, true))
    }

    fn udp_with_socket_buf_defaults(&self, udp: &UdpChannel) -> UdpChannel {
        let mut out = udp.clone();
        if out.socket_rcvbuf_length == 0 {
            out.socket_rcvbuf_length = self.ctx.socket_rcvbuf_length();
        }
        if out.socket_sndbuf_length == 0 {
            out.socket_sndbuf_length = self.ctx.socket_sndbuf_length();
        }
        out
    }

    #[cfg(any(feature = "dpdk", feature = "efvi", feature = "vma"))]
    fn prepare_bypass_wire_mtu(
        &self,
        udp: &UdpChannel,
        cfg_mtu: usize,
        effective_mtu: usize,
        src_ipv4: std::net::Ipv4Addr,
        label: &str,
    ) -> Result<usize> {
        let req_mtu = requested_channel_mtu(udp, self.ctx.mtu_length().min(cfg_mtu))?;
        let clamped_mtu =
            validate_bypass_interface_and_mtu(udp, req_mtu, effective_mtu, src_ipv4, label)?;
        Ok(if udp.ats_enabled {
            effective_mtu
        } else {
            clamped_mtu
        })
    }

    #[cfg(any(feature = "dpdk", feature = "efvi", feature = "vma", target_os = "linux"))]
    fn send_endpoint_with_transport(
        &mut self,
        udp: UdpChannel,
        status_indicator: AtomicCounter,
        transport: Box<dyn Transport>,
    ) -> Result<Arc<SendChannelEndpoint>> {
        SendChannelEndpoint::new_with_transport(
            udp,
            status_indicator,
            &mut self.counters_manager,
            transport,
            self.system_counters
                .get(aeron_common::counters::SYSTEM_COUNTER_ID_INVALID_PACKETS),
            self.ctx.send_loss_generator().cloned(),
            Arc::clone(&self.interceptors.outgoing),
            Arc::clone(&self.interceptors.incoming),
            Arc::clone(&self.nano_clock),
        )
    }

    fn build_send_endpoint(
        &mut self,
        req_provider: &str,
        udp: &UdpChannel,
        status_indicator: AtomicCounter,
    ) -> Result<Arc<SendChannelEndpoint>> {
        let _ = req_provider;
        #[cfg(feature = "dpdk")]
        if req_provider == "dpdk" {
            let rt = Arc::clone(self.dpdk_runtime.as_ref().expect("validated dpdk_runtime"));
            let port_id = requested_bypass_port_id(udp, rt.config().port_id)?;
            rt.ensure_single_port(port_id)?;
            let wire_mtu = self.prepare_bypass_wire_mtu(
                udp,
                rt.config().mtu,
                rt.effective_mtu(),
                rt.config().src_ipv4,
                "DPDK",
            )?;
            let req_local = requested_send_local_addr(udp, rt.config().src_ipv4);
            let tos = if udp.socket_tos >= 0 { udp.socket_tos as u8 } else { 0 };
            let transport = rt.create_send_transport(
                req_local,
                wire_mtu,
                tos,
                udp.multicast_ttl.unwrap_or(64),
                self.ctx.sender_cpu_affinity(),
                &mut self.counters_manager,
                Some(self.system_counters.get(aeron_common::counters::SYSTEM_COUNTER_ID_BYTES_SENT)),
            )?;
            return self.send_endpoint_with_transport(udp.clone(), status_indicator, transport);
        }
        #[cfg(feature = "efvi")]
        if req_provider == "efvi" {
            let rt = Arc::clone(self.efvi_runtime.as_ref().expect("validated efvi_runtime"));
            let port_id = requested_bypass_port_id(udp, rt.config().port_id)?;
            rt.ensure_single_port(port_id)?;
            let wire_mtu = self.prepare_bypass_wire_mtu(
                udp,
                rt.config().mtu,
                rt.effective_mtu(),
                rt.config().src_ipv4,
                "EF_VI",
            )?;
            let req_local = requested_send_local_addr(udp, rt.config().src_ipv4);
            let tos = if udp.socket_tos >= 0 { udp.socket_tos as u8 } else { 0 };
            let transport = rt.create_send_transport(
                req_local,
                wire_mtu,
                tos,
                udp.multicast_ttl.unwrap_or(64),
                self.ctx.sender_cpu_affinity(),
                &mut self.counters_manager,
                Some(self.system_counters.get(aeron_common::counters::SYSTEM_COUNTER_ID_BYTES_SENT)),
            )?;
            return self.send_endpoint_with_transport(udp.clone(), status_indicator, transport);
        }
        #[cfg(feature = "vma")]
        if req_provider == "vma" {
            let rt = Arc::clone(self.vma_runtime.as_ref().expect("validated vma_runtime"));
            let port_id = requested_bypass_port_id(udp, rt.config().port_id)?;
            rt.ensure_single_port(port_id)?;
            let wire_mtu = self.prepare_bypass_wire_mtu(
                udp,
                rt.config().mtu,
                rt.effective_mtu(),
                rt.config().src_ipv4,
                "VMA",
            )?;
            let req_local = requested_send_local_addr(udp, rt.config().src_ipv4);
            let transport = rt.create_transport_with_counters(
                req_local,
                wire_mtu,
                udp.socket_tos,
                Some(self.system_counters.get(aeron_common::counters::SYSTEM_COUNTER_ID_BYTES_SENT)),
                None,
            )?;
            return self.send_endpoint_with_transport(udp.clone(), status_indicator, transport);
        }
        #[cfg(target_os = "linux")]
        if req_provider == "udp-gso" {
            let udp_with_defaults = self.udp_with_socket_buf_defaults(udp);
            let transport = crate::transport::create_udp_gso_send_transport(
                &udp_with_defaults,
                self.ctx.mtu_length(),
            )?;
            return self.send_endpoint_with_transport(
                udp_with_defaults,
                status_indicator,
                transport,
            );
        }
        if req_provider != "udp" {
            return Err(AeronError::InvalidChannel(format!(
                "unsupported send transport provider '{req_provider}'"
            )));
        }
        let udp_with_defaults = self.udp_with_socket_buf_defaults(udp);
        SendChannelEndpoint::new(
            udp_with_defaults,
            status_indicator,
            &mut self.counters_manager,
            self.system_counters
                .get(aeron_common::counters::SYSTEM_COUNTER_ID_BYTES_SENT),
            self.system_counters
                .get(aeron_common::counters::SYSTEM_COUNTER_ID_SHORT_SENDS),
            self.system_counters
                .get(aeron_common::counters::SYSTEM_COUNTER_ID_INVALID_PACKETS),
            self.ctx.send_loss_generator().cloned(),
            Arc::clone(&self.interceptors.outgoing),
            Arc::clone(&self.interceptors.incoming),
            Arc::clone(&self.nano_clock),
        )
    }

    fn resolve_receive_endpoint(
        &mut self,
        udp: &UdpChannel,
    ) -> Result<(Arc<ReceiveChannelEndpoint>, bool)> {
        let req_provider = self.resolve_transport_provider(udp)?;
        if !udp.has_explicit_endpoint && !udp.has_explicit_control {
            if let Some(tag) = udp.tag_id {
                if let Some(existing) = self
                    .receive_endpoints
                    .iter()
                    .find(|ep| ep.udp_channel.tag_id == Some(tag))
                {
                    if existing.transport_name() != req_provider {
                        return Err(AeronError::InvalidChannel(format!(
                            "cannot mix transport={} and transport={} on receive channel {}",
                            existing.transport_name(),
                            req_provider,
                            udp.uri_str
                        )));
                    }
                    if existing.udp_channel.ats_enabled != udp.ats_enabled {
                        return Err(AeronError::InvalidChannel(format!(
                            "cannot mix ats={} and ats={} on receive channel {}",
                            existing.udp_channel.ats_enabled, udp.ats_enabled, udp.uri_str
                        )));
                    }
                    return Ok((Arc::clone(existing), false));
                }
                return Err(AeronError::InvalidChannel(format!(
                    "no existing receive channel found for tag={tag}: {}",
                    udp.uri_str
                )));
            }
        }

        if let Some(existing) = self.receive_endpoints.iter().find(|ep| {
            ep.canonical_form() == udp.canonical_form
                || (!ep.udp_channel.is_multicast
                    && !udp.is_multicast
                    && !ep.udp_channel.has_explicit_control
                    && !udp.has_explicit_control
                    && udp.remote_data.port() != 0
                    && ep.local_address == udp.remote_data)
        }) {
            if existing
                .udp_channel
                .transport_provider
                .as_deref()
                .unwrap_or_else(|| self.ctx.default_transport_provider())
                != req_provider
            {
                return Err(AeronError::InvalidChannel(format!(
                    "cannot mix transport={} on receive channel {}",
                    req_provider, udp.uri_str
                )));
            }
            if existing.udp_channel.ats_enabled != udp.ats_enabled {
                return Err(AeronError::InvalidChannel(format!(
                    "cannot mix ats={} and ats={} on receive channel {}",
                    existing.udp_channel.ats_enabled, udp.ats_enabled, udp.uri_str
                )));
            }
            return Ok((Arc::clone(existing), false));
        }

        let status_key = encode_channel_endpoint_status_key(&udp.uri_str);
        let status_indicator = self.counters_manager.new_counter(
            DRIVER_RECEIVE_CHANNEL_STATUS_TYPE_ID,
            &status_key,
            &format!("{RECEIVE_CHANNEL_STATUS_NAME}: {}", udp.uri_str),
        )?;
        let ep = self.build_receive_endpoint(req_provider, udp, status_indicator)?;
        ep.set_error_handler(Arc::clone(self.ctx.error_handler()));
        self.interceptors
            .notify_transport(&ep.metadata, NotificationType::Add);
        self.receive_endpoints.push(Arc::clone(&ep));
        self.receiver_proxy
            .offer(ReceiverCommand::RegisterReceiveChannelEndpoint(Arc::clone(
                &ep,
            )))?;
        Ok((ep, true))
    }

    fn build_bypass_receive_transport(
        &mut self,
        req_provider: &str,
        udp: &UdpChannel,
    ) -> Result<(Box<dyn Transport>, std::net::SocketAddr)> {
        let _ = udp;
        #[cfg(feature = "dpdk")]
        if req_provider == "dpdk" {
            let rt = Arc::clone(self.dpdk_runtime.as_ref().ok_or_else(|| {
                AeronError::InvalidChannel(
                    "dpdk transport selected without initialized DPDK runtime".into(),
                )
            })?);
            let port_id = requested_bypass_port_id(udp, rt.config().port_id)?;
            rt.ensure_single_port(port_id)?;
            let wire_mtu = self.prepare_bypass_wire_mtu(
                udp,
                rt.config().mtu,
                rt.effective_mtu(),
                rt.config().src_ipv4,
                "DPDK",
            )?;
            let req_local = requested_receive_local_addr(udp, rt.config().src_ipv4);
            let t = rt.create_receive_transport(
                req_local,
                wire_mtu,
                udp.multicast_ttl.unwrap_or(64),
                self.ctx.receiver_cpu_affinity(),
                &mut self.counters_manager,
                None,
            )?;
            let addr = t.local_addr();
            return Ok((t, addr));
        }
        #[cfg(feature = "efvi")]
        if req_provider == "efvi" {
            let rt = Arc::clone(self.efvi_runtime.as_ref().ok_or_else(|| {
                AeronError::InvalidChannel(
                    "efvi transport selected without initialized EF_VI runtime".into(),
                )
            })?);
            let port_id = requested_bypass_port_id(udp, rt.config().port_id)?;
            rt.ensure_single_port(port_id)?;
            let wire_mtu = self.prepare_bypass_wire_mtu(
                udp,
                rt.config().mtu,
                rt.effective_mtu(),
                rt.config().src_ipv4,
                "EF_VI",
            )?;
            let req_local = requested_receive_local_addr(udp, rt.config().src_ipv4);
            let t = rt.create_receive_transport(
                req_local,
                wire_mtu,
                udp.multicast_ttl.unwrap_or(64),
                self.ctx.receiver_cpu_affinity(),
                &mut self.counters_manager,
                None,
            )?;
            let addr = t.local_addr();
            return Ok((t, addr));
        }
        #[cfg(feature = "vma")]
        if req_provider == "vma" {
            let rt = Arc::clone(self.vma_runtime.as_ref().ok_or_else(|| {
                AeronError::InvalidChannel(
                    "vma transport selected without initialized VMA runtime".into(),
                )
            })?);
            let port_id = requested_bypass_port_id(udp, rt.config().port_id)?;
            rt.ensure_single_port(port_id)?;
            let wire_mtu = self.prepare_bypass_wire_mtu(
                udp,
                rt.config().mtu,
                rt.effective_mtu(),
                rt.config().src_ipv4,
                "VMA",
            )?;
            let req_local = requested_receive_local_addr(udp, rt.config().src_ipv4);
            let t = rt.create_transport_with_counters(
                req_local,
                wire_mtu,
                udp.socket_tos,
                None,
                None,
            )?;
            let addr = t.local_addr();
            return Ok((t, addr));
        }
        #[cfg(target_os = "linux")]
        if req_provider == "udp-gso" {
            let udp_with_defaults = self.udp_with_socket_buf_defaults(udp);
            let t = crate::transport::create_udp_gso_receive_transport(
                &udp_with_defaults,
                self.ctx.mtu_length(),
            )?;
            let addr = t.local_addr();
            return Ok((t, addr));
        }
        Err(AeronError::InvalidChannel(format!(
            "unsupported receive transport provider '{req_provider}'"
        )))
    }

    fn bypass_provider_local_addr(&self, req_provider: &str) -> Option<std::net::SocketAddr> {
        let _ = req_provider;
        #[cfg(feature = "dpdk")]
        if req_provider == "dpdk" {
            return self.dpdk_runtime.as_ref().map(|rt| {
                std::net::SocketAddr::V4(std::net::SocketAddrV4::new(rt.config().src_ipv4, 0))
            });
        }
        #[cfg(feature = "efvi")]
        if req_provider == "efvi" {
            return self.efvi_runtime.as_ref().map(|rt| {
                std::net::SocketAddr::V4(std::net::SocketAddrV4::new(rt.config().src_ipv4, 0))
            });
        }
        #[cfg(feature = "vma")]
        if req_provider == "vma" {
            return self.vma_runtime.as_ref().map(|rt| {
                std::net::SocketAddr::V4(std::net::SocketAddrV4::new(rt.config().src_ipv4, 0))
            });
        }
        None
    }

    fn validate_bypass_channel_for_provider(
        &self,
        req_provider: &str,
        udp: &UdpChannel,
    ) -> Result<()> {
        let _ = udp;
        #[cfg(feature = "dpdk")]
        if req_provider == "dpdk" {
            let rt = self.dpdk_runtime.as_ref().ok_or_else(|| {
                AeronError::InvalidChannel(
                    "dpdk transport selected without initialized DPDK runtime".into(),
                )
            })?;
            let port_id = requested_bypass_port_id(udp, rt.config().port_id)?;
            rt.ensure_single_port(port_id)?;
            let req_mtu = requested_channel_mtu(udp, self.ctx.mtu_length().min(rt.config().mtu))?;
            let _ = validate_bypass_interface_and_mtu(
                udp,
                req_mtu,
                rt.effective_mtu(),
                rt.config().src_ipv4,
                "DPDK",
            )?;
            return Ok(());
        }
        #[cfg(feature = "efvi")]
        if req_provider == "efvi" {
            let rt = self.efvi_runtime.as_ref().ok_or_else(|| {
                AeronError::InvalidChannel(
                    "efvi transport selected without initialized EF_VI runtime".into(),
                )
            })?;
            let port_id = requested_bypass_port_id(udp, rt.config().port_id)?;
            rt.ensure_single_port(port_id)?;
            let req_mtu = requested_channel_mtu(udp, self.ctx.mtu_length().min(rt.config().mtu))?;
            let _ = validate_bypass_interface_and_mtu(
                udp,
                req_mtu,
                rt.effective_mtu(),
                rt.config().src_ipv4,
                "EF_VI",
            )?;
            return Ok(());
        }
        #[cfg(feature = "vma")]
        if req_provider == "vma" {
            let rt = self.vma_runtime.as_ref().ok_or_else(|| {
                AeronError::InvalidChannel(
                    "vma transport selected without initialized VMA runtime".into(),
                )
            })?;
            let port_id = requested_bypass_port_id(udp, rt.config().port_id)?;
            rt.ensure_single_port(port_id)?;
            let req_mtu = requested_channel_mtu(udp, self.ctx.mtu_length().min(rt.config().mtu))?;
            let _ = validate_bypass_interface_and_mtu(
                udp,
                req_mtu,
                rt.effective_mtu(),
                rt.config().src_ipv4,
                "VMA",
            )?;
            return Ok(());
        }
        let _ = req_provider;
        Ok(())
    }

    fn build_receive_endpoint(
        &mut self,
        req_provider: &'static str,
        udp: &UdpChannel,
        status_indicator: AtomicCounter,
    ) -> Result<Arc<ReceiveChannelEndpoint>> {
        if matches!(req_provider, "dpdk" | "efvi" | "vma" | "udp-gso") {
            let is_mds = udp.is_manual_control_mode() && !udp.has_explicit_endpoint;
            let (transport_opt, local_address) = if is_mds {
                self.validate_bypass_channel_for_provider(req_provider, udp)?;
                let dummy = self.bypass_provider_local_addr(req_provider).unwrap_or_else(|| {
                    std::net::SocketAddr::new(
                        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                        0,
                    )
                });
                (None, dummy)
            } else {
                let (t, addr) = self.build_bypass_receive_transport(req_provider, udp)?;
                (Some(t), addr)
            };
            return ReceiveChannelEndpoint::new_with_transport_named(
                udp.clone(),
                status_indicator,
                &mut self.counters_manager,
                transport_opt,
                local_address,
                req_provider,
                self.system_counters
                    .get(aeron_common::counters::SYSTEM_COUNTER_ID_BYTES_RECEIVED),
                self.system_counters
                    .get(aeron_common::counters::SYSTEM_COUNTER_ID_INVALID_PACKETS),
                self.ctx.receive_loss_generator().cloned(),
                Arc::clone(&self.interceptors.outgoing),
                Arc::clone(&self.interceptors.incoming),
                Arc::clone(&self.nano_clock),
            );
        }
        if req_provider != "udp" {
            return Err(AeronError::InvalidChannel(format!(
                "unsupported receive transport provider '{req_provider}'"
            )));
        }
        let udp_with_defaults = self.udp_with_socket_buf_defaults(udp);
        ReceiveChannelEndpoint::new(
            udp_with_defaults,
            status_indicator,
            &mut self.counters_manager,
            self.system_counters
                .get(aeron_common::counters::SYSTEM_COUNTER_ID_BYTES_RECEIVED),
            self.system_counters
                .get(aeron_common::counters::SYSTEM_COUNTER_ID_INVALID_PACKETS),
            self.ctx.receive_loss_generator().cloned(),
            Arc::clone(&self.interceptors.outgoing),
            Arc::clone(&self.interceptors.incoming),
            Arc::clone(&self.nano_clock),
        )
    }

    fn free_raw_log(&self, mut raw_log: MappedRawLog) {
        if raw_log.free_file().is_err() {
            self.system_counters
                .get(SYSTEM_COUNTER_ID_FREE_FAILS)
                .increment_ordered();
        }
    }

    fn parse_udp_channel(&self, uri: &str, is_destination: bool) -> Result<UdpChannel> {
        const NAME_RESOLVER_THRESHOLD_NS: i64 = 1_000_000_000;
        let start_ns = self.nano_clock.nano_time();
        let res = if is_destination {
            UdpChannel::parse_destination(uri)
        } else {
            UdpChannel::parse(uri)
        };
        let elapsed_ns = self.nano_clock.nano_time().saturating_sub(start_ns);
        self.system_counters
            .get(SYSTEM_COUNTER_ID_NAME_RESOLVER_MAX_TIME)
            .propose_max_ordered(elapsed_ns);
        if elapsed_ns > NAME_RESOLVER_THRESHOLD_NS {
            self.system_counters
                .get(SYSTEM_COUNTER_ID_NAME_RESOLVER_TIME_THRESHOLD_EXCEEDED)
                .increment_ordered();
        }
        res
    }

    fn add_network_publication(
        &mut self,
        msg: PublicationMessage,
        uri: &ChannelUri,
        is_exclusive: bool,
        now_ns: i64,
    ) -> Result<()> {
        let mut udp = self.parse_udp_channel(&msg.channel, false)?;
        self.resolve_ats_enabled(&mut udp)?;
        let mut params = parse_network_publication_params(uri, &self.ctx)?;
        let requested_session_id = self.resolve_optional_session_id(uri)?;
        if params.has_position && !is_exclusive {
            return Err(AeronError::InvalidChannel(
                "initial-term-id/term-id/term-offset requires an exclusive publication".into(),
            ));
        }
        let (endpoint, _) = self.resolve_send_endpoint(&udp)?;
        if is_exclusive {
            if let Some(req_sid) = requested_session_id {
                if self.network_publications.iter().any(|m| {
                    m.pub_obj.state == NetworkPublicationState::Active
                        && Arc::ptr_eq(&m.pub_obj.endpoint, &endpoint)
                        && m.pub_obj.shared.stream_id == msg.stream_id
                        && m.pub_obj.shared.session_id == req_sid
                }) {
                    return Err(AeronError::InvalidChannel(format!(
                        "session-id {req_sid} already in use on endpoint stream {}",
                        msg.stream_id
                    )));
                }
            }
        }
        if endpoint.transport_name() != "udp" || udp.ats_enabled {
            let max_frame_budget = endpoint
                .mtu()
                .saturating_sub(if udp.ats_enabled { 64 } else { 0 })
                & !(FRAME_ALIGNMENT - 1);
            let clamped = max_frame_budget.max(DATA_HEADER_LENGTH);
            if params.mtu_length > clamped {
                params.mtu_length = clamped;
            }
        }

        if !is_exclusive {
            if let Some(existing) = self.network_publications.iter_mut().find(|m| {
                !m.pub_obj.shared.is_exclusive
                    && m.pub_obj.state == NetworkPublicationState::Active
                    && Arc::ptr_eq(&m.pub_obj.endpoint, &endpoint)
                    && m.pub_obj.shared.stream_id == msg.stream_id
                    && (requested_session_id.is_none()
                        || requested_session_id == Some(m.pub_obj.shared.session_id))
            }) {
                existing.pub_obj.ref_count += 1;
                let reg_id = existing.pub_obj.shared.registration_id;
                let session_id = existing.pub_obj.shared.session_id;
                let stream_id = existing.pub_obj.shared.stream_id;
                let pub_lmt_id = existing.pub_obj.shared.pub_limit.id();
                let chan_status_id = endpoint.status_indicator.id();
                let file_name = existing.pub_obj.shared.raw_log.file_name().to_string();

                self.client_pub_refs.push(ClientPublicationRef {
                    client_id: msg.client_id,
                    registration_id: msg.correlation_id,
                    publication_registration_id: reg_id,
                    is_ipc: false,
                });
                self.client_proxy.on_publication_ready(
                    msg.correlation_id,
                    reg_id,
                    session_id,
                    stream_id,
                    pub_lmt_id,
                    chan_status_id,
                    &file_name,
                    false,
                );
                return Ok(());
            }
        }

        let session_id = self.allocate_session_id(msg.stream_id, requested_session_id);
        let registration_id = msg.correlation_id;
        let flow_control = create_flow_control(&udp, self.ctx.flow_control_receiver_timeout_ns())?;

        let key = encode_stream_position_key(registration_id, session_id, msg.stream_id, &msg.channel);
        let pos_name = if is_exclusive {
            PUBLISHER_POSITION_NAME_EXCLUSIVE
        } else {
            PUBLISHER_POSITION_NAME_CONCURRENT
        };
        let pub_pos = self.counters_manager.new_counter(
            DRIVER_PUBLISHER_POSITION_TYPE_ID,
            &key,
            &format!("{pos_name}: {registration_id} {session_id} {} {}", msg.stream_id, msg.channel),
        )?;
        let pub_limit = self.counters_manager.new_counter(
            DRIVER_PUBLISHER_LIMIT_TYPE_ID,
            &key,
            &format!("{PUBLISHER_LIMIT_NAME}: {registration_id} {session_id} {} {}", msg.stream_id, msg.channel),
        )?;
        let snd_pos = self.counters_manager.new_counter(
            DRIVER_SENDER_POSITION_TYPE_ID,
            &key,
            &format!("{SENDER_POSITION_NAME}: {registration_id} {session_id} {} {}", msg.stream_id, msg.channel),
        )?;
        let snd_limit = self.counters_manager.new_counter(
            DRIVER_SENDER_LIMIT_TYPE_ID,
            &key,
            &format!("{SENDER_LIMIT_NAME}: {registration_id} {session_id} {} {}", msg.stream_id, msg.channel),
        )?;
        let snd_bpe = self.counters_manager.new_counter(
            DRIVER_SENDER_BPE_TYPE_ID,
            &key,
            &format!("{SENDER_BPE_NAME}: {registration_id} {session_id} {} {}", msg.stream_id, msg.channel),
        )?;
        let snd_naks_received = self.counters_manager.new_counter(
            DRIVER_SENDER_NAKS_RECEIVED_TYPE_ID,
            &key,
            &format!("{SENDER_NAKS_RECEIVED_NAME}: {registration_id} {session_id} {} {}", msg.stream_id, msg.channel),
        )?;

        let raw_log =
            self.log_factory
                .new_publication(registration_id, params.term_length, params.is_sparse)?;
        let file_name = raw_log.file_name().to_string();

        let (mut conductor_pub, sender_pub) = NetworkPublicationConductor::create_pair(
            registration_id,
            msg.channel.clone(),
            Arc::clone(&endpoint),
            flow_control,
            &self.ctx,
            session_id,
            msg.stream_id,
            pub_pos,
            pub_limit,
            snd_pos,
            snd_limit,
            snd_bpe,
            snd_naks_received,
            raw_log,
            is_exclusive,
            &params,
            &self.system_counters,
            now_ns,
        );

        let spy_join_pos = conductor_pub.shared.snd_pos.get();
        let mut spy_notifications = Vec::new();
        for sub in &mut self.subscriptions {
            if sub.is_spy
                && sub.stream_id == msg.stream_id
                && (sub.session_id.is_none() || sub.session_id == Some(session_id))
                && spy_matches_endpoint(&sub.spy_channel, &endpoint)
            {
                let sub_key = encode_stream_position_key(
                    registration_id,
                    session_id,
                    msg.stream_id,
                    &sub.channel,
                );
                let sub_pos = self.counters_manager.new_counter(
                    DRIVER_SUBSCRIPTION_POSITION_TYPE_ID,
                    &sub_key,
                    &format!(
                        "{SUBSCRIPTION_POSITION_NAME}: {registration_id} {session_id} {} {}",
                        msg.stream_id, sub.channel
                    ),
                )?;
                sub_pos.set_ordered(spy_join_pos);
                let sub_pos_id = sub_pos.id();
                let _ = self
                    .counters_manager
                    .set_counter_owner_id(sub_pos_id, sub.client_id);
                let _ = self
                    .counters_manager
                    .set_counter_registration_id(sub_pos_id, sub.registration_id);
                conductor_pub.add_spy(
                    SubscriberPosition::new(
                        sub.registration_id,
                        sub_pos,
                        sub.is_tether,
                        sub.is_rejoin,
                        now_ns,
                    )
                    .with_untethered_timeouts(
                        sub.untethered_window_limit_timeout_ns,
                        sub.untethered_linger_timeout_ns,
                        sub.untethered_resting_timeout_ns,
                    ),
                );
                spy_notifications.push((sub.registration_id, sub_pos_id));
            }
        }

        let pub_limit_id = conductor_pub.shared.pub_limit.id();
        let pub_init_tid = conductor_pub.shared.initial_term_id;
        let chan_status_id = endpoint.status_indicator.id();
        let source_identity = endpoint.local_address.to_string();

        self.interceptors.notify_publication(
            &endpoint.metadata,
            session_id,
            msg.stream_id,
            pub_init_tid,
            NotificationType::Add,
        );

        self.sender_proxy
            .offer(SenderCommand::RegisterPublication(Box::new(sender_pub)))?;

        if params.is_response && params.response_correlation_id != NULL_VALUE_I64 {
            if let Some(target_img) = self
                .publication_images
                .iter()
                .find(|m| m.img_obj.shared.correlation_id == params.response_correlation_id)
            {
                let dest_addr = target_img.img_obj.control_address;
                let _ = self.sender_proxy.offer(SenderCommand::AddDestination {
                    endpoint: Arc::clone(&endpoint),
                    registration_id,
                    address: dest_addr,
                });
                let rsp = ResponseSetupFrame {
                    session_id: target_img.img_obj.shared.session_id,
                    stream_id: target_img.img_obj.shared.stream_id,
                    response_session_id: session_id,
                };
                let mut rsp_buf = [0u8; RSP_SETUP_HEADER_LENGTH];
                rsp.encode(&mut rsp_buf);
                let _ = endpoint.send_to_addr(&rsp_buf, dest_addr);
            }
        }

        self.network_publications.push(ManagedNetworkPublication {
            pub_obj: conductor_pub,
            unavailable_sent: false,
            free_counters_pending: false,
        });
        self.client_pub_refs.push(ClientPublicationRef {
            client_id: msg.client_id,
            registration_id: msg.correlation_id,
            publication_registration_id: registration_id,
            is_ipc: false,
        });

        self.client_proxy.on_publication_ready(
            msg.correlation_id,
            registration_id,
            session_id,
            msg.stream_id,
            pub_limit_id,
            chan_status_id,
            &file_name,
            is_exclusive,
        );

        for (sub_reg_id, sub_pos_id) in spy_notifications {
            self.client_proxy.on_available_image(
                registration_id,
                session_id,
                msg.stream_id,
                sub_reg_id,
                sub_pos_id,
                &file_name,
                &source_identity,
            );
        }

        Ok(())
    }

    fn on_remove_publication(&mut self, msg: RemovePublicationMessage, now_ns: i64) -> Result<()> {
        if let Some(pos) = self.client_pub_refs.iter().position(|r| {
            r.client_id == msg.client_id
                && (r.registration_id == msg.registration_id
                    || r.publication_registration_id == msg.registration_id)
        }) {
            let pref = self.client_pub_refs.swap_remove(pos);
            self.decrement_pub_ref(
                pref.publication_registration_id,
                pref.is_ipc,
                msg.revoke,
                now_ns,
            );
        } else if !self
            .client_pub_refs
            .iter()
            .any(|r| r.publication_registration_id == msg.registration_id)
        {
            // Fallback search if registration_id refers directly to publication with no client refs
            self.decrement_pub_ref(msg.registration_id, true, msg.revoke, now_ns);
            self.decrement_pub_ref(msg.registration_id, false, msg.revoke, now_ns);
        }

        self.client_proxy.on_operation_succeeded(msg.correlation_id);
        Ok(())
    }

    fn decrement_pub_ref(&mut self, reg_id: i64, is_ipc: bool, revoke: bool, now_ns: i64) {
        if is_ipc {
            if let Some(m) = self
                .ipc_publications
                .iter_mut()
                .find(|m| m.pub_obj.registration_id == reg_id)
            {
                m.pub_obj.dec_ref(revoke, now_ns);
            }
        } else if let Some(m) = self
            .network_publications
            .iter_mut()
            .find(|m| m.pub_obj.shared.registration_id == reg_id)
        {
            if m.pub_obj.dec_ref(revoke, now_ns) {
                let _ = self.sender_proxy.offer(SenderCommand::RemovePublication {
                    registration_id: reg_id,
                    revoke,
                });
            }
        }
    }

    fn on_add_subscription(&mut self, msg: SubscriptionMessage, now_ns: i64) -> Result<()> {
        let uri = ChannelUri::parse(&msg.channel)?;
        validate_subscription_position_params(&uri)?;
        let mut sub_params = parse_subscription_params(&uri, &self.ctx)?;
        if let Some(resolved_sid) = self.resolve_optional_session_id(&uri)? {
            sub_params.session_id = Some(resolved_sid);
        }
        let registration_id = msg.correlation_id;

        if uri.is_spy() {
            if has_ats_param(&uri) {
                return Err(AeronError::InvalidChannel(
                    "ats channel parameter is not supported on spy channels".into(),
                ));
            }
            let mut inner_uri = uri.clone();
            inner_uri.set_prefix("")?;
            let spy_udp = self.parse_udp_channel(&inner_uri.to_string(), false)?;

            let sub_link = SubscriptionLink {
                registration_id,
                client_id: msg.client_id,
                stream_id: msg.stream_id,
                channel: msg.channel.clone(),
                session_id: sub_params.session_id,
                is_ipc: false,
                is_spy: true,
                is_tether: sub_params.is_tether,
                is_rejoin: sub_params.is_rejoin,
                is_reliable: sub_params.is_reliable,
                is_sparse: sub_params.is_sparse,
                group_tag: sub_params.group_tag,
                tag_id: sub_params.tag_id,
                is_response: false,
                response_correlation_id: NULL_VALUE_I64,
                nak_delay_ns: None,
                untethered_window_limit_timeout_ns: sub_params.untethered_window_limit_timeout_ns,
                untethered_linger_timeout_ns: sub_params.untethered_linger_timeout_ns,
                untethered_resting_timeout_ns: sub_params.untethered_resting_timeout_ns,
                endpoint: None,
                spy_channel: Some(spy_udp),
            };

            self.client_proxy
                .on_subscription_ready(msg.correlation_id, ChannelEndpointStatus::NO_ID_ALLOCATED);

            let mut spy_images = Vec::new();
            for m in &mut self.network_publications {
                let p = &mut m.pub_obj;
                if p.state == NetworkPublicationState::Active
                    && p.shared.stream_id == sub_link.stream_id
                    && (sub_link.session_id.is_none()
                        || sub_link.session_id == Some(p.shared.session_id))
                    && spy_matches_endpoint(&sub_link.spy_channel, &p.endpoint)
                {
                    let pub_reg = p.shared.registration_id;
                    let pub_sid = p.shared.session_id;
                    let sub_key = encode_stream_position_key(
                        pub_reg,
                        pub_sid,
                        sub_link.stream_id,
                        &sub_link.channel,
                    );
                    let sub_pos = self.counters_manager.new_counter(
                        DRIVER_SUBSCRIPTION_POSITION_TYPE_ID,
                        &sub_key,
                        &format!(
                            "{SUBSCRIPTION_POSITION_NAME}: {pub_reg} {pub_sid} {} {}",
                            sub_link.stream_id, sub_link.channel
                        ),
                    )?;
                    sub_pos.set_ordered(p.shared.snd_pos.get());
                    let sub_pos_id = sub_pos.id();
                    let _ = self
                        .counters_manager
                        .set_counter_owner_id(sub_pos_id, sub_link.client_id);
                    let _ = self
                        .counters_manager
                        .set_counter_registration_id(sub_pos_id, sub_link.registration_id);
                    p.add_spy(
                        SubscriberPosition::new(
                            sub_link.registration_id,
                            sub_pos,
                            sub_link.is_tether,
                            sub_link.is_rejoin,
                            now_ns,
                        )
                        .with_untethered_timeouts(
                            sub_link.untethered_window_limit_timeout_ns,
                            sub_link.untethered_linger_timeout_ns,
                            sub_link.untethered_resting_timeout_ns,
                        ),
                    );
                    spy_images.push((
                        pub_reg,
                        pub_sid,
                        sub_link.stream_id,
                        sub_pos_id,
                        p.shared.raw_log.file_name().to_string(),
                        p.endpoint.local_address.to_string(),
                    ));
                }
            }

            self.subscriptions.push(sub_link);
            for (pub_reg, pub_sid, stid, pos_id, fname, src) in spy_images {
                self.client_proxy.on_available_image(
                    pub_reg,
                    pub_sid,
                    stid,
                    registration_id,
                    pos_id,
                    &fname,
                    &src,
                );
            }
            return Ok(());
        }

        if uri.is_ipc() {
            if has_ats_param(&uri) {
                return Err(AeronError::InvalidChannel(
                    "ats channel parameter is not supported on IPC channels".into(),
                ));
            }
            let sub_link = SubscriptionLink {
                registration_id,
                client_id: msg.client_id,
                stream_id: msg.stream_id,
                channel: msg.channel.clone(),
                session_id: sub_params.session_id,
                is_ipc: true,
                is_spy: false,
                is_tether: sub_params.is_tether,
                is_rejoin: sub_params.is_rejoin,
                is_reliable: sub_params.is_reliable,
                is_sparse: sub_params.is_sparse,
                group_tag: sub_params.group_tag,
                tag_id: sub_params.tag_id,
                is_response: false,
                response_correlation_id: NULL_VALUE_I64,
                nak_delay_ns: None,
                untethered_window_limit_timeout_ns: sub_params.untethered_window_limit_timeout_ns,
                untethered_linger_timeout_ns: sub_params.untethered_linger_timeout_ns,
                untethered_resting_timeout_ns: sub_params.untethered_resting_timeout_ns,
                endpoint: None,
                spy_channel: None,
            };

            self.client_proxy
                .on_subscription_ready(msg.correlation_id, ChannelEndpointStatus::NO_ID_ALLOCATED);

            let mut ipc_images = Vec::new();
            for m in &mut self.ipc_publications {
                let p = &mut m.pub_obj;
                if p.state == IpcPublicationState::Active
                    && p.stream_id == sub_link.stream_id
                    && (sub_link.session_id.is_none() || sub_link.session_id == Some(p.session_id))
                {
                    let pub_reg = p.registration_id;
                    let pub_sid = p.session_id;
                    let sub_key = encode_stream_position_key(
                        pub_reg,
                        pub_sid,
                        sub_link.stream_id,
                        &sub_link.channel,
                    );
                    let sub_pos = self.counters_manager.new_counter(
                        DRIVER_SUBSCRIPTION_POSITION_TYPE_ID,
                        &sub_key,
                        &format!(
                            "{SUBSCRIPTION_POSITION_NAME}: {pub_reg} {pub_sid} {} {}",
                            sub_link.stream_id, sub_link.channel
                        ),
                    )?;
                    sub_pos.set_ordered(p.join_position());
                    let sub_pos_id = sub_pos.id();
                    let _ = self
                        .counters_manager
                        .set_counter_owner_id(sub_pos_id, sub_link.client_id);
                    let _ = self
                        .counters_manager
                        .set_counter_registration_id(sub_pos_id, sub_link.registration_id);
                    p.add_subscriber(
                        SubscriberPosition::new(
                            sub_link.registration_id,
                            sub_pos,
                            sub_link.is_tether,
                            sub_link.is_rejoin,
                            now_ns,
                        )
                        .with_untethered_timeouts(
                            sub_link.untethered_window_limit_timeout_ns,
                            sub_link.untethered_linger_timeout_ns,
                            sub_link.untethered_resting_timeout_ns,
                        ),
                    );
                    ipc_images.push((
                        pub_reg,
                        pub_sid,
                        sub_link.stream_id,
                        sub_pos_id,
                        p.raw_log.file_name().to_string(),
                    ));
                }
            }

            self.subscriptions.push(sub_link);
            for (pub_reg, pub_sid, stid, pos_id, fname) in ipc_images {
                self.client_proxy.on_available_image(
                    pub_reg,
                    pub_sid,
                    stid,
                    registration_id,
                    pos_id,
                    &fname,
                    "ipc",
                );
            }
            return Ok(());
        }

        // UDP Subscription
        let mut udp = self.parse_udp_channel(&msg.channel, false)?;
        self.resolve_ats_enabled(&mut udp)?;
        let (endpoint, _) = self.resolve_receive_endpoint(&udp)?;

        // Upstream #2293 clashing subscription check
        let clashes = self.subscriptions.iter().any(|existing| {
            existing.endpoint.as_ref().is_some_and(|e| Arc::ptr_eq(e, &endpoint))
                && existing.stream_id == msg.stream_id
                && (sub_params.tag_id.is_none() || sub_params.tag_id == existing.tag_id)
                && (existing.is_reliable != sub_params.is_reliable
                    || existing.is_sparse != sub_params.is_sparse
                    || existing.is_rejoin != sub_params.is_rejoin)
        });
        if clashes {
            return Err(AeronError::InvalidChannel(format!(
                "clashing subscription parameters on endpoint={} streamId={}",
                endpoint.canonical_form(),
                msg.stream_id
            )));
        }

        let status_id = endpoint.status_indicator.id();
        self.receiver_proxy.offer(ReceiverCommand::AddSubscription {
            endpoint: Arc::clone(&endpoint),
            stream_id: msg.stream_id,
            session_id: sub_params.session_id,
        })?;

        let sub_link = SubscriptionLink {
            registration_id,
            client_id: msg.client_id,
            stream_id: msg.stream_id,
            channel: msg.channel.clone(),
            session_id: sub_params.session_id,
            is_ipc: false,
            is_spy: false,
            is_tether: sub_params.is_tether,
            is_rejoin: sub_params.is_rejoin,
            is_reliable: sub_params.is_reliable,
            is_sparse: sub_params.is_sparse,
            group_tag: sub_params.group_tag,
            tag_id: sub_params.tag_id,
            is_response: udp.is_response_control_mode(),
            response_correlation_id: sub_params.response_correlation_id,
            nak_delay_ns: udp.nak_delay_ns,
            untethered_window_limit_timeout_ns: sub_params.untethered_window_limit_timeout_ns,
            untethered_linger_timeout_ns: sub_params.untethered_linger_timeout_ns,
            untethered_resting_timeout_ns: sub_params.untethered_resting_timeout_ns,
            endpoint: Some(Arc::clone(&endpoint)),
            spy_channel: None,
        };

        self.client_proxy
            .on_subscription_ready(msg.correlation_id, status_id);

        let mut existing_images = Vec::new();
        for m in &self.publication_images {
            let img = &m.img_obj;
            if img.state == ImageState::Active
                && Arc::ptr_eq(&img.endpoint, &endpoint)
                && img.shared.stream_id == msg.stream_id
                && (sub_link.session_id.is_none()
                    || sub_link.session_id == Some(img.shared.session_id))
            {
                let img_corr = img.shared.correlation_id;
                let img_sid = img.shared.session_id;
                let sub_key = encode_stream_position_key(
                    img_corr,
                    img_sid,
                    msg.stream_id,
                    &sub_link.channel,
                );
                let sub_pos = self.counters_manager.new_counter(
                    DRIVER_SUBSCRIPTION_POSITION_TYPE_ID,
                    &sub_key,
                    &format!(
                        "{SUBSCRIPTION_POSITION_NAME}: {img_corr} {img_sid} {} {}",
                        msg.stream_id, sub_link.channel
                    ),
                )?;
                let join_pos = img.shared.rebuild_position.get().max(0);
                sub_pos.set_ordered(join_pos);
                let sub_pos_id = sub_pos.id();
                let _ = self
                    .counters_manager
                    .set_counter_owner_id(sub_pos_id, sub_link.client_id);
                let _ = self
                    .counters_manager
                    .set_counter_registration_id(sub_pos_id, sub_link.registration_id);
                img.add_subscriber(
                    SubscriberPosition::new(
                        sub_link.registration_id,
                        sub_pos,
                        sub_link.is_tether,
                        sub_link.is_rejoin,
                        now_ns,
                    )
                    .with_untethered_timeouts(
                        sub_link.untethered_window_limit_timeout_ns,
                        sub_link.untethered_linger_timeout_ns,
                        sub_link.untethered_resting_timeout_ns,
                    ),
                );
                existing_images.push((
                    img_corr,
                    img_sid,
                    msg.stream_id,
                    sub_pos_id,
                    img.shared.raw_log.file_name().to_string(),
                    img.shared.source_identity.clone(),
                ));
            }
        }

        self.subscriptions.push(sub_link);
        for (img_corr, img_sid, stid, pos_id, fname, src) in existing_images {
            self.client_proxy.on_available_image(
                img_corr,
                img_sid,
                stid,
                registration_id,
                pos_id,
                &fname,
                &src,
            );
        }

        Ok(())
    }

    fn on_remove_subscription(&mut self, msg: RemoveMessage, _now_ns: i64) -> Result<()> {
        if let Some(pos) = self
            .subscriptions
            .iter()
            .position(|s| s.registration_id == msg.registration_id)
        {
            let sub = self.subscriptions.swap_remove(pos);
            self.cleanup_subscription_link(sub);
        }
        self.client_proxy.on_operation_succeeded(msg.correlation_id);
        Ok(())
    }

    fn cleanup_subscription_link(&mut self, sub: SubscriptionLink) {
        if sub.is_ipc {
            for m in &mut self.ipc_publications {
                if let Some(sp) = m.pub_obj.remove_subscriber(sub.registration_id) {
                    let _ = self.counters_manager.free(sp.position.id());
                }
            }
        } else if sub.is_spy {
            for m in &mut self.network_publications {
                if let Some(sp) = m.pub_obj.remove_spy(sub.registration_id) {
                    let _ = self.counters_manager.free(sp.position.id());
                }
            }
        } else {
            for m in &self.publication_images {
                if let Some(sp) = m.img_obj.remove_subscriber(sub.registration_id) {
                    let _ = self.counters_manager.free(sp.position.id());
                }
            }
            if let Some(ep) = &sub.endpoint {
                let _ = self.receiver_proxy.offer(ReceiverCommand::RemoveSubscription {
                    endpoint: Arc::clone(ep),
                    stream_id: sub.stream_id,
                    session_id: sub.session_id,
                });
                let still_referenced = self
                    .subscriptions
                    .iter()
                    .any(|s| s.endpoint.as_ref().is_some_and(|e| Arc::ptr_eq(e, ep)))
                    || self
                        .publication_images
                        .iter()
                        .any(|m| Arc::ptr_eq(&m.img_obj.endpoint, ep));
                if !still_referenced {
                    self.close_receive_endpoint(ep);
                }
            }
        }
    }

    fn close_receive_endpoint(&mut self, ep: &Arc<ReceiveChannelEndpoint>) {
        if let Some(pos) = self
            .receive_endpoints
            .iter()
            .position(|e| Arc::ptr_eq(e, ep))
        {
            let removed = self.receive_endpoints.swap_remove(pos);
            removed.close();
            self.interceptors
                .notify_transport(&removed.metadata, NotificationType::Remove);
            let _ = self.receiver_proxy.offer(
                ReceiverCommand::CloseReceiveChannelEndpoint(Arc::clone(&removed)),
            );
            let _ = self.counters_manager.free(removed.status_indicator.id());
            if let Some(local_c) = removed.local_sockaddr_counter {
                let _ = self.counters_manager.free(local_c.id());
            }
        }
    }

    fn close_send_endpoint(&mut self, ep: &Arc<SendChannelEndpoint>) {
        if let Some(pos) = self.send_endpoints.iter().position(|e| Arc::ptr_eq(e, ep)) {
            let removed = self.send_endpoints.swap_remove(pos);
            removed.close();
            self.interceptors
                .notify_transport(&removed.metadata, NotificationType::Remove);
            let _ = self
                .sender_proxy
                .offer(SenderCommand::CloseSendChannelEndpoint(Arc::clone(&removed)));
            let _ = self.counters_manager.free(removed.status_indicator.id());
            if let Some(local_c) = removed.local_sockaddr_counter {
                let _ = self.counters_manager.free(local_c.id());
            }
        }
    }

    fn on_client_close(&mut self, client_id: i64, now_ns: i64) {
        if let Some(c) = self.clients.iter_mut().find(|c| c.client_id == client_id) {
            c.closed_by_client = true;
            c.reached_end_of_life = true;
        }
        self.cleanup_client_resources(client_id, now_ns);
    }

    fn cleanup_client_resources(&mut self, client_id: i64, now_ns: i64) {
        let mut removed_pubs = Vec::new();
        let mut i = 0usize;
        while i < self.client_pub_refs.len() {
            if self.client_pub_refs[i].client_id == client_id {
                removed_pubs.push(self.client_pub_refs.swap_remove(i));
            } else {
                i += 1;
            }
        }
        for pref in removed_pubs {
            self.decrement_pub_ref(
                pref.publication_registration_id,
                pref.is_ipc,
                false,
                now_ns,
            );
        }

        let mut removed_subs = Vec::new();
        let mut j = 0usize;
        while j < self.subscriptions.len() {
            if self.subscriptions[j].client_id == client_id {
                removed_subs.push(self.subscriptions.swap_remove(j));
            } else {
                j += 1;
            }
        }
        for sub in removed_subs {
            self.cleanup_subscription_link(sub);
        }

        let mut k = 0usize;
        while k < self.client_counters.len() {
            if self.client_counters[k].client_id == client_id {
                let c = self.client_counters.swap_remove(k);
                let _ = self.counters_manager.free(c.counter_id);
                self.client_proxy
                    .on_unavailable_counter(c.registration_id, c.counter_id);
            } else {
                k += 1;
            }
        }
    }

    fn find_send_endpoint_for_pub(&self, reg_id: i64) -> Option<Arc<SendChannelEndpoint>> {
        let target_id = self
            .client_pub_refs
            .iter()
            .find(|r| r.registration_id == reg_id && !r.is_ipc)
            .map_or(reg_id, |r| r.publication_registration_id);
        self.network_publications
            .iter()
            .find(|m| m.pub_obj.shared.registration_id == target_id)
            .map(|m| Arc::clone(&m.pub_obj.endpoint))
    }

    fn validate_bypass_send_destination(
        &self,
        ep: &SendChannelEndpoint,
        dest: &UdpChannel,
    ) -> Result<()> {
        if let Some(p) = dest.transport_provider.as_deref() {
            if p != ep.transport_name() {
                return Err(AeronError::InvalidChannel(format!(
                    "destination transport={} does not match publication transport={}",
                    p,
                    ep.transport_name()
                )));
            }
        }
        let name = ep.transport_name();
        if !matches!(name, "dpdk" | "efvi" | "vma") {
            return Ok(());
        }
        if !(dest.has_explicit_endpoint || dest.has_explicit_control) || dest.remote_data.port() == 0 {
            return Err(AeronError::InvalidChannel(format!(
                "bypass send destination requires explicit remote endpoint and port: {}",
                dest.uri_str
            )));
        }
        #[cfg(feature = "dpdk")]
        if name == "dpdk" {
            let rt = self.dpdk_runtime.as_ref().ok_or_else(|| {
                AeronError::InvalidChannel("dpdk destination requires active DPDK runtime".into())
            })?;
            let port_id = requested_bypass_port_id(dest, rt.config().port_id)?;
            rt.ensure_single_port(port_id)?;
            let req_mtu = requested_channel_mtu(dest, self.ctx.mtu_length().min(rt.config().mtu))?;
            let _ = validate_bypass_interface_and_mtu(
                dest,
                req_mtu,
                rt.effective_mtu(),
                rt.config().src_ipv4,
                "DPDK",
            )?;
            return Ok(());
        }
        #[cfg(feature = "efvi")]
        if name == "efvi" {
            let rt = self.efvi_runtime.as_ref().ok_or_else(|| {
                AeronError::InvalidChannel("efvi destination requires active EF_VI runtime".into())
            })?;
            let port_id = requested_bypass_port_id(dest, rt.config().port_id)?;
            rt.ensure_single_port(port_id)?;
            let req_mtu = requested_channel_mtu(dest, self.ctx.mtu_length().min(rt.config().mtu))?;
            let _ = validate_bypass_interface_and_mtu(
                dest,
                req_mtu,
                rt.effective_mtu(),
                rt.config().src_ipv4,
                "EF_VI",
            )?;
            return Ok(());
        }
        #[cfg(feature = "vma")]
        if name == "vma" {
            let rt = self.vma_runtime.as_ref().ok_or_else(|| {
                AeronError::InvalidChannel("vma destination requires active VMA runtime".into())
            })?;
            let port_id = requested_bypass_port_id(dest, rt.config().port_id)?;
            rt.ensure_single_port(port_id)?;
            let req_mtu = requested_channel_mtu(dest, self.ctx.mtu_length().min(rt.config().mtu))?;
            let _ = validate_bypass_interface_and_mtu(
                dest,
                req_mtu,
                rt.effective_mtu(),
                rt.config().src_ipv4,
                "VMA",
            )?;
            return Ok(());
        }
        Err(AeronError::InvalidChannel(format!(
            "unsupported bypass destination provider '{name}'"
        )))
    }

    fn resolve_destination_ats(
        &self,
        endpoint_ats: bool,
        dest: &mut UdpChannel,
        kind: &str,
    ) -> Result<()> {
        if dest.ats_param.is_some() {
            self.resolve_ats_enabled(dest)?;
            if dest.ats_enabled != endpoint_ats {
                return Err(AeronError::InvalidChannel(format!(
                    "destination ats={} does not match {kind} ats={endpoint_ats}",
                    dest.ats_enabled
                )));
            }
        } else {
            dest.ats_enabled = endpoint_ats;
        }
        Ok(())
    }

    fn on_add_destination(&mut self, msg: DestinationMessage) -> Result<()> {
        let Some(ep) = self.find_send_endpoint_for_pub(msg.registration_correlation_id) else {
            return Err(AeronError::InvalidChannel(format!(
                "unknown publication registration id: {}",
                msg.registration_correlation_id
            )));
        };
        let mut dest = self.parse_udp_channel(&msg.channel, true)?;
        self.resolve_destination_ats(ep.udp_channel.ats_enabled, &mut dest, "publication")?;
        self.validate_bypass_send_destination(&ep, &dest)?;
        self.sender_proxy.offer(SenderCommand::AddDestination {
            endpoint: ep,
            registration_id: msg.correlation_id,
            address: dest.remote_data,
        })?;
        self.client_proxy.on_operation_succeeded(msg.correlation_id);
        Ok(())
    }

    fn on_remove_destination(&mut self, msg: DestinationMessage) -> Result<()> {
        let Some(ep) = self.find_send_endpoint_for_pub(msg.registration_correlation_id) else {
            return Err(AeronError::InvalidChannel(format!(
                "unknown publication registration id: {}",
                msg.registration_correlation_id
            )));
        };
        let dest = self.parse_udp_channel(&msg.channel, true)?;
        self.sender_proxy.offer(SenderCommand::RemoveDestination {
            endpoint: ep,
            address: dest.remote_data,
        })?;
        self.client_proxy.on_operation_succeeded(msg.correlation_id);
        Ok(())
    }

    fn on_remove_destination_by_id(&mut self, msg: DestinationByIdMessage) -> Result<()> {
        let Some(ep) = self.find_send_endpoint_for_pub(msg.resource_registration_id) else {
            return Err(AeronError::InvalidChannel(format!(
                "unknown publication registration id: {}",
                msg.resource_registration_id
            )));
        };
        self.sender_proxy
            .offer(SenderCommand::RemoveDestinationById {
                endpoint: ep,
                destination_registration_id: msg.destination_registration_id,
            })?;
        self.client_proxy.on_operation_succeeded(msg.correlation_id);
        Ok(())
    }

    fn on_add_rcv_destination(&mut self, msg: DestinationMessage) -> Result<()> {
        let ep = self
            .subscriptions
            .iter()
            .find(|s| s.registration_id == msg.registration_correlation_id)
            .and_then(|s| s.endpoint.as_ref().map(Arc::clone))
            .ok_or_else(|| {
                AeronError::InvalidChannel(format!(
                    "unknown UDP subscription registration id: {}",
                    msg.registration_correlation_id
                ))
            })?;
        let mut dest = self.parse_udp_channel(&msg.channel, true)?;
        self.resolve_destination_ats(ep.udp_channel.ats_enabled, &mut dest, "subscription")?;
        if let Some(p) = dest.transport_provider.as_deref() {
            if p != ep.transport_name() {
                return Err(AeronError::InvalidChannel(format!(
                    "destination transport={} does not match subscription transport={}",
                    p,
                    ep.transport_name()
                )));
            }
        }
        let transport = if ep.transport_name() != "udp" {
            let (t, _) = self.build_bypass_receive_transport(ep.transport_name(), &dest)?;
            Some(t)
        } else {
            None
        };
        self.receiver_proxy.offer(ReceiverCommand::AddDestination {
            endpoint: ep,
            channel: dest,
            destination_id: msg.correlation_id,
            transport,
        })?;
        self.client_proxy.on_operation_succeeded(msg.correlation_id);
        Ok(())
    }

    fn on_remove_rcv_destination(&mut self, msg: DestinationMessage) -> Result<()> {
        let ep = self
            .subscriptions
            .iter()
            .find(|s| s.registration_id == msg.registration_correlation_id)
            .and_then(|s| s.endpoint.as_ref().map(Arc::clone))
            .ok_or_else(|| {
                AeronError::InvalidChannel(format!(
                    "unknown UDP subscription registration id: {}",
                    msg.registration_correlation_id
                ))
            })?;
        let dest = self.parse_udp_channel(&msg.channel, true)?;
        self.receiver_proxy.offer(ReceiverCommand::RemoveDestination {
            endpoint: ep,
            channel: dest,
        })?;
        self.client_proxy.on_operation_succeeded(msg.correlation_id);
        Ok(())
    }

    fn on_add_counter(&mut self, msg: CounterMessage) -> Result<()> {
        let counter = self
            .counters_manager
            .new_counter(msg.type_id, &msg.key, &msg.label)?;
        let counter_id = counter.id();
        if let Err(e) = self
            .counters_manager
            .set_counter_owner_id(counter_id, msg.client_id)
            .and_then(|()| {
                self.counters_manager
                    .set_counter_registration_id(counter_id, msg.correlation_id)
            })
        {
            let _ = self.counters_manager.free(counter_id);
            return Err(e);
        }
        self.client_counters.push(ClientCounterRecord {
            registration_id: msg.correlation_id,
            client_id: msg.client_id,
            counter_id,
        });
        self.client_proxy
            .on_counter_ready(msg.correlation_id, counter_id);
        Ok(())
    }

    fn on_remove_counter(&mut self, msg: RemoveMessage) -> Result<()> {
        if let Some(pos) = self
            .client_counters
            .iter()
            .position(|c| c.registration_id == msg.registration_id)
        {
            let c = self.client_counters.swap_remove(pos);
            let _ = self.counters_manager.free(c.counter_id);
            self.client_proxy
                .on_unavailable_counter(c.registration_id, c.counter_id);
        }
        self.client_proxy.on_operation_succeeded(msg.correlation_id);
        Ok(())
    }

    fn on_add_static_counter(&mut self, msg: StaticCounterMessage) -> Result<()> {
        if let Some(existing) = self
            .static_counters
            .iter()
            .find(|c| c.type_id == msg.type_id && c.registration_id == msg.registration_id)
        {
            self.client_proxy
                .on_static_counter(msg.correlation_id, existing.counter_id);
            return Ok(());
        }

        let counter = self
            .counters_manager
            .new_counter(msg.type_id, &msg.key, &msg.label)?;
        let counter_id = counter.id();
        if let Err(e) = self
            .counters_manager
            .set_counter_owner_id(counter_id, NULL_VALUE_I64)
            .and_then(|()| {
                self.counters_manager
                    .set_counter_registration_id(counter_id, msg.registration_id)
            })
        {
            let _ = self.counters_manager.free(counter_id);
            return Err(e);
        }
        self.static_counters.push(StaticCounterRecord {
            registration_id: msg.registration_id,
            type_id: msg.type_id,
            counter_id,
        });
        self.client_proxy
            .on_static_counter(msg.correlation_id, counter_id);
        Ok(())
    }

    fn on_reject_image(&mut self, msg: RejectImageMessage, now_ns: i64) -> Result<()> {
        if let Some(managed) = self
            .publication_images
            .iter_mut()
            .find(|m| m.img_obj.shared.correlation_id == msg.image_correlation_id)
        {
            managed.img_obj.reject(now_ns);
            self.images_rejected.increment();

            let err_frame = ErrorFrame {
                flags: 0,
                session_id: managed.img_obj.shared.session_id,
                stream_id: managed.img_obj.shared.stream_id,
                receiver_id: 0,
                group_tag: 0,
                error_code: ErrorCode::ImageRejected,
                error_message: msg.reason.clone(),
            };
            let mut buf = vec![0u8; ERR_HEADER_LENGTH + msg.reason.len().min(ERROR_MAX_TEXT_LENGTH)];
            let flen = err_frame.encode(&mut buf);
            let _ = managed.img_obj.endpoint.send_to(
                managed.img_obj.transport_index,
                &buf[..flen],
                managed.img_obj.control_address,
            );
            self.error_frames_sent.increment();
        }
        self.client_proxy.on_operation_succeeded(msg.correlation_id);
        Ok(())
    }

    fn process_conductor_commands(&mut self, now_ns: i64) -> usize {
        let mut count = 0usize;
        while let Some(cmd) = self.cmd_queue.poll() {
            count += 1;
            match cmd {
                ConductorCommand::CreatePublicationImage {
                    endpoint,
                    transport_index,
                    session_id,
                    stream_id,
                    initial_term_id,
                    active_term_id,
                    term_offset,
                    term_length,
                    mtu_length,
                    flags: _,
                    control_address,
                    src_address,
                } => {
                    self.on_create_publication_image(
                        endpoint,
                        transport_index,
                        session_id,
                        stream_id,
                        initial_term_id,
                        active_term_id,
                        term_offset,
                        term_length,
                        mtu_length,
                        control_address,
                        src_address,
                        now_ns,
                    );
                }
                ConductorCommand::PublicationError {
                    registration_id,
                    destination_registration_id,
                    session_id,
                    stream_id,
                    receiver_id,
                    group_tag,
                    src_address,
                    error_code,
                    error_message,
                } => {
                    let frame = PublicationErrorFrame {
                        registration_id,
                        destination_registration_id,
                        session_id,
                        stream_id,
                        receiver_id,
                        group_tag,
                        source_address: src_address,
                        error_code,
                        error_message,
                    };
                    self.client_proxy.on_publication_error(&frame);
                }
                ConductorCommand::ResponseSetup {
                    session_id,
                    stream_id,
                    response_session_id,
                    src_address: _,
                } => {
                    for sub in &mut self.subscriptions {
                        if !sub.is_response {
                            continue;
                        }
                        let corr_matches = sub.response_correlation_id == NULL_VALUE_I64
                            || self.network_publications.iter().any(|m| {
                                m.pub_obj.shared.registration_id == sub.response_correlation_id
                                    && m.pub_obj.shared.session_id == session_id
                                    && m.pub_obj.shared.stream_id == stream_id
                            });
                        if corr_matches {
                            if sub.session_id.is_none() {
                                sub.session_id = Some(response_session_id);
                            }
                            if let Some(ep) = &sub.endpoint {
                                let _ = self.receiver_proxy.offer(ReceiverCommand::AddSubscription {
                                    endpoint: Arc::clone(ep),
                                    stream_id: sub.stream_id,
                                    session_id: Some(response_session_id),
                                });
                            }
                        }
                    }
                }
                ConductorCommand::ErrorFrameReceived {
                    session_id: _,
                    stream_id: _,
                    error_code,
                    error_message,
                } => {
                    self.error_frames_received.increment();
                    let err = AeronError::ControlProtocol {
                        error_code,
                        message: error_message,
                    };
                    self.record_error(&err);
                }
            }
        }
        count
    }

    #[allow(clippy::too_many_arguments)]
    fn on_create_publication_image(
        &mut self,
        endpoint: Arc<ReceiveChannelEndpoint>,
        transport_index: usize,
        session_id: i32,
        stream_id: i32,
        initial_term_id: i32,
        active_term_id: i32,
        term_offset: i32,
        term_length: usize,
        mtu_length: usize,
        control_address: SocketAddr,
        src_address: SocketAddr,
        now_ns: i64,
    ) {
        // Avoid duplicate image creation
        if self.publication_images.iter().any(|m| {
            m.img_obj.state != ImageState::Done
                && Arc::ptr_eq(&m.img_obj.endpoint, &endpoint)
                && m.img_obj.shared.session_id == session_id
                && m.img_obj.shared.stream_id == stream_id
        }) {
            return;
        }

        if check_term_length(term_length).is_err()
            || validate_mtu_length(mtu_length).is_err()
            || term_offset < 0
            || !aeron_common::logbuffer::frame_descriptor::is_frame_aligned(term_offset as usize)
            || (term_offset as usize) >= term_length
            || active_term_id.wrapping_sub(initial_term_id) < 0
        {
            return;
        }

        let matching_indices: Vec<usize> = self
            .subscriptions
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.endpoint.as_ref().is_some_and(|e| Arc::ptr_eq(e, &endpoint))
                    && s.stream_id == stream_id
                    && (s.session_id.is_none() || s.session_id == Some(session_id))
            })
            .map(|(i, _)| i)
            .collect();

        if matching_indices.is_empty() {
            return;
        }

        let first_sub = &self.subscriptions[matching_indices[0]];
        let is_reliable = first_sub.is_reliable;
        let is_sparse = first_sub.is_sparse;
        let group_tag = first_sub.group_tag;
        let nak_delay_ns = first_sub.nak_delay_ns;
        let untethered_window_limit_timeout_ns = self.ctx.untethered_window_limit_timeout_ns();
        let untethered_linger_timeout_ns = self.ctx.untethered_linger_timeout_ns();
        let untethered_resting_timeout_ns = self.ctx.untethered_resting_timeout_ns();

        let correlation_id = self.to_driver.next_correlation_id();
        let pos_bits = position_bits_to_shift(term_length);
        let init_pos = compute_position(active_term_id, term_offset, pos_bits, initial_term_id);

        let Ok(raw_log) = self
            .log_factory
            .new_image(correlation_id, term_length, is_sparse)
        else {
            return;
        };
        let file_name = raw_log.file_name().to_string();

        let delay_gen: Box<dyn FeedbackDelayGenerator> = if endpoint.udp_channel.is_multicast {
            let max_backoff = nak_delay_ns.unwrap_or(self.ctx.nak_max_backoff_ns());
            Box::new(OptimalMulticastDelayGenerator::new(
                max_backoff,
                NAK_MULTICAST_GROUP_SIZE_DEFAULT,
            ))
        } else {
            let delay = nak_delay_ns.unwrap_or(self.ctx.nak_unicast_delay_ns()) as i64;
            let retry = (delay as u64).saturating_mul(self.ctx.nak_unicast_retry_delay_ratio()) as i64;
            Box::new(StaticFeedbackDelayGenerator::new(delay, retry.max(1_000)))
        };
        let loss_detector = LossDetector::new(delay_gen);

        let Ok(congestion_control) = create_congestion_control(
            &endpoint.udp_channel,
            term_length,
            mtu_length,
            self.ctx.initial_window_length(),
        ) else {
            self.free_raw_log(raw_log);
            return;
        };

        let uri_str = &endpoint.udp_channel.uri_str;
        let key = encode_stream_position_key(correlation_id, session_id, stream_id, uri_str);
        let Ok(hwm_position) = self.counters_manager.new_counter(
            DRIVER_RECEIVER_HWM_TYPE_ID,
            &key,
            &format!("{RECEIVER_HWM_NAME}: {correlation_id} {session_id} {stream_id} {uri_str}"),
        ) else {
            self.free_raw_log(raw_log);
            return;
        };
        let Ok(rebuild_position) = self.counters_manager.new_counter(
            DRIVER_RECEIVER_POSITION_TYPE_ID,
            &key,
            &format!("{RECEIVER_POSITION_NAME}: {correlation_id} {session_id} {stream_id} {uri_str}"),
        ) else {
            let _ = self.counters_manager.free(hwm_position.id());
            self.free_raw_log(raw_log);
            return;
        };
        let Ok(rcv_naks_sent) = self.counters_manager.new_counter(
            DRIVER_RECEIVER_NAKS_SENT_TYPE_ID,
            &key,
            &format!("{RECEIVER_NAKS_SENT_NAME}: {correlation_id} {session_id} {stream_id} {uri_str}"),
        ) else {
            let _ = self.counters_manager.free(hwm_position.id());
            let _ = self.counters_manager.free(rebuild_position.id());
            self.free_raw_log(raw_log);
            return;
        };

        let mut subscriber_positions = Vec::with_capacity(matching_indices.len());
        let mut notifications = Vec::with_capacity(matching_indices.len());
        for &idx in &matching_indices {
            let sub = &mut self.subscriptions[idx];
            let sub_key =
                encode_stream_position_key(correlation_id, session_id, stream_id, &sub.channel);
            if let Ok(sub_pos) = self.counters_manager.new_counter(
                DRIVER_SUBSCRIPTION_POSITION_TYPE_ID,
                &sub_key,
                &format!(
                    "{SUBSCRIPTION_POSITION_NAME}: {correlation_id} {session_id} {stream_id} {}",
                    sub.channel
                ),
            ) {
                sub_pos.set_ordered(init_pos);
                let sub_pos_id = sub_pos.id();
                let _ = self
                    .counters_manager
                    .set_counter_owner_id(sub_pos_id, sub.client_id);
                let _ = self
                    .counters_manager
                    .set_counter_registration_id(sub_pos_id, sub.registration_id);
                subscriber_positions.push(
                    SubscriberPosition::new(
                        sub.registration_id,
                        sub_pos,
                        sub.is_tether,
                        sub.is_rejoin,
                        now_ns,
                    )
                    .with_untethered_timeouts(
                        sub.untethered_window_limit_timeout_ns,
                        sub.untethered_linger_timeout_ns,
                        sub.untethered_resting_timeout_ns,
                    ),
                );
                notifications.push((sub.registration_id, sub_pos_id));
            }
        }

        let source_identity = src_address.to_string();
        let receiver_id = randomised_int64();

        let (conductor_img, receiver_img) = PublicationImageConductor::create_pair(
            correlation_id,
            Arc::clone(&endpoint),
            transport_index,
            control_address,
            session_id,
            stream_id,
            initial_term_id,
            active_term_id,
            term_offset,
            term_length,
            mtu_length,
            is_reliable,
            is_sparse,
            untethered_window_limit_timeout_ns,
            untethered_linger_timeout_ns,
            untethered_resting_timeout_ns,
            raw_log,
            loss_detector,
            congestion_control,
            subscriber_positions,
            hwm_position,
            rebuild_position,
            rcv_naks_sent,
            source_identity.clone(),
            receiver_id,
            group_tag,
            &self.ctx,
            &self.system_counters,
            Arc::clone(&self.loss_report),
            now_ns,
        );

        self.interceptors.notify_image(
            &endpoint.metadata,
            session_id,
            stream_id,
            NotificationType::Add,
        );

        let _ = self
            .receiver_proxy
            .offer(ReceiverCommand::RegisterImage(receiver_img));

        self.publication_images.push(ManagedPublicationImage {
            img_obj: conductor_img,
            unavailable_sent: false,
        });

        for (sub_reg_id, sub_pos_id) in notifications {
            self.client_proxy.on_available_image(
                correlation_id,
                session_id,
                stream_id,
                sub_reg_id,
                sub_pos_id,
                &file_name,
                &source_identity,
            );
        }
    }

    fn update_publications(&mut self) -> usize {
        let mut work = 0usize;
        for m in &mut self.ipc_publications {
            work += m.pub_obj.update_pub_pos_and_lmt();
        }
        for m in &mut self.network_publications {
            work += m.pub_obj.update_publishers_limit();
        }
        for m in &mut self.publication_images {
            m.img_obj.clean_buffer_to_subscribers();
        }
        work
    }

    fn process_timers(&mut self, now_ns: i64, now_ms: i64) -> usize {
        let mut work = 0usize;

        // 1. Check client liveness timeouts
        let mut timed_out_clients = Vec::new();
        for c in &mut self.clients {
            if !c.reached_end_of_life {
                let hb = c.heartbeat_status.get().max(c.time_of_last_keepalive_ms);
                let timeout_ms = (c.client_liveness_timeout_ns / 1_000_000).max(1) as i64;
                if now_ms.saturating_sub(hb) > timeout_ms {
                    c.reached_end_of_life = true;
                    self.client_timeouts.increment();
                    self.client_proxy.on_client_timeout(c.client_id);
                    timed_out_clients.push(c.client_id);
                    work += 1;
                }
            }
        }
        for cid in timed_out_clients {
            self.cleanup_client_resources(cid, now_ns);
        }

        let mut i = 0usize;
        while i < self.clients.len() {
            if self.clients[i].reached_end_of_life {
                let c = self.clients.swap_remove(i);
                let _ = self.counters_manager.free(c.heartbeat_status.id());
            } else {
                i += 1;
            }
        }

        // 2. Unblock stale producer commands only after the ring head stalls past client liveness timeout.
        let consumer_pos = self.to_driver.consumer_position();
        let producer_pos = self.to_driver.producer_position();
        if consumer_pos != self.last_consumer_command_position || consumer_pos == producer_pos {
            self.last_consumer_command_position = consumer_pos;
            self.time_of_last_to_driver_position_change_ns = now_ns;
        } else if now_ns.saturating_sub(self.time_of_last_to_driver_position_change_ns)
            >= self.ctx.client_liveness_timeout_ns() as i64
        {
            if self.to_driver.unblock() {
                self.unblocked_commands.increment();
                work += 1;
            }
            self.time_of_last_to_driver_position_change_ns = now_ns;
        }

        // 3. IPC publications lifecycle & cleanup
        let mut ipc_idx = 0usize;
        while ipc_idx < self.ipc_publications.len() {
            work += self.ipc_publications[ipc_idx].pub_obj.on_time_event(now_ns);
            if !self.ipc_publications[ipc_idx].unavailable_sent
                && matches!(
                    self.ipc_publications[ipc_idx].pub_obj.state,
                    IpcPublicationState::Linger | IpcPublicationState::Done
                )
            {
                self.ipc_publications[ipc_idx].unavailable_sent = true;
                let reg_id = self.ipc_publications[ipc_idx].pub_obj.registration_id;
                let stid = self.ipc_publications[ipc_idx].pub_obj.stream_id;
                let sub_ids: Vec<(i64, String)> = self.subscriptions
                    .iter()
                    .filter(|s| {
                        self.ipc_publications[ipc_idx]
                            .pub_obj
                            .subscriber_positions
                            .iter()
                            .any(|sp| sp.subscription_registration_id == s.registration_id)
                    })
                    .map(|s| (s.registration_id, s.channel.clone()))
                    .collect();
                for (sub_reg_id, ch) in sub_ids {
                    self.client_proxy
                        .on_unavailable_image(reg_id, sub_reg_id, stid, &ch);
                }
            }

            if self.ipc_publications[ipc_idx].pub_obj.reached_end_of_life {
                let removed = self.ipc_publications.swap_remove(ipc_idx);
                self.free_raw_log(removed.pub_obj.raw_log);
                let _ = self.counters_manager.free(removed.pub_obj.pub_pos.id());
                let _ = self.counters_manager.free(removed.pub_obj.pub_limit.id());
                for sp in removed.pub_obj.subscriber_positions {
                    let _ = self.counters_manager.free(sp.position.id());
                }
                work += 1;
            } else {
                ipc_idx += 1;
            }
        }

        // 4. Network publications lifecycle & cleanup
        let mut net_idx = 0usize;
        while net_idx < self.network_publications.len() {
            work += self.network_publications[net_idx]
                .pub_obj
                .on_time_event(now_ns);

            if !self.network_publications[net_idx].unavailable_sent
                && matches!(
                    self.network_publications[net_idx].pub_obj.state,
                    NetworkPublicationState::Linger | NetworkPublicationState::Done
                )
            {
                self.network_publications[net_idx].unavailable_sent = true;
                let reg_id = self.network_publications[net_idx]
                    .pub_obj
                    .shared
                    .registration_id;
                let stid = self.network_publications[net_idx].pub_obj.shared.stream_id;
                let spy_sub_ids: Vec<i64> = self.network_publications[net_idx]
                    .pub_obj
                    .spy_positions
                    .iter()
                    .map(|s| s.subscription_registration_id)
                    .collect();
                for sub_reg_id in spy_sub_ids {
                    if let Some(sub) = self
                        .subscriptions
                        .iter()
                        .find(|s| s.registration_id == sub_reg_id)
                    {
                        self.client_proxy.on_unavailable_image(
                            reg_id,
                            sub_reg_id,
                            stid,
                            &sub.channel,
                        );
                    }
                }
            }

            let eol = self.network_publications[net_idx].pub_obj.reached_end_of_life;
            let sender_done = self.network_publications[net_idx]
                .pub_obj
                .shared
                .sender_finished
                .load(Ordering::Acquire);
            let strong = Arc::strong_count(&self.network_publications[net_idx].pub_obj.shared);

            if eol && sender_done && strong == 1 {
                let mut removed = self.network_publications.swap_remove(net_idx);
                let ep = Arc::clone(&removed.pub_obj.endpoint);
                self.interceptors.notify_publication(
                    &ep.metadata,
                    removed.pub_obj.shared.session_id,
                    removed.pub_obj.shared.stream_id,
                    removed.pub_obj.shared.initial_term_id,
                    NotificationType::Remove,
                );
                if let Some(shared) = Arc::get_mut(&mut removed.pub_obj.shared) {
                    let _ = self.counters_manager.free(shared.pub_pos.id());
                    let _ = self.counters_manager.free(shared.pub_limit.id());
                    let _ = self.counters_manager.free(shared.snd_pos.id());
                    let _ = self.counters_manager.free(shared.snd_limit.id());
                    let _ = self.counters_manager.free(shared.snd_bpe.id());
                    let _ = self.counters_manager.free(shared.snd_naks_received.id());
                    for sp in &removed.pub_obj.spy_positions {
                        let _ = self.counters_manager.free(sp.position.id());
                    }
                    if shared.raw_log.free_file().is_err() {
                        self.system_counters
                            .get(SYSTEM_COUNTER_ID_FREE_FAILS)
                            .increment_ordered();
                    }
                }
                let ep_still_used = self
                    .network_publications
                    .iter()
                    .any(|m| Arc::ptr_eq(&m.pub_obj.endpoint, &ep));
                if !ep_still_used {
                    self.close_send_endpoint(&ep);
                }
                work += 1;
            } else {
                if !self.network_publications[net_idx].free_counters_pending && eol && !sender_done
                {
                    let reg_id = self.network_publications[net_idx]
                        .pub_obj
                        .shared
                        .registration_id;
                    let _ = self.sender_proxy.offer(SenderCommand::RemovePublication {
                        registration_id: reg_id,
                        revoke: false,
                    });
                    self.network_publications[net_idx].free_counters_pending = true;
                }
                net_idx += 1;
            }
        }

        // 5. Publication images lifecycle & cleanup
        let mut img_idx = 0usize;
        while img_idx < self.publication_images.len() {
            work += self.publication_images[img_idx].img_obj.on_time_event(now_ns);

            if !self.publication_images[img_idx].unavailable_sent
                && matches!(
                    self.publication_images[img_idx].img_obj.state,
                    ImageState::Linger | ImageState::Done
                )
            {
                self.publication_images[img_idx].unavailable_sent = true;
                let corr_id = self.publication_images[img_idx]
                    .img_obj
                    .shared
                    .correlation_id;
                let stid = self.publication_images[img_idx].img_obj.shared.stream_id;
                let sub_ids: Vec<i64> = self.publication_images[img_idx]
                    .img_obj
                    .shared
                    .subscriber_positions
                    .lock()
                    .expect("subscriber_positions poisoned")
                    .iter()
                    .map(|s| s.subscription_registration_id)
                    .collect();
                for sub_reg_id in sub_ids {
                    if let Some(sub) = self
                        .subscriptions
                        .iter()
                        .find(|s| s.registration_id == sub_reg_id)
                    {
                        self.client_proxy.on_unavailable_image(
                            corr_id,
                            sub_reg_id,
                            stid,
                            &sub.channel,
                        );
                    }
                }
            }

            let eol = self.publication_images[img_idx].img_obj.reached_end_of_life;
            let strong = Arc::strong_count(&self.publication_images[img_idx].img_obj.shared);
            if eol && strong == 1 {
                let mut removed = self.publication_images.swap_remove(img_idx);
                let ep = Arc::clone(&removed.img_obj.endpoint);
                let sid = removed.img_obj.shared.session_id;
                let stid = removed.img_obj.shared.stream_id;
                self.interceptors
                    .notify_image(&ep.metadata, sid, stid, NotificationType::Remove);
                let _ = self.receiver_proxy.offer(ReceiverCommand::RemoveCoolDown {
                    endpoint: Arc::clone(&ep),
                    session_id: sid,
                    stream_id: stid,
                });
                if let Some(shared) = Arc::get_mut(&mut removed.img_obj.shared) {
                    let _ = self.counters_manager.free(shared.hwm_position.id());
                    let _ = self.counters_manager.free(shared.rebuild_position.id());
                    let _ = self.counters_manager.free(shared.rcv_naks_sent.id());
                    {
                        let subs = shared
                            .subscriber_positions
                            .lock()
                            .expect("subscriber_positions poisoned");
                        for sp in subs.iter() {
                            let _ = self.counters_manager.free(sp.position.id());
                        }
                    }
                    if shared.raw_log.free_file().is_err() {
                        self.system_counters
                            .get(SYSTEM_COUNTER_ID_FREE_FAILS)
                            .increment_ordered();
                    }
                }
                let ep_still_used = self
                    .subscriptions
                    .iter()
                    .any(|s| s.endpoint.as_ref().is_some_and(|e| Arc::ptr_eq(e, &ep)))
                    || self
                        .publication_images
                        .iter()
                        .any(|m| Arc::ptr_eq(&m.img_obj.endpoint, &ep));
                if !ep_still_used {
                    self.close_receive_endpoint(&ep);
                }
                work += 1;
            } else {
                img_idx += 1;
            }
        }

        work
    }
}

impl Agent for DriverConductor {
    fn on_start(&mut self) -> Result<()> {
        if self.ctx.threading_mode() == crate::context::ThreadingMode::Dedicated {
            if let Some(core) = self.ctx.conductor_cpu_affinity() {
                crate::context::apply_thread_affinity(core);
            }
        }
        Ok(())
    }

    fn do_work(&mut self) -> Result<usize> {
        let start_ns = self.nano_clock.nano_time();
        let now_ms = self.epoch_clock.time();
        if now_ms != self.last_heartbeat_ms {
            self.to_driver.consumer_heartbeat_time(now_ms);
            self.last_heartbeat_ms = now_ms;
        }

        let mut work_count = 0usize;
        work_count += self.process_ring_buffer_commands(start_ns, now_ms);
        work_count += self.process_conductor_commands(start_ns);
        work_count += self.update_publications();

        if start_ns.saturating_sub(self.time_of_last_timer_check_ns)
            >= (self.ctx.timer_interval_ns() as i64).clamp(1_000_000, 100_000_000)
        {
            self.time_of_last_timer_check_ns = start_ns;
            work_count += self.process_timers(start_ns, now_ms);
        }

        if work_count > 0 {
            let elapsed = self.nano_clock.nano_time().saturating_sub(start_ns);
            self.conductor_max_cycle_time.propose_max_ordered(elapsed);
            if elapsed > self.cycle_threshold_ns as i64 {
                self.conductor_cycle_exceeded.increment();
            }
        }

        Ok(work_count)
    }

    fn role_name(&self) -> &str {
        "driver-conductor"
    }

    fn on_close(&mut self) {
        for m in &self.network_publications {
            let _ = self.sender_proxy.offer(SenderCommand::RemovePublication {
                registration_id: m.pub_obj.shared.registration_id,
                revoke: false,
            });
        }
        let eps = std::mem::take(&mut self.send_endpoints);
        for ep in eps {
            ep.close();
            self.interceptors
                .notify_transport(&ep.metadata, NotificationType::Remove);
            let _ = self
                .sender_proxy
                .offer(SenderCommand::CloseSendChannelEndpoint(ep));
        }
        let reps = std::mem::take(&mut self.receive_endpoints);
        for ep in reps {
            ep.close();
            self.interceptors
                .notify_transport(&ep.metadata, NotificationType::Remove);
            let _ = self
                .receiver_proxy
                .offer(ReceiverCommand::CloseReceiveChannelEndpoint(ep));
        }
        self.interceptors.close_all();
        #[cfg(feature = "dpdk")]
        if let Some(ref rt) = self.dpdk_runtime {
            rt.close();
            rt.release_counters(&mut self.counters_manager);
        }
        #[cfg(feature = "efvi")]
        if let Some(ref rt) = self.efvi_runtime {
            rt.close();
            rt.release_counters(&mut self.counters_manager);
        }
        #[cfg(feature = "vma")]
        if let Some(ref rt) = self.vma_runtime {
            rt.close();
            rt.release_counters(&mut self.counters_manager);
        }
    }
}

#[cfg(any(feature = "dpdk", feature = "efvi", feature = "vma"))]
fn requested_bypass_port_id(udp: &UdpChannel, default_port: u16) -> Result<u16> {
    match udp.channel_uri.get("port-id") {
        Some(v) => v.trim().parse::<u16>().map_err(|_| {
            AeronError::InvalidChannel(format!(
                "invalid port-id '{v}' on bypass channel {}",
                udp.uri_str
            ))
        }),
        None => Ok(default_port),
    }
}

#[cfg(any(feature = "dpdk", feature = "efvi", feature = "vma"))]
fn requested_channel_mtu(udp: &UdpChannel, default_mtu: usize) -> Result<usize> {
    match udp.channel_uri.get(MTU_LENGTH_PARAM_NAME) {
        Some(v) => Ok(parse_size(v)? as usize),
        None => Ok(default_mtu),
    }
}

#[cfg(any(feature = "dpdk", feature = "efvi", feature = "vma"))]
fn requested_send_local_addr(udp: &UdpChannel, src_ipv4: std::net::Ipv4Addr) -> std::net::SocketAddr {
    let local_port = if udp.has_explicit_control {
        udp.local_control.port()
    } else {
        udp.local_data.port()
    };
    std::net::SocketAddr::V4(std::net::SocketAddrV4::new(src_ipv4, local_port))
}

#[cfg(any(feature = "dpdk", feature = "efvi", feature = "vma"))]
fn requested_receive_local_addr(
    udp: &UdpChannel,
    src_ipv4: std::net::Ipv4Addr,
) -> std::net::SocketAddr {
    let local_port = if udp.has_explicit_control && !udp.has_explicit_endpoint {
        udp.local_control.port()
    } else if udp.local_data.port() != 0 {
        udp.local_data.port()
    } else {
        udp.remote_data.port()
    };
    std::net::SocketAddr::V4(std::net::SocketAddrV4::new(src_ipv4, local_port))
}

#[cfg(any(feature = "dpdk", feature = "efvi", feature = "vma"))]
fn validate_bypass_interface_and_mtu(
    udp: &UdpChannel,
    req_mtu: usize,
    device_mtu: usize,
    src_ipv4: std::net::Ipv4Addr,
    provider_label: &str,
) -> Result<usize> {
    if udp
        .channel_uri
        .get(aeron_common::channel_uri::INTERFACE_PARAM_NAME)
        .is_some()
    {
        if let std::net::IpAddr::V4(v4) = udp.local_data.ip() {
            if !v4.is_unspecified() && v4 != src_ipv4 {
                return Err(AeronError::InvalidChannel(format!(
                    "{provider_label} single-port driver (local {src_ipv4}) cannot bind different interface {v4}: {}",
                    udp.uri_str
                )));
            }
        }
    }
    crate::transport::validate_bypass_channel(udp, req_mtu, device_mtu)
}

struct SubscriptionParams {
    session_id: Option<i32>,
    is_tether: bool,
    is_rejoin: bool,
    is_reliable: bool,
    is_sparse: bool,
    group_tag: Option<i64>,
    tag_id: Option<i64>,
    response_correlation_id: i64,
    untethered_window_limit_timeout_ns: Option<u64>,
    untethered_linger_timeout_ns: Option<i64>,
    untethered_resting_timeout_ns: Option<u64>,
}

impl DriverConductor {
    fn resolve_optional_session_id(&self, uri: &ChannelUri) -> Result<Option<i32>> {
        let Some(v) = uri.get(SESSION_ID_PARAM_NAME) else {
            return Ok(None);
        };
        if let Some(tag_str) = v.strip_prefix("tag:") {
            let tag_val = tag_str.parse::<i64>().map_err(|_| {
                AeronError::InvalidChannel(format!("invalid session-id tag: {v}"))
            })?;
            if let Some(net_pub) = self
                .network_publications
                .iter()
                .find(|m| m.pub_obj.shared.tag == tag_val)
            {
                return Ok(Some(net_pub.pub_obj.shared.session_id));
            }
            if let Some(ipc_pub) = self
                .ipc_publications
                .iter()
                .find(|m| m.pub_obj.tag == tag_val)
            {
                return Ok(Some(ipc_pub.pub_obj.session_id));
            }
            return Err(AeronError::InvalidChannel(format!(
                "no active tagged publication found for session-id={v}"
            )));
        }
        Ok(Some(v.parse::<i32>().map_err(|_| {
            AeronError::InvalidChannel(format!("invalid session-id: {v}"))
        })?))
    }
}

fn parse_optional_session_id(uri: &ChannelUri) -> Result<Option<i32>> {
    match uri.get(SESSION_ID_PARAM_NAME) {
        Some(v) if v.starts_with("tag:") => Ok(None),
        Some(v) => Ok(Some(v.parse::<i32>().map_err(|_| {
            AeronError::InvalidChannel(format!("invalid session-id: {v}"))
        })?)),
        None => Ok(None),
    }
}

fn parse_bool_param(uri: &ChannelUri, key: &str, default: bool) -> bool {
    match uri.get(key) {
        Some("true") => true,
        Some("false") => false,
        _ => default,
    }
}

fn parse_subscription_params(uri: &ChannelUri, ctx: &Context) -> Result<SubscriptionParams> {
    if let Some(cc) = uri.get(CONGESTION_CONTROL_PARAM_NAME) {
        if cc != "static" && cc != "cubic" {
            return Err(AeronError::InvalidChannel(format!(
                "unknown congestion control: {cc}"
            )));
        }
    }

    let session_id = parse_optional_session_id(uri)?;
    let is_tether = parse_bool_param(uri, TETHER_PARAM_NAME, ctx.tether_subscriptions());
    let is_rejoin = parse_bool_param(uri, REJOIN_PARAM_NAME, ctx.rejoin_stream());
    let is_reliable = parse_bool_param(uri, RELIABLE_STREAM_PARAM_NAME, ctx.reliable_stream());
    let is_sparse = parse_bool_param(uri, SPARSE_PARAM_NAME, ctx.term_buffer_sparse_file());

    let group_tag = match uri.get(GROUP_TAG_PARAM_NAME) {
        Some(v) => Some(v.parse::<i64>().map_err(|_| {
            AeronError::InvalidChannel(format!("invalid gtag: {v}"))
        })?),
        None => None,
    };
    let tag_id = match uri.channel_tag() {
        Some(v) => Some(v.parse::<i64>().map_err(|_| {
            AeronError::InvalidChannel(format!("invalid tag: {v}"))
        })?),
        None => None,
    };

    let untethered_window_limit_timeout_ns = match uri.get(UNTETHERED_WINDOW_LIMIT_TIMEOUT_PARAM_NAME)
    {
        Some(v) => Some(parse_duration_ns(v)?),
        None => None,
    };
    // Upstream #2292: preserve 0 when key is explicitly present in channel URI
    let untethered_linger_timeout_ns = if uri.contains_key(UNTETHERED_LINGER_TIMEOUT_PARAM_NAME) {
        let raw = uri.get(UNTETHERED_LINGER_TIMEOUT_PARAM_NAME).unwrap_or("0");
        Some(parse_duration_ns(raw)? as i64)
    } else {
        None
    };
    let untethered_resting_timeout_ns = match uri.get(UNTETHERED_RESTING_TIMEOUT_PARAM_NAME) {
        Some(v) => Some(parse_duration_ns(v)?),
        None => None,
    };

    let response_correlation_id = match uri.get(RESPONSE_CORRELATION_ID_PARAM_NAME) {
        Some(v) => v.parse::<i64>().unwrap_or(NULL_VALUE_I64),
        None => NULL_VALUE_I64,
    };

    Ok(SubscriptionParams {
        session_id,
        is_tether,
        is_rejoin,
        is_reliable,
        is_sparse,
        group_tag,
        tag_id,
        response_correlation_id,
        untethered_window_limit_timeout_ns,
        untethered_linger_timeout_ns,
        untethered_resting_timeout_ns,
    })
}

fn parse_common_pub_fields(
    uri: &ChannelUri,
    default_term_len: usize,
    default_mtu_len: usize,
    ctx: &Context,
) -> Result<(usize, usize, usize, i32, i32, i32, bool)> {
    let term_length = match uri.get(TERM_LENGTH_PARAM_NAME) {
        Some(v) => {
            let sz = parse_size(v)? as usize;
            check_term_length(sz)?;
            sz
        }
        None => {
            check_term_length(default_term_len)?;
            default_term_len
        }
    };

    let mtu_length = match uri.get(MTU_LENGTH_PARAM_NAME) {
        Some(v) => {
            let sz = parse_size(v)? as usize;
            validate_mtu_length(sz)?;
            sz
        }
        None => {
            validate_mtu_length(default_mtu_len)?;
            default_mtu_len
        }
    };

    if mtu_length > term_length {
        return Err(AeronError::InvalidChannel(format!(
            "mtu ({mtu_length}) exceeds term-length ({term_length})"
        )));
    }

    let pub_wnd = match uri.get(PUBLICATION_WINDOW_LENGTH_PARAM_NAME) {
        Some(v) => {
            let sz = parse_size(v)? as usize;
            if sz == 0 || sz > term_length / 2 {
                return Err(AeronError::InvalidChannel(format!(
                    "pub-wnd ({sz}) must be in 1..={}",
                    term_length / 2
                )));
            }
            sz
        }
        None => publication_window_length(term_length),
    };

    let init_s = uri.get(INITIAL_TERM_ID_PARAM_NAME);
    let term_s = uri.get(TERM_ID_PARAM_NAME);
    let off_s = uri.get(TERM_OFFSET_PARAM_NAME);
    let count = init_s.is_some() as u8 + term_s.is_some() as u8 + off_s.is_some() as u8;
    let (has_pos, initial_term_id, term_id, term_offset) = if count == 0 {
        (false, aeron_common::randomised_int32(), 0, 0)
    } else if count == 3 {
        let itid: i32 = init_s
            .unwrap()
            .parse()
            .map_err(|_| AeronError::InvalidChannel("invalid init-term-id".into()))?;
        let tid: i32 = term_s
            .unwrap()
            .parse()
            .map_err(|_| AeronError::InvalidChannel("invalid term-id".into()))?;
        let toff: i32 = off_s
            .unwrap()
            .parse()
            .map_err(|_| AeronError::InvalidChannel("invalid term-offset".into()))?;
        if toff < 0
            || toff as usize >= term_length
            || !is_aligned(toff as usize, FRAME_ALIGNMENT)
        {
            return Err(AeronError::InvalidChannel(format!(
                "invalid term-offset={toff} for term-length={term_length}"
            )));
        }
        if tid.wrapping_sub(itid) < 0 {
            return Err(AeronError::InvalidChannel(
                "term-id precedes init-term-id".into(),
            ));
        }
        (true, itid, tid, toff)
    } else {
        return Err(AeronError::InvalidChannel(
            "init-term-id, term-id, and term-offset must all be specified together".into(),
        ));
    };

    let term_id = if has_pos { term_id } else { initial_term_id };
    let _ = ctx;
    let _ = DATA_HEADER_LENGTH;

    Ok((
        term_length,
        mtu_length,
        pub_wnd,
        initial_term_id,
        term_id,
        term_offset,
        has_pos,
    ))
}

fn parse_ipc_publication_params(uri: &ChannelUri, ctx: &Context) -> Result<IpcPublicationParams> {
    let (term_length, mtu_length, publication_window_length, initial_term_id, term_id, term_offset, has_position) =
        parse_common_pub_fields(
            uri,
            ctx.ipc_term_buffer_length(),
            ctx.ipc_mtu_length(),
            ctx,
        )?;
    let _ = receiver_window_length;

    let linger_timeout_ns = match uri.get(LINGER_PARAM_NAME) {
        Some(v) => parse_duration_ns(v)?,
        None => ctx.publication_linger_timeout_ns(),
    };
    let untethered_window_limit_timeout_ns = match uri.get(UNTETHERED_WINDOW_LIMIT_TIMEOUT_PARAM_NAME)
    {
        Some(v) => parse_duration_ns(v)?,
        None => ctx.untethered_window_limit_timeout_ns(),
    };
    let untethered_linger_timeout_ns = if uri.contains_key(UNTETHERED_LINGER_TIMEOUT_PARAM_NAME) {
        parse_duration_ns(uri.get(UNTETHERED_LINGER_TIMEOUT_PARAM_NAME).unwrap_or("0"))? as i64
    } else {
        ctx.untethered_linger_timeout_ns()
    };
    let untethered_resting_timeout_ns = match uri.get(UNTETHERED_RESTING_TIMEOUT_PARAM_NAME) {
        Some(v) => parse_duration_ns(v)?,
        None => ctx.untethered_resting_timeout_ns(),
    };
    let max_resend = match uri.get(MAX_RESEND_PARAM_NAME) {
        Some(v) => v.parse::<usize>().map_err(|_| {
            AeronError::InvalidChannel(format!("invalid max-resend: {v}"))
        })?,
        None => ctx.max_resend(),
    };
    if max_resend == 0 || max_resend > 4096 {
        return Err(AeronError::InvalidChannel(format!(
            "max-resend {max_resend} out of range (must be 1..=4096)"
        )));
    }
    let entity_tag = match uri.channel_tag() {
        Some(v) => v.parse::<i64>().unwrap_or(NULL_VALUE_I64),
        None => NULL_VALUE_I64,
    };
    let response_correlation_id = match uri.get(RESPONSE_CORRELATION_ID_PARAM_NAME) {
        Some(v) => v.parse::<i64>().unwrap_or(NULL_VALUE_I64),
        None => NULL_VALUE_I64,
    };

    Ok(IpcPublicationParams {
        term_length,
        mtu_length,
        publication_window_length,
        linger_timeout_ns,
        untethered_window_limit_timeout_ns,
        untethered_linger_timeout_ns,
        untethered_resting_timeout_ns,
        max_resend,
        entity_tag,
        response_correlation_id,
        is_sparse: parse_bool_param(uri, SPARSE_PARAM_NAME, ctx.term_buffer_sparse_file()),
        signal_eos: parse_bool_param(uri, EOS_PARAM_NAME, ctx.signal_eos()),
        spies_simulate_connection: parse_bool_param(
            uri,
            SPIES_SIMULATE_CONNECTION_PARAM_NAME,
            ctx.spies_simulate_connection(),
        ),
        is_response: uri.has_control_mode_response(),
        has_position,
        initial_term_id,
        term_id,
        term_offset,
    })
}

fn parse_network_publication_params(
    uri: &ChannelUri,
    ctx: &Context,
) -> Result<NetworkPublicationParams> {
    let (term_length, mtu_length, publication_window_length, initial_term_id, term_id, term_offset, has_position) =
        parse_common_pub_fields(
            uri,
            ctx.publication_term_buffer_length(),
            ctx.mtu_length(),
            ctx,
        )?;

    let linger_timeout_ns = match uri.get(LINGER_PARAM_NAME) {
        Some(v) => parse_duration_ns(v)?,
        None => ctx.publication_linger_timeout_ns(),
    };
    let untethered_window_limit_timeout_ns = match uri.get(UNTETHERED_WINDOW_LIMIT_TIMEOUT_PARAM_NAME)
    {
        Some(v) => parse_duration_ns(v)?,
        None => ctx.untethered_window_limit_timeout_ns(),
    };
    let untethered_linger_timeout_ns = if uri.contains_key(UNTETHERED_LINGER_TIMEOUT_PARAM_NAME) {
        parse_duration_ns(uri.get(UNTETHERED_LINGER_TIMEOUT_PARAM_NAME).unwrap_or("0"))? as i64
    } else {
        ctx.untethered_linger_timeout_ns()
    };
    let untethered_resting_timeout_ns = match uri.get(UNTETHERED_RESTING_TIMEOUT_PARAM_NAME) {
        Some(v) => parse_duration_ns(v)?,
        None => ctx.untethered_resting_timeout_ns(),
    };
    let max_resend = match uri.get(MAX_RESEND_PARAM_NAME) {
        Some(v) => v.parse::<usize>().map_err(|_| {
            AeronError::InvalidChannel(format!("invalid max-resend: {v}"))
        })?,
        None => ctx.max_resend(),
    };
    if max_resend == 0 || max_resend > 4096 {
        return Err(AeronError::InvalidChannel(format!(
            "max-resend {max_resend} out of range (must be 1..=4096)"
        )));
    }
    let entity_tag = match uri.channel_tag() {
        Some(v) => v.parse::<i64>().unwrap_or(NULL_VALUE_I64),
        None => NULL_VALUE_I64,
    };
    let response_correlation_id = match uri.get(RESPONSE_CORRELATION_ID_PARAM_NAME) {
        Some(v) => v.parse::<i64>().unwrap_or(NULL_VALUE_I64),
        None => NULL_VALUE_I64,
    };

    Ok(NetworkPublicationParams {
        term_length,
        mtu_length,
        publication_window_length,
        linger_timeout_ns,
        untethered_window_limit_timeout_ns,
        untethered_linger_timeout_ns,
        untethered_resting_timeout_ns,
        max_resend,
        entity_tag,
        response_correlation_id,
        is_sparse: parse_bool_param(uri, SPARSE_PARAM_NAME, ctx.term_buffer_sparse_file()),
        signal_eos: parse_bool_param(uri, EOS_PARAM_NAME, ctx.signal_eos()),
        spies_simulate_connection: parse_bool_param(
            uri,
            SPIES_SIMULATE_CONNECTION_PARAM_NAME,
            ctx.spies_simulate_connection(),
        ),
        is_response: uri.has_control_mode_response(),
        has_position,
        initial_term_id,
        term_id,
        term_offset,
    })
}

fn spy_matches_endpoint(spy: &Option<UdpChannel>, endpoint: &SendChannelEndpoint) -> bool {
    let Some(spy_ch) = spy else {
        return false;
    };
    if !spy_ch.has_explicit_endpoint && !spy_ch.has_explicit_control {
        if let Some(tag) = spy_ch.tag_id {
            return endpoint.udp_channel.tag_id == Some(tag);
        }
        return !endpoint.udp_channel.has_explicit_endpoint
            && !endpoint.udp_channel.has_explicit_control
            && endpoint.udp_channel.tag_id.is_none()
            && ((spy_ch.is_manual_control_mode()
                && endpoint.udp_channel.is_manual_control_mode())
                || (spy_ch.is_response_control_mode()
                    && endpoint.udp_channel.is_response_control_mode()));
    }
    spy_ch.canonical_form == endpoint.canonical_form()
        || (spy_ch.has_explicit_endpoint
            && spy_ch.remote_data == endpoint.udp_channel.remote_data)
        || (spy_ch.has_explicit_control
            && spy_ch.local_control == endpoint.udp_channel.local_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_resend_out_of_range_rejected_in_context_and_channel_uris() {
        assert!(Context::new().set_max_resend(0).validate().is_err());
        assert!(Context::new().set_max_resend(1_000_000).validate().is_err());
        assert!(Context::new().set_max_resend(16).validate().is_ok());

        let ctx = Context::new();
        for mr in ["0", "1000000"] {
            let ipc_uri = ChannelUri::parse(&format!("aeron:ipc?max-resend={mr}")).unwrap();
            assert!(parse_ipc_publication_params(&ipc_uri, &ctx).is_err());

            let udp_uri =
                ChannelUri::parse(&format!("aeron:udp?endpoint=127.0.0.1:40123|max-resend={mr}"))
                    .unwrap();
            assert!(parse_network_publication_params(&udp_uri, &ctx).is_err());
        }
    }
}
