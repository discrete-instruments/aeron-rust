use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use aeron_common::bitutil::{parse_duration_ns, parse_size, NULL_VALUE};
use aeron_common::channel_uri::{default_aeron_dir, AERON_DIR_ENV_VAR, InferableBoolean};
use aeron_common::clock::{EpochClock, NanoClock, SystemEpochClock, SystemNanoClock};
use aeron_common::concurrent::broadcast::TRAILER_LENGTH as BC_TRAILER_LENGTH;
use aeron_common::concurrent::counters::{COUNTER_METADATA_LENGTH, COUNTER_VALUE_LENGTH};
use aeron_common::concurrent::ring_buffer::TRAILER_LENGTH as RB_TRAILER_LENGTH;
use aeron_common::concurrent::{
    default_error_handler, idle_strategy_by_name, BackoffIdleStrategy, CountersManager,
    ErrorHandler, IdleStrategy, IdleStrategyFactory,
};
use aeron_common::interceptor::ChannelInterceptor;
use aeron_common::logbuffer::descriptor::{
    check_page_size, check_term_length, PAGE_MIN_SIZE, TERM_MIN_LENGTH,
};
use aeron_common::protocol::FRAME_MAX_MESSAGE_LENGTH;
use aeron_common::AeronError;
use aeron_common::Result;

pub const FILE_PAGE_SIZE_DEFAULT: usize = 4 * 1024;
pub const TERM_BUFFER_LENGTH_DEFAULT: usize = 16 * 1024 * 1024;
pub const TERM_BUFFER_IPC_LENGTH_DEFAULT: usize = 64 * 1024 * 1024;
pub const LOW_FILE_STORE_WARNING_THRESHOLD_DEFAULT: u64 = (TERM_BUFFER_LENGTH_DEFAULT as u64) * 10;
pub const CONDUCTOR_BUFFER_LENGTH_DEFAULT: usize = (1024 * 1024) + RB_TRAILER_LENGTH;
pub const TO_CLIENTS_BUFFER_LENGTH_DEFAULT: usize = (1024 * 1024) + BC_TRAILER_LENGTH;
pub const COUNTERS_VALUES_BUFFER_LENGTH_DEFAULT: usize = 8 * 1024 * 1024;
pub const ERROR_BUFFER_LENGTH_DEFAULT: usize = 4 * 1024 * 1024;
pub const LOSS_REPORT_BUFFER_LENGTH_DEFAULT: usize = 1024 * 1024;
pub const INITIAL_WINDOW_LENGTH_DEFAULT: usize = 128 * 1024;
pub const SEND_TO_STATUS_POLL_RATIO_DEFAULT: usize = 6;
pub const RECEIVER_POLL_TO_SLOW_WORK_RATIO_DEFAULT: usize = 10;
pub const RESOURCE_FREE_LIMIT_DEFAULT: usize = 1;
pub const SOCKET_RCVBUF_LENGTH_DEFAULT: usize = 128 * 1024;
pub const SOCKET_SNDBUF_LENGTH_DEFAULT: usize = 0;
pub const OS_DEFAULT_SOCKET_RCVBUF_LENGTH: usize = 128 * 1024;
pub const OS_MAX_SOCKET_RCVBUF_LENGTH: usize = 16 * 1024 * 1024;
pub const OS_DEFAULT_SOCKET_SNDBUF_LENGTH: usize = 128 * 1024;
pub const OS_MAX_SOCKET_SNDBUF_LENGTH: usize = 16 * 1024 * 1024;
pub const SOCKET_MULTICAST_TTL_DEFAULT: u8 = 0;
pub const SOCKET_TOS_DEFAULT: i32 = NULL_VALUE;
pub const MTU_LENGTH_DEFAULT: usize = 1408;
pub const IPC_MTU_LENGTH_DEFAULT: usize = MTU_LENGTH_DEFAULT;
pub const PUBLICATION_RESERVED_SESSION_ID_LOW_DEFAULT: i32 = -1;
pub const PUBLICATION_RESERVED_SESSION_ID_HIGH_DEFAULT: i32 = 1000;
pub const NAK_MULTICAST_GROUP_SIZE_DEFAULT: usize = 10;
pub const NAK_UNICAST_DELAY_MIN_VALUE_NS: u64 = 1_000;
pub const NAK_UNICAST_DELAY_DEFAULT_NS: u64 = NAK_UNICAST_DELAY_MIN_VALUE_NS;
pub const NAK_UNICAST_RETRY_DELAY_RATIO_DEFAULT: u64 = 100;
pub const NAK_MAX_BACKOFF_DEFAULT_NS: u64 = 10_000_000;
pub const RETRANSMIT_UNICAST_DELAY_DEFAULT_NS: u64 = 0;
pub const RETRANSMIT_UNICAST_LINGER_DEFAULT_NS: u64 = 10_000_000;
pub const MAX_RESEND_DEFAULT: usize = 16;
pub const STATUS_MESSAGE_TIMEOUT_DEFAULT_NS: u64 = 200_000_000;
pub const PUBLICATION_LINGER_DEFAULT_NS: u64 = 5_000_000_000;
pub const CLIENT_LIVENESS_TIMEOUT_DEFAULT_NS: u64 = 10_000_000_000;
pub const IMAGE_LIVENESS_TIMEOUT_DEFAULT_NS: u64 = 10_000_000_000;
pub const PUBLICATION_UNBLOCK_TIMEOUT_DEFAULT_NS: u64 = 15_000_000_000;
pub const PUBLICATION_CONNECTION_TIMEOUT_DEFAULT_NS: u64 = 5_000_000_000;
pub const TIMER_INTERVAL_DEFAULT_NS: u64 = 1_000_000_000;
pub const COUNTER_FREE_TO_REUSE_TIMEOUT_DEFAULT_NS: u64 = 1_000_000_000;
pub const UNTETHERED_WINDOW_LIMIT_TIMEOUT_DEFAULT_NS: u64 = 5_000_000_000;
pub const UNTETHERED_RESTING_TIMEOUT_DEFAULT_NS: u64 = 10_000_000_000;
pub const FLOW_CONTROL_RECEIVER_TIMEOUT_DEFAULT_NS: u64 = 5_000_000_000;
pub const PENDING_SETUPS_TIMEOUT_NS: u64 = 1_000_000_000;
pub const PUBLICATION_SETUP_TIMEOUT_NS: u64 = 100_000_000;
pub const PUBLICATION_HEARTBEAT_TIMEOUT_NS: u64 = 100_000_000;
pub const CONDUCTOR_CYCLE_TIME_THRESHOLD_DEFAULT_NS: u64 = 100_000_000;
pub const SENDER_CYCLE_TIME_THRESHOLD_DEFAULT_NS: u64 = 100_000_000;
pub const RECEIVER_CYCLE_TIME_THRESHOLD_DEFAULT_NS: u64 = 100_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadingMode {
    Dedicated,
    SharedNetwork,
    Shared,
    Invoker,
}

impl ThreadingMode {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "DEDICATED" => Ok(Self::Dedicated),
            "SHARED_NETWORK" | "SHARED-NETWORK" => Ok(Self::SharedNetwork),
            "SHARED" => Ok(Self::Shared),
            "INVOKER" => Ok(Self::Invoker),
            _ => Err(AeronError::Configuration(format!(
                "unknown threading mode: {s}"
            ))),
        }
    }
}

/// Optional packet loss injector for testing NAK/retransmission and gap-fill behavior.
pub trait LossGenerator: Send + Sync {
    fn should_drop_frame(&self, address: std::net::SocketAddr, header_type: i16, term_id: i32, term_offset: i32, length: usize) -> bool;
}

/// Drops a specific number of DATA frames at a configured rate or fixed offset.
#[derive(Debug)]
pub struct FixedLossGenerator {
    target_term_id: i32,
    target_term_offset: i32,
    remaining_drops: AtomicU64,
}

impl FixedLossGenerator {
    pub fn new(target_term_id: i32, target_term_offset: i32, count: u64) -> Self {
        Self {
            target_term_id,
            target_term_offset,
            remaining_drops: AtomicU64::new(count),
        }
    }
}

impl LossGenerator for FixedLossGenerator {
    fn should_drop_frame(
        &self,
        _address: std::net::SocketAddr,
        header_type: i16,
        term_id: i32,
        term_offset: i32,
        _length: usize,
    ) -> bool {
        if header_type != aeron_common::protocol::HDR_TYPE_DATA {
            return false;
        }
        if (self.target_term_id < 0 || self.target_term_id == term_id)
            && (self.target_term_offset < 0 || self.target_term_offset == term_offset)
        {
            let mut cur = self.remaining_drops.load(Ordering::Relaxed);
            while cur > 0 {
                match self.remaining_drops.compare_exchange_weak(
                    cur,
                    cur - 1,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return true,
                    Err(actual) => cur = actual,
                }
            }
        }
        false
    }
}

#[derive(Debug)]
pub struct RandomLossGenerator {
    drop_rate_percent: u32,
    counter: AtomicU64,
}

impl RandomLossGenerator {
    pub fn new(drop_rate_percent: u32) -> Self {
        Self {
            drop_rate_percent: drop_rate_percent.min(100),
            counter: AtomicU64::new(1),
        }
    }
}

impl LossGenerator for RandomLossGenerator {
    fn should_drop_frame(
        &self,
        _address: std::net::SocketAddr,
        header_type: i16,
        _term_id: i32,
        _term_offset: i32,
        _length: usize,
    ) -> bool {
        if header_type != aeron_common::protocol::HDR_TYPE_DATA || self.drop_rate_percent == 0 {
            return false;
        }
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        let hash = (n.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) as u32;
        (hash % 100) < self.drop_rate_percent
    }
}

pub type TerminationValidator = Arc<dyn Fn(&Path, &[u8]) -> bool + Send + Sync>;
pub type InterceptorFactory =
    Arc<dyn Fn(&Context, &mut CountersManager) -> Result<Arc<dyn ChannelInterceptor>> + Send + Sync>;

#[derive(Clone)]
pub struct Context {
    aeron_dir: PathBuf,
    dir_delete_on_start: bool,
    dir_delete_on_shutdown: bool,
    threading_mode: ThreadingMode,
    warn_if_directories_exist: bool,
    term_buffer_sparse_file: bool,
    perform_storage_checks: bool,
    low_file_store_warning_threshold: u64,
    file_page_size: usize,
    publication_term_buffer_length: usize,
    ipc_term_buffer_length: usize,
    conductor_buffer_length: usize,
    to_clients_buffer_length: usize,
    counters_values_buffer_length: usize,
    error_buffer_length: usize,
    loss_report_buffer_length: usize,
    initial_window_length: usize,
    mtu_length: usize,
    ipc_mtu_length: usize,
    max_resend: usize,
    socket_rcvbuf_length: usize,
    socket_sndbuf_length: usize,
    os_default_socket_rcvbuf_length: usize,
    os_max_socket_rcvbuf_length: usize,
    os_default_socket_sndbuf_length: usize,
    os_max_socket_sndbuf_length: usize,
    socket_multicast_ttl: u8,
    socket_tos: i32,
    publication_reserved_session_id_low: i32,
    publication_reserved_session_id_high: i32,
    send_to_status_poll_ratio: usize,
    receiver_poll_to_slow_work_ratio: usize,
    resource_free_limit: usize,
    status_message_timeout_ns: u64,
    publication_linger_timeout_ns: u64,
    client_liveness_timeout_ns: u64,
    image_liveness_timeout_ns: u64,
    publication_unblock_timeout_ns: u64,
    publication_connection_timeout_ns: u64,
    timer_interval_ns: u64,
    counter_free_to_reuse_timeout_ns: u64,
    nak_unicast_delay_ns: u64,
    nak_unicast_retry_delay_ratio: u64,
    nak_max_backoff_ns: u64,
    retransmit_unicast_delay_ns: u64,
    retransmit_unicast_linger_ns: u64,
    untethered_window_limit_timeout_ns: u64,
    untethered_linger_timeout_ns: i64,
    untethered_resting_timeout_ns: u64,
    flow_control_receiver_timeout_ns: u64,
    conductor_cycle_threshold_ns: u64,
    sender_cycle_threshold_ns: u64,
    receiver_cycle_threshold_ns: u64,
    reliable_stream: bool,
    rejoin_stream: bool,
    tether_subscriptions: bool,
    spies_simulate_connection: bool,
    signal_eos: bool,
    receiver_group_consideration: InferableBoolean,
    unicast_flow_control_supplier: String,
    multicast_flow_control_supplier: String,
    epoch_clock: Arc<dyn EpochClock>,
    nano_clock: Arc<dyn NanoClock>,
    error_handler: ErrorHandler,
    conductor_idle_strategy_factory: IdleStrategyFactory,
    sender_idle_strategy_factory: IdleStrategyFactory,
    receiver_idle_strategy_factory: IdleStrategyFactory,
    shared_network_idle_strategy_factory: IdleStrategyFactory,
    shared_idle_strategy_factory: IdleStrategyFactory,
    send_loss_generator: Option<Arc<dyn LossGenerator>>,
    receive_loss_generator: Option<Arc<dyn LossGenerator>>,
    termination_validator: Option<TerminationValidator>,
    outgoing_interceptors: String,
    incoming_interceptors: String,
    dynamic_libraries: String,
    custom_interceptor_factories: Vec<(String, InterceptorFactory)>,
    conductor_cpu_affinity: Option<usize>,
    sender_cpu_affinity: Option<usize>,
    receiver_cpu_affinity: Option<usize>,
    default_transport_provider: String,
    print_configuration: bool,
    pre_touch_mapped_memory: bool,
    lock_memory: bool,
    #[cfg(feature = "ats")]
    ats_config: Option<aeron_ats::AtsConfig>,
    #[cfg(feature = "dpdk")]
    dpdk_config: Option<crate::transport::dpdk::DpdkConfig>,
    #[cfg(feature = "dpdk")]
    dpdk_port_factory: Option<crate::transport::dpdk::DpdkPortFactory>,
    #[cfg(feature = "efvi")]
    efvi_config: Option<crate::transport::efvi::EfviConfig>,
    #[cfg(feature = "efvi")]
    efvi_device_factory: Option<crate::transport::efvi::EfviDeviceFactory>,
    #[cfg(feature = "vma")]
    vma_config: Option<crate::transport::vma::VmaConfig>,
    #[cfg(feature = "vma")]
    vma_socket_factory: Option<crate::transport::vma::VmaSocketFactory>,
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

impl Context {
    pub fn new() -> Self {
        let mut ctx = Self {
            aeron_dir: default_aeron_dir(),
            dir_delete_on_start: false,
            dir_delete_on_shutdown: false,
            threading_mode: ThreadingMode::Dedicated,
            warn_if_directories_exist: true,
            term_buffer_sparse_file: true,
            perform_storage_checks: true,
            low_file_store_warning_threshold: LOW_FILE_STORE_WARNING_THRESHOLD_DEFAULT,
            file_page_size: FILE_PAGE_SIZE_DEFAULT,
            publication_term_buffer_length: TERM_BUFFER_LENGTH_DEFAULT,
            ipc_term_buffer_length: TERM_BUFFER_IPC_LENGTH_DEFAULT,
            conductor_buffer_length: CONDUCTOR_BUFFER_LENGTH_DEFAULT,
            to_clients_buffer_length: TO_CLIENTS_BUFFER_LENGTH_DEFAULT,
            counters_values_buffer_length: COUNTERS_VALUES_BUFFER_LENGTH_DEFAULT,
            error_buffer_length: ERROR_BUFFER_LENGTH_DEFAULT,
            loss_report_buffer_length: LOSS_REPORT_BUFFER_LENGTH_DEFAULT,
            initial_window_length: INITIAL_WINDOW_LENGTH_DEFAULT,
            mtu_length: MTU_LENGTH_DEFAULT,
            ipc_mtu_length: IPC_MTU_LENGTH_DEFAULT,
            max_resend: MAX_RESEND_DEFAULT,
            socket_rcvbuf_length: SOCKET_RCVBUF_LENGTH_DEFAULT,
            socket_sndbuf_length: SOCKET_SNDBUF_LENGTH_DEFAULT,
            os_default_socket_rcvbuf_length: OS_DEFAULT_SOCKET_RCVBUF_LENGTH,
            os_max_socket_rcvbuf_length: OS_MAX_SOCKET_RCVBUF_LENGTH,
            os_default_socket_sndbuf_length: OS_DEFAULT_SOCKET_SNDBUF_LENGTH,
            os_max_socket_sndbuf_length: OS_MAX_SOCKET_SNDBUF_LENGTH,
            socket_multicast_ttl: SOCKET_MULTICAST_TTL_DEFAULT,
            socket_tos: SOCKET_TOS_DEFAULT,
            publication_reserved_session_id_low: PUBLICATION_RESERVED_SESSION_ID_LOW_DEFAULT,
            publication_reserved_session_id_high: PUBLICATION_RESERVED_SESSION_ID_HIGH_DEFAULT,
            send_to_status_poll_ratio: SEND_TO_STATUS_POLL_RATIO_DEFAULT,
            receiver_poll_to_slow_work_ratio: RECEIVER_POLL_TO_SLOW_WORK_RATIO_DEFAULT,
            resource_free_limit: RESOURCE_FREE_LIMIT_DEFAULT,
            status_message_timeout_ns: STATUS_MESSAGE_TIMEOUT_DEFAULT_NS,
            publication_linger_timeout_ns: PUBLICATION_LINGER_DEFAULT_NS,
            client_liveness_timeout_ns: CLIENT_LIVENESS_TIMEOUT_DEFAULT_NS,
            image_liveness_timeout_ns: IMAGE_LIVENESS_TIMEOUT_DEFAULT_NS,
            publication_unblock_timeout_ns: PUBLICATION_UNBLOCK_TIMEOUT_DEFAULT_NS,
            publication_connection_timeout_ns: PUBLICATION_CONNECTION_TIMEOUT_DEFAULT_NS,
            timer_interval_ns: TIMER_INTERVAL_DEFAULT_NS,
            counter_free_to_reuse_timeout_ns: COUNTER_FREE_TO_REUSE_TIMEOUT_DEFAULT_NS,
            nak_unicast_delay_ns: NAK_UNICAST_DELAY_DEFAULT_NS,
            nak_unicast_retry_delay_ratio: NAK_UNICAST_RETRY_DELAY_RATIO_DEFAULT,
            nak_max_backoff_ns: NAK_MAX_BACKOFF_DEFAULT_NS,
            retransmit_unicast_delay_ns: RETRANSMIT_UNICAST_DELAY_DEFAULT_NS,
            retransmit_unicast_linger_ns: RETRANSMIT_UNICAST_LINGER_DEFAULT_NS,
            untethered_window_limit_timeout_ns: UNTETHERED_WINDOW_LIMIT_TIMEOUT_DEFAULT_NS,
            untethered_linger_timeout_ns: NULL_VALUE as i64,
            untethered_resting_timeout_ns: UNTETHERED_RESTING_TIMEOUT_DEFAULT_NS,
            flow_control_receiver_timeout_ns: FLOW_CONTROL_RECEIVER_TIMEOUT_DEFAULT_NS,
            conductor_cycle_threshold_ns: CONDUCTOR_CYCLE_TIME_THRESHOLD_DEFAULT_NS,
            sender_cycle_threshold_ns: SENDER_CYCLE_TIME_THRESHOLD_DEFAULT_NS,
            receiver_cycle_threshold_ns: RECEIVER_CYCLE_TIME_THRESHOLD_DEFAULT_NS,
            reliable_stream: true,
            rejoin_stream: true,
            tether_subscriptions: true,
            spies_simulate_connection: false,
            signal_eos: true,
            receiver_group_consideration: InferableBoolean::Infer,
            unicast_flow_control_supplier: "unicast".into(),
            multicast_flow_control_supplier: "max".into(),
            epoch_clock: Arc::new(SystemEpochClock),
            nano_clock: Arc::new(SystemNanoClock),
            error_handler: default_error_handler(),
            conductor_idle_strategy_factory: Arc::new(|| {
                Box::new(BackoffIdleStrategy::default_strategy())
            }),
            sender_idle_strategy_factory: Arc::new(|| {
                Box::new(BackoffIdleStrategy::default_strategy())
            }),
            receiver_idle_strategy_factory: Arc::new(|| {
                Box::new(BackoffIdleStrategy::default_strategy())
            }),
            shared_network_idle_strategy_factory: Arc::new(|| {
                Box::new(BackoffIdleStrategy::default_strategy())
            }),
            shared_idle_strategy_factory: Arc::new(|| {
                Box::new(BackoffIdleStrategy::default_strategy())
            }),
            send_loss_generator: None,
            receive_loss_generator: None,
            termination_validator: None,
            outgoing_interceptors: String::new(),
            incoming_interceptors: String::new(),
            dynamic_libraries: String::new(),
            custom_interceptor_factories: Vec::new(),
            conductor_cpu_affinity: None,
            sender_cpu_affinity: None,
            receiver_cpu_affinity: None,
            default_transport_provider: "udp".to_string(),
            print_configuration: false,
            pre_touch_mapped_memory: false,
            lock_memory: false,
            #[cfg(feature = "ats")]
            ats_config: None,
            #[cfg(feature = "dpdk")]
            dpdk_config: None,
            #[cfg(feature = "dpdk")]
            dpdk_port_factory: None,
            #[cfg(feature = "efvi")]
            efvi_config: None,
            #[cfg(feature = "efvi")]
            efvi_device_factory: None,
            #[cfg(feature = "vma")]
            vma_config: None,
            #[cfg(feature = "vma")]
            vma_socket_factory: None,
        };
        ctx.apply_env();
        ctx
    }

    /// Lightweight buffer configuration ideal for unit/integration tests.
    pub fn small_buffers(mut self) -> Self {
        self.publication_term_buffer_length = TERM_MIN_LENGTH;
        self.ipc_term_buffer_length = TERM_MIN_LENGTH;
        self.initial_window_length = TERM_MIN_LENGTH / 2;
        self.conductor_buffer_length = 64 * 1024 + RB_TRAILER_LENGTH;
        self.to_clients_buffer_length = 64 * 1024 + BC_TRAILER_LENGTH;
        self.counters_values_buffer_length = 64 * 1024;
        self.error_buffer_length = 64 * 1024;
        self.loss_report_buffer_length = 64 * 1024;
        self.perform_storage_checks = false;
        self
    }

    fn apply_env(&mut self) {
        if let Ok(v) = std::env::var(AERON_DIR_ENV_VAR) {
            if !v.is_empty() {
                self.aeron_dir = PathBuf::from(v);
            }
        }
        if let Ok(v) = std::env::var("AERON_DIR_DELETE_ON_START") {
            self.dir_delete_on_start = v == "true" || v == "1";
        }
        if let Ok(v) = std::env::var("AERON_DIR_DELETE_ON_SHUTDOWN") {
            self.dir_delete_on_shutdown = v == "true" || v == "1";
        }
        if let Ok(v) = std::env::var("AERON_THREADING_MODE") {
            if let Ok(mode) = ThreadingMode::parse(&v) {
                self.threading_mode = mode;
            }
        }
        if let Ok(v) = std::env::var("AERON_TERM_BUFFER_LENGTH") {
            if let Ok(sz) = parse_size(&v) {
                self.publication_term_buffer_length = sz as usize;
            }
        }
        if let Ok(v) = std::env::var("AERON_IPC_TERM_BUFFER_LENGTH") {
            if let Ok(sz) = parse_size(&v) {
                self.ipc_term_buffer_length = sz as usize;
            }
        }
        if let Ok(v) = std::env::var("AERON_MTU_LENGTH") {
            if let Ok(sz) = parse_size(&v) {
                self.mtu_length = sz as usize;
            }
        }
        if let Ok(v) = std::env::var("AERON_CLIENT_LIVENESS_TIMEOUT") {
            if let Ok(ns) = parse_duration_ns(&v) {
                self.client_liveness_timeout_ns = ns;
            }
        }
        if let Ok(v) = std::env::var("AERON_DRIVER_IDLE_STRATEGY") {
            let name = v.clone();
            let f: IdleStrategyFactory = Arc::new(move || idle_strategy_by_name(&name));
            self.conductor_idle_strategy_factory = f.clone();
            self.sender_idle_strategy_factory = f.clone();
            self.receiver_idle_strategy_factory = f.clone();
            self.shared_network_idle_strategy_factory = f.clone();
            self.shared_idle_strategy_factory = f;
        }
        if let Ok(v) = std::env::var("AERON_UDP_CHANNEL_OUTGOING_INTERCEPTORS") {
            self.outgoing_interceptors = v;
        }
        if let Ok(v) = std::env::var("AERON_UDP_CHANNEL_INCOMING_INTERCEPTORS") {
            self.incoming_interceptors = v;
        }
        if let Ok(v) = std::env::var("AERON_DRIVER_DYNAMIC_LIBRARIES") {
            self.dynamic_libraries = v;
        }
        if let Ok(v) = std::env::var("AERON_CONDUCTOR_CPU_AFFINITY") {
            if let Ok(core) = v.trim().parse::<usize>() {
                self.conductor_cpu_affinity = Some(core);
            }
        }
        if let Ok(v) = std::env::var("AERON_SENDER_CPU_AFFINITY") {
            if let Ok(core) = v.trim().parse::<usize>() {
                self.sender_cpu_affinity = Some(core);
            }
        }
        if let Ok(v) = std::env::var("AERON_RECEIVER_CPU_AFFINITY") {
            if let Ok(core) = v.trim().parse::<usize>() {
                self.receiver_cpu_affinity = Some(core);
            }
        }
        if let Ok(v) = std::env::var("AERON_TRANSPORT_PROVIDER") {
            if !v.trim().is_empty() {
                self.default_transport_provider = v.trim().to_ascii_lowercase();
            }
        }
        if let Ok(v) = std::env::var("AERON_PRINT_CONFIGURATION") {
            self.print_configuration = v == "true" || v == "1";
        }
        if let Ok(v) = std::env::var("AERON_PRE_TOUCH_MAPPED_MEMORY") {
            self.pre_touch_mapped_memory = v == "true" || v == "1";
        }
        if let Ok(v) = std::env::var("AERON_TERM_BUFFER_LOCK_MEMORY") {
            self.lock_memory = v == "true" || v == "1";
        }
    }

    pub fn validate(&self) -> Result<()> {
        check_term_length(self.publication_term_buffer_length)?;
        check_term_length(self.ipc_term_buffer_length)?;
        check_page_size(self.file_page_size)?;
        if self.mtu_length < aeron_common::protocol::DATA_HEADER_LENGTH
            || self.mtu_length > FRAME_MAX_MESSAGE_LENGTH
        {
            return Err(AeronError::Configuration(format!(
                "invalid mtu_length {}",
                self.mtu_length
            )));
        }
        if self.max_resend == 0 || self.max_resend > 4096 {
            return Err(AeronError::Configuration(format!(
                "invalid max_resend {} (must be in 1..=4096)",
                self.max_resend
            )));
        }
        #[cfg(target_os = "linux")]
        for (name, core) in [
            ("conductor_cpu_affinity", self.conductor_cpu_affinity),
            ("sender_cpu_affinity", self.sender_cpu_affinity),
            ("receiver_cpu_affinity", self.receiver_cpu_affinity),
        ] {
            if let Some(c) = core {
                if c >= libc::CPU_SETSIZE as usize {
                    return Err(AeronError::Configuration(format!(
                        "{name} {c} exceeds CPU_SETSIZE ({})",
                        libc::CPU_SETSIZE
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn counters_metadata_buffer_length(&self) -> usize {
        self.counters_values_buffer_length * (COUNTER_METADATA_LENGTH / COUNTER_VALUE_LENGTH)
    }

    // Builders & getters
    pub fn aeron_dir(&self) -> &Path {
        &self.aeron_dir
    }
    pub fn set_aeron_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.aeron_dir = dir.as_ref().to_path_buf();
        self
    }

    pub fn dir_delete_on_start(&self) -> bool {
        self.dir_delete_on_start
    }
    pub fn set_dir_delete_on_start(mut self, val: bool) -> Self {
        self.dir_delete_on_start = val;
        self
    }

    pub fn dir_delete_on_shutdown(&self) -> bool {
        self.dir_delete_on_shutdown
    }
    pub fn set_dir_delete_on_shutdown(mut self, val: bool) -> Self {
        self.dir_delete_on_shutdown = val;
        self
    }

    pub fn threading_mode(&self) -> ThreadingMode {
        self.threading_mode
    }
    pub fn set_threading_mode(mut self, mode: ThreadingMode) -> Self {
        self.threading_mode = mode;
        self
    }

    pub fn warn_if_directories_exist(&self) -> bool {
        self.warn_if_directories_exist
    }
    pub fn set_warn_if_directories_exist(mut self, val: bool) -> Self {
        self.warn_if_directories_exist = val;
        self
    }

    pub fn term_buffer_sparse_file(&self) -> bool {
        self.term_buffer_sparse_file
    }
    pub fn set_term_buffer_sparse_file(mut self, val: bool) -> Self {
        self.term_buffer_sparse_file = val;
        self
    }

    pub fn perform_storage_checks(&self) -> bool {
        self.perform_storage_checks
    }
    pub fn set_perform_storage_checks(mut self, val: bool) -> Self {
        self.perform_storage_checks = val;
        self
    }

    pub fn low_file_store_warning_threshold(&self) -> u64 {
        self.low_file_store_warning_threshold
    }
    pub fn file_page_size(&self) -> usize {
        self.file_page_size
    }
    pub fn set_file_page_size(mut self, sz: usize) -> Self {
        self.file_page_size = sz.max(PAGE_MIN_SIZE);
        self
    }

    pub fn publication_term_buffer_length(&self) -> usize {
        self.publication_term_buffer_length
    }
    pub fn set_publication_term_buffer_length(mut self, len: usize) -> Self {
        self.publication_term_buffer_length = len;
        self
    }

    pub fn ipc_term_buffer_length(&self) -> usize {
        self.ipc_term_buffer_length
    }
    pub fn set_ipc_term_buffer_length(mut self, len: usize) -> Self {
        self.ipc_term_buffer_length = len;
        self
    }

    pub fn conductor_buffer_length(&self) -> usize {
        self.conductor_buffer_length
    }
    pub fn to_clients_buffer_length(&self) -> usize {
        self.to_clients_buffer_length
    }
    pub fn counters_values_buffer_length(&self) -> usize {
        self.counters_values_buffer_length
    }
    pub fn error_buffer_length(&self) -> usize {
        self.error_buffer_length
    }
    pub fn loss_report_buffer_length(&self) -> usize {
        self.loss_report_buffer_length
    }

    pub fn initial_window_length(&self) -> usize {
        self.initial_window_length
    }
    pub fn set_initial_window_length(mut self, len: usize) -> Self {
        self.initial_window_length = len;
        self
    }

    pub fn mtu_length(&self) -> usize {
        self.mtu_length
    }
    pub fn set_mtu_length(mut self, mtu: usize) -> Self {
        self.mtu_length = mtu;
        self
    }

    pub fn ipc_mtu_length(&self) -> usize {
        self.ipc_mtu_length
    }
    pub fn set_ipc_mtu_length(mut self, mtu: usize) -> Self {
        self.ipc_mtu_length = mtu;
        self
    }

    pub fn max_resend(&self) -> usize {
        self.max_resend
    }
    pub fn set_max_resend(mut self, max_resend: usize) -> Self {
        self.max_resend = max_resend;
        self
    }

    pub fn socket_rcvbuf_length(&self) -> usize {
        self.socket_rcvbuf_length
    }
    pub fn socket_sndbuf_length(&self) -> usize {
        self.socket_sndbuf_length
    }
    pub fn os_default_socket_rcvbuf_length(&self) -> usize {
        self.os_default_socket_rcvbuf_length
    }
    pub fn os_max_socket_rcvbuf_length(&self) -> usize {
        self.os_max_socket_rcvbuf_length
    }
    pub fn os_default_socket_sndbuf_length(&self) -> usize {
        self.os_default_socket_sndbuf_length
    }
    pub fn os_max_socket_sndbuf_length(&self) -> usize {
        self.os_max_socket_sndbuf_length
    }
    pub fn socket_multicast_ttl(&self) -> u8 {
        self.socket_multicast_ttl
    }
    pub fn socket_tos(&self) -> i32 {
        self.socket_tos
    }

    pub fn publication_reserved_session_id_low(&self) -> i32 {
        self.publication_reserved_session_id_low
    }
    pub fn publication_reserved_session_id_high(&self) -> i32 {
        self.publication_reserved_session_id_high
    }

    pub fn send_to_status_poll_ratio(&self) -> usize {
        self.send_to_status_poll_ratio
    }
    pub fn receiver_poll_to_slow_work_ratio(&self) -> usize {
        self.receiver_poll_to_slow_work_ratio
    }
    pub fn resource_free_limit(&self) -> usize {
        self.resource_free_limit
    }

    pub fn status_message_timeout_ns(&self) -> u64 {
        self.status_message_timeout_ns
    }
    pub fn set_status_message_timeout_ns(mut self, ns: u64) -> Self {
        self.status_message_timeout_ns = ns;
        self
    }

    pub fn publication_linger_timeout_ns(&self) -> u64 {
        self.publication_linger_timeout_ns
    }
    pub fn set_publication_linger_timeout_ns(mut self, ns: u64) -> Self {
        self.publication_linger_timeout_ns = ns;
        self
    }

    pub fn client_liveness_timeout_ns(&self) -> u64 {
        self.client_liveness_timeout_ns
    }
    pub fn set_client_liveness_timeout_ns(mut self, ns: u64) -> Self {
        self.client_liveness_timeout_ns = ns;
        self
    }

    pub fn image_liveness_timeout_ns(&self) -> u64 {
        self.image_liveness_timeout_ns
    }
    pub fn set_image_liveness_timeout_ns(mut self, ns: u64) -> Self {
        self.image_liveness_timeout_ns = ns;
        self
    }

    pub fn publication_unblock_timeout_ns(&self) -> u64 {
        self.publication_unblock_timeout_ns
    }
    pub fn set_publication_unblock_timeout_ns(mut self, ns: u64) -> Self {
        self.publication_unblock_timeout_ns = ns;
        self
    }

    pub fn publication_connection_timeout_ns(&self) -> u64 {
        self.publication_connection_timeout_ns
    }
    pub fn set_publication_connection_timeout_ns(mut self, ns: u64) -> Self {
        self.publication_connection_timeout_ns = ns;
        self
    }

    pub fn timer_interval_ns(&self) -> u64 {
        self.timer_interval_ns
    }
    pub fn set_timer_interval_ns(mut self, ns: u64) -> Self {
        self.timer_interval_ns = ns;
        self
    }

    pub fn counter_free_to_reuse_timeout_ns(&self) -> u64 {
        self.counter_free_to_reuse_timeout_ns
    }
    pub fn set_counter_free_to_reuse_timeout_ns(mut self, ns: u64) -> Self {
        self.counter_free_to_reuse_timeout_ns = ns;
        self
    }

    pub fn nak_unicast_delay_ns(&self) -> u64 {
        self.nak_unicast_delay_ns
    }
    pub fn set_nak_unicast_delay_ns(mut self, ns: u64) -> Self {
        self.nak_unicast_delay_ns = ns.max(NAK_UNICAST_DELAY_MIN_VALUE_NS);
        self
    }

    pub fn nak_unicast_retry_delay_ratio(&self) -> u64 {
        self.nak_unicast_retry_delay_ratio
    }
    pub fn nak_max_backoff_ns(&self) -> u64 {
        self.nak_max_backoff_ns
    }
    pub fn retransmit_unicast_delay_ns(&self) -> u64 {
        self.retransmit_unicast_delay_ns
    }
    pub fn retransmit_unicast_linger_ns(&self) -> u64 {
        self.retransmit_unicast_linger_ns
    }
    pub fn set_retransmit_unicast_linger_ns(mut self, ns: u64) -> Self {
        self.retransmit_unicast_linger_ns = ns;
        self
    }

    pub fn untethered_window_limit_timeout_ns(&self) -> u64 {
        self.untethered_window_limit_timeout_ns
    }
    pub fn untethered_linger_timeout_ns(&self) -> i64 {
        self.untethered_linger_timeout_ns
    }
    pub fn untethered_resting_timeout_ns(&self) -> u64 {
        self.untethered_resting_timeout_ns
    }
    pub fn flow_control_receiver_timeout_ns(&self) -> u64 {
        self.flow_control_receiver_timeout_ns
    }

    pub fn conductor_cycle_threshold_ns(&self) -> u64 {
        self.conductor_cycle_threshold_ns
    }
    pub fn sender_cycle_threshold_ns(&self) -> u64 {
        self.sender_cycle_threshold_ns
    }
    pub fn receiver_cycle_threshold_ns(&self) -> u64 {
        self.receiver_cycle_threshold_ns
    }

    pub fn reliable_stream(&self) -> bool {
        self.reliable_stream
    }
    pub fn rejoin_stream(&self) -> bool {
        self.rejoin_stream
    }
    pub fn tether_subscriptions(&self) -> bool {
        self.tether_subscriptions
    }
    pub fn spies_simulate_connection(&self) -> bool {
        self.spies_simulate_connection
    }
    pub fn set_spies_simulate_connection(mut self, ssc: bool) -> Self {
        self.spies_simulate_connection = ssc;
        self
    }
    pub fn signal_eos(&self) -> bool {
        self.signal_eos
    }
    pub fn receiver_group_consideration(&self) -> InferableBoolean {
        self.receiver_group_consideration
    }
    pub fn unicast_flow_control_supplier(&self) -> &str {
        &self.unicast_flow_control_supplier
    }
    pub fn multicast_flow_control_supplier(&self) -> &str {
        &self.multicast_flow_control_supplier
    }

    pub fn epoch_clock(&self) -> &Arc<dyn EpochClock> {
        &self.epoch_clock
    }
    pub fn nano_clock(&self) -> &Arc<dyn NanoClock> {
        &self.nano_clock
    }
    pub fn error_handler(&self) -> &ErrorHandler {
        &self.error_handler
    }
    pub fn set_error_handler(mut self, handler: ErrorHandler) -> Self {
        self.error_handler = handler;
        self
    }

    pub fn create_conductor_idle_strategy(&self) -> Box<dyn IdleStrategy> {
        (self.conductor_idle_strategy_factory)()
    }
    pub fn create_sender_idle_strategy(&self) -> Box<dyn IdleStrategy> {
        (self.sender_idle_strategy_factory)()
    }
    pub fn create_receiver_idle_strategy(&self) -> Box<dyn IdleStrategy> {
        (self.receiver_idle_strategy_factory)()
    }
    pub fn create_shared_network_idle_strategy(&self) -> Box<dyn IdleStrategy> {
        (self.shared_network_idle_strategy_factory)()
    }
    pub fn create_shared_idle_strategy(&self) -> Box<dyn IdleStrategy> {
        (self.shared_idle_strategy_factory)()
    }

    pub fn send_loss_generator(&self) -> Option<&Arc<dyn LossGenerator>> {
        self.send_loss_generator.as_ref()
    }
    pub fn set_send_loss_generator(mut self, gen: Arc<dyn LossGenerator>) -> Self {
        self.send_loss_generator = Some(gen);
        self
    }
    pub fn receive_loss_generator(&self) -> Option<&Arc<dyn LossGenerator>> {
        self.receive_loss_generator.as_ref()
    }
    pub fn set_receive_loss_generator(mut self, gen: Arc<dyn LossGenerator>) -> Self {
        self.receive_loss_generator = Some(gen);
        self
    }

    pub fn termination_validator(&self) -> Option<&TerminationValidator> {
        self.termination_validator.as_ref()
    }
    pub fn set_termination_validator(mut self, v: TerminationValidator) -> Self {
        self.termination_validator = Some(v);
        self
    }

    pub fn outgoing_interceptors(&self) -> &str {
        &self.outgoing_interceptors
    }
    pub fn set_outgoing_interceptors(mut self, spec: impl Into<String>) -> Self {
        self.outgoing_interceptors = spec.into();
        self
    }

    pub fn incoming_interceptors(&self) -> &str {
        &self.incoming_interceptors
    }
    pub fn set_incoming_interceptors(mut self, spec: impl Into<String>) -> Self {
        self.incoming_interceptors = spec.into();
        self
    }

    pub fn dynamic_libraries(&self) -> &str {
        &self.dynamic_libraries
    }
    pub fn set_dynamic_libraries(mut self, spec: impl Into<String>) -> Self {
        self.dynamic_libraries = spec.into();
        self
    }

    pub fn custom_interceptor_factories(&self) -> &[(String, InterceptorFactory)] {
        &self.custom_interceptor_factories
    }
    pub fn register_interceptor_factory(
        mut self,
        symbol: impl Into<String>,
        factory: InterceptorFactory,
    ) -> Self {
        self.custom_interceptor_factories.push((symbol.into(), factory));
        self
    }

    #[cfg(feature = "ats")]
    pub fn ats_config(&self) -> Option<&aeron_ats::AtsConfig> {
        self.ats_config.as_ref()
    }
    #[cfg(feature = "ats")]
    pub fn set_ats_config(mut self, cfg: aeron_ats::AtsConfig) -> Self {
        self.ats_config = Some(cfg);
        self
    }

    #[cfg(feature = "dpdk")]
    pub fn dpdk_config(&self) -> Option<&crate::transport::dpdk::DpdkConfig> {
        self.dpdk_config.as_ref()
    }
    #[cfg(feature = "dpdk")]
    pub fn set_dpdk_config(mut self, cfg: crate::transport::dpdk::DpdkConfig) -> Self {
        self.dpdk_config = Some(cfg);
        self
    }
    #[cfg(feature = "dpdk")]
    pub fn dpdk_port_factory(&self) -> Option<crate::transport::dpdk::DpdkPortFactory> {
        self.dpdk_port_factory.clone()
    }
    #[cfg(feature = "dpdk")]
    pub fn set_dpdk_port_factory(
        mut self,
        factory: crate::transport::dpdk::DpdkPortFactory,
    ) -> Self {
        self.dpdk_port_factory = Some(factory);
        self
    }

    #[cfg(feature = "efvi")]
    pub fn efvi_config(&self) -> Option<&crate::transport::efvi::EfviConfig> {
        self.efvi_config.as_ref()
    }
    #[cfg(feature = "efvi")]
    pub fn set_efvi_config(mut self, cfg: crate::transport::efvi::EfviConfig) -> Self {
        self.efvi_config = Some(cfg);
        self
    }
    #[cfg(feature = "efvi")]
    pub fn efvi_device_factory(&self) -> Option<crate::transport::efvi::EfviDeviceFactory> {
        self.efvi_device_factory.clone()
    }
    #[cfg(feature = "efvi")]
    pub fn set_efvi_device_factory(
        mut self,
        factory: crate::transport::efvi::EfviDeviceFactory,
    ) -> Self {
        self.efvi_device_factory = Some(factory);
        self
    }

    #[cfg(feature = "vma")]
    pub fn vma_config(&self) -> Option<&crate::transport::vma::VmaConfig> {
        self.vma_config.as_ref()
    }
    #[cfg(feature = "vma")]
    pub fn set_vma_config(mut self, cfg: crate::transport::vma::VmaConfig) -> Self {
        self.vma_config = Some(cfg);
        self
    }
    #[cfg(feature = "vma")]
    pub fn vma_socket_factory(&self) -> Option<crate::transport::vma::VmaSocketFactory> {
        self.vma_socket_factory.clone()
    }
    #[cfg(feature = "vma")]
    pub fn set_vma_socket_factory(
        mut self,
        factory: crate::transport::vma::VmaSocketFactory,
    ) -> Self {
        self.vma_socket_factory = Some(factory);
        self
    }

    pub fn conductor_cpu_affinity(&self) -> Option<usize> {
        self.conductor_cpu_affinity
    }
    pub fn set_conductor_cpu_affinity(mut self, core: Option<usize>) -> Self {
        self.conductor_cpu_affinity = core;
        self
    }

    pub fn sender_cpu_affinity(&self) -> Option<usize> {
        self.sender_cpu_affinity
    }
    pub fn set_sender_cpu_affinity(mut self, core: Option<usize>) -> Self {
        self.sender_cpu_affinity = core;
        self
    }

    pub fn receiver_cpu_affinity(&self) -> Option<usize> {
        self.receiver_cpu_affinity
    }
    pub fn set_receiver_cpu_affinity(mut self, core: Option<usize>) -> Self {
        self.receiver_cpu_affinity = core;
        self
    }

    pub fn default_transport_provider(&self) -> &str {
        &self.default_transport_provider
    }
    pub fn set_default_transport_provider(mut self, provider: impl Into<String>) -> Self {
        self.default_transport_provider = provider.into().to_ascii_lowercase();
        self
    }

    pub fn print_configuration(&self) -> bool {
        self.print_configuration
    }
    pub fn set_print_configuration(mut self, print: bool) -> Self {
        self.print_configuration = print;
        self
    }

    pub fn lock_memory(&self) -> bool {
        self.lock_memory
    }
    pub fn set_lock_memory(mut self, lock: bool) -> Self {
        self.lock_memory = lock;
        self
    }

    pub fn pre_touch_mapped_memory(&self) -> bool {
        self.pre_touch_mapped_memory
    }
    pub fn set_pre_touch_mapped_memory(mut self, pre_touch: bool) -> Self {
        self.pre_touch_mapped_memory = pre_touch;
        self
    }

    pub fn print_configuration_summary(&self) -> String {
        format!(
            "aeron.dir={}, threading_mode={:?}, transport_provider={}, term_len={}, ipc_term_len={}, mtu={}, page_size={}, pre_touch={}, lock_memory={}, timer_interval_ns={}, pub_conn_timeout_ns={}",
            self.aeron_dir.display(),
            self.threading_mode,
            self.default_transport_provider,
            self.publication_term_buffer_length,
            self.ipc_term_buffer_length,
            self.mtu_length,
            self.file_page_size,
            self.pre_touch_mapped_memory,
            self.lock_memory,
            self.timer_interval_ns,
            self.publication_connection_timeout_ns,
        )
    }

    pub fn from_property_store(store: &aeron_common::properties::PropertyStore) -> Result<Self> {
        let mut ctx = Self::new();
        if let Some(dir) = store.get("aeron.dir") {
            ctx.aeron_dir = PathBuf::from(dir);
        }
        if let Some(tm) = store.get("aeron.threading.mode") {
            ctx.threading_mode = ThreadingMode::parse(&tm)?;
        }
        if let Some(v) = store.get("aeron.conductor.cpu.affinity") {
            let core: usize = v.trim().parse().map_err(|_| {
                AeronError::Configuration(format!("invalid aeron.conductor.cpu.affinity '{v}'"))
            })?;
            ctx.conductor_cpu_affinity = Some(core);
        }
        if let Some(v) = store.get("aeron.sender.cpu.affinity") {
            let core: usize = v.trim().parse().map_err(|_| {
                AeronError::Configuration(format!("invalid aeron.sender.cpu.affinity '{v}'"))
            })?;
            ctx.sender_cpu_affinity = Some(core);
        }
        if let Some(v) = store.get("aeron.receiver.cpu.affinity") {
            let core: usize = v.trim().parse().map_err(|_| {
                AeronError::Configuration(format!("invalid aeron.receiver.cpu.affinity '{v}'"))
            })?;
            ctx.receiver_cpu_affinity = Some(core);
        }
        if let Some(tp) = store.get("aeron.transport.provider") {
            ctx.default_transport_provider = tp.trim().to_ascii_lowercase();
        }
        if let Some(v) = store.get("aeron.udp.channel.outgoing.interceptors") {
            ctx.outgoing_interceptors = v.trim().to_string();
        }
        if let Some(v) = store.get("aeron.udp.channel.incoming.interceptors") {
            ctx.incoming_interceptors = v.trim().to_string();
        }
        if let Some(v) = store.get("aeron.driver.dynamic.libraries") {
            ctx.dynamic_libraries = v.trim().to_string();
        }
        ctx.print_configuration = store.get_bool("aeron.print.configuration", ctx.print_configuration)?;
        ctx.pre_touch_mapped_memory =
            store.get_bool("aeron.pre.touch.mapped.memory", ctx.pre_touch_mapped_memory)?;
        ctx.lock_memory = store.get_bool("aeron.term.buffer.lock.memory", ctx.lock_memory)?;
        ctx.dir_delete_on_start = store.get_bool("aeron.dir.delete.on.start", ctx.dir_delete_on_start)?;
        ctx.dir_delete_on_shutdown = store.get_bool("aeron.dir.delete.on.shutdown", ctx.dir_delete_on_shutdown)?;
        #[cfg(feature = "dpdk")]
        {
            let has_dpdk_prop = !store.keys_with_prefix("aeron.dpdk.").is_empty();
            if has_dpdk_prop || ctx.default_transport_provider == "dpdk" {
                ctx.dpdk_config = Some(crate::transport::dpdk::DpdkConfig::from_property_store(store)?);
            }
        }
        #[cfg(feature = "efvi")]
        {
            let has_efvi_prop = !store.keys_with_prefix("aeron.efvi.").is_empty();
            if has_efvi_prop || ctx.default_transport_provider == "efvi" {
                ctx.efvi_config = Some(crate::transport::efvi::EfviConfig::from_property_store(store)?);
            }
        }
        #[cfg(feature = "vma")]
        {
            let has_vma_prop = !store.keys_with_prefix("aeron.vma.").is_empty();
            if has_vma_prop || ctx.default_transport_provider == "vma" {
                ctx.vma_config = Some(crate::transport::vma::VmaConfig::from_property_store(store)?);
            }
        }
        Ok(ctx)
    }
}

/// Applies thread CPU affinity on supported platforms (Linux `sched_setaffinity`; best-effort no-op elsewhere).
pub fn apply_thread_affinity(core: usize) {
    #[cfg(target_os = "linux")]
    {
        if core >= libc::CPU_SETSIZE as usize {
            eprintln!(
                "ignoring thread affinity core {core}: exceeds CPU_SETSIZE ({})",
                libc::CPU_SETSIZE
            );
            return;
        }
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_ZERO(&mut set);
            libc::CPU_SET(core, &mut set);
            let _ = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = core;
    }
}

pub fn receiver_window_length(term_length: usize, initial_window_length: usize) -> usize {
    let half_term = term_length / 2;
    initial_window_length.min(half_term)
}

pub fn publication_window_length(term_length: usize) -> usize {
    term_length / 2
}
