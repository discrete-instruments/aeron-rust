use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aeron_common::bitutil::parse_duration_ns;
use aeron_common::channel_uri::{
    default_aeron_dir, AERON_CLIENT_RESOURCE_LINGER_DURATION_ENV_VAR, AERON_DIR_ENV_VAR,
    AERON_DRIVER_TIMEOUT_ENV_VAR,
};
use aeron_common::clock::{EpochClock, NanoClock, SystemEpochClock, SystemNanoClock};
use aeron_common::command::PublicationErrorFrame;
use aeron_common::concurrent::{
    default_error_handler, ErrorHandler, IdleStrategy, IdleStrategyFactory, SleepingIdleStrategy,
};
use aeron_common::counters::COUNTER_MAX_CLIENT_NAME_LENGTH;

use crate::image::Image;

pub const AERON_CLIENT_NAME_ENV_VAR: &str = "AERON_CLIENT_NAME";
pub const AERON_CLIENT_IDLE_SLEEP_DURATION_ENV_VAR: &str = "AERON_CLIENT_IDLE_SLEEP_DURATION";
pub const AERON_CLIENT_PRE_TOUCH_MAPPED_MEMORY_ENV_VAR: &str =
    "AERON_CLIENT_PRE_TOUCH_MAPPED_MEMORY";
pub const AERON_CLIENT_CLOSE_LINGER_DURATION_ENV_VAR: &str =
    "AERON_CLIENT_CLOSE_LINGER_DURATION";

fn truncate_client_name(mut s: String) -> String {
    if s.len() > COUNTER_MAX_CLIENT_NAME_LENGTH {
        let mut end = COUNTER_MAX_CLIENT_NAME_LENGTH;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

pub const DEFAULT_DRIVER_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_KEEPALIVE_INTERVAL_NS: u64 = 500_000_000; // 500ms
pub const DEFAULT_RESOURCE_LINGER_DURATION_NS: u64 = 3_000_000_000; // 3s
pub const DEFAULT_CLOSE_LINGER_DURATION_NS: u64 = 0;
pub const DEFAULT_IDLE_SLEEP_DURATION_NS: u64 = 16_000_000; // 16ms

pub type AvailableImageHandler = Arc<dyn Fn(&Image) + Send + Sync>;
pub type UnavailableImageHandler = Arc<dyn Fn(&Image) + Send + Sync>;
pub type AvailableCounterHandler = Arc<dyn Fn(i64, i32) + Send + Sync>;
pub type UnavailableCounterHandler = Arc<dyn Fn(i64, i32) + Send + Sync>;
pub type CloseClientHandler = Arc<dyn Fn() + Send + Sync>;
pub type PublicationErrorFrameHandler = Arc<dyn Fn(&PublicationErrorFrame) + Send + Sync>;

#[derive(Clone)]
pub struct Context {
    aeron_dir: PathBuf,
    driver_timeout_ms: u64,
    keepalive_interval_ns: u64,
    resource_linger_duration_ns: u64,
    close_linger_duration_ns: u64,
    idle_sleep_duration_ns: u64,
    pre_touch_mapped_memory: bool,
    use_conductor_agent_invoker: bool,
    client_name: String,
    epoch_clock: Arc<dyn EpochClock>,
    nano_clock: Arc<dyn NanoClock>,
    idle_strategy_factory: IdleStrategyFactory,
    error_handler: ErrorHandler,
    available_image_handler: Option<AvailableImageHandler>,
    unavailable_image_handler: Option<UnavailableImageHandler>,
    available_counter_handler: Option<AvailableCounterHandler>,
    unavailable_counter_handler: Option<UnavailableCounterHandler>,
    on_close_client_handler: Option<CloseClientHandler>,
    publication_error_frame_handler: Option<PublicationErrorFrameHandler>,
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

impl Context {
    pub fn new() -> Self {
        let aeron_dir = std::env::var(AERON_DIR_ENV_VAR)
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_aeron_dir);

        let driver_timeout_ms = std::env::var(AERON_DRIVER_TIMEOUT_ENV_VAR)
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_DRIVER_TIMEOUT_MS);

        let resource_linger_duration_ns =
            std::env::var(AERON_CLIENT_RESOURCE_LINGER_DURATION_ENV_VAR)
                .ok()
                .and_then(|s| parse_duration_ns(&s).ok())
                .unwrap_or(DEFAULT_RESOURCE_LINGER_DURATION_NS);

        let close_linger_duration_ns = std::env::var(AERON_CLIENT_CLOSE_LINGER_DURATION_ENV_VAR)
            .ok()
            .and_then(|s| parse_duration_ns(&s).ok())
            .unwrap_or(DEFAULT_CLOSE_LINGER_DURATION_NS);

        let idle_sleep_duration_ns = std::env::var(AERON_CLIENT_IDLE_SLEEP_DURATION_ENV_VAR)
            .ok()
            .and_then(|s| parse_duration_ns(&s).ok())
            .unwrap_or(DEFAULT_IDLE_SLEEP_DURATION_NS);

        let pre_touch_mapped_memory = std::env::var(AERON_CLIENT_PRE_TOUCH_MAPPED_MEMORY_ENV_VAR)
            .ok()
            .is_some_and(|s| s.eq_ignore_ascii_case("true") || s == "1");

        let client_name = std::env::var(AERON_CLIENT_NAME_ENV_VAR)
            .ok()
            .map(truncate_client_name)
            .unwrap_or_default();

        Self {
            aeron_dir,
            driver_timeout_ms,
            keepalive_interval_ns: DEFAULT_KEEPALIVE_INTERVAL_NS,
            resource_linger_duration_ns,
            close_linger_duration_ns,
            idle_sleep_duration_ns,
            pre_touch_mapped_memory,
            use_conductor_agent_invoker: false,
            client_name,
            epoch_clock: Arc::new(SystemEpochClock),
            nano_clock: Arc::new(SystemNanoClock),
            idle_strategy_factory: Arc::new(move || {
                Box::new(SleepingIdleStrategy::from_nanos(idle_sleep_duration_ns))
            }),
            error_handler: default_error_handler(),
            available_image_handler: None,
            unavailable_image_handler: None,
            available_counter_handler: None,
            unavailable_counter_handler: None,
            on_close_client_handler: None,
            publication_error_frame_handler: None,
        }
    }

    pub fn aeron_dir(&self) -> &Path {
        &self.aeron_dir
    }

    pub fn set_aeron_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.aeron_dir = dir.as_ref().to_path_buf();
        self
    }

    pub fn driver_timeout_ms(&self) -> u64 {
        self.driver_timeout_ms
    }

    pub fn set_driver_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.driver_timeout_ms = timeout_ms;
        self
    }

    pub fn keepalive_interval_ns(&self) -> u64 {
        self.keepalive_interval_ns
    }

    pub fn set_keepalive_interval_ns(mut self, ns: u64) -> Self {
        self.keepalive_interval_ns = ns;
        self
    }

    pub fn resource_linger_duration_ns(&self) -> u64 {
        self.resource_linger_duration_ns
    }

    pub fn set_resource_linger_duration_ns(mut self, ns: u64) -> Self {
        self.resource_linger_duration_ns = ns;
        self
    }

    pub fn close_linger_duration_ns(&self) -> u64 {
        self.close_linger_duration_ns
    }

    pub fn set_close_linger_duration_ns(mut self, ns: u64) -> Self {
        self.close_linger_duration_ns = ns;
        self
    }

    pub fn idle_sleep_duration_ns(&self) -> u64 {
        self.idle_sleep_duration_ns
    }

    pub fn set_idle_sleep_duration_ns(mut self, ns: u64) -> Self {
        self.idle_sleep_duration_ns = ns;
        self.idle_strategy_factory =
            Arc::new(move || Box::new(SleepingIdleStrategy::from_nanos(ns)));
        self
    }

    pub fn set_idle_strategy_factory(mut self, factory: IdleStrategyFactory) -> Self {
        self.idle_strategy_factory = factory;
        self
    }

    pub fn create_idle_strategy(&self) -> Box<dyn IdleStrategy> {
        (self.idle_strategy_factory)()
    }

    pub fn pre_touch_mapped_memory(&self) -> bool {
        self.pre_touch_mapped_memory
    }

    pub fn set_pre_touch_mapped_memory(mut self, pre_touch: bool) -> Self {
        self.pre_touch_mapped_memory = pre_touch;
        self
    }

    pub fn use_conductor_agent_invoker(&self) -> bool {
        self.use_conductor_agent_invoker
    }

    pub fn set_use_conductor_agent_invoker(mut self, use_invoker: bool) -> Self {
        self.use_conductor_agent_invoker = use_invoker;
        self
    }

    pub fn client_name(&self) -> &str {
        &self.client_name
    }

    pub fn set_client_name(mut self, name: impl Into<String>) -> Self {
        self.client_name = truncate_client_name(name.into());
        self
    }

    pub fn epoch_clock(&self) -> &Arc<dyn EpochClock> {
        &self.epoch_clock
    }

    pub fn set_epoch_clock(mut self, clock: Arc<dyn EpochClock>) -> Self {
        self.epoch_clock = clock;
        self
    }

    pub fn nano_clock(&self) -> &Arc<dyn NanoClock> {
        &self.nano_clock
    }

    pub fn set_nano_clock(mut self, clock: Arc<dyn NanoClock>) -> Self {
        self.nano_clock = clock;
        self
    }

    pub fn error_handler(&self) -> &ErrorHandler {
        &self.error_handler
    }

    pub fn set_error_handler(mut self, handler: ErrorHandler) -> Self {
        self.error_handler = handler;
        self
    }

    pub fn available_image_handler(&self) -> Option<&AvailableImageHandler> {
        self.available_image_handler.as_ref()
    }

    pub fn set_available_image_handler(mut self, handler: AvailableImageHandler) -> Self {
        self.available_image_handler = Some(handler);
        self
    }

    pub fn unavailable_image_handler(&self) -> Option<&UnavailableImageHandler> {
        self.unavailable_image_handler.as_ref()
    }

    pub fn set_unavailable_image_handler(mut self, handler: UnavailableImageHandler) -> Self {
        self.unavailable_image_handler = Some(handler);
        self
    }

    pub fn available_counter_handler(&self) -> Option<&AvailableCounterHandler> {
        self.available_counter_handler.as_ref()
    }

    pub fn set_available_counter_handler(mut self, handler: AvailableCounterHandler) -> Self {
        self.available_counter_handler = Some(handler);
        self
    }

    pub fn unavailable_counter_handler(&self) -> Option<&UnavailableCounterHandler> {
        self.unavailable_counter_handler.as_ref()
    }

    pub fn set_unavailable_counter_handler(mut self, handler: UnavailableCounterHandler) -> Self {
        self.unavailable_counter_handler = Some(handler);
        self
    }

    pub fn on_close_client_handler(&self) -> Option<&CloseClientHandler> {
        self.on_close_client_handler.as_ref()
    }

    pub fn set_on_close_client_handler(mut self, handler: CloseClientHandler) -> Self {
        self.on_close_client_handler = Some(handler);
        self
    }

    pub fn publication_error_frame_handler(&self) -> Option<&PublicationErrorFrameHandler> {
        self.publication_error_frame_handler.as_ref()
    }

    pub fn set_publication_error_frame_handler(
        mut self,
        handler: PublicationErrorFrameHandler,
    ) -> Self {
        self.publication_error_frame_handler = Some(handler);
        self
    }

    pub fn driver_timeout_duration(&self) -> Duration {
        Duration::from_millis(self.driver_timeout_ms)
    }
}
