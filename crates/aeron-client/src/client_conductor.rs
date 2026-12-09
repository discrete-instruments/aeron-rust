use std::cell::Cell;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use agrona::collections::Long2ObjectHashMap;

use aeron_common::command::*;
use aeron_common::concurrent::ring_buffer::ManyToOneRingBuffer;
use aeron_common::concurrent::{Agent, AtomicCounter, CountersReader, ErrorHandler};
use aeron_common::counters::ChannelEndpointStatus;
use aeron_common::error::{AeronError, ErrorCode, Result};
use aeron_common::logbuffer::LogBuffers;
use aeron_common::MappedFile;

use crate::context::{
    AvailableCounterHandler, AvailableImageHandler, CloseClientHandler, Context,
    PublicationErrorFrameHandler, UnavailableCounterHandler, UnavailableImageHandler,
};
use crate::counter::Counter;
use crate::driver_events_adapter::{DriverEventsAdapter, DriverEventsListener};
use crate::driver_proxy::DriverProxy;
use crate::image::Image;
use crate::publication::{ConcurrentPublication, ExclusivePublication};
use crate::subscription::{Subscription, SubscriptionState};

#[derive(Debug)]
pub(crate) enum PendingResponse {
    Pending,
    PublicationReady(PublicationBuffersReady),
    ExclusivePublicationReady(PublicationBuffersReady),
    SubscriptionReady(SubscriptionReady),
    CounterReady(CounterUpdate),
    StaticCounterReady(CounterUpdate),
    OperationSuccess,
    NextSessionId(i32),
    Error(ErrorCode, String),
}

#[derive(Clone)]
pub(crate) enum PendingRequestMeta {
    Publication { channel: String, stream_id: i32 },
    ExclusivePublication { channel: String, stream_id: i32 },
    Subscription {
        channel: String,
        stream_id: i32,
        available_image_handler: Option<AvailableImageHandler>,
        unavailable_image_handler: Option<UnavailableImageHandler>,
    },
    Counter { is_static: bool },
    SimpleOp,
    NextSessionId,
}

enum PendingCallback {
    AvailableImage {
        sub_handler: Option<AvailableImageHandler>,
        ctx_handler: Option<AvailableImageHandler>,
        image: Arc<Image>,
    },
    UnavailableImage {
        sub_handler: Option<UnavailableImageHandler>,
        ctx_handler: Option<UnavailableImageHandler>,
        image: Arc<Image>,
    },
    AvailableCounter {
        handler: AvailableCounterHandler,
        registration_id: i64,
        counter_id: i32,
    },
    UnavailableCounter {
        handler: UnavailableCounterHandler,
        registration_id: i64,
        counter_id: i32,
    },
    PublicationError {
        handler: PublicationErrorFrameHandler,
        frame: PublicationErrorFrame,
    },
    Error {
        handler: ErrorHandler,
        err: AeronError,
    },
    CloseClient {
        handler: CloseClientHandler,
    },
}

thread_local! {
    static ACTIVE_CONDUCTOR_PTR: Cell<usize> = const { Cell::new(0) };
}

struct ConductorThreadGuard {
    prev: usize,
}

impl ConductorThreadGuard {
    fn enter(conductor: &ClientConductorInner) -> Self {
        let addr = (conductor as *const ClientConductorInner) as usize;
        let prev = ACTIVE_CONDUCTOR_PTR.with(|c| {
            let prev = c.get();
            c.set(addr);
            prev
        });
        Self { prev }
    }
}

impl Drop for ConductorThreadGuard {
    fn drop(&mut self) {
        ACTIVE_CONDUCTOR_PTR.with(|c| c.set(self.prev));
    }
}

struct ConductorState {
    driver_proxy: DriverProxy,
    pending: Long2ObjectHashMap<(PendingRequestMeta, PendingResponse)>,
    publications: Long2ObjectHashMap<(usize, LogBuffers)>,
    pub_links: Long2ObjectHashMap<(i64, i32)>,
    exclusive_pub_ids: HashSet<i64>,
    subscriptions: Long2ObjectHashMap<Arc<SubscriptionState>>,
    channel_status_ids: Long2ObjectHashMap<usize>,
    async_remove_corr_ids: HashSet<i64>,
    pending_available_images: Long2ObjectHashMap<Vec<ImageBuffersReady>>,
    lingering_logs: Vec<(i64, LogBuffers)>,
    time_of_last_keepalive_ns: i64,
    is_closed: bool,
    driver_timed_out: bool,
}

pub struct ClientConductorInner {
    _cnc_mapped: MappedFile,
    ctx: Context,
    client_id: i64,
    to_driver_rb: ManyToOneRingBuffer,
    counters_reader: CountersReader,
    driver_events: Mutex<DriverEventsAdapter>,
    state: Mutex<ConductorState>,
    response_cv: Condvar,
    invoker_mode: bool,
    is_closed: AtomicBool,
}

impl ClientConductorInner {
    pub(crate) fn new(
        cnc_mapped: MappedFile,
        ctx: Context,
        driver_proxy: DriverProxy,
        driver_events: DriverEventsAdapter,
        counters_reader: CountersReader,
        to_driver_rb: ManyToOneRingBuffer,
    ) -> Arc<Self> {
        let client_id = driver_proxy.client_id();
        let invoker_mode = ctx.use_conductor_agent_invoker();
        let now_ns = ctx.nano_clock().nano_time();

        Arc::new(Self {
            _cnc_mapped: cnc_mapped,
            ctx,
            client_id,
            to_driver_rb,
            counters_reader,
            driver_events: Mutex::new(driver_events),
            state: Mutex::new(ConductorState {
                driver_proxy,
                pending: Long2ObjectHashMap::new(),
                publications: Long2ObjectHashMap::new(),
                pub_links: Long2ObjectHashMap::new(),
                exclusive_pub_ids: HashSet::new(),
                subscriptions: Long2ObjectHashMap::new(),
                channel_status_ids: Long2ObjectHashMap::new(),
                async_remove_corr_ids: HashSet::new(),
                pending_available_images: Long2ObjectHashMap::new(),
                lingering_logs: Vec::new(),
                time_of_last_keepalive_ns: now_ns,
                is_closed: false,
                driver_timed_out: false,
            }),
            response_cv: Condvar::new(),
            invoker_mode,
            is_closed: AtomicBool::new(false),
        })
    }

    #[inline]
    pub fn client_id(&self) -> i64 {
        self.client_id
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.is_closed.load(Ordering::Acquire)
    }

    #[inline]
    pub fn counters_reader(&self) -> CountersReader {
        self.counters_reader.clone()
    }

    #[inline]
    pub fn next_correlation_id(&self) -> i64 {
        self.to_driver_rb.next_correlation_id()
    }

    #[inline]
    fn is_on_conductor_thread(&self) -> bool {
        let addr = (self as *const ClientConductorInner) as usize;
        ACTIVE_CONDUCTOR_PTR.with(|c| c.get() == addr)
    }

    pub(crate) fn linger_log_buffers_if_off_thread(&self, logs: LogBuffers) {
        if self.is_closed() || self.is_on_conductor_thread() {
            return;
        }
        if let Ok(mut state) = self.state.try_lock() {
            if !state.is_closed && !state.driver_timed_out {
                let deadline = self.ctx.nano_clock().nano_time()
                    + self.ctx.resource_linger_duration_ns() as i64;
                state.lingering_logs.push((deadline, logs));
            }
        }
    }

    pub(crate) fn is_command_active(&self, correlation_id: i64) -> bool {
        if self.is_closed() {
            return false;
        }
        self.state
            .lock()
            .expect("conductor mutex poisoned")
            .pending
            .contains_key(correlation_id)
    }

    pub(crate) fn has_active_commands(&self) -> bool {
        if self.is_closed() {
            return false;
        }
        !self
            .state
            .lock()
            .expect("conductor mutex poisoned")
            .pending
            .is_empty()
    }

    fn handle_driver_timeout_locked(
        &self,
        state: &mut ConductorState,
        callbacks: &mut Vec<PendingCallback>,
        err: AeronError,
    ) {
        if state.driver_timed_out {
            return;
        }
        state.driver_timed_out = true;
        state.is_closed = true;
        for (_, sub) in state.subscriptions.iter() {
            sub.is_closed.store(true, Ordering::Release);
            let imgs = sub.clear_images();
            for img in imgs {
                let _ = img.close_and_linger();
                if sub.unavailable_image_handler.is_some()
                    || self.ctx.unavailable_image_handler().is_some()
                {
                    callbacks.push(PendingCallback::UnavailableImage {
                        sub_handler: sub.unavailable_image_handler.clone(),
                        ctx_handler: self.ctx.unavailable_image_handler().cloned(),
                        image: img,
                    });
                }
            }
        }
        state.subscriptions.clear();
        state.publications.clear();
        state.pub_links.clear();
        state.exclusive_pub_ids.clear();
        state.channel_status_ids.clear();
        state.async_remove_corr_ids.clear();
        state.pending_available_images.clear();
        state.lingering_logs.clear();
        callbacks.push(PendingCallback::Error {
            handler: Arc::clone(self.ctx.error_handler()),
            err,
        });
        if !self.is_closed.swap(true, Ordering::AcqRel) {
            if let Some(h) = self.ctx.on_close_client_handler() {
                callbacks.push(PendingCallback::CloseClient {
                    handler: Arc::clone(h),
                });
            }
        }
        self.response_cv.notify_all();
    }

    pub(crate) fn do_work(self: &Arc<Self>) -> Result<usize> {
        if self.is_closed() {
            return Ok(0);
        }

        let _thread_guard = ConductorThreadGuard::enter(self);
        let mut callbacks = Vec::new();
        let mut expired_logs = Vec::new();
        let mut work_count = 0usize;

        {
            let mut driver_events = self
                .driver_events
                .lock()
                .map_err(|_| AeronError::IllegalState("driver_events mutex poisoned".into()))?;
            let mut state = self
                .state
                .lock()
                .map_err(|_| AeronError::IllegalState("conductor mutex poisoned".into()))?;
            if state.is_closed {
                return Ok(0);
            }

            // 1. Poll broadcast events from driver
            let response_received;
            {
                let mut listener = EventCollector {
                    conductor: self,
                    state: &mut state,
                    callbacks: &mut callbacks,
                    response_received: false,
                };
                for _ in 0..16 {
                    match driver_events.receive(&mut listener) {
                        Ok(0) => break,
                        Ok(n) => work_count += n,
                        Err(e @ AeronError::BroadcastLapped(_)) => {
                            self.handle_driver_timeout_locked(
                                listener.state,
                                listener.callbacks,
                                e,
                            );
                            break;
                        }
                        Err(e) => {
                            listener.callbacks.push(PendingCallback::Error {
                                handler: Arc::clone(self.ctx.error_handler()),
                                err: e,
                            });
                            break;
                        }
                    }
                }
                response_received = listener.response_received;
            }

            // 2. Keepalive and driver liveness check
            let now_ns = self.ctx.nano_clock().nano_time();
            if now_ns.saturating_sub(state.time_of_last_keepalive_ns)
                >= self.ctx.keepalive_interval_ns() as i64
            {
                state.time_of_last_keepalive_ns = now_ns;
                let last_hb_ms = state.driver_proxy.time_of_last_driver_keepalive_ms();
                let now_ms = self.ctx.epoch_clock().time();
                let driver_lost = (last_hb_ms == -1)
                    || (last_hb_ms > 0
                        && now_ms.saturating_sub(last_hb_ms)
                            > self.ctx.driver_timeout_ms() as i64);
                if driver_lost {
                    let err = if last_hb_ms == -1 {
                        AeronError::DriverTimeout("media driver shut down".into())
                    } else {
                        AeronError::DriverTimeout(format!(
                            "driver has been inactive for > {}ms",
                            self.ctx.driver_timeout_ms()
                        ))
                    };
                    self.handle_driver_timeout_locked(&mut state, &mut callbacks, err);
                } else if !state.driver_timed_out {
                    let _ = state.driver_proxy.send_client_keepalive();
                    work_count += 1;
                }
            }

            // 3. Sweep lingered log buffers whose expire deadline passed
            let mut i = 0;
            while i < state.lingering_logs.len() {
                if now_ns >= state.lingering_logs[i].0 {
                    let (_, logs) = state.lingering_logs.swap_remove(i);
                    expired_logs.push(logs);
                } else {
                    i += 1;
                }
            }

            if response_received && !state.pending.is_empty() {
                self.response_cv.notify_all();
            }
        }

        // Drop expired LogBuffers outside lock
        drop(expired_logs);

        // Execute user callbacks outside lock
        self.dispatch_callbacks(callbacks);

        Ok(work_count)
    }

    fn dispatch_callbacks(&self, callbacks: Vec<PendingCallback>) {
        for cb in callbacks {
            match cb {
                PendingCallback::AvailableImage {
                    sub_handler,
                    ctx_handler,
                    image,
                } => {
                    if let Some(h) = sub_handler {
                        h(&image);
                    }
                    if let Some(h) = ctx_handler {
                        h(&image);
                    }
                }
                PendingCallback::UnavailableImage {
                    sub_handler,
                    ctx_handler,
                    image,
                } => {
                    if let Some(h) = sub_handler {
                        h(&image);
                    }
                    if let Some(h) = ctx_handler {
                        h(&image);
                    }
                }
                PendingCallback::AvailableCounter {
                    handler,
                    registration_id,
                    counter_id,
                } => handler(registration_id, counter_id),
                PendingCallback::UnavailableCounter {
                    handler,
                    registration_id,
                    counter_id,
                } => handler(registration_id, counter_id),
                PendingCallback::PublicationError { handler, frame } => handler(&frame),
                PendingCallback::Error { handler, err } => handler(&err),
                PendingCallback::CloseClient { handler } => handler(),
            }
        }
    }

    fn lock_open_and_active(&self) -> Result<MutexGuard<'_, ConductorState>> {
        let state = self.state.lock().expect("conductor mutex poisoned");
        if state.driver_timed_out {
            return Err(AeronError::DriverTimeout("driver timed out".into()));
        }
        if self.is_closed() || state.is_closed {
            return Err(AeronError::Closed("Aeron client is closed".into()));
        }
        Ok(state)
    }

    pub(crate) fn start_add_publication(&self, channel: &str, stream_id: i32) -> Result<i64> {
        let mut state = self.lock_open_and_active()?;
        let corr_id = state.driver_proxy.add_publication(channel, stream_id)?;
        state.pending.put(
            corr_id,
            (
                PendingRequestMeta::Publication {
                    channel: channel.to_string(),
                    stream_id,
                },
                PendingResponse::Pending,
            ),
        );
        Ok(corr_id)
    }

    pub(crate) fn start_add_exclusive_publication(
        &self,
        channel: &str,
        stream_id: i32,
    ) -> Result<i64> {
        let mut state = self.lock_open_and_active()?;
        let corr_id = state
            .driver_proxy
            .add_exclusive_publication(channel, stream_id)?;
        state.pending.put(
            corr_id,
            (
                PendingRequestMeta::ExclusivePublication {
                    channel: channel.to_string(),
                    stream_id,
                },
                PendingResponse::Pending,
            ),
        );
        Ok(corr_id)
    }

    pub(crate) fn start_add_subscription(
        &self,
        channel: &str,
        stream_id: i32,
        available_image_handler: Option<AvailableImageHandler>,
        unavailable_image_handler: Option<UnavailableImageHandler>,
    ) -> Result<i64> {
        let mut state = self.lock_open_and_active()?;
        let corr_id = state.driver_proxy.add_subscription(channel, stream_id)?;
        state.pending.put(
            corr_id,
            (
                PendingRequestMeta::Subscription {
                    channel: channel.to_string(),
                    stream_id,
                    available_image_handler,
                    unavailable_image_handler,
                },
                PendingResponse::Pending,
            ),
        );
        Ok(corr_id)
    }

    pub(crate) fn start_add_counter(&self, type_id: i32, key: &[u8], label: &str) -> Result<i64> {
        let mut state = self.lock_open_and_active()?;
        let corr_id = state.driver_proxy.add_counter(type_id, key, label)?;
        state.pending.put(
            corr_id,
            (
                PendingRequestMeta::Counter { is_static: false },
                PendingResponse::Pending,
            ),
        );
        Ok(corr_id)
    }

    pub(crate) fn start_add_static_counter(
        &self,
        type_id: i32,
        key: &[u8],
        label: &str,
        registration_id: i64,
    ) -> Result<i64> {
        let mut state = self.lock_open_and_active()?;
        let corr_id =
            state
                .driver_proxy
                .add_static_counter(type_id, key, label, registration_id)?;
        state.pending.put(
            corr_id,
            (
                PendingRequestMeta::Counter { is_static: true },
                PendingResponse::Pending,
            ),
        );
        Ok(corr_id)
    }

    pub(crate) fn start_next_available_session_id(&self, stream_id: i32) -> Result<i64> {
        let mut state = self.lock_open_and_active()?;
        let corr_id = state
            .driver_proxy
            .get_next_available_session_id(stream_id)?;
        state.pending.put(
            corr_id,
            (PendingRequestMeta::NextSessionId, PendingResponse::Pending),
        );
        Ok(corr_id)
    }

    pub(crate) fn poll_registration_raw(
        self: &Arc<Self>,
        correlation_id: i64,
    ) -> Result<Option<(PendingRequestMeta, PendingResponse)>> {
        if self.invoker_mode {
            self.do_work()?;
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| AeronError::IllegalState("conductor mutex poisoned".into()))?;
        if state.is_closed {
            return Err(AeronError::Closed("Aeron client is closed".into()));
        }
        let is_ready = state
            .pending
            .get(correlation_id)
            .map(|(_, resp)| !matches!(resp, PendingResponse::Pending))
            .unwrap_or(false);
        if is_ready {
            state.pending_available_images.remove(correlation_id);
            Ok(state.pending.remove(correlation_id))
        } else {
            Ok(None)
        }
    }

    pub(crate) fn await_registration(
        self: &Arc<Self>,
        correlation_id: i64,
    ) -> Result<(PendingRequestMeta, PendingResponse)> {
        if self.is_on_conductor_thread() {
            return Err(AeronError::IllegalState(
                "reentrant call from conductor callback".into(),
            ));
        }
        let deadline = Instant::now() + self.ctx.driver_timeout_duration();
        loop {
            if self.invoker_mode {
                let work = self.do_work()?;
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| AeronError::IllegalState("conductor mutex poisoned".into()))?;
                if state.driver_timed_out {
                    return Err(AeronError::DriverTimeout("driver timed out".into()));
                }
                if state.is_closed {
                    return Err(AeronError::Closed("Aeron client is closed".into()));
                }
                let ready = state
                    .pending
                    .get(correlation_id)
                    .map(|(_, r)| !matches!(r, PendingResponse::Pending))
                    .unwrap_or(false);
                if ready {
                    state.pending_available_images.remove(correlation_id);
                    return Ok(state.pending.remove(correlation_id).unwrap());
                }
                if Instant::now() >= deadline {
                    state.pending.remove(correlation_id);
                    state.pending_available_images.remove(correlation_id);
                    return Err(AeronError::DriverTimeout(format!(
                        "timed out waiting for correlation_id={correlation_id}"
                    )));
                }
                drop(state);
                if work == 0 {
                    std::thread::sleep(Duration::from_micros(50));
                }
            } else {
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| AeronError::IllegalState("conductor mutex poisoned".into()))?;
                loop {
                    if state.driver_timed_out {
                        return Err(AeronError::DriverTimeout("driver timed out".into()));
                    }
                    if state.is_closed {
                        return Err(AeronError::Closed("Aeron client is closed".into()));
                    }
                    let ready = state
                        .pending
                        .get(correlation_id)
                        .map(|(_, r)| !matches!(r, PendingResponse::Pending))
                        .unwrap_or(false);
                    if ready {
                        state.pending_available_images.remove(correlation_id);
                        return Ok(state.pending.remove(correlation_id).unwrap());
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        state.pending.remove(correlation_id);
                        state.pending_available_images.remove(correlation_id);
                        return Err(AeronError::DriverTimeout(format!(
                            "timed out waiting for correlation_id={correlation_id}"
                        )));
                    }
                    let wait_for = (deadline - now).min(Duration::from_millis(20));
                    let (guard, _) = self
                        .response_cv
                        .wait_timeout(state, wait_for)
                        .map_err(|_| AeronError::IllegalState("conductor mutex poisoned".into()))?;
                    state = guard;
                }
            }
        }
    }

    pub(crate) fn poll_subscription(
        self: &Arc<Self>,
        correlation_id: i64,
    ) -> Result<Option<Subscription>> {
        if self.invoker_mode {
            self.do_work()?;
        }
        if self.is_closed() {
            return Err(AeronError::Closed("Aeron client is closed".into()));
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| AeronError::IllegalState("conductor mutex poisoned".into()))?;
        if state.is_closed {
            return Err(AeronError::Closed("Aeron client is closed".into()));
        }
        let is_ready = state
            .pending
            .get(correlation_id)
            .map(|(_, resp)| !matches!(resp, PendingResponse::Pending))
            .unwrap_or(false);
        if !is_ready {
            return Ok(None);
        }
        let (meta, resp) = state.pending.remove(correlation_id).unwrap();
        self.finish_subscription_locked(state, correlation_id, meta, resp)
            .map(Some)
    }

    pub(crate) fn await_subscription(
        self: &Arc<Self>,
        correlation_id: i64,
    ) -> Result<Subscription> {
        if self.is_on_conductor_thread() {
            return Err(AeronError::IllegalState(
                "reentrant call from conductor callback".into(),
            ));
        }
        let deadline = Instant::now() + self.ctx.driver_timeout_duration();
        loop {
            if self.invoker_mode {
                let work = self.do_work()?;
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| AeronError::IllegalState("conductor mutex poisoned".into()))?;
                if state.driver_timed_out {
                    return Err(AeronError::DriverTimeout("driver timed out".into()));
                }
                if state.is_closed {
                    return Err(AeronError::Closed("Aeron client is closed".into()));
                }
                let ready = state
                    .pending
                    .get(correlation_id)
                    .map(|(_, r)| !matches!(r, PendingResponse::Pending))
                    .unwrap_or(false);
                if ready {
                    let (meta, resp) = state.pending.remove(correlation_id).unwrap();
                    return self.finish_subscription_locked(state, correlation_id, meta, resp);
                }
                if Instant::now() >= deadline {
                    state.pending.remove(correlation_id);
                    state.pending_available_images.remove(correlation_id);
                    return Err(AeronError::DriverTimeout(format!(
                        "timed out waiting for correlation_id={correlation_id}"
                    )));
                }
                drop(state);
                if work == 0 {
                    std::thread::sleep(Duration::from_micros(50));
                }
            } else {
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| AeronError::IllegalState("conductor mutex poisoned".into()))?;
                loop {
                    if state.driver_timed_out {
                        return Err(AeronError::DriverTimeout("driver timed out".into()));
                    }
                    if state.is_closed {
                        return Err(AeronError::Closed("Aeron client is closed".into()));
                    }
                    let ready = state
                        .pending
                        .get(correlation_id)
                        .map(|(_, r)| !matches!(r, PendingResponse::Pending))
                        .unwrap_or(false);
                    if ready {
                        let (meta, resp) = state.pending.remove(correlation_id).unwrap();
                        return self.finish_subscription_locked(state, correlation_id, meta, resp);
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        state.pending.remove(correlation_id);
                        state.pending_available_images.remove(correlation_id);
                        return Err(AeronError::DriverTimeout(format!(
                            "timed out waiting for correlation_id={correlation_id}"
                        )));
                    }
                    let wait_for = (deadline - now).min(Duration::from_millis(20));
                    let (guard, _) = self
                        .response_cv
                        .wait_timeout(state, wait_for)
                        .map_err(|_| AeronError::IllegalState("conductor mutex poisoned".into()))?;
                    state = guard;
                }
            }
        }
    }

    fn finish_subscription_locked(
        self: &Arc<Self>,
        mut state: MutexGuard<'_, ConductorState>,
        corr_id: i64,
        meta: PendingRequestMeta,
        resp: PendingResponse,
    ) -> Result<Subscription> {
        let PendingRequestMeta::Subscription {
            channel,
            stream_id,
            available_image_handler,
            unavailable_image_handler,
        } = meta
        else {
            state.pending_available_images.remove(corr_id);
            return Err(AeronError::IllegalState("mismatched pending metadata".into()));
        };

        let ready = match resp {
            PendingResponse::SubscriptionReady(ready) => ready,
            PendingResponse::Error(code, message) => {
                state.pending_available_images.remove(corr_id);
                return Err(AeronError::Registration {
                    correlation_id: corr_id,
                    error_code: code,
                    message,
                });
            }
            _ => {
                state.pending_available_images.remove(corr_id);
                return Err(AeronError::IllegalState("unexpected response".into()));
            }
        };

        let counters_reader = self.counters_reader.clone();
        let sub_state = Arc::new(SubscriptionState::new(
            corr_id,
            stream_id,
            ready.channel_status_indicator_id,
            channel,
            available_image_handler,
            unavailable_image_handler,
        ));
        state
            .subscriptions
            .put(corr_id, Arc::clone(&sub_state));
        if ready.channel_status_indicator_id != ChannelEndpointStatus::NO_ID_ALLOCATED {
            let cs_key = ready.channel_status_indicator_id as i64;
            let next_rc = state.channel_status_ids.get(cs_key).copied().unwrap_or(0) + 1;
            state.channel_status_ids.put(cs_key, next_rc);
        }

        let mut avail_cbs = Vec::new();
        if let Some(buffered) = state.pending_available_images.remove(corr_id) {
            for msg in buffered {
                if let Ok(log_buffers) = LogBuffers::open_existing(
                    &msg.log_file_name,
                    self.ctx.pre_touch_mapped_memory(),
                ) {
                    if let Ok(sub_pos) = AtomicCounter::new(
                        counters_reader.values_buffer(),
                        msg.subscriber_position_id,
                    ) {
                        let image = Arc::new(Image::new(
                            Arc::clone(self),
                            msg.correlation_id,
                            msg.subscription_registration_id,
                            msg.session_id,
                            msg.stream_id,
                            sub_pos,
                            log_buffers,
                            msg.source_identity,
                        ));
                        sub_state.add_image(Arc::clone(&image));
                        avail_cbs.push((
                            sub_state.available_image_handler.clone(),
                            self.ctx.available_image_handler().cloned(),
                            image,
                        ));
                    }
                }
            }
        }
        drop(state);

        for (sub_h, ctx_h, image) in avail_cbs {
            if let Some(h) = sub_h {
                h(&image);
            }
            if let Some(h) = ctx_h {
                h(&image);
            }
        }

        Ok(Subscription::new(Arc::clone(self), sub_state, counters_reader))
    }

    pub(crate) fn build_concurrent_publication(
        self: &Arc<Self>,
        channel: String,
        stream_id: i32,
        ready: PublicationBuffersReady,
    ) -> Result<Arc<ConcurrentPublication>> {
        let log_buffers = {
            let mut state = self.state.lock().expect("conductor mutex poisoned");
            let existing = if let Some((ref mut count, existing_logs)) =
                state.publications.get_mut(ready.registration_id)
            {
                *count += 1;
                Some(existing_logs.clone())
            } else {
                None
            };
            let logs = match existing {
                Some(l) => l,
                None => {
                    drop(state);
                    let opened = LogBuffers::open_existing(
                        &ready.log_file_name,
                        self.ctx.pre_touch_mapped_memory(),
                    )?;
                    state = self.state.lock().expect("conductor mutex poisoned");
                    if let Some((ref mut count, existing_logs)) =
                        state.publications.get_mut(ready.registration_id)
                    {
                        *count += 1;
                        existing_logs.clone()
                    } else {
                        state
                            .publications
                            .put(ready.registration_id, (1, opened.clone()));
                        opened
                    }
                }
            };
            state.pub_links.put(
                ready.correlation_id,
                (ready.registration_id, ready.channel_status_indicator_id),
            );
            if ready.channel_status_indicator_id != ChannelEndpointStatus::NO_ID_ALLOCATED {
                let cs_key = ready.channel_status_indicator_id as i64;
                let next_rc = state.channel_status_ids.get(cs_key).copied().unwrap_or(0) + 1;
                state.channel_status_ids.put(cs_key, next_rc);
            }
            logs
        };

        let counters_reader = self.counters_reader.clone();
        let pos_limit = AtomicCounter::new(
            counters_reader.values_buffer(),
            ready.publication_limit_counter_id,
        )?;
        Ok(Arc::new(ConcurrentPublication::new(
            Some(Arc::clone(self)),
            Some(counters_reader),
            channel,
            stream_id,
            ready.session_id,
            pos_limit,
            ready.channel_status_indicator_id,
            log_buffers,
            ready.registration_id,
            ready.correlation_id,
        )))
    }

    pub(crate) fn build_exclusive_publication(
        self: &Arc<Self>,
        channel: String,
        stream_id: i32,
        ready: PublicationBuffersReady,
    ) -> Result<ExclusivePublication> {
        let counters_reader = self.counters_reader.clone();
        let log_buffers = LogBuffers::open_existing(
            &ready.log_file_name,
            self.ctx.pre_touch_mapped_memory(),
        )?;
        let pos_limit = AtomicCounter::new(
            counters_reader.values_buffer(),
            ready.publication_limit_counter_id,
        )?;
        {
            let mut state = self.state.lock().expect("conductor mutex poisoned");
            state.exclusive_pub_ids.insert(ready.registration_id);
            state.pub_links.put(
                ready.registration_id,
                (ready.registration_id, ready.channel_status_indicator_id),
            );
            if ready.channel_status_indicator_id != ChannelEndpointStatus::NO_ID_ALLOCATED {
                let cs_key = ready.channel_status_indicator_id as i64;
                let next_rc = state.channel_status_ids.get(cs_key).copied().unwrap_or(0) + 1;
                state.channel_status_ids.put(cs_key, next_rc);
            }
        }
        Ok(ExclusivePublication::new(
            Some(Arc::clone(self)),
            Some(counters_reader),
            channel,
            stream_id,
            ready.session_id,
            pos_limit,
            ready.channel_status_indicator_id,
            log_buffers,
            ready.registration_id,
        ))
    }

    pub(crate) fn build_counter(
        self: &Arc<Self>,
        update: CounterUpdate,
        is_static: bool,
    ) -> Result<Counter> {
        let counters_reader = self.counters_reader.clone();
        let atomic = AtomicCounter::new(counters_reader.values_buffer(), update.counter_id)?;
        let reg_id = if is_static {
            counters_reader
                .get_counter_registration_id(update.counter_id)
                .unwrap_or(update.correlation_id)
        } else {
            update.correlation_id
        };
        Ok(Counter::new(
            Arc::clone(self),
            atomic,
            counters_reader,
            reg_id,
            update.correlation_id,
            is_static,
        ))
    }

    pub(crate) fn release_publication(
        &self,
        original_registration_id: i64,
        registration_id: i64,
        revoke: bool,
        log_buffers: LogBuffers,
    ) -> Result<()> {
        if self.is_closed() {
            return Ok(());
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((ref mut count, _)) = state.publications.get_mut(original_registration_id) {
            if *count <= 1 {
                state.publications.remove(original_registration_id);
            } else {
                *count -= 1;
            }
        }
        state.exclusive_pub_ids.remove(&original_registration_id);
        if let Some((_, chan_status_id)) = state.pub_links.remove(registration_id) {
            if chan_status_id != ChannelEndpointStatus::NO_ID_ALLOCATED {
                let cs_key = chan_status_id as i64;
                if let Some(rc) = state.channel_status_ids.get_mut(cs_key) {
                    if *rc <= 1 {
                        state.channel_status_ids.remove(cs_key);
                    } else {
                        *rc -= 1;
                    }
                }
            }
        }
        let linger_deadline =
            self.ctx.nano_clock().nano_time() + self.ctx.resource_linger_duration_ns() as i64;
        state.lingering_logs.push((linger_deadline, log_buffers));
        if !state.is_closed && !state.driver_timed_out {
            if let Ok(cid) = state
                .driver_proxy
                .remove_publication(registration_id, revoke)
            {
                state.async_remove_corr_ids.insert(cid);
            }
        }
        Ok(())
    }

    pub(crate) fn remove_subscription(self: &Arc<Self>, registration_id: i64) -> Result<()> {
        if self.is_closed() {
            return Ok(());
        }
        let on_conductor_thread = self.is_on_conductor_thread();
        let mut unavail_callbacks = Vec::new();
        let corr_id = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(sub_state) = state.subscriptions.remove(registration_id) {
                sub_state.is_closed.store(true, Ordering::Release);
                if sub_state.channel_status_id != ChannelEndpointStatus::NO_ID_ALLOCATED {
                    let cs_key = sub_state.channel_status_id as i64;
                    if let Some(rc) = state.channel_status_ids.get_mut(cs_key) {
                        if *rc <= 1 {
                            state.channel_status_ids.remove(cs_key);
                        } else {
                            *rc -= 1;
                        }
                    }
                }
                let linger_deadline = self.ctx.nano_clock().nano_time()
                    + self.ctx.resource_linger_duration_ns() as i64;
                let imgs = sub_state.clear_images();
                for img in imgs {
                    let logs = img.close_and_linger();
                    state.lingering_logs.push((linger_deadline, logs));
                    if sub_state.unavailable_image_handler.is_some()
                        || self.ctx.unavailable_image_handler().is_some()
                    {
                        unavail_callbacks.push(PendingCallback::UnavailableImage {
                            sub_handler: sub_state.unavailable_image_handler.clone(),
                            ctx_handler: self.ctx.unavailable_image_handler().cloned(),
                            image: img,
                        });
                    }
                }
            }
            if state.is_closed || state.driver_timed_out {
                drop(state);
                self.dispatch_callbacks(unavail_callbacks);
                return Ok(());
            }
            let cid = match state.driver_proxy.remove_subscription(registration_id) {
                Ok(cid) => cid,
                Err(e) => {
                    drop(state);
                    self.dispatch_callbacks(unavail_callbacks);
                    return Err(e);
                }
            };
            if on_conductor_thread {
                state.async_remove_corr_ids.insert(cid);
                drop(state);
                self.dispatch_callbacks(unavail_callbacks);
                return Ok(());
            }
            state.pending.put(
                cid,
                (PendingRequestMeta::SimpleOp, PendingResponse::Pending),
            );
            Some(cid)
        };
        self.dispatch_callbacks(unavail_callbacks);
        if let Some(cid) = corr_id {
            let _ = self.await_registration(cid);
        }
        Ok(())
    }

    pub(crate) fn remove_counter(&self, registration_id: i64) -> Result<()> {
        if self.is_closed() {
            return Ok(());
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.is_closed && !state.driver_timed_out {
            if let Ok(cid) = state.driver_proxy.remove_counter(registration_id) {
                state.async_remove_corr_ids.insert(cid);
            }
        }
        Ok(())
    }

    pub(crate) fn start_add_destination(
        &self,
        registration_id: i64,
        endpoint_channel: &str,
    ) -> Result<i64> {
        let mut state = self.lock_open_and_active()?;
        let cid = state
            .driver_proxy
            .add_destination(registration_id, endpoint_channel)?;
        state.async_remove_corr_ids.insert(cid);
        Ok(cid)
    }

    pub(crate) fn start_remove_destination(
        &self,
        registration_id: i64,
        endpoint_channel: &str,
    ) -> Result<i64> {
        let mut state = self.lock_open_and_active()?;
        let cid = state
            .driver_proxy
            .remove_destination(registration_id, endpoint_channel)?;
        state.async_remove_corr_ids.insert(cid);
        Ok(cid)
    }

    pub(crate) fn start_remove_destination_by_id(
        &self,
        resource_registration_id: i64,
        destination_registration_id: i64,
    ) -> Result<i64> {
        let mut state = self.lock_open_and_active()?;
        let cid = state.driver_proxy.remove_destination_by_id(
            resource_registration_id,
            destination_registration_id,
        )?;
        state.async_remove_corr_ids.insert(cid);
        Ok(cid)
    }

    pub(crate) fn start_add_rcv_destination(
        &self,
        registration_id: i64,
        endpoint_channel: &str,
    ) -> Result<i64> {
        let mut state = self.lock_open_and_active()?;
        let cid = state
            .driver_proxy
            .add_rcv_destination(registration_id, endpoint_channel)?;
        state.async_remove_corr_ids.insert(cid);
        Ok(cid)
    }

    pub(crate) fn start_remove_rcv_destination(
        &self,
        registration_id: i64,
        endpoint_channel: &str,
    ) -> Result<i64> {
        let mut state = self.lock_open_and_active()?;
        let cid = state
            .driver_proxy
            .remove_rcv_destination(registration_id, endpoint_channel)?;
        state.async_remove_corr_ids.insert(cid);
        Ok(cid)
    }

    pub(crate) fn add_destination(
        self: &Arc<Self>,
        registration_id: i64,
        endpoint_channel: &str,
    ) -> Result<i64> {
        let corr_id = {
            let mut state = self.lock_open_and_active()?;
            let cid = state
                .driver_proxy
                .add_destination(registration_id, endpoint_channel)?;
            state.pending.put(
                cid,
                (PendingRequestMeta::SimpleOp, PendingResponse::Pending),
            );
            cid
        };
        match self.await_registration(corr_id)? {
            (_, PendingResponse::OperationSuccess) => Ok(corr_id),
            (_, PendingResponse::Error(code, msg)) => Err(AeronError::Registration {
                correlation_id: corr_id,
                error_code: code,
                message: msg,
            }),
            _ => Err(AeronError::IllegalState("unexpected response".into())),
        }
    }

    pub(crate) fn remove_destination(
        self: &Arc<Self>,
        registration_id: i64,
        endpoint_channel: &str,
    ) -> Result<()> {
        let corr_id = {
            let mut state = self.lock_open_and_active()?;
            let cid = state
                .driver_proxy
                .remove_destination(registration_id, endpoint_channel)?;
            state.pending.put(
                cid,
                (PendingRequestMeta::SimpleOp, PendingResponse::Pending),
            );
            cid
        };
        match self.await_registration(corr_id)? {
            (_, PendingResponse::OperationSuccess) => Ok(()),
            (_, PendingResponse::Error(code, msg)) => Err(AeronError::Registration {
                correlation_id: corr_id,
                error_code: code,
                message: msg,
            }),
            _ => Err(AeronError::IllegalState("unexpected response".into())),
        }
    }

    pub(crate) fn remove_destination_by_id(
        self: &Arc<Self>,
        resource_registration_id: i64,
        destination_registration_id: i64,
    ) -> Result<()> {
        let corr_id = {
            let mut state = self.lock_open_and_active()?;
            let cid = state.driver_proxy.remove_destination_by_id(
                resource_registration_id,
                destination_registration_id,
            )?;
            state.pending.put(
                cid,
                (PendingRequestMeta::SimpleOp, PendingResponse::Pending),
            );
            cid
        };
        match self.await_registration(corr_id)? {
            (_, PendingResponse::OperationSuccess) => Ok(()),
            (_, PendingResponse::Error(code, msg)) => Err(AeronError::Registration {
                correlation_id: corr_id,
                error_code: code,
                message: msg,
            }),
            _ => Err(AeronError::IllegalState("unexpected response".into())),
        }
    }

    pub(crate) fn add_rcv_destination(
        self: &Arc<Self>,
        registration_id: i64,
        endpoint_channel: &str,
    ) -> Result<i64> {
        let corr_id = {
            let mut state = self.lock_open_and_active()?;
            let cid = state
                .driver_proxy
                .add_rcv_destination(registration_id, endpoint_channel)?;
            state.pending.put(
                cid,
                (PendingRequestMeta::SimpleOp, PendingResponse::Pending),
            );
            cid
        };
        match self.await_registration(corr_id)? {
            (_, PendingResponse::OperationSuccess) => Ok(corr_id),
            (_, PendingResponse::Error(code, msg)) => Err(AeronError::Registration {
                correlation_id: corr_id,
                error_code: code,
                message: msg,
            }),
            _ => Err(AeronError::IllegalState("unexpected response".into())),
        }
    }

    pub(crate) fn remove_rcv_destination(
        self: &Arc<Self>,
        registration_id: i64,
        endpoint_channel: &str,
    ) -> Result<()> {
        let corr_id = {
            let mut state = self.lock_open_and_active()?;
            let cid = state
                .driver_proxy
                .remove_rcv_destination(registration_id, endpoint_channel)?;
            state.pending.put(
                cid,
                (PendingRequestMeta::SimpleOp, PendingResponse::Pending),
            );
            cid
        };
        match self.await_registration(corr_id)? {
            (_, PendingResponse::OperationSuccess) => Ok(()),
            (_, PendingResponse::Error(code, msg)) => Err(AeronError::Registration {
                correlation_id: corr_id,
                error_code: code,
                message: msg,
            }),
            _ => Err(AeronError::IllegalState("unexpected response".into())),
        }
    }

    pub(crate) fn reject_image(
        self: &Arc<Self>,
        image_correlation_id: i64,
        position: i64,
        reason: &str,
    ) -> Result<()> {
        let corr_id = {
            let mut state = self.lock_open_and_active()?;
            let cid = state
                .driver_proxy
                .reject_image(image_correlation_id, position, reason)?;
            state.pending.put(
                cid,
                (PendingRequestMeta::SimpleOp, PendingResponse::Pending),
            );
            cid
        };
        match self.await_registration(corr_id)? {
            (_, PendingResponse::OperationSuccess) => Ok(()),
            (_, PendingResponse::Error(code, msg)) => Err(AeronError::Registration {
                correlation_id: corr_id,
                error_code: code,
                message: msg,
            }),
            _ => Err(AeronError::IllegalState("unexpected response".into())),
        }
    }

    pub(crate) fn close(&self) {
        if self.is_closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let close_handler: Option<CloseClientHandler> = self.ctx.on_close_client_handler().cloned();
        let mut callbacks = Vec::new();
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.is_closed = true;
            if !state.driver_timed_out {
                let _ = state.driver_proxy.send_client_close();
            }
            for (_, sub) in state.subscriptions.iter() {
                sub.is_closed.store(true, Ordering::Release);
                let imgs = sub.clear_images();
                for img in imgs {
                    let _ = img.close_and_linger();
                    if sub.unavailable_image_handler.is_some()
                        || self.ctx.unavailable_image_handler().is_some()
                    {
                        callbacks.push(PendingCallback::UnavailableImage {
                            sub_handler: sub.unavailable_image_handler.clone(),
                            ctx_handler: self.ctx.unavailable_image_handler().cloned(),
                            image: img,
                        });
                    }
                }
            }
            state.subscriptions.clear();
            state.publications.clear();
            state.pub_links.clear();
            state.exclusive_pub_ids.clear();
            state.channel_status_ids.clear();
            state.async_remove_corr_ids.clear();
            state.pending_available_images.clear();
            state.lingering_logs.clear();
            self.response_cv.notify_all();
        }
        self.dispatch_callbacks(callbacks);
        if let Some(h) = close_handler {
            h();
        }
    }
}

struct EventCollector<'a> {
    conductor: &'a Arc<ClientConductorInner>,
    state: &'a mut ConductorState,
    callbacks: &'a mut Vec<PendingCallback>,
    response_received: bool,
}

impl DriverEventsListener for EventCollector<'_> {
    fn on_error(&mut self, msg: ErrorResponse) {
        if let Some((_, resp)) = self
            .state
            .pending
            .get_mut(msg.offending_command_correlation_id)
        {
            *resp = PendingResponse::Error(msg.error_code, msg.error_message);
            self.response_received = true;
        } else if self
            .state
            .async_remove_corr_ids
            .remove(&msg.offending_command_correlation_id)
            || (msg.error_code == ErrorCode::ChannelEndpointError
                && self
                    .state
                    .channel_status_ids
                    .contains_key(msg.offending_command_correlation_id))
        {
            self.callbacks.push(PendingCallback::Error {
                handler: Arc::clone(self.conductor.ctx.error_handler()),
                err: AeronError::Registration {
                    correlation_id: msg.offending_command_correlation_id,
                    error_code: msg.error_code,
                    message: msg.error_message,
                },
            });
        }
    }

    fn on_available_image(&mut self, msg: ImageBuffersReady) {
        if let Some(sub_state) = self
            .state
            .subscriptions
            .get(msg.subscription_registration_id)
            .cloned()
        {
            if sub_state.is_closed.load(Ordering::Acquire) {
                return;
            }
            match LogBuffers::open_existing(
                &msg.log_file_name,
                self.conductor.ctx.pre_touch_mapped_memory(),
            ) {
                Ok(log_buffers) => {
                    match AtomicCounter::new(
                        self.conductor.counters_reader.values_buffer(),
                        msg.subscriber_position_id,
                    ) {
                        Ok(sub_pos) => {
                            let image = Arc::new(Image::new(
                                Arc::clone(self.conductor),
                                msg.correlation_id,
                                msg.subscription_registration_id,
                                msg.session_id,
                                msg.stream_id,
                                sub_pos,
                                log_buffers,
                                msg.source_identity,
                            ));
                            sub_state.add_image(Arc::clone(&image));
                            self.callbacks.push(PendingCallback::AvailableImage {
                                sub_handler: sub_state.available_image_handler.clone(),
                                ctx_handler: self.conductor.ctx.available_image_handler().cloned(),
                                image,
                            });
                        }
                        Err(e) => self.callbacks.push(PendingCallback::Error {
                            handler: Arc::clone(self.conductor.ctx.error_handler()),
                            err: e,
                        }),
                    }
                }
                Err(e) => self.callbacks.push(PendingCallback::Error {
                    handler: Arc::clone(self.conductor.ctx.error_handler()),
                    err: e,
                }),
            }
        } else if self
            .state
            .pending
            .contains_key(msg.subscription_registration_id)
        {
            if let Some(imgs) = self
                .state
                .pending_available_images
                .get_mut(msg.subscription_registration_id)
            {
                imgs.push(msg);
            } else {
                self.state
                    .pending_available_images
                    .put(msg.subscription_registration_id, vec![msg]);
            }
        }
    }

    fn on_publication_ready(&mut self, msg: PublicationBuffersReady) {
        if let Some((_, resp)) = self.state.pending.get_mut(msg.correlation_id) {
            *resp = PendingResponse::PublicationReady(msg);
            self.response_received = true;
        }
    }

    fn on_exclusive_publication_ready(&mut self, msg: PublicationBuffersReady) {
        if let Some((_, resp)) = self.state.pending.get_mut(msg.correlation_id) {
            *resp = PendingResponse::ExclusivePublicationReady(msg);
            self.response_received = true;
        }
    }

    fn on_operation_success(&mut self, msg: OperationSucceeded) {
        self.state.async_remove_corr_ids.remove(&msg.correlation_id);
        if let Some((_, resp)) = self.state.pending.get_mut(msg.correlation_id) {
            *resp = PendingResponse::OperationSuccess;
            self.response_received = true;
        }
    }

    fn on_unavailable_image(&mut self, msg: ImageMessage) {
        if let Some(sub_state) = self
            .state
            .subscriptions
            .get(msg.subscription_registration_id)
            .cloned()
        {
            if let Some(image) = sub_state.remove_image(msg.correlation_id) {
                let logs = image.close_and_linger();
                let deadline = self.conductor.ctx.nano_clock().nano_time()
                    + self.conductor.ctx.resource_linger_duration_ns() as i64;
                self.state.lingering_logs.push((deadline, logs));
                self.callbacks.push(PendingCallback::UnavailableImage {
                    sub_handler: sub_state.unavailable_image_handler.clone(),
                    ctx_handler: self.conductor.ctx.unavailable_image_handler().cloned(),
                    image,
                });
            }
        } else if let Some(imgs) = self
            .state
            .pending_available_images
            .get_mut(msg.subscription_registration_id)
        {
            imgs.retain(|m| m.correlation_id != msg.correlation_id);
        }
    }

    fn on_subscription_ready(&mut self, msg: SubscriptionReady) {
        if let Some((_, resp)) = self.state.pending.get_mut(msg.correlation_id) {
            *resp = PendingResponse::SubscriptionReady(msg);
            self.response_received = true;
        }
    }

    fn on_counter_ready(&mut self, msg: CounterUpdate) {
        if let Some((_, resp)) = self.state.pending.get_mut(msg.correlation_id) {
            *resp = PendingResponse::CounterReady(msg);
            self.response_received = true;
        }
        if let Some(handler) = self.conductor.ctx.available_counter_handler() {
            self.callbacks.push(PendingCallback::AvailableCounter {
                handler: Arc::clone(handler),
                registration_id: msg.correlation_id,
                counter_id: msg.counter_id,
            });
        }
    }

    fn on_unavailable_counter(&mut self, msg: CounterUpdate) {
        if let Some(handler) = self.conductor.ctx.unavailable_counter_handler() {
            self.callbacks.push(PendingCallback::UnavailableCounter {
                handler: Arc::clone(handler),
                registration_id: msg.correlation_id,
                counter_id: msg.counter_id,
            });
        }
    }

    fn on_client_timeout(&mut self, msg: ClientTimeout) {
        if msg.client_id == self.conductor.client_id {
            let err = AeronError::ClientTimeout(format!(
                "client {} timed out by media driver",
                self.conductor.client_id
            ));
            self.conductor
                .handle_driver_timeout_locked(self.state, self.callbacks, err);
            self.response_received = true;
        }
    }

    fn on_static_counter(&mut self, msg: CounterUpdate) {
        if let Some((_, resp)) = self.state.pending.get_mut(msg.correlation_id) {
            *resp = PendingResponse::StaticCounterReady(msg);
            self.response_received = true;
        }
    }

    fn on_publication_error(&mut self, msg: PublicationErrorFrame) {
        if self.state.publications.contains_key(msg.registration_id)
            || self.state.exclusive_pub_ids.contains(&msg.registration_id)
        {
            if let Some(handler) = self.conductor.ctx.publication_error_frame_handler() {
                self.callbacks.push(PendingCallback::PublicationError {
                    handler: Arc::clone(handler),
                    frame: msg,
                });
            }
        }
    }

    fn on_next_available_session_id(&mut self, msg: NextAvailableSessionIdResponse) {
        if let Some((_, resp)) = self.state.pending.get_mut(msg.correlation_id) {
            *resp = PendingResponse::NextSessionId(msg.next_session_id);
            self.response_received = true;
        }
    }
}

/// `Agent` wrapper driving `ClientConductorInner::do_work` on `AgentRunner` or `AgentInvoker`.
pub struct ClientConductorAgent {
    inner: Arc<ClientConductorInner>,
    role_name: String,
}

impl ClientConductorAgent {
    pub fn new(inner: Arc<ClientConductorInner>, client_name: &str) -> Self {
        let role_name = if client_name.is_empty() {
            "aeron-client-conductor".to_string()
        } else {
            format!("{client_name}-client-conductor")
        };
        Self { inner, role_name }
    }
}

impl Agent for ClientConductorAgent {
    fn do_work(&mut self) -> Result<usize> {
        self.inner.do_work()
    }

    fn on_close(&mut self) {
        self.inner.close();
    }

    fn role_name(&self) -> &str {
        &self.role_name
    }
}
