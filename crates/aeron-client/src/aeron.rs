use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aeron_common::cnc::{
    check_version, cnc_file_path, cnc_version_volatile, create_counters_meta_data_buffer,
    create_counters_values_buffer, create_meta_data_buffer, create_to_clients_buffer,
    create_to_driver_buffer, is_cnc_file_length_sufficient, META_DATA_LENGTH,
};
use aeron_common::concurrent::broadcast::BroadcastReceiver;
use aeron_common::concurrent::ring_buffer::ManyToOneRingBuffer;
use aeron_common::concurrent::{AgentInvoker, AgentRunner, CountersReader};
use aeron_common::error::{AeronError, Result};
use aeron_common::MappedFile;

use crate::client_conductor::{
    ClientConductorAgent, ClientConductorInner, PendingRequestMeta, PendingResponse,
};
use crate::context::{AvailableImageHandler, Context, UnavailableImageHandler};
use crate::counter::Counter;
use crate::driver_events_adapter::DriverEventsAdapter;
use crate::driver_proxy::DriverProxy;
use crate::publication::{ConcurrentPublication, ExclusivePublication};
use crate::subscription::Subscription;

/// Handle to an asynchronous resource registration that can be polled without blocking.
pub struct AsyncRegistration<T> {
    conductor: Arc<ClientConductorInner>,
    correlation_id: i64,
    _marker: std::marker::PhantomData<T>,
}

impl<T> AsyncRegistration<T> {
    #[inline]
    pub fn correlation_id(&self) -> i64 {
        self.correlation_id
    }
}

impl AsyncRegistration<Arc<ConcurrentPublication>> {
    pub fn poll(&self) -> Result<Option<Arc<ConcurrentPublication>>> {
        let Some((meta, resp)) = self.conductor.poll_registration_raw(self.correlation_id)? else {
            return Ok(None);
        };
        let PendingRequestMeta::Publication { channel, stream_id } = meta else {
            return Err(AeronError::IllegalState("mismatched pending metadata".into()));
        };
        match resp {
            PendingResponse::PublicationReady(ready) => self
                .conductor
                .build_concurrent_publication(channel, stream_id, ready)
                .map(Some),
            PendingResponse::Error(code, message) => Err(AeronError::Registration {
                correlation_id: self.correlation_id,
                error_code: code,
                message,
            }),
            _ => Err(AeronError::IllegalState("unexpected response".into())),
        }
    }
}

impl AsyncRegistration<ExclusivePublication> {
    pub fn poll(&self) -> Result<Option<ExclusivePublication>> {
        let Some((meta, resp)) = self.conductor.poll_registration_raw(self.correlation_id)? else {
            return Ok(None);
        };
        let PendingRequestMeta::ExclusivePublication { channel, stream_id } = meta else {
            return Err(AeronError::IllegalState("mismatched pending metadata".into()));
        };
        match resp {
            PendingResponse::ExclusivePublicationReady(ready) => self
                .conductor
                .build_exclusive_publication(channel, stream_id, ready)
                .map(Some),
            PendingResponse::Error(code, message) => Err(AeronError::Registration {
                correlation_id: self.correlation_id,
                error_code: code,
                message,
            }),
            _ => Err(AeronError::IllegalState("unexpected response".into())),
        }
    }
}

impl AsyncRegistration<Subscription> {
    pub fn poll(&self) -> Result<Option<Subscription>> {
        self.conductor.poll_subscription(self.correlation_id)
    }
}

impl AsyncRegistration<Counter> {
    pub fn poll(&self) -> Result<Option<Counter>> {
        let Some((meta, resp)) = self.conductor.poll_registration_raw(self.correlation_id)? else {
            return Ok(None);
        };
        let PendingRequestMeta::Counter { is_static } = meta else {
            return Err(AeronError::IllegalState("mismatched pending metadata".into()));
        };
        match resp {
            PendingResponse::CounterReady(u) | PendingResponse::StaticCounterReady(u) => {
                self.conductor.build_counter(u, is_static).map(Some)
            }
            PendingResponse::Error(code, message) => Err(AeronError::Registration {
                correlation_id: self.correlation_id,
                error_code: code,
                message,
            }),
            _ => Err(AeronError::IllegalState("unexpected response".into())),
        }
    }
}

/// Primary Aeron client entry point for creating publications, subscriptions, and counters.
pub struct Aeron {
    conductor: Arc<ClientConductorInner>,
    runner: Mutex<Option<AgentRunner>>,
    invoker: Mutex<Option<AgentInvoker<ClientConductorAgent>>>,
    ctx: Context,
    selector_bound: Arc<AtomicBool>,
}

impl Aeron {
    pub fn connect(ctx: Context) -> Result<Self> {
        let cnc_path = cnc_file_path(ctx.aeron_dir());
        let deadline = Instant::now() + ctx.driver_timeout_duration();

        let cnc_mapped = loop {
            if let Ok(mapped) = MappedFile::map_existing(&cnc_path, false) {
                let buf = unsafe { mapped.as_atomic_buffer() };
                if buf.len() >= META_DATA_LENGTH {
                    let meta = create_meta_data_buffer(buf);
                    let version = cnc_version_volatile(meta);
                    if version != 0 {
                        check_version(version)?;
                        if is_cnc_file_length_sufficient(buf) {
                            let to_driver_buf = create_to_driver_buffer(buf);
                            if let Ok(rb) = ManyToOneRingBuffer::new(to_driver_buf) {
                                let hb = rb.consumer_heartbeat_time_value();
                                let now_ms = ctx.epoch_clock().time();
                                if hb != 0
                                    && now_ms.saturating_sub(hb) <= ctx.driver_timeout_ms() as i64
                                {
                                    break mapped;
                                }
                            }
                        }
                    }
                }
            }

            if Instant::now() >= deadline {
                return Err(AeronError::DriverTimeout(format!(
                    "failed to connect to Aeron media driver at {}",
                    cnc_path.display()
                )));
            }
            std::thread::sleep(Duration::from_millis(5));
        };

        let buf = unsafe { cnc_mapped.as_atomic_buffer() };
        let to_driver_rb = ManyToOneRingBuffer::new(create_to_driver_buffer(buf))?;
        let to_clients_rx = BroadcastReceiver::new(create_to_clients_buffer(buf))?;
        let counters_reader = CountersReader::with_owner(
            create_counters_meta_data_buffer(buf),
            create_counters_values_buffer(buf),
            cnc_mapped.inner_arc(),
        )?;

        let client_id = to_driver_rb.next_correlation_id();
        let driver_proxy = DriverProxy::new(to_driver_rb.clone(), client_id);
        let driver_events = DriverEventsAdapter::new(to_clients_rx);

        let conductor = ClientConductorInner::new(
            cnc_mapped,
            ctx.clone(),
            driver_proxy,
            driver_events,
            counters_reader,
            to_driver_rb,
        );

        let agent = ClientConductorAgent::new(Arc::clone(&conductor), ctx.client_name());
        let (runner, invoker) = if ctx.use_conductor_agent_invoker() {
            let mut inv = AgentInvoker::new(agent, Arc::clone(ctx.error_handler()));
            inv.start();
            (None, Some(inv))
        } else {
            let r = AgentRunner::start(
                agent,
                ctx.create_idle_strategy(),
                Arc::clone(ctx.error_handler()),
            )?;
            (Some(r), None)
        };

        Ok(Self {
            conductor,
            runner: Mutex::new(runner),
            invoker: Mutex::new(invoker),
            ctx,
            selector_bound: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Atomically binds a single selector instance to this `Aeron` client.
    ///
    /// Returns `None` if a selector is already bound to this client instance.
    pub fn try_bind_selector(&self) -> Option<Arc<AtomicBool>> {
        self.selector_bound
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Arc::clone(&self.selector_bound))
    }

    #[inline]
    pub fn is_selector_bound(&self) -> bool {
        self.selector_bound.load(Ordering::Acquire)
    }

    #[inline]
    pub fn client_id(&self) -> i64 {
        self.conductor.client_id()
    }

    #[inline]
    pub fn context(&self) -> &Context {
        &self.ctx
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.conductor.is_closed()
    }

    #[inline]
    pub fn counters_reader(&self) -> CountersReader {
        self.conductor.counters_reader()
    }

    #[inline]
    pub fn next_correlation_id(&self) -> i64 {
        self.conductor.next_correlation_id()
    }

    /// Manually invoke the client conductor duty cycle (used when `use_conductor_agent_invoker` is true).
    pub fn conductor_do_work(&self) -> usize {
        if let Ok(mut guard) = self.invoker.try_lock() {
            if let Some(inv) = guard.as_mut() {
                return inv.invoke();
            }
        }
        0
    }

    pub fn is_command_active(&self, correlation_id: i64) -> bool {
        self.conductor.is_command_active(correlation_id)
    }

    pub fn has_active_commands(&self) -> bool {
        self.conductor.has_active_commands()
    }

    pub fn async_add_publication(
        &self,
        channel: &str,
        stream_id: i32,
    ) -> Result<AsyncRegistration<Arc<ConcurrentPublication>>> {
        let correlation_id = self.conductor.start_add_publication(channel, stream_id)?;
        Ok(AsyncRegistration {
            conductor: Arc::clone(&self.conductor),
            correlation_id,
            _marker: std::marker::PhantomData,
        })
    }

    pub fn add_publication(
        &self,
        channel: &str,
        stream_id: i32,
    ) -> Result<Arc<ConcurrentPublication>> {
        let corr_id = self.conductor.start_add_publication(channel, stream_id)?;
        let (meta, resp) = self.conductor.await_registration(corr_id)?;
        let PendingRequestMeta::Publication { channel, stream_id } = meta else {
            return Err(AeronError::IllegalState("mismatched pending metadata".into()));
        };
        match resp {
            PendingResponse::PublicationReady(ready) => self
                .conductor
                .build_concurrent_publication(channel, stream_id, ready),
            PendingResponse::Error(code, message) => Err(AeronError::Registration {
                correlation_id: corr_id,
                error_code: code,
                message,
            }),
            _ => Err(AeronError::IllegalState("unexpected response".into())),
        }
    }

    pub fn async_add_exclusive_publication(
        &self,
        channel: &str,
        stream_id: i32,
    ) -> Result<AsyncRegistration<ExclusivePublication>> {
        let correlation_id = self
            .conductor
            .start_add_exclusive_publication(channel, stream_id)?;
        Ok(AsyncRegistration {
            conductor: Arc::clone(&self.conductor),
            correlation_id,
            _marker: std::marker::PhantomData,
        })
    }

    pub fn add_exclusive_publication(
        &self,
        channel: &str,
        stream_id: i32,
    ) -> Result<ExclusivePublication> {
        let corr_id = self
            .conductor
            .start_add_exclusive_publication(channel, stream_id)?;
        let (meta, resp) = self.conductor.await_registration(corr_id)?;
        let PendingRequestMeta::ExclusivePublication { channel, stream_id } = meta else {
            return Err(AeronError::IllegalState("mismatched pending metadata".into()));
        };
        match resp {
            PendingResponse::ExclusivePublicationReady(ready) => self
                .conductor
                .build_exclusive_publication(channel, stream_id, ready),
            PendingResponse::Error(code, message) => Err(AeronError::Registration {
                correlation_id: corr_id,
                error_code: code,
                message,
            }),
            _ => Err(AeronError::IllegalState("unexpected response".into())),
        }
    }

    pub fn async_add_subscription(
        &self,
        channel: &str,
        stream_id: i32,
    ) -> Result<AsyncRegistration<Subscription>> {
        self.async_add_subscription_with_handlers(channel, stream_id, None, None)
    }

    pub fn async_add_subscription_with_handlers(
        &self,
        channel: &str,
        stream_id: i32,
        available_image_handler: Option<AvailableImageHandler>,
        unavailable_image_handler: Option<UnavailableImageHandler>,
    ) -> Result<AsyncRegistration<Subscription>> {
        let correlation_id = self.conductor.start_add_subscription(
            channel,
            stream_id,
            available_image_handler,
            unavailable_image_handler,
        )?;
        Ok(AsyncRegistration {
            conductor: Arc::clone(&self.conductor),
            correlation_id,
            _marker: std::marker::PhantomData,
        })
    }

    pub fn add_subscription(&self, channel: &str, stream_id: i32) -> Result<Subscription> {
        self.add_subscription_with_handlers(channel, stream_id, None, None)
    }

    pub fn add_subscription_with_handlers(
        &self,
        channel: &str,
        stream_id: i32,
        available_image_handler: Option<AvailableImageHandler>,
        unavailable_image_handler: Option<UnavailableImageHandler>,
    ) -> Result<Subscription> {
        let corr_id = self.conductor.start_add_subscription(
            channel,
            stream_id,
            available_image_handler,
            unavailable_image_handler,
        )?;
        self.conductor.await_subscription(corr_id)
    }

    pub fn async_add_counter(
        &self,
        type_id: i32,
        key: &[u8],
        label: &str,
    ) -> Result<AsyncRegistration<Counter>> {
        let correlation_id = self.conductor.start_add_counter(type_id, key, label)?;
        Ok(AsyncRegistration {
            conductor: Arc::clone(&self.conductor),
            correlation_id,
            _marker: std::marker::PhantomData,
        })
    }

    pub fn add_counter(&self, type_id: i32, key: &[u8], label: &str) -> Result<Counter> {
        let corr_id = self.conductor.start_add_counter(type_id, key, label)?;
        let (_, resp) = self.conductor.await_registration(corr_id)?;
        match resp {
            PendingResponse::CounterReady(u) => self.conductor.build_counter(u, false),
            PendingResponse::Error(code, message) => Err(AeronError::Registration {
                correlation_id: corr_id,
                error_code: code,
                message,
            }),
            _ => Err(AeronError::IllegalState("unexpected response".into())),
        }
    }

    pub fn async_add_static_counter(
        &self,
        type_id: i32,
        key: &[u8],
        label: &str,
        registration_id: i64,
    ) -> Result<AsyncRegistration<Counter>> {
        let correlation_id =
            self.conductor
                .start_add_static_counter(type_id, key, label, registration_id)?;
        Ok(AsyncRegistration {
            conductor: Arc::clone(&self.conductor),
            correlation_id,
            _marker: std::marker::PhantomData,
        })
    }

    pub fn add_static_counter(
        &self,
        type_id: i32,
        key: &[u8],
        label: &str,
        registration_id: i64,
    ) -> Result<Counter> {
        let corr_id =
            self.conductor
                .start_add_static_counter(type_id, key, label, registration_id)?;
        let (_, resp) = self.conductor.await_registration(corr_id)?;
        match resp {
            PendingResponse::StaticCounterReady(u) => self.conductor.build_counter(u, true),
            PendingResponse::Error(code, message) => Err(AeronError::Registration {
                correlation_id: corr_id,
                error_code: code,
                message,
            }),
            _ => Err(AeronError::IllegalState("unexpected response".into())),
        }
    }

    pub fn get_next_available_session_id(&self, stream_id: i32) -> Result<i32> {
        let corr_id = self.conductor.start_next_available_session_id(stream_id)?;
        let (_, resp) = self.conductor.await_registration(corr_id)?;
        match resp {
            PendingResponse::NextSessionId(sid) => Ok(sid),
            PendingResponse::Error(code, message) => Err(AeronError::Registration {
                correlation_id: corr_id,
                error_code: code,
                message,
            }),
            _ => Err(AeronError::IllegalState("unexpected response".into())),
        }
    }

    pub fn request_driver_termination(aeron_dir: &std::path::Path, token: &[u8]) -> Result<()> {
        let cnc_path = cnc_file_path(aeron_dir);
        let mapped = MappedFile::map_existing(&cnc_path, false)?;
        let buf = unsafe { mapped.as_atomic_buffer() };
        if buf.len() < META_DATA_LENGTH {
            return Err(AeronError::IllegalState("cnc.dat too small".into()));
        }
        let version = cnc_version_volatile(create_meta_data_buffer(buf));
        if version == 0 {
            return Err(AeronError::IllegalState("cnc.dat not initialized".into()));
        }
        check_version(version)?;
        if !is_cnc_file_length_sufficient(buf) {
            return Err(AeronError::IllegalState("cnc.dat too small".into()));
        }
        let rb = ManyToOneRingBuffer::new(create_to_driver_buffer(buf))?;
        let client_id = rb.next_correlation_id();
        let proxy = DriverProxy::new(rb, client_id);
        proxy.terminate_driver(token)
    }

    pub fn close(&self) {
        self.conductor.close();
        if let Some(mut runner) = self
            .runner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            runner.close();
        }
        if let Some(mut inv) = self
            .invoker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            inv.close();
        }
    }
}

impl Drop for Aeron {
    fn drop(&mut self) {
        self.close();
    }
}
