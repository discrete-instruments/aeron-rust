use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use aeron_common::cnc::{
    cnc_file_path, cnc_version_volatile, compute_cnc_file_length, create_counters_meta_data_buffer,
    create_counters_values_buffer, create_error_log_buffer, create_meta_data_buffer,
    create_to_clients_buffer, create_to_driver_buffer, fill_meta_data, signal_cnc_ready,
    CNC_VERSION,
};
use aeron_common::concurrent::broadcast::BroadcastTransmitter;
use aeron_common::concurrent::ring_buffer::ManyToOneRingBuffer;
use aeron_common::concurrent::{
    AgentInvoker, AgentRunner, CompositeAgent, CountersManager, CountersReader, DistinctErrorLog,
};
use agrona::concurrent::queues::ManyToOneConcurrentLinkedQueue;
use aeron_common::counters::SYSTEM_COUNTER_ID_BYTES_CURRENTLY_MAPPED;
use aeron_common::error::{AeronError, Result};
use aeron_common::MappedFile;

use crate::context::{Context, ThreadingMode};
use crate::driver_conductor::DriverConductor;
use crate::interceptor::InterceptorChains;
use crate::loss_report::LossReport;
use crate::proxies::{ClientProxy, DriverConductorProxy, ReceiverProxy, SenderProxy};
use crate::raw_log::FileStoreLogFactory;
use crate::receiver::Receiver;
use crate::sender::Sender;
use crate::system_counters::SystemCounters;

static EMBEDDED_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

enum RunnerState {
    Dedicated {
        sender: AgentRunner,
        receiver: AgentRunner,
        conductor: AgentRunner,
    },
    SharedNetwork {
        network: AgentRunner,
        conductor: AgentRunner,
    },
    Shared {
        shared: AgentRunner,
    },
    Invoker {
        sender: Box<AgentInvoker<Sender>>,
        receiver: AgentInvoker<Receiver>,
        conductor: Box<AgentInvoker<DriverConductor>>,
    },
}

/// Pure Rust Aeron Media Driver managing shared-memory logs, IPC, and UDP transport.
pub struct MediaDriver {
    runners: Option<RunnerState>,
    counters_reader: CountersReader,
    loss_report: Option<Arc<LossReport>>,
    cnc_mapped: Option<MappedFile>,
    terminate_flag: Arc<AtomicBool>,
    ctx: Arc<Context>,
    closed: bool,
}

impl MediaDriver {
    /// Launches an embedded `MediaDriver` in a unique temporary directory with
    /// small test-friendly buffers and automatic directory cleanup.
    pub fn launch_embedded() -> Result<Self> {
        let id = EMBEDDED_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "aeron-rust-embedded-{}-{id}",
            std::process::id()
        ));
        let ctx = Context::new()
            .set_aeron_dir(&dir)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .small_buffers();
        Self::launch(ctx)
    }

    /// Launches a `MediaDriver` configured with the supplied `Context`.
    pub fn launch(ctx: Context) -> Result<Self> {
        ctx.validate()?;
        if ctx.print_configuration() {
            println!("{}", ctx.print_configuration_summary());
        }
        let ctx = Arc::new(ctx);
        let aeron_dir = ctx.aeron_dir();
        let cnc_path = cnc_file_path(aeron_dir);

        if aeron_dir.exists() {
            if ctx.dir_delete_on_start() {
                let _ = std::fs::remove_dir_all(aeron_dir);
            } else if cnc_path.exists() {
                if let Ok(existing) = MappedFile::map_existing(&cnc_path, true) {
                    let meta = create_meta_data_buffer(unsafe { existing.as_atomic_buffer() });
                    if cnc_version_volatile(meta) == CNC_VERSION {
                        let rb_buf =
                            create_to_driver_buffer(unsafe { existing.as_atomic_buffer() });
                        if let Ok(rb) = ManyToOneRingBuffer::new(rb_buf) {
                            let hb = rb.consumer_heartbeat_time_value();
                            let now_ms = ctx.epoch_clock().time();
                            let timeout_ms =
                                (ctx.client_liveness_timeout_ns() / 1_000_000).max(1) as i64;
                            if hb != 0 && now_ms.saturating_sub(hb) <= timeout_ms {
                                return Err(AeronError::ActiveDriver(format!(
                                    "active media driver detected at {}",
                                    aeron_dir.display()
                                )));
                            }
                        }
                    }
                }
                let _ = std::fs::remove_dir_all(aeron_dir);
            } else if ctx.warn_if_directories_exist() {
                eprintln!(
                    "WARNING: Aeron directory already exists without cnc.dat: {}",
                    aeron_dir.display()
                );
            }
        }

        std::fs::create_dir_all(aeron_dir)?;

        let to_driver_len = ctx.conductor_buffer_length();
        let to_clients_len = ctx.to_clients_buffer_length();
        let counters_meta_len = ctx.counters_metadata_buffer_length();
        let counters_vals_len = ctx.counters_values_buffer_length();
        let error_log_len = ctx.error_buffer_length();
        let total_len = to_driver_len
            + to_clients_len
            + counters_meta_len
            + counters_vals_len
            + error_log_len;
        let cnc_file_len = compute_cnc_file_length(total_len, ctx.file_page_size());

        let cnc_mapped = MappedFile::create_new(&cnc_path, cnc_file_len, false, false)?;
        if ctx.pre_touch_mapped_memory() {
            cnc_mapped.pre_touch_write();
        }
        if ctx.lock_memory() {
            if let Err(e) = cnc_mapped.lock_memory() {
                (ctx.error_handler())(&e);
            }
        }
        let cnc_buf = unsafe { cnc_mapped.as_atomic_buffer() };
        let cnc_meta = create_meta_data_buffer(cnc_buf);

        let now_ms = ctx.epoch_clock().time();
        let pid = std::process::id() as i64;
        fill_meta_data(
            cnc_meta,
            to_driver_len as i32,
            to_clients_len as i32,
            counters_meta_len as i32,
            counters_vals_len as i32,
            ctx.client_liveness_timeout_ns() as i64,
            error_log_len as i32,
            now_ms,
            pid,
            ctx.file_page_size() as i32,
        );

        let to_driver_buf = create_to_driver_buffer(cnc_buf);
        let to_clients_buf = create_to_clients_buffer(cnc_buf);
        let counters_meta_buf = create_counters_meta_data_buffer(cnc_buf);
        let counters_vals_buf = create_counters_values_buffer(cnc_buf);
        let error_log_buf = create_error_log_buffer(cnc_buf);

        let to_driver = ManyToOneRingBuffer::new(to_driver_buf)?;
        to_driver.consumer_heartbeat_time(now_ms);
        let transmitter = BroadcastTransmitter::new(to_clients_buf)?;
        let client_proxy = ClientProxy::new(transmitter);

        let counters_manager = CountersManager::new(
            counters_meta_buf,
            counters_vals_buf,
            Arc::clone(ctx.epoch_clock()),
            (ctx.counter_free_to_reuse_timeout_ns() / 1_000_000) as i64,
        )?;
        let mut counters_manager = counters_manager;
        let counters_reader = CountersReader::with_owner(
            counters_meta_buf,
            counters_vals_buf,
            cnc_mapped.inner_arc(),
        )?;
        let system_counters = SystemCounters::new(&mut counters_manager)?;
        #[cfg(feature = "dpdk")]
        let want_dpdk =
            ctx.dpdk_config().is_some() || ctx.default_transport_provider() == "dpdk";
        #[cfg(not(feature = "dpdk"))]
        let want_dpdk = false;

        #[cfg(feature = "efvi")]
        let want_efvi =
            ctx.efvi_config().is_some() || ctx.default_transport_provider() == "efvi";
        #[cfg(not(feature = "efvi"))]
        let want_efvi = false;

        #[cfg(feature = "vma")]
        let want_vma = ctx.vma_config().is_some() || ctx.default_transport_provider() == "vma";
        #[cfg(not(feature = "vma"))]
        let want_vma = false;

        if want_dpdk as u8 + want_efvi as u8 + want_vma as u8 > 1 {
            return Err(AeronError::Configuration(
                "only one kernel-bypass port/provider per driver is supported".into(),
            ));
        }

        #[cfg(feature = "dpdk")]
        let dpdk_runtime = if want_dpdk {
            let cfg = match ctx.dpdk_config() {
                Some(c) => c.clone(),
                None => crate::transport::dpdk::DpdkConfig::from_env()?,
            };
            crate::transport::dpdk::ensure_dpdk_context(&ctx, &cfg)?;
            Some(crate::transport::dpdk::DpdkRuntime::open_with_privilege_drop(
                cfg,
                ctx.dpdk_port_factory(),
                &mut counters_manager,
                Some(system_counters.get(aeron_common::counters::SYSTEM_COUNTER_ID_INVALID_PACKETS)),
                false,
            )?)
        } else {
            None
        };

        #[cfg(feature = "efvi")]
        let efvi_runtime = if want_efvi {
            let cfg = match ctx.efvi_config() {
                Some(c) => c.clone(),
                None => crate::transport::efvi::EfviConfig::from_env()?,
            };
            let affinity = crate::transport::validate_bypass_context(&ctx)?;
            Some(crate::transport::efvi::EfviRuntime::open_with_privilege_drop(
                cfg,
                ctx.efvi_device_factory(),
                &mut counters_manager,
                affinity,
                false,
            )?)
        } else {
            None
        };

        #[cfg(feature = "vma")]
        let vma_runtime = if want_vma {
            let cfg = match ctx.vma_config() {
                Some(c) => c.clone(),
                None => crate::transport::vma::VmaConfig::from_env()?,
            };
            let affinity = crate::transport::validate_bypass_context(&ctx)?;
            Some(crate::transport::vma::VmaRuntime::open(
                cfg,
                ctx.vma_socket_factory(),
                &mut counters_manager,
                affinity,
            )?)
        } else {
            None
        };
        let interceptors = InterceptorChains::load(&ctx, &mut counters_manager)?;
        let mapped_bytes_counter = system_counters.get(SYSTEM_COUNTER_ID_BYTES_CURRENTLY_MAPPED);
        mapped_bytes_counter.get_and_add(cnc_mapped.len() as i64);

        let error_log = DistinctErrorLog::new(error_log_buf, Arc::clone(ctx.epoch_clock()));
        let loss_report = LossReport::create(
            aeron_dir,
            ctx.loss_report_buffer_length(),
            mapped_bytes_counter,
        )?;
        let log_factory = FileStoreLogFactory::new(
            aeron_dir,
            ctx.file_page_size(),
            ctx.low_file_store_warning_threshold(),
            ctx.perform_storage_checks(),
            Arc::clone(ctx.error_handler()),
            mapped_bytes_counter,
        )?
        .with_vm_options(ctx.pre_touch_mapped_memory(), ctx.lock_memory());

        #[cfg(feature = "dpdk")]
        if let Some(ref rt) = dpdk_runtime {
            rt.config().drop_privileges_if_configured()?;
        }
        #[cfg(feature = "efvi")]
        if let Some(ref rt) = efvi_runtime {
            rt.config().drop_privileges_if_configured()?;
        }

        let (sender_tx, sender_rx) = ManyToOneConcurrentLinkedQueue::new().split();
        let (receiver_tx, receiver_rx) = ManyToOneConcurrentLinkedQueue::new().split();
        let (conductor_tx, conductor_rx) = ManyToOneConcurrentLinkedQueue::new().split();

        let sender_proxy = SenderProxy::new(
            sender_tx,
            system_counters.get(aeron_common::counters::SYSTEM_COUNTER_ID_SENDER_PROXY_FAILS),
        );
        let receiver_proxy = ReceiverProxy::new(
            receiver_tx,
            system_counters.get(aeron_common::counters::SYSTEM_COUNTER_ID_RECEIVER_PROXY_FAILS),
        );
        let conductor_proxy = DriverConductorProxy::new(
            conductor_tx,
            system_counters.get(aeron_common::counters::SYSTEM_COUNTER_ID_CONDUCTOR_PROXY_FAILS),
        );

        let terminate_flag = Arc::new(AtomicBool::new(false));

        #[allow(unused_mut)]
        let mut sender = Sender::new(&ctx, sender_rx, conductor_proxy.clone(), &system_counters);
        #[allow(unused_mut)]
        let mut receiver = Receiver::new(&ctx, receiver_rx, conductor_proxy, &system_counters);
        #[allow(unused_mut)]
        let mut conductor = DriverConductor::new(
            Arc::clone(&ctx),
            to_driver,
            conductor_rx,
            client_proxy,
            sender_proxy,
            receiver_proxy,
            counters_manager,
            system_counters,
            interceptors,
            error_log,
            Arc::clone(&loss_report),
            log_factory,
            Arc::clone(&terminate_flag),
        );
        #[cfg(feature = "dpdk")]
        if let Some(ref rt) = dpdk_runtime {
            sender.set_dpdk_runtime(Some(Arc::clone(rt)));
            receiver.set_dpdk_runtime(Some(Arc::clone(rt)));
            conductor.set_dpdk_runtime(Some(Arc::clone(rt)));
        }
        #[cfg(feature = "efvi")]
        if let Some(ref rt) = efvi_runtime {
            sender.set_efvi_runtime(Some(Arc::clone(rt)));
            receiver.set_efvi_runtime(Some(Arc::clone(rt)));
            conductor.set_efvi_runtime(Some(Arc::clone(rt)));
        }
        #[cfg(feature = "vma")]
        if let Some(ref rt) = vma_runtime {
            conductor.set_vma_runtime(Some(Arc::clone(rt)));
        }

        signal_cnc_ready(cnc_meta);

        let err_handler = Arc::clone(ctx.error_handler());
        let runners = match ctx.threading_mode() {
            ThreadingMode::Dedicated => RunnerState::Dedicated {
                sender: AgentRunner::start(
                    sender,
                    ctx.create_sender_idle_strategy(),
                    Arc::clone(&err_handler),
                )?,
                receiver: AgentRunner::start(
                    receiver,
                    ctx.create_receiver_idle_strategy(),
                    Arc::clone(&err_handler),
                )?,
                conductor: AgentRunner::start(
                    conductor,
                    ctx.create_conductor_idle_strategy(),
                    err_handler,
                )?,
            },
            ThreadingMode::SharedNetwork => {
                let net = CompositeAgent::new(
                    "sender-receiver",
                    vec![Box::new(sender), Box::new(receiver)],
                );
                RunnerState::SharedNetwork {
                    network: AgentRunner::start(
                        net,
                        ctx.create_shared_network_idle_strategy(),
                        Arc::clone(&err_handler),
                    )?,
                    conductor: AgentRunner::start(
                        conductor,
                        ctx.create_conductor_idle_strategy(),
                        err_handler,
                    )?,
                }
            }
            ThreadingMode::Shared => {
                let all = CompositeAgent::new(
                    "media-driver",
                    vec![Box::new(sender), Box::new(receiver), Box::new(conductor)],
                );
                RunnerState::Shared {
                    shared: AgentRunner::start(
                        all,
                        ctx.create_shared_idle_strategy(),
                        err_handler,
                    )?,
                }
            }
            ThreadingMode::Invoker => {
                let mut sender_inv = AgentInvoker::new(sender, Arc::clone(&err_handler));
                let mut receiver_inv = AgentInvoker::new(receiver, Arc::clone(&err_handler));
                let mut conductor_inv = AgentInvoker::new(conductor, err_handler);
                sender_inv.start();
                receiver_inv.start();
                conductor_inv.start();
                RunnerState::Invoker {
                    sender: Box::new(sender_inv),
                    receiver: receiver_inv,
                    conductor: Box::new(conductor_inv),
                }
            }
        };

        Ok(Self {
            runners: Some(runners),
            counters_reader,
            loss_report: Some(loss_report),
            cnc_mapped: Some(cnc_mapped),
            terminate_flag,
            ctx,
            closed: false,
        })
    }

    pub fn aeron_directory_name(&self) -> &str {
        self.ctx.aeron_dir().to_str().unwrap_or("")
    }

    pub fn context(&self) -> &Context {
        &self.ctx
    }

    pub fn counters_reader(&self) -> &CountersReader {
        &self.counters_reader
    }

    pub fn is_terminated(&self) -> bool {
        self.terminate_flag.load(Ordering::Acquire)
    }

    /// Manually invokes all agents when running in `ThreadingMode::Invoker`.
    pub fn do_work(&mut self) -> Result<usize> {
        let Some(RunnerState::Invoker {
            sender,
            receiver,
            conductor,
        }) = &mut self.runners
        else {
            return Ok(0);
        };
        let mut work = 0usize;
        work += sender.invoke();
        work += receiver.invoke();
        work += conductor.invoke();
        Ok(work)
    }

    /// Manually invokes only the conductor agent when running in `ThreadingMode::Invoker`.
    pub fn conductor_do_work(&mut self) -> Result<usize> {
        let Some(RunnerState::Invoker { conductor, .. }) = &mut self.runners else {
            return Ok(0);
        };
        Ok(conductor.invoke())
    }

    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;

        if let Some(runners) = self.runners.take() {
            match runners {
                RunnerState::Dedicated {
                    mut sender,
                    mut receiver,
                    mut conductor,
                } => {
                    sender.close();
                    receiver.close();
                    conductor.close();
                }
                RunnerState::SharedNetwork {
                    mut network,
                    mut conductor,
                } => {
                    network.close();
                    conductor.close();
                }
                RunnerState::Shared { mut shared } => {
                    shared.close();
                }
                RunnerState::Invoker {
                    mut sender,
                    mut receiver,
                    mut conductor,
                } => {
                    sender.close();
                    receiver.close();
                    conductor.close();
                }
            }
        }

        self.loss_report.take();
        self.cnc_mapped.take();

        if self.ctx.dir_delete_on_shutdown() {
            let _ = std::fs::remove_dir_all(self.ctx.aeron_dir());
        }
    }
}

impl Drop for MediaDriver {
    fn drop(&mut self) {
        self.close();
    }
}
