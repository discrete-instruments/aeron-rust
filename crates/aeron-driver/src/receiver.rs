use std::sync::atomic::Ordering;
use std::sync::Arc;

use aeron_common::clock::NanoClock;
use aeron_common::concurrent::{Agent, AtomicCounter};
use aeron_common::counters::{
    SYSTEM_COUNTER_ID_RECEIVER_CYCLE_TIME_THRESHOLD_EXCEEDED,
    SYSTEM_COUNTER_ID_RECEIVER_MAX_CYCLE_TIME,
};
use agrona::concurrent::queues::LinkedMpscConsumer;

use crate::context::{apply_thread_affinity, Context, ThreadingMode};
use crate::proxies::{DriverConductorProxy, ReceiverCommand};
use crate::publication_image::PublicationImageReceiver;
use crate::system_counters::SystemCounters;
use crate::transport::DataPacketDispatcher;

/// Receiver agent responsible for polling UDP receive endpoints, dispatching packets
/// to active `PublicationImageReceiver`s, tracking loss, and emitting NAKs and SMs.
pub struct Receiver {
    cmd_queue: LinkedMpscConsumer<ReceiverCommand>,
    conductor_proxy: DriverConductorProxy,
    nano_clock: Arc<dyn NanoClock>,
    cycle_threshold_ns: u64,
    dispatchers: Vec<DataPacketDispatcher>,
    images: Vec<PublicationImageReceiver>,
    recv_buf: Vec<u8>,
    duty_cycle_counter: usize,
    poll_to_slow_work_ratio: usize,
    threading_mode: ThreadingMode,
    cpu_affinity: Option<usize>,
    #[cfg(feature = "dpdk")]
    dpdk_runtime: Option<Arc<crate::transport::dpdk::DpdkRuntime>>,
    #[cfg(feature = "efvi")]
    efvi_runtime: Option<Arc<crate::transport::efvi::EfviRuntime>>,
    max_cycle_time: AtomicCounter,
    cycle_time_exceeded: AtomicCounter,
}

impl Receiver {
    pub fn new(
        ctx: &Context,
        cmd_queue: LinkedMpscConsumer<ReceiverCommand>,
        conductor_proxy: DriverConductorProxy,
        system_counters: &SystemCounters,
    ) -> Self {
        Self {
            cmd_queue,
            conductor_proxy,
            nano_clock: Arc::clone(ctx.nano_clock()),
            cycle_threshold_ns: ctx.receiver_cycle_threshold_ns(),
            dispatchers: Vec::new(),
            images: Vec::new(),
            recv_buf: Vec::new(),
            duty_cycle_counter: 0,
            poll_to_slow_work_ratio: ctx.receiver_poll_to_slow_work_ratio().max(1),
            threading_mode: ctx.threading_mode(),
            cpu_affinity: ctx.receiver_cpu_affinity(),
            #[cfg(feature = "dpdk")]
            dpdk_runtime: None,
            #[cfg(feature = "efvi")]
            efvi_runtime: None,
            max_cycle_time: system_counters.get(SYSTEM_COUNTER_ID_RECEIVER_MAX_CYCLE_TIME),
            cycle_time_exceeded: system_counters
                .get(SYSTEM_COUNTER_ID_RECEIVER_CYCLE_TIME_THRESHOLD_EXCEEDED),
        }
    }

    #[cfg(feature = "dpdk")]
    pub fn set_dpdk_runtime(
        &mut self,
        dpdk_runtime: Option<Arc<crate::transport::dpdk::DpdkRuntime>>,
    ) {
        self.dpdk_runtime = dpdk_runtime;
    }

    #[cfg(feature = "efvi")]
    pub fn set_efvi_runtime(
        &mut self,
        efvi_runtime: Option<Arc<crate::transport::efvi::EfviRuntime>>,
    ) {
        self.efvi_runtime = efvi_runtime;
    }

    fn dispatcher_idx_for(
        dispatchers: &[DataPacketDispatcher],
        endpoint: &Arc<crate::transport::ReceiveChannelEndpoint>,
    ) -> Option<usize> {
        dispatchers
            .iter()
            .position(|d| Arc::ptr_eq(d.endpoint(), endpoint))
    }

    fn process_commands(&mut self) -> usize {
        let mut count = 0usize;
        while let Some(cmd) = self.cmd_queue.poll() {
            count += 1;
            match cmd {
                ReceiverCommand::RegisterReceiveChannelEndpoint(ep) => {
                    if Self::dispatcher_idx_for(&self.dispatchers, &ep).is_none() {
                        self.dispatchers.push(DataPacketDispatcher::new(
                            ep,
                            self.conductor_proxy.clone(),
                        ));
                    }
                }
                ReceiverCommand::CloseReceiveChannelEndpoint(ep) => {
                    ep.close();
                    if let Some(pos) = Self::dispatcher_idx_for(&self.dispatchers, &ep) {
                        self.dispatchers.swap_remove(pos);
                    }
                    let mut i = 0usize;
                    while i < self.images.len() {
                        if Arc::ptr_eq(&self.images[i].endpoint, &ep) {
                            self.remove_image_at(i);
                        } else {
                            i += 1;
                        }
                    }
                }
                ReceiverCommand::AddSubscription {
                    endpoint,
                    stream_id,
                    session_id,
                } => {
                    if let Some(pos) = Self::dispatcher_idx_for(&self.dispatchers, &endpoint) {
                        self.dispatchers[pos].add_subscription(stream_id, session_id);
                    }
                }
                ReceiverCommand::RemoveSubscription {
                    endpoint,
                    stream_id,
                    session_id,
                } => {
                    if let Some(pos) = Self::dispatcher_idx_for(&self.dispatchers, &endpoint) {
                        self.dispatchers[pos].remove_subscription(stream_id, session_id);
                    }
                }
                ReceiverCommand::RegisterImage(img) => {
                    if let Some(pos) = Self::dispatcher_idx_for(&self.dispatchers, &img.endpoint) {
                        let session_id = img.shared.session_id;
                        let stream_id = img.shared.stream_id;
                        self.remove_image_inner(&img.endpoint, session_id, stream_id);
                        self.dispatchers[pos].remove_cool_down(session_id, stream_id);
                        let idx = self.images.len();
                        self.images.push(img);
                        self.dispatchers[pos].register_image(session_id, stream_id, idx);
                    } else {
                        img.shared.receiver_released.store(true, Ordering::Release);
                    }
                }
                ReceiverCommand::AddDestination {
                    endpoint,
                    channel,
                    destination_id,
                    transport,
                } => {
                    let res = match transport {
                        Some(t) => endpoint.add_destination_transport(destination_id, channel, t),
                        None => endpoint.add_destination(destination_id, channel),
                    };
                    if let Err(err) = res {
                        eprintln!(
                            "aeron-driver receiver: failed to add receive destination on {}: {err}",
                            endpoint.canonical_form()
                        );
                    }
                }
                ReceiverCommand::RemoveDestination { endpoint, channel } => {
                    endpoint.remove_destination(&channel.canonical_form);
                }
                ReceiverCommand::RemoveCoolDown {
                    endpoint,
                    session_id,
                    stream_id,
                } => {
                    if let Some(pos) = Self::dispatcher_idx_for(&self.dispatchers, &endpoint) {
                        self.dispatchers[pos].remove_cool_down(session_id, stream_id);
                    }
                }
            }
        }
        count
    }

    fn remove_image_at(&mut self, img_idx: usize) {
        if img_idx >= self.images.len() {
            return;
        }
        let old_idx = self.images.len() - 1;
        let removed = self.images.swap_remove(img_idx);
        removed.shared.receiver_released.store(true, Ordering::Release);
        if let Some(d_pos) = Self::dispatcher_idx_for(&self.dispatchers, &removed.endpoint) {
            self.dispatchers[d_pos].remove_image_if_index(
                removed.shared.session_id,
                removed.shared.stream_id,
                img_idx,
            );
            self.dispatchers[d_pos].add_cool_down(
                removed.shared.session_id,
                removed.shared.stream_id,
            );
        }
        if img_idx < self.images.len() {
            let moved = &self.images[img_idx];
            if let Some(moved_d) = Self::dispatcher_idx_for(&self.dispatchers, &moved.endpoint) {
                self.dispatchers[moved_d].reindex_moved(
                    moved.shared.session_id,
                    moved.shared.stream_id,
                    old_idx,
                    img_idx,
                );
            }
        }
    }

    fn remove_image_inner(
        &mut self,
        endpoint: &Arc<crate::transport::ReceiveChannelEndpoint>,
        session_id: i32,
        stream_id: i32,
    ) {
        if let Some(d_pos) = Self::dispatcher_idx_for(&self.dispatchers, endpoint) {
            if let Some(img_idx) = self.dispatchers[d_pos].remove_image(session_id, stream_id) {
                self.remove_image_at(img_idx);
            }
        }
    }

    fn poll_endpoints(&mut self, now_ns: i64) -> usize {
        let mut work_count = 0usize;
        let dispatchers = &mut self.dispatchers;
        let images = &mut self.images;
        let recv_buf = &mut self.recv_buf;

        for disp in dispatchers.iter_mut() {
            work_count += disp.poll_endpoint(recv_buf, |img_idx, p, s, t| {
                if let Some(img) = images.get_mut(img_idx) {
                    img.insert_packet(p, s, t, now_ns);
                }
            }, now_ns);
        }

        work_count
    }

    fn track_images(&mut self, now_ns: i64) -> usize {
        let mut work_count = 0usize;
        let mut i = 0usize;
        while i < self.images.len() {
            work_count += self.images[i].track_rebuild(now_ns);
            if self.images[i].shared.receiver_released.load(Ordering::Acquire) {
                self.remove_image_at(i);
                // Do not increment i because swap_remove moved a new element into slot i.
            } else {
                i += 1;
            }
        }
        work_count
    }
}

impl Agent for Receiver {
    fn on_start(&mut self) -> aeron_common::error::Result<()> {
        if self.threading_mode == ThreadingMode::Dedicated {
            if let Some(core) = self.cpu_affinity {
                apply_thread_affinity(core);
            }
        }
        Ok(())
    }

    fn do_work(&mut self) -> aeron_common::error::Result<usize> {
        let start_ns = self.nano_clock.nano_time();
        let mut work_count = 0usize;

        work_count += self.process_commands();
        #[cfg(feature = "dpdk")]
        if let Some(ref dpdk) = self.dpdk_runtime {
            work_count += dpdk.poll_rx(start_ns, crate::transport::should_forward_to_sender);
        }
        #[cfg(feature = "efvi")]
        if let Some(ref efvi) = self.efvi_runtime {
            work_count += efvi.poll_rx(start_ns, crate::transport::should_forward_to_sender);
        }
        work_count += self.poll_endpoints(start_ns);
        work_count += self.track_images(start_ns);

        if self.duty_cycle_counter.is_multiple_of(self.poll_to_slow_work_ratio) {
            #[cfg(feature = "dpdk")]
            if let Some(ref dpdk) = self.dpdk_runtime {
                dpdk.maintenance(start_ns);
            }
            #[cfg(feature = "efvi")]
            if let Some(ref efvi) = self.efvi_runtime {
                efvi.maintenance(start_ns);
            }
            for disp in &mut self.dispatchers {
                disp.endpoint().maintenance(start_ns);
                disp.check_timeouts(start_ns);
            }
        }
        self.duty_cycle_counter = self.duty_cycle_counter.wrapping_add(1);

        if work_count > 0 {
            let elapsed = self.nano_clock.nano_time().saturating_sub(start_ns);
            self.max_cycle_time.propose_max_ordered(elapsed);
            if elapsed > self.cycle_threshold_ns as i64 {
                self.cycle_time_exceeded.increment();
            }
        }

        Ok(work_count)
    }

    fn role_name(&self) -> &str {
        "receiver"
    }
}
