use std::sync::atomic::Ordering;
use std::sync::Arc;

use agrona::collections::BiInt2ObjectMap;

use aeron_common::bitutil::NULL_VALUE_I64;
use aeron_common::clock::NanoClock;
use aeron_common::concurrent::{Agent, AtomicBuffer, AtomicCounter};
use agrona::concurrent::queues::LinkedMpscConsumer;
use aeron_common::counters::{
    SYSTEM_COUNTER_ID_ERROR_FRAMES_RECEIVED, SYSTEM_COUNTER_ID_NAK_MESSAGES_RECEIVED,
    SYSTEM_COUNTER_ID_SENDER_CYCLE_TIME_THRESHOLD_EXCEEDED, SYSTEM_COUNTER_ID_SENDER_MAX_CYCLE_TIME,
};
use aeron_common::protocol::{
    frame_type, ErrorFrame, NakFrame, ResponseSetupFrame, RttMeasurementFrame, StatusMessageFrame,
    HDR_TYPE_ERR, HDR_TYPE_NAK, HDR_TYPE_RSP_SETUP, HDR_TYPE_RTTM, HDR_TYPE_SM,
    SM_SEND_SETUP_FLAG,
};

use crate::context::{apply_thread_affinity, Context, ThreadingMode};
use crate::network_publication::NetworkPublicationSender;
use crate::proxies::{ConductorCommand, DriverConductorProxy, SenderCommand};
use crate::system_counters::SystemCounters;
use crate::transport::SendChannelEndpoint;

/// Sender agent responsible for transmitting network publications and processing
/// incoming Status Messages, NAKs, RTTMs, and Error frames.
pub struct Sender {
    cmd_queue: LinkedMpscConsumer<SenderCommand>,
    conductor_proxy: DriverConductorProxy,
    nano_clock: Arc<dyn NanoClock>,
    cycle_threshold_ns: u64,
    flow_control_receiver_timeout_ns: i64,
    endpoints: Vec<Arc<SendChannelEndpoint>>,
    publications: Vec<NetworkPublicationSender>,
    pub_index: BiInt2ObjectMap<usize>,
    recv_buf: Vec<u8>,
    duty_cycle_counter: usize,
    send_to_status_poll_ratio: usize,
    threading_mode: ThreadingMode,
    cpu_affinity: Option<usize>,
    #[cfg(feature = "dpdk")]
    dpdk_runtime: Option<Arc<crate::transport::dpdk::DpdkRuntime>>,
    #[cfg(feature = "efvi")]
    efvi_runtime: Option<Arc<crate::transport::efvi::EfviRuntime>>,
    max_cycle_time: AtomicCounter,
    cycle_time_exceeded: AtomicCounter,
    naks_received: AtomicCounter,
    error_frames_received: AtomicCounter,
}

impl Sender {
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

    pub fn new(
        ctx: &Context,
        cmd_queue: LinkedMpscConsumer<SenderCommand>,
        conductor_proxy: DriverConductorProxy,
        system_counters: &SystemCounters,
    ) -> Self {
        Self {
            cmd_queue,
            conductor_proxy,
            nano_clock: Arc::clone(ctx.nano_clock()),
            cycle_threshold_ns: ctx.sender_cycle_threshold_ns(),
            flow_control_receiver_timeout_ns: ctx.flow_control_receiver_timeout_ns() as i64,
            endpoints: Vec::new(),
            publications: Vec::new(),
            pub_index: BiInt2ObjectMap::new(),
            recv_buf: Vec::new(),
            duty_cycle_counter: 0,
            send_to_status_poll_ratio: ctx.send_to_status_poll_ratio().max(1),
            threading_mode: ctx.threading_mode(),
            cpu_affinity: ctx.sender_cpu_affinity(),
            #[cfg(feature = "dpdk")]
            dpdk_runtime: None,
            #[cfg(feature = "efvi")]
            efvi_runtime: None,
            max_cycle_time: system_counters.get(SYSTEM_COUNTER_ID_SENDER_MAX_CYCLE_TIME),
            cycle_time_exceeded: system_counters
                .get(SYSTEM_COUNTER_ID_SENDER_CYCLE_TIME_THRESHOLD_EXCEEDED),
            naks_received: system_counters.get(SYSTEM_COUNTER_ID_NAK_MESSAGES_RECEIVED),
            error_frames_received: system_counters.get(SYSTEM_COUNTER_ID_ERROR_FRAMES_RECEIVED),
        }
    }

    fn process_commands(&mut self) -> usize {
        self.cmd_queue.drain_limit(|cmd| match cmd {
            SenderCommand::RegisterSendChannelEndpoint(ep) => {
                if !self.endpoints.iter().any(|e| Arc::ptr_eq(e, &ep)) {
                    self.endpoints.push(ep);
                }
            }
            SenderCommand::CloseSendChannelEndpoint(ep) => {
                ep.close();
                self.endpoints.retain(|e| !Arc::ptr_eq(e, &ep));
            }
            SenderCommand::RegisterPublication(pub_sender) => {
                let pub_sender = *pub_sender;
                let idx = self.publications.len();
                self.pub_index.put(
                    pub_sender.shared.session_id,
                    pub_sender.shared.stream_id,
                    idx,
                );
                self.publications.push(pub_sender);
            }
            SenderCommand::RemovePublication {
                registration_id,
                revoke,
            } => {
                for p in &mut self.publications {
                    if p.shared.registration_id == registration_id {
                        p.trigger_drain(revoke);
                    }
                }
            }
            SenderCommand::AddDestination {
                endpoint,
                registration_id,
                address,
            } => {
                endpoint.add_destination(registration_id, address);
                for p in &mut self.publications {
                    if Arc::ptr_eq(&p.endpoint, &endpoint) {
                        p.request_setup();
                    }
                }
            }
            SenderCommand::RemoveDestination { endpoint, address } => {
                endpoint.remove_destination(address);
            }
            SenderCommand::RemoveDestinationById {
                endpoint,
                destination_registration_id,
            } => {
                endpoint.remove_destination_by_id(destination_registration_id);
            }
        }, 64)
    }

    #[inline]
    fn with_matching_pub<F>(
        publications: &mut [NetworkPublicationSender],
        pub_index: &BiInt2ObjectMap<usize>,
        ep: &Arc<SendChannelEndpoint>,
        session_id: i32,
        stream_id: i32,
        mut f: F,
    ) where
        F: FnMut(&mut NetworkPublicationSender),
    {
        if let Some(&idx) = pub_index.get(session_id, stream_id) {
            if let Some(p) = publications.get_mut(idx) {
                if Arc::ptr_eq(&p.endpoint, ep)
                    && p.shared.session_id == session_id
                    && p.shared.stream_id == stream_id
                {
                    f(p);
                    return;
                }
            }
        }
        for p in publications.iter_mut() {
            if Arc::ptr_eq(&p.endpoint, ep)
                && p.shared.session_id == session_id
                && p.shared.stream_id == stream_id
            {
                f(p);
            }
        }
    }

    fn poll_control_messages(&mut self, now_ns: i64) -> usize {
        let mut work_count = 0usize;
        let endpoints = &self.endpoints;
        let publications = &mut self.publications;
        let pub_index = &self.pub_index;
        let recv_buf = &mut self.recv_buf;
        let conductor_proxy = &self.conductor_proxy;
        let naks_received = &self.naks_received;
        let error_frames_received = &self.error_frames_received;

        for ep in endpoints {
            ep.check_dynamic_timeouts(now_ns, self.flow_control_receiver_timeout_ns);
            work_count += ep.poll_for_control(recv_buf, now_ns, |pkt, src_addr| {
                let ab = unsafe { AtomicBuffer::from_slice(pkt) };
                match frame_type(ab, 0) {
                    HDR_TYPE_SM => {
                        if let Some(sm) = StatusMessageFrame::decode(pkt) {
                            let is_elicitation =
                                (sm.flags & SM_SEND_SETUP_FLAG) != 0 && sm.session_id == 0;
                            if is_elicitation {
                                for p in publications.iter_mut() {
                                    if Arc::ptr_eq(&p.endpoint, ep) && p.shared.stream_id == sm.stream_id {
                                        p.on_status_message(&sm, src_addr, now_ns);
                                    }
                                }
                            } else {
                                Self::with_matching_pub(
                                    publications,
                                    pub_index,
                                    ep,
                                    sm.session_id,
                                    sm.stream_id,
                                    |p| p.on_status_message(&sm, src_addr, now_ns),
                                );
                            }
                        }
                    }
                    HDR_TYPE_NAK => {
                        naks_received.increment();
                        if let Some(nak) = NakFrame::decode(pkt) {
                            Self::with_matching_pub(
                                publications,
                                pub_index,
                                ep,
                                nak.session_id,
                                nak.stream_id,
                                |p| p.on_nak(&nak, now_ns),
                            );
                        }
                    }
                    HDR_TYPE_RTTM => {
                        if let Some(rttm) = RttMeasurementFrame::decode(pkt) {
                            Self::with_matching_pub(
                                publications,
                                pub_index,
                                ep,
                                rttm.session_id,
                                rttm.stream_id,
                                |p| p.on_rtt_measurement(&rttm, src_addr),
                            );
                        }
                    }
                    HDR_TYPE_ERR => {
                        error_frames_received.increment();
                        if let Some(err) = ErrorFrame::decode(pkt) {
                            Self::with_matching_pub(
                                publications,
                                pub_index,
                                ep,
                                err.session_id,
                                err.stream_id,
                                |p| {
                                    let _ = conductor_proxy.offer(
                                        ConductorCommand::PublicationError {
                                            registration_id: p.shared.registration_id,
                                            destination_registration_id: NULL_VALUE_I64,
                                            session_id: err.session_id,
                                            stream_id: err.stream_id,
                                            receiver_id: err.receiver_id,
                                            group_tag: err.group_tag,
                                            src_address: src_addr,
                                            error_code: err.error_code,
                                            error_message: err.error_message.clone(),
                                        },
                                    );
                                },
                            );
                        }
                    }
                    HDR_TYPE_RSP_SETUP => {
                        if let Some(rsp) = ResponseSetupFrame::decode(pkt) {
                            let _ = conductor_proxy.offer(ConductorCommand::ResponseSetup {
                                session_id: rsp.session_id,
                                stream_id: rsp.stream_id,
                                response_session_id: rsp.response_session_id,
                                src_address: src_addr,
                            });
                        }
                    }
                    _ => {}
                }
            });
        }

        work_count
    }

    fn do_send(&mut self, now_ns: i64) -> usize {
        let mut work_count = 0usize;
        let mut i = 0usize;
        while i < self.publications.len() {
            work_count += self.publications[i].on_send_event(now_ns);
            if self.publications[i].shared.sender_finished.load(Ordering::Acquire) {
                let removed = self.publications.swap_remove(i);
                if self.pub_index.get(removed.shared.session_id, removed.shared.stream_id)
                    == Some(&i)
                {
                    self.pub_index
                        .remove(removed.shared.session_id, removed.shared.stream_id);
                }
                if i < self.publications.len() {
                    let moved = &self.publications[i];
                    self.pub_index
                        .put(moved.shared.session_id, moved.shared.stream_id, i);
                }
            } else {
                i += 1;
            }
        }
        work_count
    }
}

impl Agent for Sender {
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

        #[cfg(feature = "dpdk")]
        if let Some(ref dpdk) = self.dpdk_runtime {
            work_count += dpdk.poll_sender_rx(start_ns);
        }
        #[cfg(feature = "efvi")]
        if let Some(ref efvi) = self.efvi_runtime {
            work_count += efvi.poll_sender_rx(start_ns);
        }

        work_count += self.process_commands();
        work_count += self.do_send(start_ns);

        if self.duty_cycle_counter.is_multiple_of(self.send_to_status_poll_ratio) || work_count == 0 {
            work_count += self.poll_control_messages(start_ns);
        }
        if self.duty_cycle_counter.is_multiple_of(100) {
            #[cfg(feature = "dpdk")]
            if let Some(ref dpdk) = self.dpdk_runtime {
                dpdk.maintenance(start_ns);
            }
            #[cfg(feature = "efvi")]
            if let Some(ref efvi) = self.efvi_runtime {
                efvi.maintenance(start_ns);
            }
            for ep in &self.endpoints {
                ep.maintenance(start_ns);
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
        "sender"
    }
}
