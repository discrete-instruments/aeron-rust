pub mod provider;
pub mod linux;

#[cfg(any(feature = "dpdk", feature = "efvi"))]
pub mod l2;

#[cfg(feature = "dpdk")]
pub mod dpdk;

#[cfg(feature = "efvi")]
pub mod efvi;

#[cfg(feature = "vma")]
pub mod vma;

use agrona::collections::BiInt2ObjectMap;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aeron_common::clock::NanoClock;
use aeron_common::concurrent::{AtomicBuffer, AtomicCounter, ErrorHandler};
use aeron_common::counters::{
    encode_local_sockaddr_key, format_socket_addr_for_counter, ChannelEndpointStatus,
    DRIVER_LOCAL_SOCKADDR_TYPE_ID,
};
use aeron_common::error::{AeronError, Result};
use aeron_common::interceptor::{
    ChannelInterceptor, InterceptorEndpointKind, NotificationType, TransportMetadata,
};
use aeron_common::protocol::{
    frame_flags, frame_length, frame_type, is_frame_valid, DataHeader, ErrorFrame,
    ResponseSetupFrame, RttMeasurementFrame, SetupFrame, StatusMessageFrame, DATA_HEADER_LENGTH,
    HDR_TYPE_DATA, HDR_TYPE_ERR, HDR_TYPE_PAD, HDR_TYPE_RSP_SETUP, HDR_TYPE_RTTM, HDR_TYPE_SETUP,
    MIN_HEADER_LENGTH, SM_SEND_SETUP_FLAG,
};
use socket2::{Domain, Protocol, Socket, Type};

use crate::context::{LossGenerator, MTU_LENGTH_DEFAULT};
use crate::interceptor::{
    any_interceptor_needs_setup, any_interceptor_needs_urgent_setup,
    notify_destination_removed_unique, notify_transport_unique, zero_slice_fenced,
    run_incoming_chain_into_ex, run_outgoing_chain_into, run_outgoing_chain_into_skip,
    IncomingChainIntoOutcomeEx,
};
use crate::proxies::{ConductorCommand, DriverConductorProxy};
use crate::udp_channel::UdpChannel;

pub const DEFAULT_MAX_DYNAMIC_MDC_DESTINATIONS: usize = 1024;

pub use provider::{
    normalize_transport_name, should_forward_to_sender, validate_bypass_channel,
    validate_bypass_context, CounterAlloc, SenderRxForwardingRing, Transport, UdpSocketTransport,
    DEFAULT_DEVICE_MTU, MIN_BYPASS_MTU,
};

static NEXT_ENDPOINT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_THREAD_UID: AtomicU64 = AtomicU64::new(1);

std::thread_local! {
    static THREAD_UID: u64 = NEXT_THREAD_UID.fetch_add(1, Ordering::Relaxed);
}

#[inline]
fn current_thread_uid() -> u64 {
    THREAD_UID.with(|id| *id)
}

#[inline]
fn is_current_poll_thread(slot: &AtomicU64) -> bool {
    slot.load(Ordering::Relaxed) != 0 && slot.load(Ordering::Acquire) == current_thread_uid()
}

fn should_drop_with_loss_gen(
    loss_gen: Option<&Arc<dyn LossGenerator>>,
    wire: &[u8],
    addr: SocketAddr,
) -> bool {
    let Some(loss_gen) = loss_gen else {
        return false;
    };
    if wire.len() < MIN_HEADER_LENGTH {
        return false;
    }
    let ab = unsafe { AtomicBuffer::from_slice(wire) };
    let htype = frame_type(ab, 0);
    let (tid, toff) = if htype == HDR_TYPE_DATA && wire.len() >= DATA_HEADER_LENGTH {
        let dh = DataHeader::decode(ab, 0);
        (dh.term_id, dh.term_offset)
    } else {
        (0, 0)
    };
    loss_gen.should_drop_frame(addr, htype, tid, toff, wire.len())
}

struct PollThreadGuard<'a>(&'a AtomicU64);

impl<'a> PollThreadGuard<'a> {
    #[inline]
    fn enter(slot: &'a AtomicU64) -> Self {
        slot.store(current_thread_uid(), Ordering::Release);
        Self(slot)
    }
}

impl Drop for PollThreadGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn create_udp_gso_send_transport(
    udp_channel: &UdpChannel,
    default_mtu: usize,
) -> Result<Box<dyn Transport>> {
    let bind_addr = if udp_channel.is_multicast {
        let port = if udp_channel.local_control.port() != 0 {
            udp_channel.local_control.port()
        } else {
            udp_channel.remote_control.port()
        };
        SocketAddr::new(udp_channel.local_control.ip(), port)
    } else {
        udp_channel.local_control
    };
    let (mcast_ctrl, mcast_if_v4) = if udp_channel.is_multicast {
        let if_v4 = match udp_channel.local_data.ip() {
            IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4),
            _ => None,
        };
        (Some(udp_channel.remote_control.ip()), if_v4)
    } else {
        (None, None)
    };
    let (socket, actual_local) = bind_udp_socket(
        bind_addr,
        false,
        mcast_ctrl,
        mcast_if_v4,
        udp_channel.multicast_ttl,
        udp_channel.socket_rcvbuf_length,
        udp_channel.socket_sndbuf_length,
        udp_channel.socket_tos,
    )?;
    let mtu = udp_channel.mtu_length.unwrap_or(default_mtu);
    let transport = linux::UdpGsoGroTransport::try_new(
        socket,
        actual_local,
        mtu,
        linux::GsoGroConfig::default(),
    )?;
    Ok(Box::new(transport))
}

#[cfg(target_os = "linux")]
pub(crate) fn create_udp_gso_receive_transport(
    channel: &UdpChannel,
    default_mtu: usize,
) -> Result<Box<dyn Transport>> {
    let mcast_ip = if channel.is_multicast {
        Some(channel.remote_data.ip())
    } else {
        None
    };
    let bind_addr = if channel.is_dynamic_control_mode() || channel.has_explicit_control {
        if channel.has_explicit_endpoint {
            channel.remote_data
        } else {
            channel.local_data
        }
    } else if channel.is_multicast {
        SocketAddr::new(channel.local_data.ip(), channel.remote_data.port())
    } else {
        channel.remote_data
    };
    let (socket, actual_local) = bind_udp_socket(
        bind_addr,
        channel.is_multicast,
        mcast_ip,
        None,
        channel.multicast_ttl,
        channel.socket_rcvbuf_length,
        channel.socket_sndbuf_length,
        channel.socket_tos,
    )?;
    let mtu = channel.mtu_length.unwrap_or(default_mtu);
    let transport = linux::UdpGsoGroTransport::try_new(
        socket,
        actual_local,
        mtu,
        linux::GsoGroConfig::default(),
    )?;
    Ok(Box::new(transport))
}

#[allow(clippy::too_many_arguments)]
fn bind_udp_socket(
    local_addr: SocketAddr,
    is_multicast: bool,
    multicast_addr: Option<IpAddr>,
    multicast_if_v4: Option<Ipv4Addr>,
    multicast_ttl: Option<u8>,
    rcvbuf: usize,
    sndbuf: usize,
    tos: i32,
) -> Result<(UdpSocket, SocketAddr)> {
    let domain = if local_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| AeronError::InvalidChannel(format!("socket create failed: {e}")))?;

    sock.set_nonblocking(true)
        .map_err(|e| AeronError::InvalidChannel(format!("set_nonblocking failed: {e}")))?;
    sock.set_reuse_address(true)
        .map_err(|e| AeronError::InvalidChannel(format!("set_reuse_address failed: {e}")))?;

    #[cfg(unix)]
    if is_multicast || multicast_addr.is_some() {
        let _ = sock.set_reuse_port(true);
    }

    if rcvbuf > 0 {
        let _ = sock.set_recv_buffer_size(rcvbuf);
    }
    if sndbuf > 0 {
        let _ = sock.set_send_buffer_size(sndbuf);
    }
    if tos >= 0 && local_addr.is_ipv4() {
        let _ = sock.set_tos(tos as u32);
    }

    let bind_addr = if is_multicast {
        if let Some(IpAddr::V4(v4)) = multicast_addr {
            SocketAddr::new(IpAddr::V4(v4), local_addr.port())
        } else if let Some(IpAddr::V6(v6)) = multicast_addr {
            SocketAddr::new(IpAddr::V6(v6), local_addr.port())
        } else {
            local_addr
        }
    } else {
        local_addr
    };

    sock.bind(&bind_addr.into()).map_err(|e| {
        AeronError::InvalidChannel(format!("bind failed on {bind_addr}: {e}"))
    })?;

    if let Some(mcast_ip) = multicast_addr {
        match (mcast_ip, local_addr.ip()) {
            (IpAddr::V4(multi), IpAddr::V4(iface)) => {
                sock.join_multicast_v4(&multi, &iface).map_err(|e| {
                    AeronError::InvalidChannel(format!("join_multicast_v4 failed: {e}"))
                })?;
                if let Some(if_addr) = multicast_if_v4 {
                    let _ = sock.set_multicast_if_v4(&if_addr);
                }
                if let Some(ttl) = multicast_ttl {
                    let _ = sock.set_multicast_ttl_v4(ttl as u32);
                }
                let _ = sock.set_multicast_loop_v4(true);
            }
            (IpAddr::V6(multi), _) => {
                sock.join_multicast_v6(&multi, 0).map_err(|e| {
                    AeronError::InvalidChannel(format!("join_multicast_v6 failed: {e}"))
                })?;
                if let Some(ttl) = multicast_ttl {
                    let _ = sock.set_multicast_hops_v6(ttl as u32);
                }
                let _ = sock.set_multicast_loop_v6(true);
            }
            _ => {}
        }
    } else if let Some(ttl) = multicast_ttl {
        match local_addr {
            SocketAddr::V4(_) => {
                let _ = sock.set_multicast_ttl_v4(ttl as u32);
            }
            SocketAddr::V6(_) => {
                let _ = sock.set_multicast_hops_v6(ttl as u32);
            }
        }
    }

    let std_sock: UdpSocket = sock.into();
    let actual_local = std_sock.local_addr()?;
    Ok((std_sock, actual_local))
}

#[derive(Debug, Clone)]
struct MdcDestination {
    registration_id: i64,
    address: SocketAddr,
    last_activity_ns: i64,
}

const INCOMING_ERROR_LOG_INTERVAL_NS: i64 = 1_000_000_000;

struct ReentrantSendEntry {
    dest: SocketAddr,
    packet: Vec<u8>,
    already_outgoing_processed: bool,
    skip_outgoing_ptr: Option<usize>,
}

/// Sender-side UDP/bypass transport endpoint supporting unicast, multicast, manual MDC, and dynamic MDC.
pub struct SendChannelEndpoint {
    pub udp_channel: UdpChannel,
    pub metadata: TransportMetadata,
    pub status_indicator: AtomicCounter,
    pub local_sockaddr_counter: Option<AtomicCounter>,
    pub local_address: SocketAddr,
    transport: Mutex<(Box<dyn Transport>, Vec<u8>)>,
    poll_thread_id: AtomicU64,
    reentrant_pending: AtomicBool,
    reentrant_tx: Mutex<Vec<ReentrantSendEntry>>,
    manual_destinations: Mutex<Vec<MdcDestination>>,
    dynamic_destinations: Mutex<Vec<MdcDestination>>,
    invalid_packets_counter: AtomicCounter,
    outgoing_interceptor_errors: AtomicU64,
    incoming_interceptor_errors: AtomicU64,
    last_incoming_error_log_ns: AtomicI64,
    error_handler: Mutex<Option<ErrorHandler>>,
    loss_generator: Option<Arc<dyn LossGenerator>>,
    outgoing_interceptors: Arc<[Arc<dyn ChannelInterceptor>]>,
    incoming_interceptors: Arc<[Arc<dyn ChannelInterceptor>]>,
    nano_clock: Arc<dyn NanoClock>,
    is_closed: AtomicBool,
    is_dynamic_mdc: bool,
    max_dynamic_destinations: AtomicUsize,
    transport_name: &'static str,
    mtu: usize,
}

impl SendChannelEndpoint {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        udp_channel: UdpChannel,
        status_indicator: AtomicCounter,
        counters_manager: &mut aeron_common::concurrent::CountersManager,
        bytes_sent_counter: AtomicCounter,
        short_sends_counter: AtomicCounter,
        invalid_packets_counter: AtomicCounter,
        loss_generator: Option<Arc<dyn LossGenerator>>,
        outgoing_interceptors: Arc<[Arc<dyn ChannelInterceptor>]>,
        incoming_interceptors: Arc<[Arc<dyn ChannelInterceptor>]>,
        nano_clock: Arc<dyn NanoClock>,
    ) -> Result<Arc<Self>> {
        let (bind_addr, mcast_ctrl, mcast_if_v4) = if udp_channel.is_multicast {
            let port = if udp_channel.local_control.port() != 0 {
                udp_channel.local_control.port()
            } else {
                udp_channel.remote_control.port()
            };
            let if_v4 = match udp_channel.local_data.ip() {
                IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4),
                _ => None,
            };
            (
                SocketAddr::new(udp_channel.local_control.ip(), port),
                Some(udp_channel.remote_control.ip()),
                if_v4,
            )
        } else {
            (udp_channel.local_control, None, None)
        };
        let (socket, mut local_address) = bind_udp_socket(
            bind_addr,
            false,
            mcast_ctrl,
            mcast_if_v4,
            udp_channel.multicast_ttl,
            udp_channel.socket_rcvbuf_length,
            udp_channel.socket_sndbuf_length,
            udp_channel.socket_tos,
        )?;
        let can_connect = !udp_channel.is_multicast
            && !udp_channel.has_explicit_control
            && !udp_channel.is_manual_control_mode()
            && !udp_channel.is_dynamic_control_mode()
            && !udp_channel.is_response_control_mode()
            && udp_channel.remote_data.port() != 0
            && !udp_channel.remote_data.ip().is_unspecified();
        let connected_peer = if can_connect && socket.connect(udp_channel.remote_data).is_ok() {
            local_address = socket.local_addr().unwrap_or(local_address);
            Some(udp_channel.remote_data)
        } else {
            None
        };
        let mut udp_transport = UdpSocketTransport::new(
            socket,
            local_address,
            udp_channel.mtu_length.unwrap_or(MTU_LENGTH_DEFAULT),
            Some(bytes_sent_counter),
            None,
            Some(short_sends_counter),
        );
        if let Some(peer) = connected_peer {
            udp_transport = udp_transport.with_connected_peer(peer);
        }
        let transport: Box<dyn Transport> = Box::new(udp_transport);
        Self::new_with_transport(
            udp_channel,
            status_indicator,
            counters_manager,
            transport,
            invalid_packets_counter,
            loss_generator,
            outgoing_interceptors,
            incoming_interceptors,
            nano_clock,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_transport(
        udp_channel: UdpChannel,
        status_indicator: AtomicCounter,
        counters_manager: &mut aeron_common::concurrent::CountersManager,
        transport: Box<dyn Transport>,
        invalid_packets_counter: AtomicCounter,
        loss_generator: Option<Arc<dyn LossGenerator>>,
        outgoing_interceptors: Arc<[Arc<dyn ChannelInterceptor>]>,
        incoming_interceptors: Arc<[Arc<dyn ChannelInterceptor>]>,
        nano_clock: Arc<dyn NanoClock>,
    ) -> Result<Arc<Self>> {
        let local_address = transport.local_addr();
        let transport_name = transport.name();
        let mtu = transport.mtu();
        let key = encode_local_sockaddr_key(status_indicator.id(), local_address);
        let label = format!(
            "snd-local-sockaddr: {} {}",
            status_indicator.id(),
            format_socket_addr_for_counter(local_address)
        );
        let local_sockaddr_counter =
            counters_manager.new_counter(DRIVER_LOCAL_SOCKADDR_TYPE_ID, &key, &label)?;
        local_sockaddr_counter.set(ChannelEndpointStatus::ACTIVE);
        status_indicator.set(ChannelEndpointStatus::ACTIVE);

        let is_dynamic_mdc = udp_channel.is_dynamic_control_mode()
            || (udp_channel.has_explicit_control
                && !udp_channel.has_explicit_endpoint
                && !udp_channel.is_manual_control_mode());
        let is_mdc = udp_channel.is_manual_control_mode() || is_dynamic_mdc;
        let metadata = TransportMetadata {
            endpoint_id: NEXT_ENDPOINT_ID.fetch_add(1, Ordering::Relaxed),
            kind: InterceptorEndpointKind::Send,
            channel_uri: udp_channel.uri_str.clone(),
            ats_enabled: udp_channel.ats_enabled,
            is_multicast: udp_channel.is_multicast,
            is_mdc,
            has_explicit_control: udp_channel.has_explicit_control,
            remote_control: udp_channel.remote_control,
            local_address,
        };

        Ok(Arc::new(Self {
            udp_channel,
            metadata,
            status_indicator,
            local_sockaddr_counter: Some(local_sockaddr_counter),
            local_address,
            transport: Mutex::new((transport, Vec::new())),
            poll_thread_id: AtomicU64::new(0),
            reentrant_pending: AtomicBool::new(false),
            reentrant_tx: Mutex::new(Vec::new()),
            manual_destinations: Mutex::new(Vec::new()),
            dynamic_destinations: Mutex::new(Vec::new()),
            invalid_packets_counter,
            outgoing_interceptor_errors: AtomicU64::new(0),
            incoming_interceptor_errors: AtomicU64::new(0),
            last_incoming_error_log_ns: AtomicI64::new(0),
            error_handler: Mutex::new(None),
            loss_generator,
            outgoing_interceptors,
            incoming_interceptors,
            nano_clock,
            is_closed: AtomicBool::new(false),
            is_dynamic_mdc,
            max_dynamic_destinations: AtomicUsize::new(DEFAULT_MAX_DYNAMIC_MDC_DESTINATIONS),
            transport_name,
            mtu,
        }))
    }

    pub fn set_error_handler(&self, handler: ErrorHandler) {
        *self.error_handler.lock().expect("error_handler poisoned") = Some(handler);
    }

    pub fn set_max_dynamic_destinations(&self, cap: usize) {
        self.max_dynamic_destinations.store(cap, Ordering::Relaxed);
    }

    pub fn outgoing_interceptor_errors(&self) -> u64 {
        self.outgoing_interceptor_errors.load(Ordering::Relaxed)
    }

    pub fn incoming_interceptor_errors(&self) -> u64 {
        self.incoming_interceptor_errors.load(Ordering::Relaxed)
    }

    pub fn interceptor_needs_setup(&self, session_id: i32, stream_id: i32) -> bool {
        if self.outgoing_interceptors.is_empty() && self.incoming_interceptors.is_empty() {
            return false;
        }
        any_interceptor_needs_setup(
            &self.outgoing_interceptors,
            &self.incoming_interceptors,
            &self.metadata,
            session_id,
            stream_id,
        )
    }

    pub fn interceptor_needs_urgent_setup(&self, session_id: i32, stream_id: i32) -> bool {
        if self.outgoing_interceptors.is_empty() && self.incoming_interceptors.is_empty() {
            return false;
        }
        any_interceptor_needs_urgent_setup(
            &self.outgoing_interceptors,
            &self.incoming_interceptors,
            &self.metadata,
            session_id,
            stream_id,
        )
    }

    fn report_outgoing_interceptor_error(&self, err: AeronError) {
        self.outgoing_interceptor_errors.fetch_add(1, Ordering::Relaxed);
        self.invalid_packets_counter.increment();
        if let Some(handler) = self
            .error_handler
            .lock()
            .expect("error_handler poisoned")
            .as_ref()
            .cloned()
        {
            handler(&err);
        }
    }

    fn report_incoming_interceptor_error(&self, err: AeronError, now_ns: i64) {
        self.incoming_interceptor_errors.fetch_add(1, Ordering::Relaxed);
        self.invalid_packets_counter.increment();
        let last = self.last_incoming_error_log_ns.load(Ordering::Relaxed);
        if (last == 0 || now_ns.saturating_sub(last) >= INCOMING_ERROR_LOG_INTERVAL_NS)
            && self
                .last_incoming_error_log_ns
                .compare_exchange(last, now_ns, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            if let Some(handler) = self
                .error_handler
                .lock()
                .expect("error_handler poisoned")
                .as_ref()
                .cloned()
            {
                handler(&err);
            }
        }
    }

    pub fn canonical_form(&self) -> &str {
        &self.udp_channel.canonical_form
    }

    pub fn transport_name(&self) -> &'static str {
        self.transport_name
    }

    #[inline]
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    pub fn add_destination(&self, registration_id: i64, address: SocketAddr) {
        let mut dests = self
            .manual_destinations
            .lock()
            .expect("manual_destinations poisoned");
        if !dests.iter().any(|d| d.address == address) {
            dests.push(MdcDestination {
                registration_id,
                address,
                last_activity_ns: 0,
            });
        }
    }

    pub fn remove_destination(&self, address: SocketAddr) {
        let removed_any = {
            let mut dests = self
                .manual_destinations
                .lock()
                .expect("manual_destinations poisoned");
            let before = dests.len();
            dests.retain(|d| d.address != address);
            dests.len() != before
        };
        if removed_any {
            notify_destination_removed_unique(
                &self.outgoing_interceptors,
                &self.incoming_interceptors,
                &self.metadata,
                address,
            );
        }
    }

    pub fn remove_destination_by_id(&self, registration_id: i64) {
        let mut removed_addrs = Vec::new();
        {
            let mut dests = self
                .manual_destinations
                .lock()
                .expect("manual_destinations poisoned");
            dests.retain(|d| {
                if d.registration_id == registration_id {
                    removed_addrs.push(d.address);
                    false
                } else {
                    true
                }
            });
        }
        for addr in removed_addrs {
            notify_destination_removed_unique(
                &self.outgoing_interceptors,
                &self.incoming_interceptors,
                &self.metadata,
                addr,
            );
        }
    }

    pub fn on_dynamic_receiver(&self, address: SocketAddr, now_ns: i64) {
        if !self.is_dynamic_mdc {
            return;
        }
        let mut dests = self
            .dynamic_destinations
            .lock()
            .expect("dynamic_destinations poisoned");
        if let Some(d) = dests.iter_mut().find(|d| d.address == address) {
            d.last_activity_ns = now_ns;
        } else {
            let cap = self.max_dynamic_destinations.load(Ordering::Relaxed);
            if dests.len() < cap {
                dests.push(MdcDestination {
                    registration_id: 0,
                    address,
                    last_activity_ns: now_ns,
                });
            }
        }
    }

    pub fn check_dynamic_timeouts(&self, now_ns: i64, timeout_ns: i64) {
        if !self.is_dynamic_mdc {
            return;
        }
        let mut expired = Vec::new();
        {
            let mut dests = self
                .dynamic_destinations
                .lock()
                .expect("dynamic_destinations poisoned");
            dests.retain(|d| {
                if now_ns.saturating_sub(d.last_activity_ns) <= timeout_ns {
                    true
                } else {
                    expired.push(d.address);
                    false
                }
            });
        }
        for addr in expired {
            notify_destination_removed_unique(
                &self.outgoing_interceptors,
                &self.incoming_interceptors,
                &self.metadata,
                addr,
            );
        }
    }

    #[inline]
    pub fn send(&self, packet: &[u8]) -> usize {
        self.send_at(packet, 0)
    }

    #[inline]
    pub fn send_at(&self, packet: &[u8], now_ns: i64) -> usize {
        if self.is_closed.load(Ordering::Acquire) || packet.is_empty() {
            return 0;
        }

        if self.udp_channel.is_manual_control_mode() || self.udp_channel.is_response_control_mode() {
            return self.send_mdc_locked(&self.manual_destinations, packet, now_ns);
        }

        if self.is_dynamic_mdc {
            return self.send_mdc_locked(&self.dynamic_destinations, packet, now_ns);
        }

        self.send_to_addr_at(packet, self.udp_channel.remote_data, now_ns)
    }

    fn send_mdc_locked(
        &self,
        dest_mutex: &Mutex<Vec<MdcDestination>>,
        packet: &[u8],
        now_ns: i64,
    ) -> usize {
        let mut stack = [SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0); 16];
        let mut heap = Vec::new();
        let count;
        {
            let dests = dest_mutex.lock().expect("destinations poisoned");
            count = dests.len();
            if count == 0 {
                return 0;
            }
            if count <= stack.len() {
                for (i, d) in dests.iter().enumerate() {
                    stack[i] = d.address;
                }
            } else {
                heap.reserve(count);
                for d in dests.iter() {
                    heap.push(d.address);
                }
            }
        }
        let addrs: &[SocketAddr] = if count <= stack.len() {
            &stack[..count]
        } else {
            &heap[..]
        };

        if self.outgoing_interceptors.is_empty()
            && self.loss_generator.is_none()
            && !is_current_poll_thread(&self.poll_thread_id)
        {
            let mut guard = self.transport.lock().expect("transport mutex poisoned");
            let mut total_sent = 0usize;
            for &addr in addrs {
                let n = guard.0.send(packet, addr);
                let sent = if n >= packet.len() { packet.len() } else { n };
                total_sent = total_sent.max(sent);
            }
            return total_sent;
        }

        if !self.outgoing_interceptors.is_empty() && packet.len() >= MIN_HEADER_LENGTH {
            let ab = unsafe { AtomicBuffer::from_slice(packet) };
            let htype = frame_type(ab, 0);
            if htype == HDR_TYPE_DATA || htype == HDR_TYPE_PAD {
                let effective_now_ns = if now_ns == 0 {
                    self.nano_clock.nano_time()
                } else {
                    now_ns
                };
                if is_current_poll_thread(&self.poll_thread_id) {
                    let mut scratch = Vec::new();
                    let wire = match crate::interceptor::run_outgoing_chain_into(
                        &self.outgoing_interceptors,
                        &self.metadata,
                        addrs[0],
                        packet,
                        effective_now_ns,
                        &mut scratch,
                    ) {
                        Ok(Some(w)) => w,
                        Ok(None) => return 0,
                        Err(e) => {
                            self.report_outgoing_interceptor_error(e);
                            return 0;
                        }
                    };
                    let wire_len = wire.len();
                    let is_passthrough =
                        wire.as_ptr() == packet.as_ptr() && wire_len == packet.len();
                    let shared_wire = if is_passthrough {
                        packet.to_vec()
                    } else {
                        scratch
                    };
                    let mut total_sent = 0usize;
                    let mut reentrant = self
                        .reentrant_tx
                        .lock()
                        .expect("reentrant_tx poisoned");
                    let mut pushed_any = false;
                    for &addr in addrs {
                        if self.drop_with_loss_gen(&shared_wire, addr) {
                            total_sent = total_sent.max(packet.len());
                            continue;
                        }
                        reentrant.push(ReentrantSendEntry {
                            dest: addr,
                            packet: shared_wire.clone(),
                            already_outgoing_processed: true,
                            skip_outgoing_ptr: None,
                        });
                        pushed_any = true;
                        total_sent = total_sent.max(wire_len.min(packet.len()));
                    }
                    if pushed_any {
                        self.reentrant_pending.store(true, Ordering::Release);
                    }
                    return total_sent;
                }

                let mut guard = self.transport.lock().expect("transport mutex poisoned");
                let (t, scratch) = &mut *guard;
                let wire = match crate::interceptor::run_outgoing_chain_into(
                    &self.outgoing_interceptors,
                    &self.metadata,
                    addrs[0],
                    packet,
                    effective_now_ns,
                    scratch,
                ) {
                    Ok(Some(w)) => w,
                    Ok(None) => return 0,
                    Err(e) => {
                        drop(guard);
                        self.report_outgoing_interceptor_error(e);
                        return 0;
                    }
                };
                let mut total_sent = 0usize;
                for &addr in addrs {
                    if self.drop_with_loss_gen(wire, addr) {
                        total_sent = total_sent.max(packet.len());
                        continue;
                    }
                    let n = t.send(wire, addr);
                    let sent = if n == 0 {
                        0
                    } else if n < wire.len() {
                        n.min(packet.len())
                    } else {
                        packet.len()
                    };
                    total_sent = total_sent.max(sent);
                }
                return total_sent;
            }
        }

        let mut total_sent = 0usize;
        for &addr in addrs {
            total_sent = total_sent.max(self.send_to_addr_at(packet, addr, now_ns));
        }
        total_sent
    }

    #[inline]
    pub fn send_to_addr(&self, packet: &[u8], addr: SocketAddr) -> usize {
        self.send_to_addr_at(packet, addr, 0)
    }

    pub fn send_to_addr_at(&self, packet: &[u8], addr: SocketAddr, mut now_ns: i64) -> usize {
        if self.is_closed.load(Ordering::Acquire) || packet.is_empty() {
            return 0;
        }

        if self.outgoing_interceptors.is_empty() && self.loss_generator.is_none() {
            if is_current_poll_thread(&self.poll_thread_id) {
                self.reentrant_tx
                    .lock()
                    .expect("reentrant_tx poisoned")
                    .push(ReentrantSendEntry {
                        dest: addr,
                        packet: packet.to_vec(),
                        already_outgoing_processed: true,
                        skip_outgoing_ptr: None,
                    });
                self.reentrant_pending.store(true, Ordering::Release);
                return packet.len();
            }
            let mut guard = self.transport.lock().expect("transport mutex poisoned");
            let n = guard.0.send(packet, addr);
            return if n >= packet.len() { packet.len() } else { n };
        }

        if now_ns == 0 && !self.outgoing_interceptors.is_empty() {
            now_ns = self.nano_clock.nano_time();
        }
        if is_current_poll_thread(&self.poll_thread_id) {
            let mut scratch = Vec::new();
            let wire = match crate::interceptor::run_outgoing_chain_into(
                &self.outgoing_interceptors,
                &self.metadata,
                addr,
                packet,
                now_ns,
                &mut scratch,
            ) {
                Ok(Some(w)) => w,
                Ok(None) => return 0,
                Err(e) => {
                    self.report_outgoing_interceptor_error(e);
                    return 0;
                }
            };
            if self.drop_with_loss_gen(wire, addr) {
                return packet.len();
            }
            let wire_len = wire.len();
            let is_passthrough = wire.as_ptr() == packet.as_ptr() && wire_len == packet.len();
            let to_push = if is_passthrough {
                packet.to_vec()
            } else {
                scratch
            };
            self.reentrant_tx
                .lock()
                .expect("reentrant_tx poisoned")
                .push(ReentrantSendEntry {
                    dest: addr,
                    packet: to_push,
                    already_outgoing_processed: true,
                    skip_outgoing_ptr: None,
                });
            self.reentrant_pending.store(true, Ordering::Release);
            return wire_len.min(packet.len());
        }

        let mut guard = self.transport.lock().expect("transport mutex poisoned");
        let (t, scratch) = &mut *guard;
        let wire = match crate::interceptor::run_outgoing_chain_into(
            &self.outgoing_interceptors,
            &self.metadata,
            addr,
            packet,
            now_ns,
            scratch,
        ) {
            Ok(Some(w)) => w,
            Ok(None) => return 0,
            Err(e) => {
                drop(guard);
                self.report_outgoing_interceptor_error(e);
                return 0;
            }
        };
        if self.drop_with_loss_gen(wire, addr) {
            return packet.len();
        }
        let n = t.send(wire, addr);
        if n == 0 {
            0
        } else if n < wire.len() {
            n.min(packet.len())
        } else {
            packet.len()
        }
    }

    fn drop_with_loss_gen(&self, wire: &[u8], addr: SocketAddr) -> bool {
        should_drop_with_loss_gen(self.loss_generator.as_ref(), wire, addr)
    }

    pub fn poll_for_control<F>(&self, scratch: &mut Vec<u8>, now_ns: i64, mut on_packet: F) -> usize
    where
        F: FnMut(&[u8], SocketAddr),
    {
        if self.is_closed.load(Ordering::Acquire) {
            return 0;
        }
        let mut count = 0usize;
        {
            let mut t = self.transport.lock().expect("transport mutex poisoned");
            let _guard = PollThreadGuard::enter(&self.poll_thread_id);
            t.0.poll_recv(&mut |raw, src_addr| {
                let pkt = if self.incoming_interceptors.is_empty() {
                    raw
                } else {
                    match run_incoming_chain_into_ex(
                        &self.incoming_interceptors,
                        &self.metadata,
                        src_addr,
                        raw,
                        now_ns,
                        scratch,
                    ) {
                        Ok(IncomingChainIntoOutcomeEx::Deliver(p)) => p,
                        Ok(IncomingChainIntoOutcomeEx::Drop { reply, origin_ptr }) => {
                            if let Some((dest, reply_pkt)) = reply {
                                self.reentrant_tx
                                    .lock()
                                    .expect("reentrant_tx poisoned")
                                    .push(ReentrantSendEntry {
                                        dest,
                                        packet: reply_pkt,
                                        already_outgoing_processed: false,
                                        skip_outgoing_ptr: origin_ptr,
                                    });
                                self.reentrant_pending.store(true, Ordering::Release);
                            }
                            return;
                        }
                        Err(e) => {
                            self.report_incoming_interceptor_error(e, now_ns);
                            return;
                        }
                    }
                };
                if !is_frame_valid(pkt) {
                    self.invalid_packets_counter.increment();
                    return;
                }
                on_packet(pkt, src_addr);
                count += 1;
            });
        }
        if self.udp_channel.ats_enabled {
            zero_slice_fenced(scratch);
        }
        if self.reentrant_pending.load(Ordering::Relaxed)
            && self.reentrant_pending.swap(false, Ordering::AcqRel)
        {
            let queued: Vec<ReentrantSendEntry> = std::mem::take(
                &mut *self.reentrant_tx.lock().expect("reentrant_tx poisoned"),
            );
            if !queued.is_empty() {
                let mut tx_scratch = Vec::new();
                for entry in queued {
                    if entry.already_outgoing_processed {
                        let mut t = self.transport.lock().expect("transport mutex poisoned");
                        let _ = t.0.send(&entry.packet, entry.dest);
                        continue;
                    }
                    let wire = match run_outgoing_chain_into_skip(
                        &self.outgoing_interceptors,
                        &self.metadata,
                        entry.dest,
                        &entry.packet,
                        now_ns,
                        &mut tx_scratch,
                        entry.skip_outgoing_ptr,
                    ) {
                        Ok(Some(w)) => w,
                        Ok(None) => continue,
                        Err(e) => {
                            self.report_outgoing_interceptor_error(e);
                            continue;
                        }
                    };
                    if !self.drop_with_loss_gen(wire, entry.dest) {
                        let mut t = self.transport.lock().expect("transport mutex poisoned");
                        let _ = t.0.send(wire, entry.dest);
                    }
                }
                if self.udp_channel.ats_enabled {
                    zero_slice_fenced(&mut tx_scratch);
                }
            }
        }
        count
    }

    pub fn maintenance(&self, now_ns: i64) {
        if !self.is_closed.load(Ordering::Acquire) {
            self.transport
                .lock()
                .expect("transport mutex poisoned")
                .0
                .maintenance(now_ns);
        }
    }

    pub fn close(&self) {
        if !self.is_closed.swap(true, Ordering::AcqRel) {
            self.transport
                .lock()
                .expect("transport mutex poisoned")
                .0
                .close();
            self.status_indicator.set(ChannelEndpointStatus::CLOSING);
        }
    }
}

struct ReentrantReceiveEntry {
    transport_index: usize,
    dest: SocketAddr,
    packet: Vec<u8>,
    already_outgoing_processed: bool,
    skip_outgoing_ptr: Option<usize>,
}

pub struct ReceiveDestination {
    pub destination_id: i64,
    pub transport_id: usize,
    pub channel: UdpChannel,
    pub metadata: Arc<TransportMetadata>,
    pub transport: Arc<Mutex<Box<dyn Transport>>>,
    pub local_address: SocketAddr,
}

type MdsPollEntry = (usize, Arc<Mutex<Box<dyn Transport>>>, Arc<TransportMetadata>);

/// Receiver-side UDP/bypass transport endpoint supporting unicast, multicast, MDC, and MDS.
pub struct ReceiveChannelEndpoint {
    pub udp_channel: UdpChannel,
    pub metadata: TransportMetadata,
    pub status_indicator: AtomicCounter,
    pub local_sockaddr_counter: Option<AtomicCounter>,
    pub local_address: SocketAddr,
    transport: Mutex<Option<Box<dyn Transport>>>,
    has_primary_transport: AtomicBool,
    has_mds_destinations: AtomicBool,
    poll_thread_id: AtomicU64,
    reentrant_pending: AtomicBool,
    reentrant_tx: Mutex<Vec<ReentrantReceiveEntry>>,
    mds_destinations: Mutex<Vec<ReceiveDestination>>,
    mds_poll_scratch: Mutex<Vec<MdsPollEntry>>,
    next_transport_id: AtomicUsize,
    bytes_received_counter: AtomicCounter,
    invalid_packets_counter: AtomicCounter,
    outgoing_interceptor_errors: AtomicU64,
    incoming_interceptor_errors: AtomicU64,
    last_incoming_error_log_ns: AtomicI64,
    error_handler: Mutex<Option<ErrorHandler>>,
    loss_generator: Option<Arc<dyn LossGenerator>>,
    outgoing_interceptors: Arc<[Arc<dyn ChannelInterceptor>]>,
    incoming_interceptors: Arc<[Arc<dyn ChannelInterceptor>]>,
    nano_clock: Arc<dyn NanoClock>,
    is_closed: AtomicBool,
    transport_name: &'static str,
    mtu: usize,
}

fn open_receive_udp_transport(channel: &UdpChannel) -> Result<(Box<dyn Transport>, SocketAddr)> {
    let bind_target = if channel.is_dynamic_control_mode() || channel.has_explicit_control {
        if channel.has_explicit_endpoint {
            channel.remote_data
        } else {
            channel.local_data
        }
    } else if channel.is_multicast {
        SocketAddr::new(channel.local_data.ip(), channel.remote_data.port())
    } else {
        channel.remote_data
    };
    let mcast_ip = if channel.is_multicast {
        Some(channel.remote_data.ip())
    } else {
        None
    };
    let (sock, actual) = bind_udp_socket(
        bind_target,
        channel.is_multicast,
        mcast_ip,
        None,
        channel.multicast_ttl,
        channel.socket_rcvbuf_length,
        channel.socket_sndbuf_length,
        channel.socket_tos,
    )?;
    Ok((
        Box::new(UdpSocketTransport::new(
            sock,
            actual,
            channel.mtu_length.unwrap_or(MTU_LENGTH_DEFAULT),
            None,
            None,
            None,
        )),
        actual,
    ))
}

impl ReceiveChannelEndpoint {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        udp_channel: UdpChannel,
        status_indicator: AtomicCounter,
        counters_manager: &mut aeron_common::concurrent::CountersManager,
        bytes_received_counter: AtomicCounter,
        invalid_packets_counter: AtomicCounter,
        loss_generator: Option<Arc<dyn LossGenerator>>,
        outgoing_interceptors: Arc<[Arc<dyn ChannelInterceptor>]>,
        incoming_interceptors: Arc<[Arc<dyn ChannelInterceptor>]>,
        nano_clock: Arc<dyn NanoClock>,
    ) -> Result<Arc<Self>> {
        let is_mds = udp_channel.is_manual_control_mode() && !udp_channel.has_explicit_endpoint;

        let (transport, local_address): (Option<Box<dyn Transport>>, SocketAddr) = if is_mds {
            let dummy = if udp_channel.local_data.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            (None, dummy)
        } else {
            let (t, actual) = open_receive_udp_transport(&udp_channel)?;
            (Some(t), actual)
        };

        Self::new_with_transport(
            udp_channel,
            status_indicator,
            counters_manager,
            transport,
            local_address,
            bytes_received_counter,
            invalid_packets_counter,
            loss_generator,
            outgoing_interceptors,
            incoming_interceptors,
            nano_clock,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_transport(
        udp_channel: UdpChannel,
        status_indicator: AtomicCounter,
        counters_manager: &mut aeron_common::concurrent::CountersManager,
        transport: Option<Box<dyn Transport>>,
        local_address: SocketAddr,
        bytes_received_counter: AtomicCounter,
        invalid_packets_counter: AtomicCounter,
        loss_generator: Option<Arc<dyn LossGenerator>>,
        outgoing_interceptors: Arc<[Arc<dyn ChannelInterceptor>]>,
        incoming_interceptors: Arc<[Arc<dyn ChannelInterceptor>]>,
        nano_clock: Arc<dyn NanoClock>,
    ) -> Result<Arc<Self>> {
        let transport_name = transport.as_ref().map(|t| t.name()).unwrap_or("udp");
        Self::new_with_transport_named(
            udp_channel,
            status_indicator,
            counters_manager,
            transport,
            local_address,
            transport_name,
            bytes_received_counter,
            invalid_packets_counter,
            loss_generator,
            outgoing_interceptors,
            incoming_interceptors,
            nano_clock,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_transport_named(
        udp_channel: UdpChannel,
        status_indicator: AtomicCounter,
        counters_manager: &mut aeron_common::concurrent::CountersManager,
        transport: Option<Box<dyn Transport>>,
        local_address: SocketAddr,
        transport_name: &'static str,
        bytes_received_counter: AtomicCounter,
        invalid_packets_counter: AtomicCounter,
        loss_generator: Option<Arc<dyn LossGenerator>>,
        outgoing_interceptors: Arc<[Arc<dyn ChannelInterceptor>]>,
        incoming_interceptors: Arc<[Arc<dyn ChannelInterceptor>]>,
        nano_clock: Arc<dyn NanoClock>,
    ) -> Result<Arc<Self>> {
        let key = encode_local_sockaddr_key(status_indicator.id(), local_address);
        let label = format!(
            "rcv-local-sockaddr: {} {}",
            status_indicator.id(),
            format_socket_addr_for_counter(local_address)
        );
        let local_sockaddr_counter =
            counters_manager.new_counter(DRIVER_LOCAL_SOCKADDR_TYPE_ID, &key, &label)?;
        local_sockaddr_counter.set(ChannelEndpointStatus::ACTIVE);
        status_indicator.set(ChannelEndpointStatus::ACTIVE);

        let is_mdc = udp_channel.is_manual_control_mode()
            || udp_channel.is_dynamic_control_mode()
            || (udp_channel.has_explicit_control && !udp_channel.has_explicit_endpoint);
        let metadata = TransportMetadata {
            endpoint_id: NEXT_ENDPOINT_ID.fetch_add(1, Ordering::Relaxed),
            kind: InterceptorEndpointKind::Receive,
            channel_uri: udp_channel.uri_str.clone(),
            ats_enabled: udp_channel.ats_enabled,
            is_multicast: udp_channel.is_multicast,
            is_mdc,
            has_explicit_control: udp_channel.has_explicit_control,
            remote_control: udp_channel.remote_control,
            local_address,
        };

        let has_primary = transport.is_some();
        let effective_name = transport.as_ref().map(|t| t.name()).unwrap_or(transport_name);
        let mtu = transport
            .as_ref()
            .map(|t| t.mtu())
            .unwrap_or(MTU_LENGTH_DEFAULT);
        Ok(Arc::new(Self {
            udp_channel,
            metadata,
            status_indicator,
            local_sockaddr_counter: Some(local_sockaddr_counter),
            local_address,
            transport: Mutex::new(transport),
            has_primary_transport: AtomicBool::new(has_primary),
            has_mds_destinations: AtomicBool::new(false),
            poll_thread_id: AtomicU64::new(0),
            reentrant_pending: AtomicBool::new(false),
            reentrant_tx: Mutex::new(Vec::new()),
            mds_destinations: Mutex::new(Vec::new()),
            mds_poll_scratch: Mutex::new(Vec::new()),
            next_transport_id: AtomicUsize::new(1),
            bytes_received_counter,
            invalid_packets_counter,
            outgoing_interceptor_errors: AtomicU64::new(0),
            incoming_interceptor_errors: AtomicU64::new(0),
            last_incoming_error_log_ns: AtomicI64::new(0),
            error_handler: Mutex::new(None),
            loss_generator,
            outgoing_interceptors,
            incoming_interceptors,
            nano_clock,
            is_closed: AtomicBool::new(false),
            transport_name: effective_name,
            mtu,
        }))
    }

    pub fn set_error_handler(&self, handler: ErrorHandler) {
        *self.error_handler.lock().expect("error_handler poisoned") = Some(handler);
    }

    pub fn outgoing_interceptor_errors(&self) -> u64 {
        self.outgoing_interceptor_errors.load(Ordering::Relaxed)
    }

    pub fn incoming_interceptor_errors(&self) -> u64 {
        self.incoming_interceptor_errors.load(Ordering::Relaxed)
    }

    fn report_outgoing_interceptor_error(&self, err: AeronError) {
        self.outgoing_interceptor_errors.fetch_add(1, Ordering::Relaxed);
        self.invalid_packets_counter.increment();
        if let Some(handler) = self
            .error_handler
            .lock()
            .expect("error_handler poisoned")
            .as_ref()
            .cloned()
        {
            handler(&err);
        }
    }

    fn report_incoming_interceptor_error(&self, err: AeronError, now_ns: i64) {
        self.incoming_interceptor_errors.fetch_add(1, Ordering::Relaxed);
        self.invalid_packets_counter.increment();
        let last = self.last_incoming_error_log_ns.load(Ordering::Relaxed);
        if (last == 0 || now_ns.saturating_sub(last) >= INCOMING_ERROR_LOG_INTERVAL_NS)
            && self
                .last_incoming_error_log_ns
                .compare_exchange(last, now_ns, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            if let Some(handler) = self
                .error_handler
                .lock()
                .expect("error_handler poisoned")
                .as_ref()
                .cloned()
            {
                handler(&err);
            }
        }
    }

    pub fn canonical_form(&self) -> &str {
        &self.udp_channel.canonical_form
    }

    pub fn transport_name(&self) -> &'static str {
        self.transport_name
    }

    #[inline]
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    pub fn add_destination(&self, destination_id: i64, channel: UdpChannel) -> Result<()> {
        if self.transport_name != "udp" {
            return Err(AeronError::InvalidChannel(format!(
                "cannot attach raw UDP destination to '{}' receive endpoint; use add_destination_transport",
                self.transport_name
            )));
        }
        let (transport, _) = open_receive_udp_transport(&channel)?;
        self.add_destination_transport(destination_id, channel, transport)
    }

    fn metadata_for_transport(&self, transport_index: usize) -> Option<Arc<TransportMetadata>> {
        if transport_index == 0 {
            return None;
        }
        let dests = self
            .mds_destinations
            .lock()
            .expect("mds_destinations poisoned");
        dests
            .iter()
            .find(|d| d.transport_id == transport_index)
            .map(|d| Arc::clone(&d.metadata))
    }

    pub fn add_destination_transport(
        &self,
        destination_id: i64,
        channel: UdpChannel,
        transport: Box<dyn Transport>,
    ) -> Result<()> {
        let local_address = transport.local_addr();
        let transport_id = self.next_transport_id.fetch_add(1, Ordering::Relaxed);
        let is_mdc = channel.is_manual_control_mode()
            || channel.is_dynamic_control_mode()
            || (channel.has_explicit_control && !channel.has_explicit_endpoint);
        let metadata = Arc::new(TransportMetadata {
            endpoint_id: NEXT_ENDPOINT_ID.fetch_add(1, Ordering::Relaxed),
            kind: InterceptorEndpointKind::Receive,
            channel_uri: channel.uri_str.clone(),
            ats_enabled: channel.ats_enabled,
            is_multicast: channel.is_multicast,
            is_mdc,
            has_explicit_control: channel.has_explicit_control,
            remote_control: channel.remote_control,
            local_address,
        });
        {
            let mut dests = self
                .mds_destinations
                .lock()
                .expect("mds_destinations poisoned");
            dests.push(ReceiveDestination {
                destination_id,
                transport_id,
                channel,
                metadata: Arc::clone(&metadata),
                transport: Arc::new(Mutex::new(transport)),
                local_address,
            });
            self.has_mds_destinations.store(true, Ordering::Release);
        }
        notify_transport_unique(
            &self.outgoing_interceptors,
            &self.incoming_interceptors,
            &metadata,
            NotificationType::Add,
        );
        Ok(())
    }

    pub fn remove_destination(&self, channel_key: &str) {
        let mut removed_meta = Vec::new();
        {
            let mut dests = self
                .mds_destinations
                .lock()
                .expect("mds_destinations poisoned");
            dests.retain(|d| {
                let keep =
                    d.channel.canonical_form != channel_key && d.channel.uri_str != channel_key;
                if !keep {
                    d.transport.lock().expect("transport poisoned").close();
                    removed_meta.push(Arc::clone(&d.metadata));
                }
                keep
            });
            self.has_mds_destinations
                .store(!dests.is_empty(), Ordering::Release);
        }
        for meta in removed_meta {
            notify_transport_unique(
                &self.outgoing_interceptors,
                &self.incoming_interceptors,
                &meta,
                NotificationType::Remove,
            );
        }
    }

    pub fn has_transport(&self, transport_index: usize) -> bool {
        if transport_index == 0 {
            return self.has_primary_transport.load(Ordering::Acquire);
        }
        let dests = self
            .mds_destinations
            .lock()
            .expect("mds_destinations poisoned");
        dests.iter().any(|d| d.transport_id == transport_index)
    }

    pub fn send_mds_elicitations(&self, stream_id: i32) {
        let targets: Vec<(usize, SocketAddr)> = {
            let dests = self
                .mds_destinations
                .lock()
                .expect("mds_destinations poisoned");
            dests
                .iter()
                .filter(|d| d.channel.has_explicit_control && !d.channel.is_manual_control_mode())
                .map(|d| (d.transport_id, d.channel.remote_control))
                .collect()
        };
        if targets.is_empty() {
            return;
        }
        let sm = StatusMessageFrame {
            flags: SM_SEND_SETUP_FLAG,
            session_id: 0,
            stream_id,
            consumption_term_id: 0,
            consumption_term_offset: 0,
            receiver_window: 0,
            receiver_id: 0,
            group_tag: None,
        };
        let mut buf = [0u8; aeron_common::protocol::SM_HEADER_LENGTH];
        let len = sm.encode(&mut buf);
        for (transport_id, addr) in targets {
            let _ = self.send_to(transport_id, &buf[..len], addr);
        }
    }

    pub fn send_to(&self, transport_index: usize, packet: &[u8], addr: SocketAddr) -> usize {
        self.send_to_at(transport_index, packet, addr, 0)
    }

    pub fn send_to_at(
        &self,
        transport_index: usize,
        packet: &[u8],
        addr: SocketAddr,
        mut now_ns: i64,
    ) -> usize {
        if self.is_closed.load(Ordering::Acquire) || packet.is_empty() {
            return 0;
        }
        if self.outgoing_interceptors.is_empty() {
            if should_drop_with_loss_gen(self.loss_generator.as_ref(), packet, addr) {
                return packet.len();
            }
            return self.send_raw_to(transport_index, packet, addr);
        }
        if now_ns == 0 {
            now_ns = self.nano_clock.nano_time();
        }
        let dest_meta = self.metadata_for_transport(transport_index);
        let meta_ref = dest_meta.as_deref().unwrap_or(&self.metadata);
        let mut scratch = Vec::new();
        let wire = match run_outgoing_chain_into(
            &self.outgoing_interceptors,
            meta_ref,
            addr,
            packet,
            now_ns,
            &mut scratch,
        ) {
            Ok(Some(w)) => w,
            Ok(None) => return 0,
            Err(e) => {
                self.report_outgoing_interceptor_error(e);
                return 0;
            }
        };
        if should_drop_with_loss_gen(self.loss_generator.as_ref(), wire, addr) {
            return packet.len();
        }
        if is_current_poll_thread(&self.poll_thread_id) {
            let len = wire.len();
            let is_passthrough = wire.as_ptr() == packet.as_ptr() && len == packet.len();
            let owned = if is_passthrough {
                packet.to_vec()
            } else {
                scratch
            };
            self.reentrant_tx
                .lock()
                .expect("reentrant_tx poisoned")
                .push(ReentrantReceiveEntry {
                    transport_index,
                    dest: addr,
                    packet: owned,
                    already_outgoing_processed: true,
                    skip_outgoing_ptr: None,
                });
            self.reentrant_pending.store(true, Ordering::Release);
            return len;
        }
        let sent = self.send_raw_to_direct(transport_index, wire, addr);
        if self.udp_channel.ats_enabled {
            zero_slice_fenced(&mut scratch);
        }
        sent
    }

    fn send_raw_to(&self, transport_index: usize, wire_packet: &[u8], addr: SocketAddr) -> usize {
        if self.is_closed.load(Ordering::Acquire) || wire_packet.is_empty() {
            return 0;
        }
        if is_current_poll_thread(&self.poll_thread_id) {
            self.reentrant_tx
                .lock()
                .expect("reentrant_tx poisoned")
                .push(ReentrantReceiveEntry {
                    transport_index,
                    dest: addr,
                    packet: wire_packet.to_vec(),
                    already_outgoing_processed: true,
                    skip_outgoing_ptr: None,
                });
            self.reentrant_pending.store(true, Ordering::Release);
            return wire_packet.len();
        }
        self.send_raw_to_direct(transport_index, wire_packet, addr)
    }

    fn send_raw_to_direct(
        &self,
        transport_index: usize,
        wire_packet: &[u8],
        addr: SocketAddr,
    ) -> usize {
        if self.is_closed.load(Ordering::Acquire) || wire_packet.is_empty() {
            return 0;
        }
        if transport_index == 0 {
            let mut guard = self.transport.lock().expect("transport mutex poisoned");
            if let Some(t) = guard.as_mut() {
                return t.send(wire_packet, addr);
            }
            return 0;
        }
        let mds_t = {
            let dests = self
                .mds_destinations
                .lock()
                .expect("mds_destinations poisoned");
            dests
                .iter()
                .find(|d| d.transport_id == transport_index)
                .map(|d| Arc::clone(&d.transport))
        };
        if let Some(t) = mds_t {
            t.lock().expect("mds transport poisoned").send(wire_packet, addr)
        } else {
            0
        }
    }

    pub fn send_sm_elicitation(&self, remote_control: SocketAddr, stream_id: i32) {
        let sm = StatusMessageFrame {
            flags: SM_SEND_SETUP_FLAG,
            session_id: 0,
            stream_id,
            consumption_term_id: 0,
            consumption_term_offset: 0,
            receiver_window: 0,
            receiver_id: 0,
            group_tag: None,
        };
        let mut buf = [0u8; aeron_common::protocol::SM_HEADER_LENGTH];
        let len = sm.encode(&mut buf);
        let _ = self.send_to(0, &buf[..len], remote_control);
    }

    pub fn poll_for_data<F>(&self, scratch: &mut Vec<u8>, now_ns: i64, mut on_packet: F) -> usize
    where
        F: FnMut(&[u8], SocketAddr, usize),
    {
        if self.is_closed.load(Ordering::Acquire) {
            return 0;
        }
        let mut count = 0usize;

        {
            let mut rx_bytes = 0i64;
            let mut primary = self.transport.lock().expect("transport mutex poisoned");
            let _guard = PollThreadGuard::enter(&self.poll_thread_id);
            if let Some(t) = primary.as_mut() {
                t.poll_recv(&mut |raw, src_addr| {
                    if self.process_incoming_datagram(
                        0,
                        &self.metadata,
                        raw,
                        src_addr,
                        now_ns,
                        scratch,
                        &mut rx_bytes,
                        &mut on_packet,
                    ) {
                        count += 1;
                    }
                });
            }
            if rx_bytes > 0 {
                self.bytes_received_counter.get_and_add(rx_bytes);
            }
        }
        self.flush_reentrant(now_ns);

        let mut zero_scratch = self.udp_channel.ats_enabled;
        if !self.has_mds_destinations.load(Ordering::Acquire) {
            if zero_scratch {
                zero_slice_fenced(scratch);
            }
            return count;
        }

        let mut mds_list = self
            .mds_poll_scratch
            .lock()
            .expect("mds_poll_scratch poisoned");
        mds_list.clear();
        {
            let dests = self
                .mds_destinations
                .lock()
                .expect("mds_destinations poisoned");
            for d in dests.iter() {
                mds_list.push((
                    d.transport_id,
                    Arc::clone(&d.transport),
                    Arc::clone(&d.metadata),
                ));
            }
        }
        for &(transport_id, ref mds_t, ref mds_meta) in mds_list.iter() {
            if mds_meta.ats_enabled {
                zero_scratch = true;
            }
            let mut rx_bytes = 0i64;
            {
                let mut t = mds_t.lock().expect("mds transport poisoned");
                let _guard = PollThreadGuard::enter(&self.poll_thread_id);
                t.poll_recv(&mut |raw, src_addr| {
                    if self.process_incoming_datagram(
                        transport_id,
                        mds_meta,
                        raw,
                        src_addr,
                        now_ns,
                        scratch,
                        &mut rx_bytes,
                        &mut on_packet,
                    ) {
                        count += 1;
                    }
                });
            }
            if rx_bytes > 0 {
                self.bytes_received_counter.get_and_add(rx_bytes);
            }
            self.flush_reentrant(now_ns);
        }
        mds_list.clear();
        if zero_scratch {
            zero_slice_fenced(scratch);
        }

        count
    }

    fn flush_reentrant(&self, now_ns: i64) {
        if self.reentrant_pending.load(Ordering::Relaxed)
            && self.reentrant_pending.swap(false, Ordering::AcqRel)
        {
            let queued: Vec<ReentrantReceiveEntry> = std::mem::take(
                &mut *self.reentrant_tx.lock().expect("reentrant_tx poisoned"),
            );
            let mut tx_scratch = Vec::new();
            for entry in queued {
                if entry.already_outgoing_processed {
                    let _ = self.send_raw_to_direct(
                        entry.transport_index,
                        &entry.packet,
                        entry.dest,
                    );
                    continue;
                }
                let dest_meta = self.metadata_for_transport(entry.transport_index);
                let meta_ref = dest_meta.as_deref().unwrap_or(&self.metadata);
                let wire = match run_outgoing_chain_into_skip(
                    &self.outgoing_interceptors,
                    meta_ref,
                    entry.dest,
                    &entry.packet,
                    now_ns,
                    &mut tx_scratch,
                    entry.skip_outgoing_ptr,
                ) {
                    Ok(Some(w)) => w,
                    Ok(None) => continue,
                    Err(e) => {
                        self.report_outgoing_interceptor_error(e);
                        continue;
                    }
                };
                if !should_drop_with_loss_gen(self.loss_generator.as_ref(), wire, entry.dest) {
                    let _ = self.send_raw_to_direct(entry.transport_index, wire, entry.dest);
                }
            }
            if self.udp_channel.ats_enabled {
                zero_slice_fenced(&mut tx_scratch);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_incoming_datagram<F>(
        &self,
        transport_index: usize,
        transport_meta: &TransportMetadata,
        raw: &[u8],
        src_addr: SocketAddr,
        now_ns: i64,
        scratch: &mut Vec<u8>,
        rx_bytes: &mut i64,
        on_packet: &mut F,
    ) -> bool
    where
        F: FnMut(&[u8], SocketAddr, usize),
    {
        if should_drop_with_loss_gen(self.loss_generator.as_ref(), raw, src_addr) {
            return false;
        }
        *rx_bytes += raw.len() as i64;
        let pkt = if self.incoming_interceptors.is_empty() {
            raw
        } else {
            match run_incoming_chain_into_ex(
                &self.incoming_interceptors,
                transport_meta,
                src_addr,
                raw,
                now_ns,
                scratch,
            ) {
                Ok(IncomingChainIntoOutcomeEx::Deliver(p)) => p,
                Ok(IncomingChainIntoOutcomeEx::Drop { reply, origin_ptr }) => {
                    if let Some((dest, reply_pkt)) = reply {
                        self.reentrant_tx
                            .lock()
                            .expect("reentrant_tx poisoned")
                            .push(ReentrantReceiveEntry {
                                transport_index,
                                dest,
                                packet: reply_pkt,
                                already_outgoing_processed: false,
                                skip_outgoing_ptr: origin_ptr,
                            });
                        self.reentrant_pending.store(true, Ordering::Release);
                    }
                    return false;
                }
                Err(e) => {
                    self.report_incoming_interceptor_error(e, now_ns);
                    return false;
                }
            }
        };
        if !is_frame_valid(pkt) {
            self.invalid_packets_counter.increment();
            return false;
        }
        on_packet(pkt, src_addr, transport_index);
        true
    }

    pub fn maintenance(&self, now_ns: i64) {
        if self.is_closed.load(Ordering::Acquire) {
            return;
        }
        if let Some(t) = self.transport.lock().expect("transport mutex poisoned").as_mut() {
            t.maintenance(now_ns);
        }
        let dests = self
            .mds_destinations
            .lock()
            .expect("mds_destinations poisoned");
        for d in dests.iter() {
            d.transport
                .lock()
                .expect("mds transport poisoned")
                .maintenance(now_ns);
        }
    }

    pub fn close(&self) {
        if !self.is_closed.swap(true, Ordering::AcqRel) {
            if let Some(t) = self.transport.lock().expect("transport mutex poisoned").as_mut() {
                t.close();
            }
            let dests = self
                .mds_destinations
                .lock()
                .expect("mds_destinations poisoned");
            for d in dests.iter() {
                d.transport
                    .lock()
                    .expect("mds transport poisoned")
                    .close();
            }
            self.status_indicator.set(ChannelEndpointStatus::CLOSING);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionKey {
    pub session_id: i32,
    pub stream_id: i32,
}

#[derive(Debug, Clone)]
struct PendingSetup {
    expire_ns: i64,
    is_creating: bool,
}

#[derive(Debug, Clone, Copy)]
struct SubscriptionInterest {
    stream_id: i32,
    session_id: Option<i32>,
    ref_count: usize,
}

/// Dispatches incoming packets on a `ReceiveChannelEndpoint` to matching `PublicationImageReceiver`s
/// or elicits `SETUP` frames for new streams.
pub struct DataPacketDispatcher {
    endpoint: Arc<ReceiveChannelEndpoint>,
    inner: DispatcherInner,
}

struct DispatcherInner {
    conductor_proxy: DriverConductorProxy,
    sessions: BiInt2ObjectMap<usize>,
    active_sessions: Vec<(i32, i32, usize)>,
    interests: Vec<SubscriptionInterest>,
    pending_setups: HashMap<SessionKey, PendingSetup>,
    ignored_sessions: HashSet<SessionKey>,
    last_elicitation_ns: i64,
}

impl DataPacketDispatcher {
    pub fn new(
        endpoint: Arc<ReceiveChannelEndpoint>,
        conductor_proxy: DriverConductorProxy,
    ) -> Self {
        Self {
            endpoint,
            inner: DispatcherInner {
                conductor_proxy,
                sessions: BiInt2ObjectMap::new(),
                active_sessions: Vec::new(),
                interests: Vec::new(),
                pending_setups: HashMap::new(),
                ignored_sessions: HashSet::new(),
                last_elicitation_ns: 0,
            },
        }
    }

    pub fn add_subscription(&mut self, stream_id: i32, session_id: Option<i32>) {
        if let Some(i) = self
            .inner
            .interests
            .iter_mut()
            .find(|i| i.stream_id == stream_id && i.session_id == session_id)
        {
            i.ref_count += 1;
        } else {
            self.inner.interests.push(SubscriptionInterest {
                stream_id,
                session_id,
                ref_count: 1,
            });
        }
    }

    pub fn remove_subscription(&mut self, stream_id: i32, session_id: Option<i32>) {
        if let Some(pos) = self
            .inner
            .interests
            .iter()
            .position(|i| i.stream_id == stream_id && i.session_id == session_id)
        {
            if self.inner.interests[pos].ref_count > 1 {
                self.inner.interests[pos].ref_count -= 1;
            } else {
                self.inner.interests.swap_remove(pos);
            }
        }
    }

    pub fn has_interest(&self, stream_id: i32, session_id: i32) -> bool {
        self.inner.has_interest(stream_id, session_id)
    }

    pub fn register_image(&mut self, session_id: i32, stream_id: i32, idx: usize) {
        let key = SessionKey {
            session_id,
            stream_id,
        };
        self.inner.pending_setups.remove(&key);
        self.inner.ignored_sessions.remove(&key);
        if let Some(slot) = self.inner.sessions.get_mut(session_id, stream_id) {
            *slot = idx;
            if let Some(a) = self
                .inner
                .active_sessions
                .iter_mut()
                .find(|(sid, stid, _)| *sid == session_id && *stid == stream_id)
            {
                a.2 = idx;
            }
        } else {
            self.inner.sessions.put(session_id, stream_id, idx);
            self.inner.active_sessions.push((session_id, stream_id, idx));
        }
    }

    pub fn remove_image(&mut self, session_id: i32, stream_id: i32) -> Option<usize> {
        let key = SessionKey {
            session_id,
            stream_id,
        };
        self.inner.pending_setups.remove(&key);
        if let Some(pos) = self
            .inner
            .active_sessions
            .iter()
            .position(|(sid, stid, _)| *sid == session_id && *stid == stream_id)
        {
            self.inner.active_sessions.swap_remove(pos);
        }
        self.inner.sessions.remove(session_id, stream_id)
    }

    pub fn remove_image_if_index(
        &mut self,
        session_id: i32,
        stream_id: i32,
        expected_idx: usize,
    ) -> Option<usize> {
        if self.inner.sessions.get(session_id, stream_id) == Some(&expected_idx) {
            self.remove_image(session_id, stream_id)
        } else {
            None
        }
    }

    pub fn reindex_moved(
        &mut self,
        session_id: i32,
        stream_id: i32,
        old_idx: usize,
        new_idx: usize,
    ) {
        if let Some(slot) = self.inner.sessions.get_mut(session_id, stream_id) {
            if *slot == old_idx {
                *slot = new_idx;
            }
            if let Some(a) = self
                .inner
                .active_sessions
                .iter_mut()
                .find(|(sid, stid, _)| *sid == session_id && *stid == stream_id)
            {
                if a.2 == old_idx {
                    a.2 = new_idx;
                }
            }
        }
    }

    pub fn add_cool_down(&mut self, session_id: i32, stream_id: i32) {
        self.inner.ignored_sessions.insert(SessionKey {
            session_id,
            stream_id,
        });
    }

    pub fn remove_cool_down(&mut self, session_id: i32, stream_id: i32) {
        self.inner.ignored_sessions.remove(&SessionKey {
            session_id,
            stream_id,
        });
    }

    pub fn check_timeouts(&mut self, now_ns: i64) {
        self.inner.pending_setups.retain(|_, p| now_ns < p.expire_ns);
        if !self.inner.interests.is_empty()
            && now_ns.saturating_sub(self.inner.last_elicitation_ns) >= 100_000_000
        {
            self.inner.last_elicitation_ns = now_ns;
            let explicit_elicit = self.endpoint.udp_channel.has_explicit_control
                && !self.endpoint.udp_channel.is_manual_control_mode();
            for interest in &self.inner.interests {
                let has_session = self.inner.active_sessions.iter().any(|&(sid, stid, _)| {
                    stid == interest.stream_id
                        && (interest.session_id.is_none() || interest.session_id == Some(sid))
                });
                if !has_session {
                    if explicit_elicit {
                        self.endpoint
                            .send_sm_elicitation(self.endpoint.udp_channel.remote_control, interest.stream_id);
                    }
                    self.endpoint.send_mds_elicitations(interest.stream_id);
                }
            }
        }
    }

    #[inline]
    pub fn endpoint(&self) -> &Arc<ReceiveChannelEndpoint> {
        &self.endpoint
    }

    #[inline]
    pub fn poll_endpoint<F>(
        &mut self,
        scratch: &mut Vec<u8>,
        mut deliver_to_image: F,
        now_ns: i64,
    ) -> usize
    where
        F: FnMut(usize, &[u8], SocketAddr, usize),
    {
        let endpoint = &self.endpoint;
        let inner = &mut self.inner;
        endpoint.poll_for_data(
            scratch,
            now_ns,
            |pkt, src_addr, transport_idx| {
                inner.on_data_packet(endpoint, pkt, src_addr, transport_idx, now_ns, &mut deliver_to_image);
            },
        )
    }

    pub fn on_data_packet<F>(
        &mut self,
        pkt: &[u8],
        src_addr: SocketAddr,
        transport_index: usize,
        now_ns: i64,
        mut deliver_to_image: F,
    ) where
        F: FnMut(usize, &[u8], SocketAddr, usize),
    {
        if !is_frame_valid(pkt) {
            return;
        }
        self.inner.on_data_packet(
            &self.endpoint,
            pkt,
            src_addr,
            transport_index,
            now_ns,
            &mut deliver_to_image,
        );
    }
}

impl DispatcherInner {
    #[inline]
    fn has_interest(&self, stream_id: i32, session_id: i32) -> bool {
        self.interests.iter().any(|i| {
            i.stream_id == stream_id && (i.session_id.is_none() || i.session_id == Some(session_id))
        })
    }

    fn on_data_packet<F>(
        &mut self,
        endpoint: &Arc<ReceiveChannelEndpoint>,
        pkt: &[u8],
        src_addr: SocketAddr,
        transport_index: usize,
        now_ns: i64,
        deliver_to_image: &mut F,
    ) where
        F: FnMut(usize, &[u8], SocketAddr, usize),
    {
        let ab = unsafe { AtomicBuffer::from_slice(pkt) };
        let hdr_type = frame_type(ab, 0);
        match hdr_type {
            HDR_TYPE_DATA | HDR_TYPE_PAD => {
                let dh = DataHeader::decode(ab, 0);
                let key = SessionKey {
                    session_id: dh.session_id,
                    stream_id: dh.stream_id,
                };
                if let Some(&idx) = self.sessions.get(dh.session_id, dh.stream_id) {
                    deliver_to_image(idx, pkt, src_addr, transport_index);
                } else if !self.ignored_sessions.contains(&key)
                    && self.has_interest(dh.stream_id, dh.session_id)
                    && !self.pending_setups.contains_key(&key)
                {
                    let sm = StatusMessageFrame {
                        flags: SM_SEND_SETUP_FLAG,
                        session_id: dh.session_id,
                        stream_id: dh.stream_id,
                        consumption_term_id: 0,
                        consumption_term_offset: 0,
                        receiver_window: 0,
                        receiver_id: 0,
                        group_tag: None,
                    };
                    let mut buf = [0u8; aeron_common::protocol::SM_HEADER_LENGTH];
                    let len = sm.encode(&mut buf);
                    let control_addr = if endpoint.udp_channel.is_multicast
                        || endpoint.udp_channel.has_explicit_control
                    {
                        endpoint.udp_channel.remote_control
                    } else {
                        src_addr
                    };
                    let _ = endpoint.send_to_at(transport_index, &buf[..len], control_addr, now_ns);
                    self.pending_setups.insert(
                        key,
                        PendingSetup {
                            expire_ns: now_ns + crate::context::PENDING_SETUPS_TIMEOUT_NS as i64,
                            is_creating: false,
                        },
                    );
                }
            }
            HDR_TYPE_SETUP => {
                let Some(setup) = SetupFrame::decode(pkt) else {
                    return;
                };
                if setup.term_length <= 0 || setup.mtu_length <= 0 {
                    return;
                }
                let key = SessionKey {
                    session_id: setup.session_id,
                    stream_id: setup.stream_id,
                };
                if let Some(&idx) = self.sessions.get(setup.session_id, setup.stream_id) {
                    deliver_to_image(idx, pkt, src_addr, transport_index);
                } else if !self.ignored_sessions.contains(&key)
                    && self.has_interest(setup.stream_id, setup.session_id)
                {
                    if let Some(p) = self.pending_setups.get(&key) {
                        if p.is_creating && now_ns < p.expire_ns {
                            return;
                        }
                    }
                    self.pending_setups.insert(
                        key,
                        PendingSetup {
                            expire_ns: now_ns + crate::context::PENDING_SETUPS_TIMEOUT_NS as i64,
                            is_creating: true,
                        },
                    );
                    let control_addr = if endpoint.udp_channel.is_multicast
                        || endpoint.udp_channel.has_explicit_control
                    {
                        endpoint.udp_channel.remote_control
                    } else {
                        src_addr
                    };
                    let _ = self.conductor_proxy.offer(ConductorCommand::CreatePublicationImage {
                        endpoint: Arc::clone(endpoint),
                        transport_index,
                        session_id: setup.session_id,
                        stream_id: setup.stream_id,
                        initial_term_id: setup.initial_term_id,
                        active_term_id: setup.active_term_id,
                        term_offset: setup.term_offset,
                        term_length: setup.term_length as usize,
                        mtu_length: setup.mtu_length as usize,
                        flags: setup.flags,
                        control_address: control_addr,
                        src_address: src_addr,
                    });
                }
            }
            HDR_TYPE_RTTM => {
                if let Some(rttm) = RttMeasurementFrame::decode(pkt) {
                    if let Some(&idx) = self.sessions.get(rttm.session_id, rttm.stream_id) {
                        deliver_to_image(idx, pkt, src_addr, transport_index);
                    }
                }
            }
            HDR_TYPE_RSP_SETUP => {
                if let Some(rsp) = ResponseSetupFrame::decode(pkt) {
                    let _ = self.conductor_proxy.offer(ConductorCommand::ResponseSetup {
                        session_id: rsp.session_id,
                        stream_id: rsp.stream_id,
                        response_session_id: rsp.response_session_id,
                        src_address: src_addr,
                    });
                }
            }
            HDR_TYPE_ERR => {
                if let Some(err) = ErrorFrame::decode(pkt) {
                    let _ = frame_flags(ab, 0);
                    let _ = frame_length(ab, 0);
                    let _ = self.conductor_proxy.offer(ConductorCommand::ErrorFrameReceived {
                        session_id: err.session_id,
                        stream_id: err.stream_id,
                        error_code: err.error_code,
                        error_message: err.error_message,
                    });
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RecordingLossGen;

    impl LossGenerator for RecordingLossGen {
        fn should_drop_frame(
            &self,
            _addr: SocketAddr,
            _htype: i16,
            _term_id: i32,
            _term_offset: i32,
            _length: usize,
        ) -> bool {
            true
        }
    }

    #[test]
    fn loss_gen_handles_short_and_malformed_frames_without_panic() {
        let loss_gen: Arc<dyn LossGenerator> = Arc::new(RecordingLossGen);
        let addr: SocketAddr = "127.0.0.1:40123".parse().unwrap();

        // 0B and 4B packets (< MIN_HEADER_LENGTH) are safely ignored.
        assert!(!should_drop_with_loss_gen(Some(&loss_gen), &[], addr));
        assert!(!should_drop_with_loss_gen(Some(&loss_gen), &[0xAA; 4], addr));

        // 24B HDR_TYPE_DATA packet (< DATA_HEADER_LENGTH) invokes loss_gen with (0, 0) safely.
        let mut short_data = [0u8; 24];
        short_data[6..8].copy_from_slice(&HDR_TYPE_DATA.to_le_bytes());
        assert!(should_drop_with_loss_gen(Some(&loss_gen), &short_data, addr));
    }

    struct StubTransport(SocketAddr);
    impl Transport for StubTransport {
        fn name(&self) -> &'static str {
            "stub"
        }
        fn mtu(&self) -> usize {
            1408
        }
        fn local_addr(&self) -> SocketAddr {
            self.0
        }
        fn send(&mut self, packet: &[u8], _dest: SocketAddr) -> usize {
            packet.len()
        }
        fn poll_recv(&mut self, _sink: &mut dyn FnMut(&[u8], SocketAddr)) -> usize {
            0
        }
        fn maintenance(&mut self, _now_ns: i64) {}
        fn close(&mut self) {}
    }

    #[test]
    fn ats_05_dynamic_mdc_cap_and_timeout_expiry_for_control_mode_none() {
        use aeron_common::concurrent::counters::{COUNTER_METADATA_LENGTH, COUNTER_VALUE_LENGTH};
        use aeron_common::concurrent::{AlignedBuffer, CountersManager};
        use aeron_common::{SystemEpochClock, SystemNanoClock};

        let meta = AlignedBuffer::with_capacity(COUNTER_METADATA_LENGTH * 16);
        let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 16);
        let mut cm = unsafe {
            CountersManager::new(
                meta.as_atomic_buffer(),
                vals.as_atomic_buffer(),
                Arc::new(SystemEpochClock),
                0,
            )
        }
        .unwrap();
        let status_id = cm.allocate(1, &[0; 8], "snd-st").unwrap();
        let inv_id = cm.allocate(2, &[0; 8], "inv").unwrap();
        let status_ctr = cm.atomic_counter(status_id).unwrap();
        let inv_ctr = cm.atomic_counter(inv_id).unwrap();

        let udp = UdpChannel::parse("aeron:udp?control=127.0.0.1:40100").unwrap();
        assert!(udp.has_explicit_control);
        assert!(!udp.is_dynamic_control_mode());
        let ep = SendChannelEndpoint::new_with_transport(
            udp,
            status_ctr,
            &mut cm,
            Box::new(StubTransport("127.0.0.1:40100".parse().unwrap())),
            inv_ctr,
            None,
            Arc::from([]),
            Arc::from([]),
            Arc::new(SystemNanoClock),
        )
        .unwrap();
        assert!(ep.is_dynamic_mdc);

        ep.set_max_dynamic_destinations(2);
        let a1: SocketAddr = "127.0.0.1:50001".parse().unwrap();
        let a2: SocketAddr = "127.0.0.1:50002".parse().unwrap();
        let a3: SocketAddr = "127.0.0.1:50003".parse().unwrap();
        ep.on_dynamic_receiver(a1, 100);
        ep.on_dynamic_receiver(a2, 200);
        ep.on_dynamic_receiver(a3, 300);
        assert_eq!(ep.dynamic_destinations.lock().unwrap().len(), 2);

        // Even with control_mode == ControlMode::None, implicit dynamic MDC expires stale entries.
        ep.check_dynamic_timeouts(10_000, 5_000);
        assert!(ep.dynamic_destinations.lock().unwrap().is_empty());
    }
}
