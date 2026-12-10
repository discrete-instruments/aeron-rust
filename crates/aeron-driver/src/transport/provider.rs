use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use aeron_common::concurrent::ring_buffer::{ManyToOneRingBuffer, TRAILER_LENGTH};
use aeron_common::concurrent::{AlignedBuffer, AtomicCounter, CountersManager, DirectBuffer};
use aeron_common::error::{AeronError, Result};
use aeron_common::protocol::{
    HDR_TYPE_ATS_SM, HDR_TYPE_ERR, HDR_TYPE_NAK, HDR_TYPE_RSP_SETUP, HDR_TYPE_RTTM, HDR_TYPE_SM,
};

use crate::context::{Context, ThreadingMode};
use crate::udp_channel::UdpChannel;

pub const DEFAULT_DEVICE_MTU: usize = 1500;
pub const MIN_BYPASS_MTU: usize = 576;
pub const MAX_BYPASS_MTU: usize = u16::MAX as usize - 28;
pub const UDP_TRANSPORT_RECV_BUF_LEN: usize = 65_536;
pub const FORWARD_RING_RECORD_HEADER_LEN: usize = 16;
pub const FORWARD_RING_MSG_TYPE_ID: i32 = 1;

/// Shared kernel-bypass and socket transport provider seam (`docs/extensions/09-transport-efvi-vma.md`).
///
/// Implementations must be non-blocking and allocation-free on `send` and `poll_recv`.
pub trait Transport: Send {
    /// Stable provider name for diagnostics and channel validation: `"udp"`, `"dpdk"`, `"efvi"`, `"vma"`.
    fn name(&self) -> &'static str;
    /// Payload MTU. Must be `>= 576` and `<= device MTU`.
    fn mtu(&self) -> usize;
    /// Locally bound address after any provider-side resolution.
    fn local_addr(&self) -> SocketAddr;
    /// Enqueue/send one datagram. Returns bytes sent, or `0` when back-pressured or closed.
    fn send(&mut self, packet: &[u8], dest: SocketAddr) -> usize;
    /// Drain all currently received datagrams into `sink`, which validates and dispatches.
    /// Returns the number of packets handed over.
    fn poll_recv(&mut self, sink: &mut dyn FnMut(&[u8], SocketAddr)) -> usize;
    /// Provider-specific maintenance on the slow tick (ARP refresh, link check, stats).
    fn maintenance(&mut self, now_ns: i64);
    /// Idempotent close. Sends after close must return `0`.
    fn close(&mut self);
}

/// Reference UDP socket transport provider over [`std::net::UdpSocket`].
pub struct UdpSocketTransport {
    socket: UdpSocket,
    local_addr: SocketAddr,
    connected_peer: Option<SocketAddr>,
    mtu: usize,
    #[allow(dead_code)]
    rx_slot_len: usize,
    recv_buf: Box<[u8]>,
    closed: bool,
    tx_bytes_counter: Option<AtomicCounter>,
    rx_bytes_counter: Option<AtomicCounter>,
    short_sends_counter: Option<AtomicCounter>,
}

impl UdpSocketTransport {
    pub fn new(
        socket: UdpSocket,
        local_addr: SocketAddr,
        mtu: usize,
        tx_bytes_counter: Option<AtomicCounter>,
        rx_bytes_counter: Option<AtomicCounter>,
        short_sends_counter: Option<AtomicCounter>,
    ) -> Self {
        let eff_mtu = mtu.max(MIN_BYPASS_MTU);
        let rx_slot_len = eff_mtu.saturating_add(256).clamp(9_216, UDP_TRANSPORT_RECV_BUF_LEN);
        #[cfg(target_os = "linux")]
        let recv_cap = rx_slot_len * 16;
        #[cfg(not(target_os = "linux"))]
        let recv_cap = UDP_TRANSPORT_RECV_BUF_LEN;
        Self {
            socket,
            local_addr,
            connected_peer: None,
            mtu: eff_mtu,
            rx_slot_len,
            recv_buf: vec![0u8; recv_cap].into_boxed_slice(),
            closed: false,
            tx_bytes_counter,
            rx_bytes_counter,
            short_sends_counter,
        }
    }

    pub fn with_connected_peer(mut self, peer: SocketAddr) -> Self {
        self.connected_peer = Some(peer);
        self
    }

    #[cfg(target_os = "linux")]
    fn poll_recv_mmsg(&mut self, sink: &mut dyn FnMut(&[u8], SocketAddr)) -> Option<usize> {
        use std::os::fd::AsRawFd;

        const BATCH: usize = 16;
        let slot_len = self.rx_slot_len.max(4096);
        if self.recv_buf.len() < BATCH * slot_len {
            return None;
        }
        let fd = self.socket.as_raw_fd();
        let mut addrs: [libc::sockaddr_storage; BATCH] = unsafe { std::mem::zeroed() };
        let mut iovs: [libc::iovec; BATCH] = unsafe { std::mem::zeroed() };
        let mut msgs: [libc::mmsghdr; BATCH] = unsafe { std::mem::zeroed() };
        let base_ptr = self.recv_buf.as_mut_ptr();
        for i in 0..BATCH {
            iovs[i].iov_base = unsafe { base_ptr.add(i * slot_len) as *mut libc::c_void };
            iovs[i].iov_len = slot_len;
            msgs[i].msg_hdr.msg_name = (&mut addrs[i] as *mut libc::sockaddr_storage) as *mut libc::c_void;
            msgs[i].msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msgs[i].msg_hdr.msg_iov = &mut iovs[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }

        let mut total_count = 0usize;
        let mut rx_bytes = 0i64;
        let mut saw_truncation = false;
        for _ in 0..2 {
            let n = unsafe {
                libc::recvmmsg(
                    fd,
                    msgs.as_mut_ptr(),
                    BATCH as libc::c_uint,
                    libc::MSG_DONTWAIT,
                    std::ptr::null_mut(),
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            let received = n as usize;
            if received == 0 {
                break;
            }
            for (i, msg) in msgs.iter_mut().enumerate().take(received) {
                let pkt_len = msg.msg_len as usize;
                let truncated = (msg.msg_hdr.msg_flags & libc::MSG_TRUNC) != 0 || pkt_len > slot_len;
                if truncated {
                    saw_truncation = true;
                } else {
                    let namelen = msg.msg_hdr.msg_namelen;
                    let addr = unsafe {
                        let ss = &*msg
                            .msg_hdr
                            .msg_name
                            .cast::<libc::sockaddr_storage>();
                        sockaddr_storage_to_std(ss, namelen)
                    };
                    rx_bytes += pkt_len as i64;
                    let off = i * slot_len;
                    let pkt_slice = unsafe { std::slice::from_raw_parts(base_ptr.add(off), pkt_len) };
                    sink(pkt_slice, addr);
                    total_count += 1;
                }
                msg.msg_hdr.msg_namelen =
                    std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                msg.msg_hdr.msg_flags = 0;
            }
            if received < BATCH {
                break;
            }
        }
        if saw_truncation && slot_len < UDP_TRANSPORT_RECV_BUF_LEN {
            self.rx_slot_len = UDP_TRANSPORT_RECV_BUF_LEN;
            self.recv_buf = vec![0u8; BATCH * UDP_TRANSPORT_RECV_BUF_LEN].into_boxed_slice();
        }
        if rx_bytes > 0 {
            if let Some(c) = &self.rx_bytes_counter {
                c.get_and_add(rx_bytes);
            }
        }
        Some(total_count)
    }
}

#[cfg(target_os = "linux")]
fn sockaddr_storage_to_std(ss: &libc::sockaddr_storage, namelen: libc::socklen_t) -> SocketAddr {
    use std::net::SocketAddrV6;
    let nlen = namelen as usize;
    if ss.ss_family as i32 == libc::AF_INET
        && nlen >= std::mem::size_of::<libc::sockaddr_in>()
    {
        let sin = unsafe { &*(ss as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        SocketAddr::V4(SocketAddrV4::new(ip, u16::from_be(sin.sin_port)))
    } else if ss.ss_family as i32 == libc::AF_INET6
        && nlen >= std::mem::size_of::<libc::sockaddr_in6>()
    {
        let sin6 = unsafe { &*(ss as *const libc::sockaddr_storage as *const libc::sockaddr_in6) };
        let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        SocketAddr::V6(SocketAddrV6::new(
            ip,
            u16::from_be(sin6.sin6_port),
            sin6.sin6_flowinfo,
            sin6.sin6_scope_id,
        ))
    } else {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
    }
}

impl Transport for UdpSocketTransport {
    fn name(&self) -> &'static str {
        "udp"
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn send(&mut self, packet: &[u8], dest: SocketAddr) -> usize {
        if self.closed || packet.is_empty() {
            return 0;
        }
        let send_res = if self.connected_peer == Some(dest) {
            self.socket.send(packet)
        } else {
            self.socket.send_to(packet, dest)
        };
        match send_res {
            Ok(n) => {
                if let Some(c) = &self.tx_bytes_counter {
                    c.get_and_add(n as i64);
                }
                if n < packet.len() {
                    if let Some(c) = &self.short_sends_counter {
                        c.increment();
                    }
                }
                n
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => 0,
            Err(_) => 0,
        }
    }

    fn poll_recv(&mut self, sink: &mut dyn FnMut(&[u8], SocketAddr)) -> usize {
        if self.closed {
            return 0;
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(count) = self.poll_recv_mmsg(sink) {
                return count;
            }
        }
        let mut count = 0usize;
        let mut rx_bytes = 0i64;
        for _ in 0..32 {
            let recv_res = match self.connected_peer {
                Some(peer) => self.socket.recv(&mut self.recv_buf).map(|len| (len, peer)),
                None => self.socket.recv_from(&mut self.recv_buf),
            };
            match recv_res {
                Ok((len, src_addr)) => {
                    rx_bytes += len as i64;
                    sink(&self.recv_buf[..len], src_addr);
                    count += 1;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        if rx_bytes > 0 {
            if let Some(c) = &self.rx_bytes_counter {
                c.get_and_add(rx_bytes);
            }
        }
        count
    }

    fn maintenance(&mut self, _now_ns: i64) {}

    fn close(&mut self) {
        self.closed = true;
    }
}

/// Receiver-to-sender forwarding predicate shared across kernel-bypass transports (`02` §4, `09` §2.3).
///
/// Forwards **only** `NAK`, `SM`, `ERR`, `RTTM`, `RSP_SETUP`, and `ATS_SM`.
#[inline]
pub const fn should_forward_to_sender(header_type: i16) -> bool {
    matches!(
        header_type,
        HDR_TYPE_NAK
            | HDR_TYPE_SM
            | HDR_TYPE_ERR
            | HDR_TYPE_RTTM
            | HDR_TYPE_RSP_SETUP
            | HDR_TYPE_ATS_SM
    )
}

/// Allocation-free single-consumer forwarding ring backed by `ManyToOneRingBuffer`.
///
/// Record layout inside ring payload:
/// `[0..4] dest_ipv4`, `[4..6] dest_port_le`, `[6..10] src_ipv4`, `[10..12] src_port_le`,
/// `[12..16] payload_len_le`, `[16..16 + payload_len] raw UDP payload`.
struct RingDrainGuard<'a>(&'a AtomicBool);

impl<'a> RingDrainGuard<'a> {
    #[inline]
    fn try_acquire(flag: &'a AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| Self(flag))
    }
}

impl Drop for RingDrainGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub struct SenderRxForwardingRing {
    _backing: Arc<AlignedBuffer>,
    ring: ManyToOneRingBuffer,
    degraded_dropped: AtomicBool,
    draining: AtomicBool,
}

impl SenderRxForwardingRing {
    pub fn new(total_buffer_size: usize) -> Result<Self> {
        let min_pow2 = 4096usize;
        let payload_req = total_buffer_size.saturating_sub(TRAILER_LENGTH).max(min_pow2);
        let payload_cap = payload_req
            .checked_next_power_of_two()
            .ok_or_else(|| AeronError::IllegalArgument("rx ring buffer size overflow".into()))?;
        let alloc_len = payload_cap
            .checked_add(TRAILER_LENGTH)
            .ok_or_else(|| AeronError::IllegalArgument("rx ring buffer size overflow".into()))?;
        let backing = Arc::new(AlignedBuffer::with_capacity(alloc_len));
        let ring = ManyToOneRingBuffer::new(unsafe { backing.as_atomic_buffer() })?;
        Ok(Self {
            _backing: backing,
            ring,
            degraded_dropped: AtomicBool::new(false),
            draining: AtomicBool::new(false),
        })
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.ring.capacity()
    }

    /// Enqueues one received IPv4/UDP packet into the ring without heap allocation.
    ///
    /// Returns `true` on success, `false` when full.
    pub fn enqueue(&self, dest: SocketAddrV4, src: SocketAddrV4, payload: &[u8]) -> bool {
        let Some(total_len) = FORWARD_RING_RECORD_HEADER_LEN.checked_add(payload.len()) else {
            self.degraded_dropped.store(true, Ordering::Relaxed);
            return false;
        };
        let Ok(Some(mut claim)) = self.ring.try_claim(FORWARD_RING_MSG_TYPE_ID, total_len) else {
            self.degraded_dropped.store(true, Ordering::Relaxed);
            return false;
        };
        let mut hdr = [0u8; FORWARD_RING_RECORD_HEADER_LEN];
        hdr[0..4].copy_from_slice(&dest.ip().octets());
        hdr[4..6].copy_from_slice(&dest.port().to_le_bytes());
        hdr[6..10].copy_from_slice(&src.ip().octets());
        hdr[10..12].copy_from_slice(&src.port().to_le_bytes());
        hdr[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        if claim.put_bytes(0, &hdr).is_err() || claim.put_bytes(16, payload).is_err() {
            claim.abort();
            self.degraded_dropped.store(true, Ordering::Relaxed);
            return false;
        }
        claim.commit()
    }

    /// Drains up to `limit` queued packets from the sender side without allocation.
    pub fn drain<F>(&self, limit: usize, mut on_packet: F) -> usize
    where
        F: FnMut(SocketAddrV4, SocketAddrV4, &[u8]),
    {
        let Some(_guard) = RingDrainGuard::try_acquire(&self.draining) else {
            return 0;
        };
        unsafe {
            self.ring.read_unchecked(
                |_msg_type, buf, offset, len| {
                    if len < FORWARD_RING_RECORD_HEADER_LEN {
                        return;
                    }
                    let full = buf.as_slice();
                    let Some(end) = offset.checked_add(len) else {
                        return;
                    };
                    if end > full.len() {
                        return;
                    }
                    let slice = &full[offset..end];
                    let dest_ip = Ipv4Addr::new(slice[0], slice[1], slice[2], slice[3]);
                    let dest_port = u16::from_le_bytes([slice[4], slice[5]]);
                    let src_ip = Ipv4Addr::new(slice[6], slice[7], slice[8], slice[9]);
                    let src_port = u16::from_le_bytes([slice[10], slice[11]]);
                    let plen =
                        u32::from_le_bytes([slice[12], slice[13], slice[14], slice[15]]) as usize;
                    if plen <= slice.len() - 16 {
                        on_packet(
                            SocketAddrV4::new(dest_ip, dest_port),
                            SocketAddrV4::new(src_ip, src_port),
                            &slice[16..16 + plen],
                        );
                    }
                },
                limit,
            )
        }
    }
}

/// Fail-open counter allocation helper for bypass transport providers (`09` §2.4).
pub struct CounterAlloc {
    allocated_ids: Vec<i32>,
    degraded: bool,
}

impl Default for CounterAlloc {
    fn default() -> Self {
        Self::new()
    }
}

impl CounterAlloc {
    pub fn new() -> Self {
        Self {
            allocated_ids: Vec::new(),
            degraded: false,
        }
    }

    /// Allocates a counter, returning `None` (degrading cleanly without panic or hard failure)
    /// if the counter metadata/value buffers are full or already exhausted.
    pub fn alloc_or_degrade(
        &mut self,
        cm: &mut CountersManager,
        type_id: i32,
        key: &[u8],
        label: &str,
    ) -> Option<AtomicCounter> {
        match cm.new_counter(type_id, key, label) {
            Ok(c) => {
                self.allocated_ids.push(c.id());
                Some(c)
            }
            Err(_) => {
                self.degraded = true;
                None
            }
        }
    }

    #[inline]
    pub fn is_degraded(&self) -> bool {
        self.degraded
    }

    pub fn allocated_ids(&self) -> &[i32] {
        &self.allocated_ids
    }

    pub fn free_all(&mut self, cm: &mut CountersManager) {
        for id in self.allocated_ids.drain(..) {
            let _ = cm.free(id);
        }
    }
}

/// Enforces `09` §2.5 driver-level bypass invariants: `DEDICATED` threading and 3 distinct core affinities.
pub fn validate_bypass_context(ctx: &Context) -> Result<(usize, usize, usize)> {
    if ctx.threading_mode() != ThreadingMode::Dedicated {
        return Err(AeronError::Configuration(format!(
            "kernel-bypass transport requires DEDICATED threading mode (got {:?})",
            ctx.threading_mode()
        )));
    }
    let cond = ctx.conductor_cpu_affinity().ok_or_else(|| {
        AeronError::Configuration(
            "kernel-bypass transport requires aeron.conductor.cpu.affinity to be set".into(),
        )
    })?;
    let snd = ctx.sender_cpu_affinity().ok_or_else(|| {
        AeronError::Configuration(
            "kernel-bypass transport requires aeron.sender.cpu.affinity to be set".into(),
        )
    })?;
    let rcv = ctx.receiver_cpu_affinity().ok_or_else(|| {
        AeronError::Configuration(
            "kernel-bypass transport requires aeron.receiver.cpu.affinity to be set".into(),
        )
    })?;
    if cond == snd || cond == rcv || snd == rcv {
        return Err(AeronError::Configuration(format!(
            "kernel-bypass transport requires distinct conductor/sender/receiver CPU affinities (got conductor={cond}, sender={snd}, receiver={rcv})"
        )));
    }
    Ok((cond, snd, rcv))
}

/// Enforces `09` §2.5 channel-level bypass invariants: IPv4 only, unicast only, and valid clamped MTU.
pub fn validate_bypass_channel(
    udp: &UdpChannel,
    requested_mtu: usize,
    device_mtu: usize,
) -> Result<usize> {
    if udp.remote_data.is_ipv6()
        || udp.remote_control.is_ipv6()
        || udp.local_data.is_ipv6()
        || udp.local_control.is_ipv6()
    {
        return Err(AeronError::InvalidChannel(format!(
            "kernel-bypass transport supports IPv4 only: {}",
            udp.uri_str
        )));
    }
    if udp.is_multicast || udp.remote_control.ip().is_multicast() {
        return Err(AeronError::InvalidChannel(format!(
            "kernel-bypass transport supports unicast only: {}",
            udp.uri_str
        )));
    }
    if requested_mtu < MIN_BYPASS_MTU {
        return Err(AeronError::InvalidChannel(format!(
            "MTU {requested_mtu} is below minimum {MIN_BYPASS_MTU} on bypass channel {}",
            udp.uri_str
        )));
    }
    if requested_mtu > device_mtu {
        eprintln!(
            "aeron-driver bypass transport: clamping requested MTU {requested_mtu} to device MTU {device_mtu} on {}",
            udp.uri_str
        );
        Ok(device_mtu)
    } else {
        Ok(requested_mtu)
    }
}

/// Validates the configured local source IPv4 address for bypass providers.
pub fn validate_bypass_src_ipv4(key: &str, ip: Ipv4Addr) -> Result<()> {
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return Err(AeronError::Configuration(format!(
            "{key} ({ip}) must be a non-unspecified unicast IPv4 address"
        )));
    }
    Ok(())
}

/// Validates the sender-to-receiver forwarding ring buffer size against MTU and next-power-of-two bounds.
pub fn validate_bypass_rx_ring_size(key: &str, rx_ring_size: usize, mtu: usize) -> Result<()> {
    if rx_ring_size <= TRAILER_LENGTH {
        return Err(AeronError::Configuration(format!(
            "{key} ({rx_ring_size}) must exceed ring trailer length ({TRAILER_LENGTH})"
        )));
    }
    let payload_req = rx_ring_size - TRAILER_LENGTH;
    let min_req = mtu
        .saturating_add(FORWARD_RING_RECORD_HEADER_LEN)
        .saturating_mul(8)
        .max(4096);
    if payload_req < min_req {
        return Err(AeronError::Configuration(format!(
            "{key} ({rx_ring_size}) payload capacity ({payload_req}) must be >= {min_req}"
        )));
    }
    let valid_pow2 = payload_req
        .checked_next_power_of_two()
        .and_then(|c| c.checked_add(TRAILER_LENGTH))
        .is_some();
    if !valid_pow2 {
        return Err(AeronError::Configuration(format!(
            "{key} ({rx_ring_size}) overflows next power-of-two ring capacity"
        )));
    }
    Ok(())
}

pub fn normalize_transport_name(raw: &str) -> Result<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "udp" => Ok("udp"),
        "udp-gso" | "gso" => Ok("udp-gso"),
        "io_uring" | "iouring" => Ok("io_uring"),
        "af_xdp" | "xdp" => Ok("af_xdp"),
        "dpdk" => Ok("dpdk"),
        "efvi" => Ok("efvi"),
        "vma" => Ok("vma"),
        other => Err(AeronError::InvalidChannel(format!(
            "unknown transport provider '{other}' (expected udp, udp-gso, io_uring, af_xdp, dpdk, efvi, or vma)"
        ))),
    }
}
