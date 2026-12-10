//! Modern pure-`libc` Linux UDP/kernel-bypass transport backends:
//! - UDP GSO (`UDP_SEGMENT`) and UDP GRO (`UDP_GRO`)
//! - `io_uring` readiness/setup transport
//! - `AF_XDP` zero-copy UMEM ring descriptor & socket transport
//!
//! Strictly protocol-agnostic: transports handle opaque datagram bytes + `SocketAddr` only.

use std::net::{SocketAddr, UdpSocket};

use aeron_common::error::{AeronError, Result};

pub const UDP_SEGMENT_OPT: libc::c_int = 103;
pub const UDP_GRO_OPT: libc::c_int = 104;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GsoGroConfig {
    pub gso_enabled: bool,
    pub gro_enabled: bool,
    pub max_segments: usize,
}

impl Default for GsoGroConfig {
    fn default() -> Self {
        Self {
            gso_enabled: true,
            gro_enabled: true,
            max_segments: 44,
        }
    }
}

impl GsoGroConfig {
    pub fn validate(&self) -> Result<()> {
        if self.max_segments == 0 {
            return Err(AeronError::Configuration(
                "UDP GSO max_segments must be > 0".into(),
            ));
        }
        Ok(())
    }
}

/// Computes the maximum coalesced payload span allowed in a single `UDP_SEGMENT` batch.
#[inline]
pub fn gso_max_batch_bytes(segment_size: u16, max_segments: usize) -> usize {
    (segment_size as usize).saturating_mul(max_segments)
}

/// Splits a coalesced `UDP_GRO` datagram buffer into individual datagrams of up to `gso_size` bytes
/// with zero heap allocations.
pub fn split_gro_buffer(buf: &[u8], gso_size: usize, mut sink: impl FnMut(&[u8])) -> usize {
    if buf.is_empty() {
        return 0;
    }
    if gso_size == 0 || buf.len() <= gso_size {
        sink(buf);
        return 1;
    }
    let mut offset = 0usize;
    let mut count = 0usize;
    while offset < buf.len() {
        let end = (offset + gso_size).min(buf.len());
        sink(&buf[offset..end]);
        offset = end;
        count += 1;
    }
    count
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoUringConfig {
    pub ring_entries: u32,
    pub sqpoll: bool,
    pub sq_thread_idle_ms: u32,
    pub registered_buffers: bool,
}

impl Default for IoUringConfig {
    fn default() -> Self {
        Self {
            ring_entries: 1024,
            sqpoll: false,
            sq_thread_idle_ms: 100,
            registered_buffers: true,
        }
    }
}

impl IoUringConfig {
    pub fn validate(&self) -> Result<()> {
        if self.ring_entries == 0 || !self.ring_entries.is_power_of_two() {
            return Err(AeronError::Configuration(format!(
                "io_uring ring_entries must be a non-zero power of two, got {}",
                self.ring_entries
            )));
        }
        if self.ring_entries > 32768 {
            return Err(AeronError::Configuration(format!(
                "io_uring ring_entries {} exceeds 32768 limit",
                self.ring_entries
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfXdpConfig {
    pub interface: String,
    pub queue_id: u32,
    pub frame_size: u32,
    pub frame_count: u32,
    pub zero_copy: bool,
}

impl Default for AfXdpConfig {
    fn default() -> Self {
        Self {
            interface: String::new(),
            queue_id: 0,
            frame_size: 4096,
            frame_count: 4096,
            zero_copy: true,
        }
    }
}

impl AfXdpConfig {
    pub fn validate(&self) -> Result<()> {
        if self.interface.trim().is_empty() {
            return Err(AeronError::Configuration(
                "AF_XDP interface must be non-empty".into(),
            ));
        }
        if !matches!(self.frame_size, 2048 | 4096) {
            return Err(AeronError::Configuration(format!(
                "AF_XDP frame_size must be 2048 or 4096, got {}",
                self.frame_size
            )));
        }
        if self.frame_count == 0 || !self.frame_count.is_power_of_two() {
            return Err(AeronError::Configuration(format!(
                "AF_XDP frame_count must be a power of two, got {}",
                self.frame_count
            )));
        }
        Ok(())
    }
}

/// Lock-free power-of-two producer/consumer UMEM ring index tracker (RX/TX/Fill/Completion rings).
#[derive(Debug, Clone)]
pub struct UmemRingDescriptor {
    size: u32,
    mask: u32,
    producer: u32,
    consumer: u32,
    addrs: Vec<u64>,
}

impl UmemRingDescriptor {
    pub fn new(size: u32) -> Result<Self> {
        if size == 0 || !size.is_power_of_two() {
            return Err(AeronError::Configuration(format!(
                "UMEM ring size must be a power of two, got {size}"
            )));
        }
        Ok(Self {
            size,
            mask: size - 1,
            producer: 0,
            consumer: 0,
            addrs: vec![0; size as usize],
        })
    }

    #[inline]
    pub fn size(&self) -> u32 {
        self.size
    }

    #[inline]
    pub fn available(&self) -> u32 {
        self.producer.wrapping_sub(self.consumer)
    }

    #[inline]
    pub fn free_entries(&self) -> u32 {
        self.size - self.available()
    }

    /// Reserves up to `count` contiguous slots if free capacity allows. Returns starting index.
    #[inline]
    pub fn reserve(&self, count: u32) -> Option<u32> {
        if count <= self.free_entries() {
            Some(self.producer)
        } else {
            None
        }
    }

    /// Writes `addr` into slot `(idx + offset) & mask`.
    #[inline]
    pub fn write_addr(&mut self, base_idx: u32, offset: u32, addr: u64) {
        let slot = (base_idx.wrapping_add(offset) & self.mask) as usize;
        self.addrs[slot] = addr;
    }

    /// Advances producer cursor by `count` entries.
    #[inline]
    pub fn submit(&mut self, count: u32) {
        self.producer = self.producer.wrapping_add(count);
    }

    /// Peeks up to `max_count` ready entries starting from `consumer`.
    #[inline]
    pub fn peek(&self, max_count: u32) -> u32 {
        self.available().min(max_count)
    }

    /// Reads an entry relative to the consumer cursor.
    #[inline]
    pub fn read_addr(&self, offset: u32) -> u64 {
        let slot = (self.consumer.wrapping_add(offset) & self.mask) as usize;
        self.addrs[slot]
    }

    /// Advances consumer cursor by `count` entries.
    #[inline]
    pub fn release(&mut self, count: u32) {
        let clamped = count.min(self.available());
        self.consumer = self.consumer.wrapping_add(clamped);
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use crate::transport::provider::{Transport, MIN_BYPASS_MTU, UDP_TRANSPORT_RECV_BUF_LEN};
    use std::io::ErrorKind;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::AsRawFd;

    pub struct UdpGsoGroTransport {
        socket: UdpSocket,
        local_addr: SocketAddr,
        mtu: usize,
        config: GsoGroConfig,
        recv_buf: Box<[u8]>,
        closed: bool,
    }

    impl UdpGsoGroTransport {
        pub fn new(socket: UdpSocket, local_addr: SocketAddr, mtu: usize, config: GsoGroConfig) -> Self {
            if config.gro_enabled {
                let enable: libc::c_int = 1;
                unsafe {
                    let _ = libc::setsockopt(
                        socket.as_raw_fd(),
                        libc::IPPROTO_UDP,
                        UDP_GRO_OPT,
                        (&enable as *const libc::c_int).cast::<libc::c_void>(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
            }
            Self {
                socket,
                local_addr,
                mtu: mtu.max(MIN_BYPASS_MTU),
                config,
                recv_buf: vec![0u8; UDP_TRANSPORT_RECV_BUF_LEN].into_boxed_slice(),
                closed: false,
            }
        }

        pub fn try_new(
            socket: UdpSocket,
            local_addr: SocketAddr,
            mtu: usize,
            config: GsoGroConfig,
        ) -> Result<Self> {
            config.validate()?;
            Ok(Self::new(socket, local_addr, mtu, config))
        }

        pub fn send_gso_coalesced(
            &mut self,
            coalesced: &[u8],
            segment_size: u16,
            dest: SocketAddr,
        ) -> usize {
            if self.closed || coalesced.is_empty() || segment_size == 0 {
                return 0;
            }
            if !self.config.gso_enabled || coalesced.len() <= segment_size as usize {
                return self.send(coalesced, dest);
            }
            let max_batch = gso_max_batch_bytes(segment_size, self.config.max_segments);
            if max_batch == 0 {
                return 0;
            }
            let (raw_addr, addr_len) = std_to_sockaddr(dest);
            #[repr(C)]
            union CmsgBuf {
                bytes: [u8; 64],
                _align: libc::cmsghdr,
            }
            let cmsg_space_needed =
                unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) as usize };
            assert!(cmsg_space_needed <= 64, "cmsg buffer too small");

            let mut total_sent = 0usize;
            for chunk in coalesced.chunks(max_batch) {
                if chunk.len() <= segment_size as usize {
                    let sent = self.send(chunk, dest);
                    total_sent += sent;
                    if sent < chunk.len() {
                        break;
                    }
                    continue;
                }

                let mut iov = libc::iovec {
                    iov_base: chunk.as_ptr() as *mut libc::c_void,
                    iov_len: chunk.len(),
                };
                let mut cmsg_buf: CmsgBuf = unsafe { std::mem::zeroed() };
                let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
                hdr.msg_name = (&raw_addr as *const libc::sockaddr_storage) as *mut libc::c_void;
                hdr.msg_namelen = addr_len;
                hdr.msg_iov = &mut iov;
                hdr.msg_iovlen = 1;
                hdr.msg_control = unsafe { cmsg_buf.bytes.as_mut_ptr().cast::<libc::c_void>() };
                hdr.msg_controllen = cmsg_space_needed as _;

                unsafe {
                    let cmsg = libc::CMSG_FIRSTHDR(&hdr);
                    if !cmsg.is_null() {
                        (*cmsg).cmsg_level = libc::IPPROTO_UDP;
                        (*cmsg).cmsg_type = UDP_SEGMENT_OPT;
                        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as _;
                        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), segment_size);
                    }
                }

                let rc = unsafe { libc::sendmsg(self.socket.as_raw_fd(), &hdr, libc::MSG_DONTWAIT) };
                if rc >= 0 {
                    let sent = rc as usize;
                    total_sent += sent;
                    if sent < chunk.len() {
                        break;
                    }
                    continue;
                }
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINVAL)
                    || err.raw_os_error() == Some(libc::EOPNOTSUPP)
                {
                    for seg in chunk.chunks(segment_size as usize) {
                        let n = self.send(seg, dest);
                        total_sent += n;
                        if n < seg.len() {
                            return total_sent;
                        }
                    }
                    continue;
                }
                break;
            }
            total_sent
        }
    }

    impl Transport for UdpGsoGroTransport {
        fn name(&self) -> &'static str {
            "udp-gso"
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
            self.socket.send_to(packet, dest).unwrap_or_default()
        }

        fn poll_recv(&mut self, sink: &mut dyn FnMut(&[u8], SocketAddr)) -> usize {
            if self.closed {
                return 0;
            }
            let mut total = 0usize;
            #[repr(C)]
            union CmsgBuf {
                bytes: [u8; 64],
                _align: libc::cmsghdr,
            }
            for _ in 0..32 {
                let mut raw_addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                let mut iov = libc::iovec {
                    iov_base: self.recv_buf.as_mut_ptr().cast::<libc::c_void>(),
                    iov_len: self.recv_buf.len(),
                };
                let mut cmsg_buf: CmsgBuf = unsafe { std::mem::zeroed() };
                let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
                hdr.msg_name = (&mut raw_addr as *mut libc::sockaddr_storage).cast::<libc::c_void>();
                hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                hdr.msg_iov = &mut iov;
                hdr.msg_iovlen = 1;
                hdr.msg_control = unsafe { cmsg_buf.bytes.as_mut_ptr().cast::<libc::c_void>() };
                hdr.msg_controllen = 64 as _;

                let n = unsafe { libc::recvmsg(self.socket.as_raw_fd(), &mut hdr, libc::MSG_DONTWAIT) };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if (hdr.msg_flags & libc::MSG_TRUNC) != 0 {
                    continue;
                }
                let pkt_len = (n as usize).min(self.recv_buf.len());
                let mut gso_size = 0usize;
                unsafe {
                    let min_cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as usize;
                    let mut cmsg = libc::CMSG_FIRSTHDR(&hdr);
                    while !cmsg.is_null() {
                        if (*cmsg).cmsg_level == libc::IPPROTO_UDP
                            && (*cmsg).cmsg_type == UDP_GRO_OPT
                            && ((*cmsg).cmsg_len as usize) >= min_cmsg_len
                        {
                            let val = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>());
                            gso_size = val as usize;
                            break;
                        }
                        cmsg = libc::CMSG_NXTHDR(&hdr, cmsg);
                    }
                }
                let src = sockaddr_to_std(&raw_addr, hdr.msg_namelen);
                total += split_gro_buffer(&self.recv_buf[..pkt_len], gso_size, |seg| {
                    sink(seg, src);
                });
            }
            total
        }

        fn maintenance(&mut self, _now_ns: i64) {}

        fn close(&mut self) {
            self.closed = true;
        }
    }

    pub struct IoUringTransport {
        ring_fd: libc::c_int,
        local_addr: SocketAddr,
        mtu: usize,
        closed: bool,
    }

    impl IoUringTransport {
        pub fn new(
            _socket: UdpSocket,
            _local_addr: SocketAddr,
            _mtu: usize,
            cfg: &IoUringConfig,
        ) -> Result<Self> {
            cfg.validate()?;
            Err(AeronError::IllegalState(
                "io_uring SQ/CQ ring datapath is not implemented yet; use 'udp' or 'udp-gso'".into(),
            ))
        }
    }

    impl Drop for IoUringTransport {
        fn drop(&mut self) {
            if self.ring_fd >= 0 {
                unsafe {
                    libc::close(self.ring_fd);
                }
                self.ring_fd = -1;
            }
        }
    }

    impl Transport for IoUringTransport {
        fn name(&self) -> &'static str {
            "io_uring"
        }

        fn mtu(&self) -> usize {
            self.mtu
        }

        fn local_addr(&self) -> SocketAddr {
            self.local_addr
        }

        fn send(&mut self, _packet: &[u8], _dest: SocketAddr) -> usize {
            0
        }

        fn poll_recv(&mut self, _sink: &mut dyn FnMut(&[u8], SocketAddr)) -> usize {
            0
        }

        fn maintenance(&mut self, _now_ns: i64) {}

        fn close(&mut self) {
            self.closed = true;
        }
    }

    pub struct AfXdpTransport {
        xsk_fd: libc::c_int,
        local_addr: SocketAddr,
        mtu: usize,
        _rx_ring: UmemRingDescriptor,
        _tx_ring: UmemRingDescriptor,
        closed: bool,
    }

    impl AfXdpTransport {
        pub fn new(_local_addr: SocketAddr, _mtu: usize, cfg: &AfXdpConfig) -> Result<Self> {
            cfg.validate()?;
            Err(AeronError::IllegalState(
                "AF_XDP UMEM/XSK ring datapath is not implemented yet; use 'udp' or 'udp-gso'".into(),
            ))
        }
    }

    impl Drop for AfXdpTransport {
        fn drop(&mut self) {
            if self.xsk_fd >= 0 {
                unsafe {
                    libc::close(self.xsk_fd);
                }
                self.xsk_fd = -1;
            }
        }
    }

    impl Transport for AfXdpTransport {
        fn name(&self) -> &'static str {
            "af_xdp"
        }

        fn mtu(&self) -> usize {
            self.mtu
        }

        fn local_addr(&self) -> SocketAddr {
            self.local_addr
        }

        fn send(&mut self, _packet: &[u8], _dest: SocketAddr) -> usize {
            if self.closed {
                return 0;
            }
            0
        }

        fn poll_recv(&mut self, _sink: &mut dyn FnMut(&[u8], SocketAddr)) -> usize {
            0
        }

        fn maintenance(&mut self, _now_ns: i64) {}

        fn close(&mut self) {
            self.closed = true;
        }
    }

    fn std_to_sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        match addr {
            SocketAddr::V4(v4) => {
                let sin = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
                sin.sin_family = libc::AF_INET as _;
                sin.sin_port = v4.port().to_be();
                sin.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                };
                (storage, std::mem::size_of::<libc::sockaddr_in>() as _)
            }
            SocketAddr::V6(v6) => {
                let sin6 = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
                sin6.sin6_family = libc::AF_INET6 as _;
                sin6.sin6_port = v6.port().to_be();
                sin6.sin6_flowinfo = v6.flowinfo();
                sin6.sin6_addr = libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                };
                sin6.sin6_scope_id = v6.scope_id();
                (storage, std::mem::size_of::<libc::sockaddr_in6>() as _)
            }
        }
    }

    fn sockaddr_to_std(ss: &libc::sockaddr_storage, namelen: libc::socklen_t) -> SocketAddr {
        let nlen = namelen as usize;
        if ss.ss_family as i32 == libc::AF_INET
            && nlen >= std::mem::size_of::<libc::sockaddr_in>()
        {
            let sin = unsafe { &*(ss as *const _ as *const libc::sockaddr_in) };
            SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
                u16::from_be(sin.sin_port),
            ))
        } else if ss.ss_family as i32 == libc::AF_INET6
            && nlen >= std::mem::size_of::<libc::sockaddr_in6>()
        {
            let sin6 = unsafe { &*(ss as *const _ as *const libc::sockaddr_in6) };
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(sin6.sin6_addr.s6_addr),
                u16::from_be(sin6.sin6_port),
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            ))
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub struct UdpGsoGroTransport;
    impl UdpGsoGroTransport {
        pub fn try_new(
            _socket: UdpSocket,
            _local_addr: SocketAddr,
            _mtu: usize,
            config: GsoGroConfig,
        ) -> Result<Self> {
            config.validate()?;
            Err(AeronError::IllegalState(
                "UDP GSO/GRO transport requires Linux".into(),
            ))
        }
    }

    pub struct IoUringTransport;
    impl IoUringTransport {
        pub fn new(
            _socket: UdpSocket,
            _local_addr: SocketAddr,
            _mtu: usize,
            cfg: &IoUringConfig,
        ) -> Result<Self> {
            cfg.validate()?;
            Err(AeronError::IllegalState(
                "io_uring SQ/CQ ring datapath requires Linux and is not implemented yet; use 'udp' or 'udp-gso'".into(),
            ))
        }
    }

    pub struct AfXdpTransport;
    impl AfXdpTransport {
        pub fn new(_local_addr: SocketAddr, _mtu: usize, cfg: &AfXdpConfig) -> Result<Self> {
            cfg.validate()?;
            Err(AeronError::IllegalState(
                "AF_XDP UMEM/XSK ring datapath requires Linux and is not implemented yet; use 'udp' or 'udp-gso'".into(),
            ))
        }
    }
}

pub use imp::{AfXdpTransport, IoUringTransport, UdpGsoGroTransport};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gso_config_and_batch_bounds_are_enforced() {
        assert!(GsoGroConfig {
            max_segments: 0,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(GsoGroConfig::default().validate().is_ok());
        assert_eq!(gso_max_batch_bytes(1408, 44), 61_952);
        assert_eq!(gso_max_batch_bytes(1408, 0), 0);

        let mut chunks = Vec::new();
        let count = split_gro_buffer(&[1, 2, 3, 4, 5], 2, |s| chunks.push(s.to_vec()));
        assert_eq!(count, 3);
        assert_eq!(chunks, vec![vec![1, 2], vec![3, 4], vec![5]]);
    }

    #[test]
    fn io_uring_and_af_xdp_fail_loudly_without_silent_fallback() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = sock.local_addr().unwrap();

        let bad_uring = IoUringConfig {
            ring_entries: 3,
            ..Default::default()
        };
        assert!(matches!(
            IoUringTransport::new(sock.try_clone().unwrap(), local, 1408, &bad_uring),
            Err(AeronError::Configuration(_))
        ));
        assert!(matches!(
            IoUringTransport::new(sock, local, 1408, &IoUringConfig::default()),
            Err(AeronError::IllegalState(_))
        ));

        let bad_xdp = AfXdpConfig::default();
        assert!(matches!(
            AfXdpTransport::new(local, 1408, &bad_xdp),
            Err(AeronError::Configuration(_))
        ));
        let valid_xdp = AfXdpConfig {
            interface: "eth0".into(),
            ..Default::default()
        };
        assert!(matches!(
            AfXdpTransport::new(local, 1408, &valid_xdp),
            Err(AeronError::IllegalState(_))
        ));
    }
}
