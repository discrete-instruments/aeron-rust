use std::env;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aeron_common::concurrent::{AtomicCounter, CountersManager};
use aeron_common::counters::{
    VMA_RX_DATA_COPY_BYTES_TYPE_ID, VMA_RX_ZERO_COPY_BYTES_TYPE_ID, VMA_TRANSPORTS_TYPE_ID,
};
use aeron_common::error::{AeronError, Result};
use aeron_common::properties::PropertyStore;
use socket2::{Domain, Protocol, Socket, Type};

use crate::transport::provider::{
    validate_bypass_src_ipv4, CounterAlloc, Transport, MAX_BYPASS_MTU, MIN_BYPASS_MTU,
};

pub const DEFAULT_VMA_MTU: usize = 1500;
pub const DEFAULT_VMA_RX_QUEUE_SIZE: u16 = 4096;
pub const DEFAULT_VMA_TX_QUEUE_SIZE: u16 = 2048;
pub const DEFAULT_VMA_ZERO_COPY_ENABLED: bool = true;
pub const VMA_MAX_DATAGRAM_LEN: usize = 9280;
pub const VMA_MOCK_RING_SLOTS: usize = 256;

pub const PROP_VMA_MTU: &str = "aeron.vma.mtu";
pub const PROP_VMA_RX_QUEUE_SIZE: &str = "aeron.vma.rx.queue.size";
pub const PROP_VMA_TX_QUEUE_SIZE: &str = "aeron.vma.tx.queue.size";
pub const PROP_VMA_ZERO_COPY_ENABLED: &str = "aeron.vma.zero.copy.enabled";
pub const PROP_VMA_LOCAL_IPV4_ADDRESS: &str = "aeron.vma.local.ipv4.address";
pub const PROP_VMA_PORT_ID: &str = "aeron.vma.port.id";

/// Configuration for the VMA / Onload socket-accelerated transport (`docs/extensions/09-transport-efvi-vma.md` §4).
#[derive(Debug, Clone)]
pub struct VmaConfig {
    pub port_id: u16,
    pub src_ipv4: Ipv4Addr,
    pub mtu: usize,
    pub rx_queue_size: u16,
    pub tx_queue_size: u16,
    pub zero_copy_enabled: bool,
}

impl Default for VmaConfig {
    fn default() -> Self {
        Self {
            port_id: 0,
            src_ipv4: Ipv4Addr::LOCALHOST,
            mtu: DEFAULT_VMA_MTU,
            rx_queue_size: DEFAULT_VMA_RX_QUEUE_SIZE,
            tx_queue_size: DEFAULT_VMA_TX_QUEUE_SIZE,
            zero_copy_enabled: DEFAULT_VMA_ZERO_COPY_ENABLED,
        }
    }
}

impl VmaConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_env() -> Result<Self> {
        let mut cfg = Self::default();
        cfg.apply_env()?;
        Ok(cfg)
    }

    pub fn from_property_store(props: &PropertyStore) -> Result<Self> {
        let mut cfg = Self::default();
        cfg.apply_property_store(props)?;
        Ok(cfg)
    }

    pub fn apply_env(&mut self) -> Result<()> {
        if let Ok(v) = env::var("AERON_VMA_PORT_ID") {
            self.port_id = parse_u16("AERON_VMA_PORT_ID", &v)?;
        }
        if let Ok(v) = env::var("AERON_VMA_LOCAL_IPV4_ADDRESS") {
            self.src_ipv4 = parse_ipv4("AERON_VMA_LOCAL_IPV4_ADDRESS", &v)?;
        }
        if let Ok(v) = env::var("AERON_VMA_MTU") {
            self.mtu = parse_usize("AERON_VMA_MTU", &v)?;
        }
        if let Ok(v) = env::var("AERON_VMA_RX_QUEUE_SIZE") {
            self.rx_queue_size = parse_u16("AERON_VMA_RX_QUEUE_SIZE", &v)?;
        }
        if let Ok(v) = env::var("AERON_VMA_TX_QUEUE_SIZE") {
            self.tx_queue_size = parse_u16("AERON_VMA_TX_QUEUE_SIZE", &v)?;
        }
        if let Ok(v) = env::var("AERON_VMA_ZERO_COPY_ENABLED") {
            self.zero_copy_enabled = parse_bool("AERON_VMA_ZERO_COPY_ENABLED", &v)?;
        }
        self.validate()
    }

    pub fn apply_property_store(&mut self, props: &PropertyStore) -> Result<()> {
        if let Some(ref v) = props.get(PROP_VMA_PORT_ID) {
            self.port_id = parse_u16(PROP_VMA_PORT_ID, v)?;
        }
        if let Some(ref v) = props.get(PROP_VMA_LOCAL_IPV4_ADDRESS) {
            self.src_ipv4 = parse_ipv4(PROP_VMA_LOCAL_IPV4_ADDRESS, v)?;
        }
        if let Some(ref v) = props.get(PROP_VMA_MTU) {
            self.mtu = parse_usize(PROP_VMA_MTU, v)?;
        }
        if let Some(ref v) = props.get(PROP_VMA_RX_QUEUE_SIZE) {
            self.rx_queue_size = parse_u16(PROP_VMA_RX_QUEUE_SIZE, v)?;
        }
        if let Some(ref v) = props.get(PROP_VMA_TX_QUEUE_SIZE) {
            self.tx_queue_size = parse_u16(PROP_VMA_TX_QUEUE_SIZE, v)?;
        }
        if let Some(ref v) = props.get(PROP_VMA_ZERO_COPY_ENABLED) {
            self.zero_copy_enabled = parse_bool(PROP_VMA_ZERO_COPY_ENABLED, v)?;
        }
        self.validate()
    }

    pub fn validate(&self) -> Result<()> {
        if self.mtu < MIN_BYPASS_MTU || self.mtu > MAX_BYPASS_MTU {
            return Err(AeronError::Configuration(format!(
                "aeron.vma.mtu ({}) must be in [{MIN_BYPASS_MTU}..={MAX_BYPASS_MTU}]",
                self.mtu
            )));
        }
        validate_bypass_src_ipv4(PROP_VMA_LOCAL_IPV4_ADDRESS, self.src_ipv4)?;
        if self.rx_queue_size == 0 || self.tx_queue_size == 0 {
            return Err(AeronError::Configuration(
                "aeron.vma.rx.queue.size and aeron.vma.tx.queue.size must be > 0".into(),
            ));
        }
        Ok(())
    }

    /// Collects `ONLOAD_*` and `VMA_*` process environment variables untouched (`09` §4.4).
    pub fn passthrough_env_vars() -> Vec<(String, String)> {
        let mut vars: Vec<(String, String)> = env::vars()
            .filter(|(k, _)| k.starts_with("ONLOAD_") || k.starts_with("VMA_"))
            .collect();
        vars.sort_by(|a, b| a.0.cmp(&b.0));
        vars
    }
}

/// Distinction between zero-copy DMA receive and stack data-copy fallback (`09` §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmaRxMode {
    ZeroCopy,
    DataCopy,
}

/// Socket-shaped backend for [`VmaTransport`], supporting OS/Onload sockets and zero-alloc mocks.
pub trait VmaSocketBackend: Send {
    fn local_addr(&self) -> SocketAddr;
    fn max_mtu(&self) -> usize {
        DEFAULT_VMA_MTU
    }
    fn max_rx_queue_size(&self) -> u16 {
        DEFAULT_VMA_RX_QUEUE_SIZE
    }
    fn max_tx_queue_size(&self) -> u16 {
        DEFAULT_VMA_TX_QUEUE_SIZE
    }
    fn send(&mut self, packet: &[u8], dest: SocketAddr) -> usize;
    fn recv_into(
        &mut self,
        zc_buf: &mut [u8],
        copy_buf: &mut [u8],
        prefer_zc: bool,
    ) -> Option<(VmaRxMode, usize, SocketAddr)>;
    fn close(&mut self);
}

pub type VmaSocketFactory =
    Arc<dyn Fn(SocketAddr, i32, &VmaConfig) -> Result<Box<dyn VmaSocketBackend>> + Send + Sync>;

/// Standard OS/Onload socket implementation preserving `UdpSocket` syscall shape.
pub struct UdpVmaBackend {
    socket: UdpSocket,
    local_addr: SocketAddr,
    max_mtu: usize,
    closed: bool,
}

impl UdpVmaBackend {
    pub fn bind(local_addr: SocketAddr, tos: i32, cfg: &VmaConfig) -> Result<Self> {
        if !local_addr.is_ipv4() {
            return Err(AeronError::InvalidChannel(format!(
                "vma transport supports IPv4 only: {local_addr}"
            )));
        }
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| AeronError::InvalidChannel(format!("vma socket create failed: {e}")))?;
        sock.set_nonblocking(true)
            .map_err(|e| AeronError::InvalidChannel(format!("vma nonblocking failed: {e}")))?;
        sock.set_reuse_address(true)
            .map_err(|e| AeronError::InvalidChannel(format!("vma reuse_address failed: {e}")))?;
        let rcvbuf = crate::context::SOCKET_RCVBUF_LENGTH_DEFAULT;
        if rcvbuf > 0 {
            let _ = sock.set_recv_buffer_size(rcvbuf);
        }
        let sndbuf = crate::context::SOCKET_SNDBUF_LENGTH_DEFAULT;
        if sndbuf > 0 {
            let _ = sock.set_send_buffer_size(sndbuf);
        }
        if tos >= 0 {
            let _ = sock.set_tos(tos as u32);
        }
        sock.bind(&local_addr.into())
            .map_err(|e| AeronError::InvalidChannel(format!("vma bind {local_addr} failed: {e}")))?;
        let std_sock: UdpSocket = sock.into();
        let bound = std_sock.local_addr().map_err(AeronError::Io)?;
        Ok(Self {
            socket: std_sock,
            local_addr: bound,
            max_mtu: cfg.mtu.max(DEFAULT_VMA_MTU),
            closed: false,
        })
    }
}

impl VmaSocketBackend for UdpVmaBackend {
    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn max_mtu(&self) -> usize {
        self.max_mtu
    }

    fn send(&mut self, packet: &[u8], dest: SocketAddr) -> usize {
        if self.closed || packet.is_empty() {
            return 0;
        }
        match self.socket.send_to(packet, dest) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => 0,
            Err(_) => 0,
        }
    }

    /// Always receives via kernel socket copy (`VmaRxMode::DataCopy`).
    ///
    /// True zero-copy RX requires a real `libvma`/Onload `VmaSocketBackend`.
    fn recv_into(
        &mut self,
        _zc_buf: &mut [u8],
        copy_buf: &mut [u8],
        _prefer_zc: bool,
    ) -> Option<(VmaRxMode, usize, SocketAddr)> {
        if self.closed {
            return None;
        }
        loop {
            match self.socket.recv_from(copy_buf) {
                Ok((len, src)) => return Some((VmaRxMode::DataCopy, len, src)),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return None,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
    }

    fn close(&mut self) {
        self.closed = true;
    }
}

#[derive(Clone)]
struct VmaSlot {
    len: usize,
    src: SocketAddr,
    mode: Option<VmaRxMode>,
    data: [u8; VMA_MAX_DATAGRAM_LEN],
}

impl VmaSlot {
    fn new() -> Self {
        Self {
            len: 0,
            src: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            mode: None,
            data: [0u8; VMA_MAX_DATAGRAM_LEN],
        }
    }
}

struct VmaRing {
    addr: SocketAddr,
    slots: Vec<VmaSlot>,
    head: usize,
    tail: usize,
}

impl VmaRing {
    fn new(addr: SocketAddr) -> Self {
        let mut slots = Vec::with_capacity(VMA_MOCK_RING_SLOTS);
        slots.resize_with(VMA_MOCK_RING_SLOTS, VmaSlot::new);
        Self {
            addr,
            slots,
            head: 0,
            tail: 0,
        }
    }

    fn push(&mut self, data: &[u8], src: SocketAddr, mode: Option<VmaRxMode>) -> bool {
        if data.len() > VMA_MAX_DATAGRAM_LEN {
            return false;
        }
        let mask = self.slots.len() - 1;
        let next_tail = (self.tail + 1) & mask;
        if next_tail == self.head {
            return false;
        }
        let idx = self.tail;
        self.slots[idx].data[..data.len()].copy_from_slice(data);
        self.slots[idx].len = data.len();
        self.slots[idx].src = src;
        self.slots[idx].mode = mode;
        self.tail = next_tail;
        true
    }

    #[inline]
    fn peek_mode(&self) -> Option<Option<VmaRxMode>> {
        if self.head == self.tail {
            None
        } else {
            Some(self.slots[self.head].mode)
        }
    }

    fn pop(&mut self, dst: &mut [u8]) -> Option<(Option<VmaRxMode>, usize, SocketAddr)> {
        if self.head == self.tail {
            return None;
        }
        let mask = self.slots.len() - 1;
        let slot = &self.slots[self.head];
        let copy_len = slot.len.min(dst.len());
        dst[..copy_len].copy_from_slice(&slot.data[..copy_len]);
        let res = (slot.mode, copy_len, slot.src);
        self.head = (self.head + 1) & mask;
        Some(res)
    }
}

/// Zero-allocation in-memory VMA socket hub for tests (supports both ZeroCopy and DataCopy paths).
pub struct MockVmaHub {
    rings: Mutex<Vec<VmaRing>>,
    max_mtu: usize,
    max_rx_q: u16,
    max_tx_q: u16,
    forced_mode: Mutex<Option<VmaRxMode>>,
    inject_backpressure: AtomicBool,
    next_ephemeral_port: AtomicU16,
}

impl MockVmaHub {
    pub fn new(max_mtu: usize) -> Arc<Self> {
        Arc::new(Self {
            rings: Mutex::new(Vec::with_capacity(32)),
            max_mtu,
            max_rx_q: DEFAULT_VMA_RX_QUEUE_SIZE,
            max_tx_q: DEFAULT_VMA_TX_QUEUE_SIZE,
            forced_mode: Mutex::new(None),
            inject_backpressure: AtomicBool::new(false),
            next_ephemeral_port: AtomicU16::new(52000),
        })
    }

    pub fn with_queue_limits(mut self, max_tx_q: u16, max_rx_q: u16) -> Self {
        self.max_tx_q = max_tx_q.max(1);
        self.max_rx_q = max_rx_q.max(1);
        self
    }

    pub fn set_forced_rx_mode(&self, mode: Option<VmaRxMode>) {
        *self.forced_mode.lock().expect("forced_mode poisoned") = mode;
    }

    pub fn set_inject_backpressure(&self, bp: bool) {
        self.inject_backpressure.store(bp, Ordering::Release);
    }

    pub fn factory(self: &Arc<Self>) -> VmaSocketFactory {
        let hub = Arc::clone(self);
        Arc::new(move |req_addr, _tos, cfg| {
            let bind_addr = if req_addr.port() != 0 {
                SocketAddr::V4(SocketAddrV4::new(cfg.src_ipv4, req_addr.port()))
            } else {
                let p = hub.next_ephemeral_port.fetch_add(1, Ordering::Relaxed);
                SocketAddr::V4(SocketAddrV4::new(cfg.src_ipv4, p))
            };
            {
                let mut rings = hub.rings.lock().expect("vma rings poisoned");
                if !rings.iter().any(|r| r.addr == bind_addr) {
                    rings.push(VmaRing::new(bind_addr));
                }
            }
            Ok(Box::new(MockVmaBackend {
                hub: Arc::clone(&hub),
                local_addr: bind_addr,
                closed: false,
            }))
        })
    }

    pub fn inject_datagram(
        &self,
        dest: SocketAddr,
        src: SocketAddr,
        payload: &[u8],
        mode: Option<VmaRxMode>,
    ) -> bool {
        let mut rings = self.rings.lock().expect("vma rings poisoned");
        if let Some(ring) = rings.iter_mut().find(|r| r.addr == dest) {
            ring.push(payload, src, mode)
        } else {
            false
        }
    }
}

pub struct MockVmaBackend {
    hub: Arc<MockVmaHub>,
    local_addr: SocketAddr,
    closed: bool,
}

impl VmaSocketBackend for MockVmaBackend {
    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn max_mtu(&self) -> usize {
        self.hub.max_mtu
    }

    fn max_rx_queue_size(&self) -> u16 {
        self.hub.max_rx_q
    }

    fn max_tx_queue_size(&self) -> u16 {
        self.hub.max_tx_q
    }

    fn send(&mut self, packet: &[u8], dest: SocketAddr) -> usize {
        if self.closed
            || packet.is_empty()
            || self.hub.inject_backpressure.load(Ordering::Acquire)
        {
            return 0;
        }
        let mut rings = self.hub.rings.lock().expect("vma rings poisoned");
        let Some(target) = rings.iter_mut().find(|r| r.addr == dest) else {
            return 0;
        };
        if target.push(packet, self.local_addr, None) {
            packet.len()
        } else {
            0
        }
    }

    fn recv_into(
        &mut self,
        zc_buf: &mut [u8],
        copy_buf: &mut [u8],
        prefer_zc: bool,
    ) -> Option<(VmaRxMode, usize, SocketAddr)> {
        if self.closed {
            return None;
        }
        let forced = *self.hub.forced_mode.lock().expect("forced_mode poisoned");
        let default_mode = forced.unwrap_or(if prefer_zc {
            VmaRxMode::ZeroCopy
        } else {
            VmaRxMode::DataCopy
        });

        let mut rings = self.hub.rings.lock().expect("vma rings poisoned");
        let ring = rings.iter_mut().find(|r| r.addr == self.local_addr)?;
        let slot_mode = ring.peek_mode()?;
        let actual_mode = forced.or(slot_mode).unwrap_or(default_mode);
        let (_, len, src) = match actual_mode {
            VmaRxMode::DataCopy => ring.pop(copy_buf)?,
            VmaRxMode::ZeroCopy => ring.pop(zc_buf)?,
        };
        Some((actual_mode, len, src))
    }

    fn close(&mut self) {
        self.closed = true;
    }
}

/// Process-wide single-port VMA runtime sharing counters `61..=63` (`09` §4.2).
pub struct VmaRuntime {
    config: VmaConfig,
    socket_factory: VmaSocketFactory,
    effective_mtu: AtomicUsize,
    effective_rx_queue_size: AtomicUsize,
    effective_tx_queue_size: AtomicUsize,
    alloc: Mutex<CounterAlloc>,
    c_transports: Option<AtomicCounter>,
    c_zc_bytes: Option<AtomicCounter>,
    c_copy_bytes: Option<AtomicCounter>,
    closed: AtomicBool,
}

impl VmaRuntime {
    pub fn open(
        config: VmaConfig,
        socket_factory: Option<VmaSocketFactory>,
        counters_manager: &mut CountersManager,
        affinity: (usize, usize, usize),
    ) -> Result<Arc<Self>> {
        config.validate()?;
        let factory = socket_factory.unwrap_or_else(|| {
            Arc::new(|addr, tos, cfg| Ok(Box::new(UdpVmaBackend::bind(addr, tos, cfg)?)))
        });

        let mut alloc = CounterAlloc::new();
        let port_key = config.port_id.to_le_bytes();
        let aff_tag = format!("affinity={}/{}/{}", affinity.0, affinity.1, affinity.2);
        let c_transports = alloc.alloc_or_degrade(
            counters_manager,
            VMA_TRANSPORTS_TYPE_ID,
            &port_key,
            &format!("VMA transports: port={} {aff_tag}", config.port_id),
        );
        let c_zc_bytes = alloc.alloc_or_degrade(
            counters_manager,
            VMA_RX_ZERO_COPY_BYTES_TYPE_ID,
            &port_key,
            &format!("VMA RX zero-copy bytes: port={} {aff_tag}", config.port_id),
        );
        let c_copy_bytes = alloc.alloc_or_degrade(
            counters_manager,
            VMA_RX_DATA_COPY_BYTES_TYPE_ID,
            &port_key,
            &format!("VMA RX data-copy bytes: port={} {aff_tag}", config.port_id),
        );

        Ok(Arc::new(Self {
            effective_mtu: AtomicUsize::new(config.mtu),
            effective_rx_queue_size: AtomicUsize::new(config.rx_queue_size as usize),
            effective_tx_queue_size: AtomicUsize::new(config.tx_queue_size as usize),
            config,
            socket_factory: factory,
            alloc: Mutex::new(alloc),
            c_transports,
            c_zc_bytes,
            c_copy_bytes,
            closed: AtomicBool::new(false),
        }))
    }

    #[inline]
    pub fn config(&self) -> &VmaConfig {
        &self.config
    }

    #[inline]
    pub fn effective_mtu(&self) -> usize {
        self.effective_mtu.load(Ordering::Acquire)
    }

    #[inline]
    pub fn effective_rx_queue_size(&self) -> u16 {
        self.effective_rx_queue_size.load(Ordering::Acquire) as u16
    }

    #[inline]
    pub fn effective_tx_queue_size(&self) -> u16 {
        self.effective_tx_queue_size.load(Ordering::Acquire) as u16
    }

    pub fn ensure_single_port(&self, port_id: u16) -> Result<()> {
        if port_id != self.config.port_id {
            return Err(AeronError::Configuration(format!(
                "only one VMA bypass port per driver is supported (configured port={}, requested port={port_id})",
                self.config.port_id
            )));
        }
        Ok(())
    }

    pub fn create_transport(
        self: &Arc<Self>,
        requested_local: SocketAddr,
        requested_mtu: usize,
        tos: i32,
        bytes_counter: Option<AtomicCounter>,
    ) -> Result<Box<dyn Transport>> {
        self.create_transport_with_counters(
            requested_local,
            requested_mtu,
            tos,
            bytes_counter,
            bytes_counter,
        )
    }

    pub fn create_transport_with_counters(
        self: &Arc<Self>,
        requested_local: SocketAddr,
        requested_mtu: usize,
        tos: i32,
        tx_bytes_counter: Option<AtomicCounter>,
        rx_bytes_counter: Option<AtomicCounter>,
    ) -> Result<Box<dyn Transport>> {
        if requested_mtu < MIN_BYPASS_MTU {
            return Err(AeronError::InvalidChannel(format!(
                "VMA MTU {requested_mtu} is below minimum {MIN_BYPASS_MTU}"
            )));
        }
        let backend = (self.socket_factory)(requested_local, tos, &self.config)?;
        let dev_mtu = backend.max_mtu().max(MIN_BYPASS_MTU);
        let eff_mtu = if requested_mtu > dev_mtu {
            eprintln!(
                "aeron-driver vma: clamping requested MTU {requested_mtu} to device MTU {dev_mtu}"
            );
            dev_mtu
        } else {
            requested_mtu
        };
        self.effective_mtu.fetch_min(dev_mtu, Ordering::AcqRel);
        self.effective_rx_queue_size
            .fetch_min(backend.max_rx_queue_size().max(1) as usize, Ordering::AcqRel);
        self.effective_tx_queue_size
            .fetch_min(backend.max_tx_queue_size().max(1) as usize, Ordering::AcqRel);

        let local_addr = backend.local_addr();
        if let Some(c) = self.c_transports {
            c.increment();
        }
        Ok(Box::new(VmaTransport {
            runtime: Arc::clone(self),
            backend,
            local_addr,
            mtu: eff_mtu,
            zero_copy_enabled: self.config.zero_copy_enabled,
            zc_buf: vec![0u8; VMA_MAX_DATAGRAM_LEN].into_boxed_slice(),
            copy_buf: vec![0u8; VMA_MAX_DATAGRAM_LEN].into_boxed_slice(),
            tx_bytes_counter,
            rx_bytes_counter,
            c_transports: self.c_transports,
            c_zc_bytes: self.c_zc_bytes,
            c_copy_bytes: self.c_copy_bytes,
            closed: false,
        }))
    }

    pub fn release_counters(&self, cm: &mut CountersManager) {
        self.alloc.lock().expect("vma alloc poisoned").free_all(cm);
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }
}

/// Socket-preserving Onload/VMA kernel-bypass provider (`09` §4).
pub struct VmaTransport {
    runtime: Arc<VmaRuntime>,
    backend: Box<dyn VmaSocketBackend>,
    local_addr: SocketAddr,
    mtu: usize,
    zero_copy_enabled: bool,
    zc_buf: Box<[u8]>,
    copy_buf: Box<[u8]>,
    tx_bytes_counter: Option<AtomicCounter>,
    rx_bytes_counter: Option<AtomicCounter>,
    c_transports: Option<AtomicCounter>,
    c_zc_bytes: Option<AtomicCounter>,
    c_copy_bytes: Option<AtomicCounter>,
    closed: bool,
}

impl Transport for VmaTransport {
    fn name(&self) -> &'static str {
        "vma"
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn send(&mut self, packet: &[u8], dest: SocketAddr) -> usize {
        if self.closed || self.runtime.closed.load(Ordering::Acquire) || packet.is_empty() {
            return 0;
        }
        let n = self.backend.send(packet, dest);
        if n > 0 {
            if let Some(c) = self.tx_bytes_counter {
                c.get_and_add(n as i64);
            }
        }
        n
    }

    fn poll_recv(&mut self, sink: &mut dyn FnMut(&[u8], SocketAddr)) -> usize {
        if self.closed || self.runtime.closed.load(Ordering::Acquire) {
            return 0;
        }
        let mut count = 0usize;
        let mut zc_bytes = 0i64;
        let mut copy_bytes = 0i64;
        for _ in 0..32 {
            let Some((mode, len, src)) =
                self.backend
                    .recv_into(&mut self.zc_buf, &mut self.copy_buf, self.zero_copy_enabled)
            else {
                break;
            };
            match mode {
                VmaRxMode::ZeroCopy => {
                    zc_bytes += len as i64;
                    sink(&self.zc_buf[..len], src);
                }
                VmaRxMode::DataCopy => {
                    copy_bytes += len as i64;
                    sink(&self.copy_buf[..len], src);
                }
            }
            count += 1;
        }
        if zc_bytes > 0 {
            if let Some(c) = self.c_zc_bytes {
                c.get_and_add(zc_bytes);
            }
        }
        if copy_bytes > 0 {
            if let Some(c) = self.c_copy_bytes {
                c.get_and_add(copy_bytes);
            }
        }
        let total_bytes = zc_bytes + copy_bytes;
        if total_bytes > 0 {
            if let Some(c) = self.rx_bytes_counter {
                c.get_and_add(total_bytes);
            }
        }
        count
    }

    fn maintenance(&mut self, _now_ns: i64) {}

    fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            self.backend.close();
            if let Some(c) = self.c_transports {
                c.get_and_add(-1);
            }
        }
    }
}

impl Drop for VmaTransport {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(all(target_os = "linux", feature = "vma-sys"))]
pub mod linux_sys {
    use std::os::raw::{c_char, c_int, c_void};

    #[link(name = "onload_ext")]
    extern "C" {
        pub fn onload_is_present() -> c_int;
        pub fn onload_set_stackname(
            who: c_int,
            scope: c_int,
            stackname: *const c_char,
        ) -> c_int;
        pub fn onload_zc_recv(fd: c_int, args: *mut c_void) -> c_int;
    }

    #[link(name = "vma")]
    extern "C" {
        pub fn vma_get_api() -> *mut c_void;
    }
}

fn parse_u16(key: &str, raw: &str) -> Result<u16> {
    raw.trim()
        .parse()
        .map_err(|_| AeronError::Configuration(format!("invalid u16 for {key}: '{raw}'")))
}

fn parse_usize(key: &str, raw: &str) -> Result<usize> {
    raw.trim()
        .parse()
        .map_err(|_| AeronError::Configuration(format!("invalid usize for {key}: '{raw}'")))
}

fn parse_ipv4(key: &str, raw: &str) -> Result<Ipv4Addr> {
    raw.trim()
        .parse()
        .map_err(|_| AeronError::Configuration(format!("invalid IPv4 for {key}: '{raw}'")))
}

fn parse_bool(key: &str, raw: &str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(AeronError::Configuration(format!(
            "invalid bool for {key}: '{raw}'"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_vma_backend_reports_data_copy_even_when_prefer_zc_true() {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let mut backend = UdpVmaBackend::bind(addr, 0, &VmaConfig::default()).unwrap();

        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.send_to(b"vma-data-copy", backend.local_addr()).unwrap();

        let mut zc_buf = [0u8; 256];
        let mut copy_buf = [0u8; 256];
        let mut res = None;
        for _ in 0..50 {
            if let Some(got) = backend.recv_into(&mut zc_buf, &mut copy_buf, true) {
                res = Some(got);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let (mode, len, _src) = res.expect("expected loopback UDP packet");
        assert_eq!(mode, VmaRxMode::DataCopy);
        assert_eq!(&copy_buf[..len], b"vma-data-copy");
    }
}
