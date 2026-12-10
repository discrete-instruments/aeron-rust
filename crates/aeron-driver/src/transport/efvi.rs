use std::env;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aeron_common::clock::{NanoClock, SystemNanoClock};
use aeron_common::concurrent::ring_buffer::TRAILER_LENGTH;
use aeron_common::concurrent::{AtomicBuffer, AtomicCounter, CountersManager};
#[cfg(not(unix))]
use aeron_common::concurrent::AlignedBuffer;
use aeron_common::counters::{
    EF_VI_PORT_INFO_TYPE_ID, EF_VI_RX_BYTES_TYPE_ID, EF_VI_RX_DISCARD_TYPE_ID,
    EF_VI_RX_INVALID_TYPE_ID, EF_VI_RX_PKTS_TYPE_ID, EF_VI_TRANSPORT_TYPE_ID,
    EF_VI_TX_BYTES_TYPE_ID, EF_VI_TX_EAGAIN_TYPE_ID, EF_VI_TX_ERROR_TYPE_ID,
    EF_VI_TX_NOBUFS_TYPE_ID, EF_VI_TX_PKTS_TYPE_ID,
};
use aeron_common::error::{AeronError, Result};
use aeron_common::properties::PropertyStore;
use aeron_common::protocol::{frame_type, MIN_HEADER_LENGTH};

use crate::transport::l2::{
    drop_unix_privileges, encode_arp_frame, encode_udp_ipv4_fragments, format_mac,
    is_valid_arp_peer_ip, is_valid_unicast_mac, parse_arp_payload, parse_eth_header,
    parse_ipv4_header, parse_mac, parse_mac_overrides, parse_udp_header, verify_udp_checksum,
    ArpPacket, Ipv4Header, Ipv4ParseError, Ipv4Reassembler, ReassembleOutcome, StaticMacOverride,
    UdpHeader, ARP_OP_REPLY, ARP_OP_REQUEST, ETH_HEADER_LEN, ETH_TYPE_ARP, ETH_TYPE_IPV4,
    IPV4_MIN_HEADER_LEN, IP_PROTO_UDP, MAX_FRAME_LEN, UDP_HEADER_LEN,
};
use crate::transport::provider::{
    validate_bypass_rx_ring_size, validate_bypass_src_ipv4, CounterAlloc,
    SenderRxForwardingRing, Transport, MAX_BYPASS_MTU, MIN_BYPASS_MTU,
};

pub const DEFAULT_EFVI_PORT_ID: u16 = 0;
pub const DEFAULT_EFVI_MTU: usize = 1500;
pub const DEFAULT_EFVI_TX_QUEUE_SIZE: u16 = 2048;
pub const DEFAULT_EFVI_RX_QUEUE_SIZE: u16 = 4096;
pub const DEFAULT_EFVI_MEMPOOL_CACHE_SIZE: usize = 512;
pub const DEFAULT_EFVI_RX_RING_SIZE: usize = 128 * 1024 + TRAILER_LENGTH;
pub const DEFAULT_EFVI_MBUF_POOL_SIZE: usize = 4096;
pub const DEFAULT_EFVI_ARP_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_EFVI_SRC_MAC: [u8; 6] = [0x02, 0xEF, 0x00, 0x00, 0x00, 0x01];
pub const DEFAULT_EFVI_SUBNET_MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

pub const PROP_EFVI_LOCAL_IPV4_ADDRESS: &str = "aeron.efvi.local.ipv4.address";
pub const PROP_EFVI_GATEWAY_IPV4_ADDRESS: &str = "aeron.efvi.gateway.ipv4.address";
pub const PROP_EFVI_MTU: &str = "aeron.efvi.mtu";
pub const PROP_EFVI_TX_QUEUE_SIZE: &str = "aeron.efvi.tx.queue.size";
pub const PROP_EFVI_RX_QUEUE_SIZE: &str = "aeron.efvi.rx.queue.size";
pub const PROP_EFVI_PORT_ID: &str = "aeron.efvi.port.id";
pub const PROP_EFVI_SENDER_RX_RING_BUFFER_SIZE: &str = "aeron.efvi.sender.rx.ring.buffer.size";
pub const PROP_EFVI_MEMPOOL_CACHE_SIZE: &str = "aeron.efvi.mempool.cache.size";
pub const PROP_EFVI_MEMPOOL_PER_QUEUE: &str = "aeron.efvi.mempool.per.queue";
pub const PROP_EFVI_USER: &str = "aeron.efvi.user";
pub const PROP_EFVI_GROUP: &str = "aeron.efvi.group";
pub const PROP_EFVI_SUBNET_MASK: &str = "aeron.efvi.subnet.mask";
pub const PROP_EFVI_SRC_MAC: &str = "aeron.efvi.src.mac";
pub const PROP_EFVI_MBUF_POOL_SIZE: &str = "aeron.efvi.mbuf.pool.size";
pub const PROP_EFVI_ARP_TIMEOUT_MS: &str = "aeron.efvi.arp.timeout.ms";
pub const PROP_EFVI_PORT_MAC_OVERRIDES: &str = "aeron.efvi.port.mac.overrides";

pub const EFVI_RING_SLOTS: usize = 256;
pub const EFVI_RX_BURST_BATCH: usize = 32;
pub const EFVI_MAX_PORT_BINDINGS: usize = 128;
const EFVI_ARP_CAPACITY: usize = 256;
const EFVI_ARP_BROADCAST_MAC: [u8; 6] = [0xFF; 6];
const EFVI_ARP_RETRY_NS: i64 = 1_000_000_000;
const EFVI_MAINT_INTERVAL_NS: i64 = 1_000_000_000;

/// Configuration for the EF_VI user-level Solarflare/AMD NIC provider (`09` §3.5).
#[derive(Debug, Clone)]
pub struct EfviConfig {
    pub port_id: u16,
    pub src_ipv4: Ipv4Addr,
    pub gateway_ipv4: Option<Ipv4Addr>,
    pub subnet_mask: Ipv4Addr,
    pub src_mac: [u8; 6],
    pub mtu: usize,
    pub tx_queue_size: u16,
    pub rx_queue_size: u16,
    pub rx_ring_size: usize,
    pub mempool_cache_size: usize,
    pub mempool_per_queue: bool,
    pub mbuf_pool_size: usize,
    pub arp_timeout_ms: u64,
    pub mac_overrides: Vec<StaticMacOverride>,
    pub user: Option<String>,
    pub group: Option<String>,
}

impl Default for EfviConfig {
    fn default() -> Self {
        Self {
            port_id: DEFAULT_EFVI_PORT_ID,
            src_ipv4: Ipv4Addr::LOCALHOST,
            gateway_ipv4: None,
            subnet_mask: DEFAULT_EFVI_SUBNET_MASK,
            src_mac: DEFAULT_EFVI_SRC_MAC,
            mtu: DEFAULT_EFVI_MTU,
            tx_queue_size: DEFAULT_EFVI_TX_QUEUE_SIZE,
            rx_queue_size: DEFAULT_EFVI_RX_QUEUE_SIZE,
            rx_ring_size: DEFAULT_EFVI_RX_RING_SIZE,
            mempool_cache_size: DEFAULT_EFVI_MEMPOOL_CACHE_SIZE,
            mempool_per_queue: false,
            mbuf_pool_size: DEFAULT_EFVI_MBUF_POOL_SIZE,
            arp_timeout_ms: DEFAULT_EFVI_ARP_TIMEOUT_MS,
            mac_overrides: Vec::new(),
            user: None,
            group: None,
        }
    }
}

impl EfviConfig {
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
        if let Ok(v) = env::var("AERON_EFVI_LOCAL_IPV4_ADDRESS") {
            self.src_ipv4 = parse_ipv4("AERON_EFVI_LOCAL_IPV4_ADDRESS", &v)?;
        }
        if let Ok(v) = env::var("AERON_EFVI_GATEWAY_IPV4_ADDRESS") {
            self.gateway_ipv4 = non_empty_opt(&v)
                .map(|s| parse_ipv4("AERON_EFVI_GATEWAY_IPV4_ADDRESS", &s))
                .transpose()?;
        }
        if let Ok(v) = env::var("AERON_EFVI_MTU") {
            self.mtu = parse_usize("AERON_EFVI_MTU", &v)?;
        }
        if let Ok(v) = env::var("AERON_EFVI_TX_QUEUE_SIZE") {
            self.tx_queue_size = parse_u16("AERON_EFVI_TX_QUEUE_SIZE", &v)?;
        }
        if let Ok(v) = env::var("AERON_EFVI_RX_QUEUE_SIZE") {
            self.rx_queue_size = parse_u16("AERON_EFVI_RX_QUEUE_SIZE", &v)?;
        }
        if let Ok(v) = env::var("AERON_EFVI_PORT_ID") {
            self.port_id = parse_u16("AERON_EFVI_PORT_ID", &v)?;
        }
        if let Ok(v) = env::var("AERON_EFVI_SENDER_RX_RING_BUFFER_SIZE") {
            self.rx_ring_size = parse_usize("AERON_EFVI_SENDER_RX_RING_BUFFER_SIZE", &v)?;
        }
        if let Ok(v) = env::var("AERON_EFVI_MEMPOOL_CACHE_SIZE") {
            self.mempool_cache_size = parse_usize("AERON_EFVI_MEMPOOL_CACHE_SIZE", &v)?;
        }
        if let Ok(v) = env::var("AERON_EFVI_MEMPOOL_PER_QUEUE") {
            self.mempool_per_queue = parse_bool("AERON_EFVI_MEMPOOL_PER_QUEUE", &v)?;
        }
        if let Ok(v) = env::var("AERON_EFVI_USER") {
            self.user = non_empty_opt(&v);
        }
        if let Ok(v) = env::var("AERON_EFVI_GROUP") {
            self.group = non_empty_opt(&v);
        }
        if let Ok(v) = env::var("AERON_EFVI_SUBNET_MASK") {
            self.subnet_mask = parse_ipv4("AERON_EFVI_SUBNET_MASK", &v)?;
        }
        if let Ok(v) = env::var("AERON_EFVI_SRC_MAC") {
            self.src_mac = parse_mac(&v)?;
        }
        if let Ok(v) = env::var("AERON_EFVI_MBUF_POOL_SIZE") {
            self.mbuf_pool_size = parse_usize("AERON_EFVI_MBUF_POOL_SIZE", &v)?;
        }
        if let Ok(v) = env::var("AERON_EFVI_ARP_TIMEOUT_MS") {
            self.arp_timeout_ms = parse_u64("AERON_EFVI_ARP_TIMEOUT_MS", &v)?;
        }
        if let Ok(v) = env::var("AERON_EFVI_PORT_MAC_OVERRIDES") {
            self.mac_overrides = parse_mac_overrides("AERON_EFVI_PORT_MAC_OVERRIDES", &v)?;
        }
        self.validate()
    }

    pub fn apply_property_store(&mut self, props: &PropertyStore) -> Result<()> {
        if let Some(ref v) = props.get(PROP_EFVI_LOCAL_IPV4_ADDRESS) {
            self.src_ipv4 = parse_ipv4(PROP_EFVI_LOCAL_IPV4_ADDRESS, v)?;
        }
        if let Some(ref v) = props.get(PROP_EFVI_GATEWAY_IPV4_ADDRESS) {
            self.gateway_ipv4 = non_empty_opt(v)
                .map(|s| parse_ipv4(PROP_EFVI_GATEWAY_IPV4_ADDRESS, &s))
                .transpose()?;
        }
        if let Some(ref v) = props.get(PROP_EFVI_MTU) {
            self.mtu = parse_usize(PROP_EFVI_MTU, v)?;
        }
        if let Some(ref v) = props.get(PROP_EFVI_TX_QUEUE_SIZE) {
            self.tx_queue_size = parse_u16(PROP_EFVI_TX_QUEUE_SIZE, v)?;
        }
        if let Some(ref v) = props.get(PROP_EFVI_RX_QUEUE_SIZE) {
            self.rx_queue_size = parse_u16(PROP_EFVI_RX_QUEUE_SIZE, v)?;
        }
        if let Some(ref v) = props.get(PROP_EFVI_PORT_ID) {
            self.port_id = parse_u16(PROP_EFVI_PORT_ID, v)?;
        }
        if let Some(ref v) = props.get(PROP_EFVI_SENDER_RX_RING_BUFFER_SIZE) {
            self.rx_ring_size = parse_usize(PROP_EFVI_SENDER_RX_RING_BUFFER_SIZE, v)?;
        }
        if let Some(ref v) = props.get(PROP_EFVI_MEMPOOL_CACHE_SIZE) {
            self.mempool_cache_size = parse_usize(PROP_EFVI_MEMPOOL_CACHE_SIZE, v)?;
        }
        if let Some(ref v) = props.get(PROP_EFVI_MEMPOOL_PER_QUEUE) {
            self.mempool_per_queue = parse_bool(PROP_EFVI_MEMPOOL_PER_QUEUE, v)?;
        }
        if let Some(ref v) = props.get(PROP_EFVI_USER) {
            self.user = non_empty_opt(v);
        }
        if let Some(ref v) = props.get(PROP_EFVI_GROUP) {
            self.group = non_empty_opt(v);
        }
        if let Some(ref v) = props.get(PROP_EFVI_SUBNET_MASK) {
            self.subnet_mask = parse_ipv4(PROP_EFVI_SUBNET_MASK, v)?;
        }
        if let Some(ref v) = props.get(PROP_EFVI_SRC_MAC) {
            self.src_mac = parse_mac(v)?;
        }
        if let Some(ref v) = props.get(PROP_EFVI_MBUF_POOL_SIZE) {
            self.mbuf_pool_size = parse_usize(PROP_EFVI_MBUF_POOL_SIZE, v)?;
        }
        if let Some(ref v) = props.get(PROP_EFVI_ARP_TIMEOUT_MS) {
            self.arp_timeout_ms = parse_u64(PROP_EFVI_ARP_TIMEOUT_MS, v)?;
        }
        if let Some(ref v) = props.get(PROP_EFVI_PORT_MAC_OVERRIDES) {
            self.mac_overrides = parse_mac_overrides(PROP_EFVI_PORT_MAC_OVERRIDES, v)?;
        }
        self.validate()
    }

    pub fn validate(&self) -> Result<()> {
        if self.mtu < MIN_BYPASS_MTU || self.mtu > MAX_BYPASS_MTU {
            return Err(AeronError::Configuration(format!(
                "aeron.efvi.mtu ({}) must be in [{MIN_BYPASS_MTU}..={MAX_BYPASS_MTU}]",
                self.mtu
            )));
        }
        validate_bypass_src_ipv4(PROP_EFVI_LOCAL_IPV4_ADDRESS, self.src_ipv4)?;
        if !is_valid_unicast_mac(&self.src_mac) {
            return Err(AeronError::Configuration(format!(
                "aeron.efvi.src.mac ({}) must be a non-zero unicast MAC address",
                format_mac(self.src_mac)
            )));
        }
        if self.tx_queue_size == 0 || self.rx_queue_size == 0 {
            return Err(AeronError::Configuration(
                "aeron.efvi.tx.queue.size and aeron.efvi.rx.queue.size must be > 0".into(),
            ));
        }
        if self.mbuf_pool_size < 64 {
            return Err(AeronError::Configuration(format!(
                "aeron.efvi.mbuf.pool.size ({}) must be >= 64",
                self.mbuf_pool_size
            )));
        }
        validate_bypass_rx_ring_size(
            PROP_EFVI_SENDER_RX_RING_BUFFER_SIZE,
            self.rx_ring_size,
            self.mtu,
        )?;
        Ok(())
    }

    pub fn drop_privileges_if_configured(&self) -> Result<()> {
        drop_unix_privileges(self.user.as_deref(), self.group.as_deref(), "efvi")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EfviInitStep {
    DriverHandle,
    ProtectionDomain,
    VirtualInterface,
    Memreg,
    Filter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EfviTxResult {
    Sent,
    Eagain,
    Error,
}

#[derive(Clone)]
pub struct EfviRxSlot {
    pub len: usize,
    pub data: [u8; MAX_FRAME_LEN],
}

impl Default for EfviRxSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl EfviRxSlot {
    pub fn new() -> Self {
        Self {
            len: 0,
            data: [0u8; MAX_FRAME_LEN],
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

/// Page-aligned, best-effort pinned DMA memory backing for EF_VI memory registration.
pub struct PinnedDmaBuffer {
    #[cfg(unix)]
    ptr: *mut u8,
    #[cfg(unix)]
    len: usize,
    #[cfg(unix)]
    locked: bool,
    #[cfg(not(unix))]
    inner: AlignedBuffer,
}

#[cfg(unix)]
unsafe impl Send for PinnedDmaBuffer {}
#[cfg(unix)]
unsafe impl Sync for PinnedDmaBuffer {}

impl PinnedDmaBuffer {
    fn alloc_page_aligned(len: usize) -> Result<Self> {
        #[cfg(unix)]
        {
            let alloc_len = len.max(1);
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    alloc_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                return Err(AeronError::Io(std::io::Error::last_os_error()));
            }
            let page_size = agrona::io_util::IoUtil::page_size().max(4096);
            let byte_ptr = ptr.cast::<u8>();
            let mut off = 0usize;
            while off < alloc_len {
                // Touch each virtual page off the hot path to pre-fault zero pages.
                unsafe {
                    let atom = &*(byte_ptr.add(off) as *const std::sync::atomic::AtomicU8);
                    atom.store(0, Ordering::Relaxed);
                }
                off = off.saturating_add(page_size);
            }
            let locked = unsafe { libc::mlock(ptr, alloc_len) } == 0;
            Ok(Self {
                ptr: byte_ptr,
                len: alloc_len,
                locked,
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {
                inner: AlignedBuffer::with_capacity(len.max(1)),
            })
        }
    }

    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        #[cfg(unix)]
        {
            self.ptr
        }
        #[cfg(not(unix))]
        {
            unsafe { self.inner.as_atomic_buffer().ptr() }
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        #[cfg(unix)]
        {
            self.len
        }
        #[cfg(not(unix))]
        {
            self.inner.len()
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(unix)]
impl Drop for PinnedDmaBuffer {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                if self.locked {
                    let _ = libc::munlock(self.ptr.cast::<libc::c_void>(), self.len);
                }
                let _ = libc::munmap(self.ptr.cast::<libc::c_void>(), self.len);
            }
            self.ptr = std::ptr::null_mut();
            self.len = 0;
            self.locked = false;
        }
    }
}

/// Hardware/mock EF_VI abstraction separating 5 RAII resource lifecycle stages (`09` §3.1).
pub trait EfviDevice: Send + Sync {
    fn open_driver_handle(&self) -> Result<()>;
    fn close_driver_handle(&self);
    fn alloc_pd(&self) -> Result<()>;
    fn free_pd(&self);
    fn alloc_vi(&self, rx_q: u16, tx_q: u16) -> Result<()>;
    fn free_vi(&self);
    fn alloc_memreg(&self, dma_backing: &PinnedDmaBuffer) -> Result<()>;
    fn free_memreg(&self);
    fn install_filter(&self, mac: [u8; 6], ip: Ipv4Addr) -> Result<()>;
    fn remove_filter(&self);

    fn port_id(&self) -> u16;
    fn mac_addr(&self) -> [u8; 6];
    fn max_mtu(&self) -> usize;
    fn max_tx_queue_size(&self) -> u16 {
        4096
    }
    fn max_rx_queue_size(&self) -> u16 {
        4096
    }
    fn is_link_up(&self) -> bool;
    fn transmit(&self, frame: &[u8]) -> EfviTxResult;
    fn poll_events(&self, out: &mut [EfviRxSlot]) -> usize;
}

pub type EfviDeviceFactory = Arc<dyn Fn(&EfviConfig) -> Result<Arc<dyn EfviDevice>> + Send + Sync>;

/// Owning RAII stack ensuring reverse-order teardown (`filter -> memreg -> vi -> pd -> driver_handle`).
pub struct EfviResources {
    device: Arc<dyn EfviDevice>,
    dh_open: bool,
    pd_open: bool,
    vi_open: bool,
    memreg_open: bool,
    filter_open: bool,
}

impl EfviResources {
    pub fn open(
        device: Arc<dyn EfviDevice>,
        rx_q: u16,
        tx_q: u16,
        dma_backing: &PinnedDmaBuffer,
        mac: [u8; 6],
        ip: Ipv4Addr,
    ) -> Result<Self> {
        let mut res = Self {
            device,
            dh_open: false,
            pd_open: false,
            vi_open: false,
            memreg_open: false,
            filter_open: false,
        };
        res.device.open_driver_handle()?;
        res.dh_open = true;
        res.device.alloc_pd()?;
        res.pd_open = true;
        res.device.alloc_vi(rx_q, tx_q)?;
        res.vi_open = true;
        res.device.alloc_memreg(dma_backing)?;
        res.memreg_open = true;
        res.device.install_filter(mac, ip)?;
        res.filter_open = true;
        Ok(res)
    }
}

impl Drop for EfviResources {
    fn drop(&mut self) {
        if self.filter_open {
            self.device.remove_filter();
            self.filter_open = false;
        }
        if self.memreg_open {
            self.device.free_memreg();
            self.memreg_open = false;
        }
        if self.vi_open {
            self.device.free_vi();
            self.vi_open = false;
        }
        if self.pd_open {
            self.device.free_pd();
            self.pd_open = false;
        }
        if self.dh_open {
            self.device.close_driver_handle();
            self.dh_open = false;
        }
    }
}

struct EfviRingState {
    slots: Vec<EfviRxSlot>,
    head: usize,
    tail: usize,
}

impl EfviRingState {
    fn new(cap_pow2: usize) -> Self {
        let cap = cap_pow2.max(16).next_power_of_two();
        let mut slots = Vec::with_capacity(cap);
        slots.resize_with(cap, EfviRxSlot::new);
        Self {
            slots,
            head: 0,
            tail: 0,
        }
    }

    fn push(&mut self, frame: &[u8]) -> bool {
        if frame.len() > MAX_FRAME_LEN {
            return false;
        }
        let mask = self.slots.len() - 1;
        let next_tail = (self.tail + 1) & mask;
        if next_tail == self.head {
            return false;
        }
        let idx = self.tail;
        self.slots[idx].data[..frame.len()].copy_from_slice(frame);
        self.slots[idx].len = frame.len();
        self.tail = next_tail;
        true
    }

    fn pop_batch(&mut self, out: &mut [EfviRxSlot]) -> usize {
        let mask = self.slots.len() - 1;
        let mut count = 0usize;
        while count < out.len() && self.head != self.tail {
            let idx = self.head;
            let len = self.slots[idx].len;
            out[count].data[..len].copy_from_slice(&self.slots[idx].data[..len]);
            out[count].len = len;
            self.head = (self.head + 1) & mask;
            count += 1;
        }
        count
    }
}

/// Zero-allocation in-memory EF_VI device with 5-stage RAII tracking and fault injection.
pub struct MockEfviDevice {
    port_id: u16,
    mac: [u8; 6],
    max_mtu: usize,
    max_tx_queue_size: u16,
    max_rx_queue_size: u16,
    link_up: AtomicBool,
    inject_eagain: AtomicBool,
    inject_tx_error: AtomicBool,
    inject_corrupt_checksum: AtomicBool,
    rx_ring: Mutex<EfviRingState>,
    gateway_arp: Mutex<Option<(Ipv4Addr, [u8; 6])>>,
    fail_step: Mutex<Option<EfviInitStep>>,
    live_dh: AtomicUsize,
    live_pd: AtomicUsize,
    live_vi: AtomicUsize,
    live_memreg: AtomicUsize,
    live_filter: AtomicUsize,
}

impl MockEfviDevice {
    pub fn new(port_id: u16, mac: [u8; 6], max_mtu: usize) -> Self {
        Self {
            port_id,
            mac,
            max_mtu,
            max_tx_queue_size: 4096,
            max_rx_queue_size: 4096,
            link_up: AtomicBool::new(true),
            inject_eagain: AtomicBool::new(false),
            inject_tx_error: AtomicBool::new(false),
            inject_corrupt_checksum: AtomicBool::new(false),
            rx_ring: Mutex::new(EfviRingState::new(EFVI_RING_SLOTS)),
            gateway_arp: Mutex::new(None),
            fail_step: Mutex::new(None),
            live_dh: AtomicUsize::new(0),
            live_pd: AtomicUsize::new(0),
            live_vi: AtomicUsize::new(0),
            live_memreg: AtomicUsize::new(0),
            live_filter: AtomicUsize::new(0),
        }
    }

    pub fn with_queue_limits(mut self, max_tx_q: u16, max_rx_q: u16) -> Self {
        self.max_tx_queue_size = max_tx_q.max(1);
        self.max_rx_queue_size = max_rx_q.max(1);
        self
    }

    pub fn set_fail_at_step(&self, step: Option<EfviInitStep>) {
        *self.fail_step.lock().expect("fail_step poisoned") = step;
    }

    /// Returns `(driver_handles, pds, vis, memregs, filters)` currently allocated.
    pub fn live_counts(&self) -> (usize, usize, usize, usize, usize) {
        (
            self.live_dh.load(Ordering::Acquire),
            self.live_pd.load(Ordering::Acquire),
            self.live_vi.load(Ordering::Acquire),
            self.live_memreg.load(Ordering::Acquire),
            self.live_filter.load(Ordering::Acquire),
        )
    }

    pub fn set_link_up(&self, up: bool) {
        self.link_up.store(up, Ordering::Release);
    }

    pub fn set_inject_eagain(&self, v: bool) {
        self.inject_eagain.store(v, Ordering::Release);
    }

    pub fn set_inject_tx_error(&self, v: bool) {
        self.inject_tx_error.store(v, Ordering::Release);
    }

    pub fn set_inject_corrupt_checksum(&self, v: bool) {
        self.inject_corrupt_checksum.store(v, Ordering::Release);
    }

    pub fn set_gateway_arp_responder(&self, gw_ip: Ipv4Addr, gw_mac: [u8; 6]) {
        *self.gateway_arp.lock().expect("gateway_arp poisoned") = Some((gw_ip, gw_mac));
    }

    pub fn inject_rx_frame(&self, frame: &[u8]) -> bool {
        self.rx_ring.lock().expect("efvi rx_ring poisoned").push(frame)
    }

    fn check_fail(&self, step: EfviInitStep) -> Result<()> {
        if *self.fail_step.lock().expect("fail_step poisoned") == Some(step) {
            return Err(AeronError::Configuration(format!(
                "ef_vi injected open failure at step {step:?}"
            )));
        }
        Ok(())
    }

    fn maybe_respond_gateway_arp(&self, frame: &[u8], rx: &mut EfviRingState) {
        let Some((gw_ip, gw_mac)) = *self.gateway_arp.lock().expect("gateway_arp poisoned") else {
            return;
        };
        let Some(eth) = parse_eth_header(frame) else {
            return;
        };
        if eth.ether_type != ETH_TYPE_ARP {
            return;
        }
        let Some(arp) = parse_arp_payload(&frame[14..]) else {
            return;
        };
        if arp.oper == ARP_OP_REQUEST && arp.tpa == gw_ip {
            let mut reply = [0u8; 64];
            if let Some(len) = encode_arp_frame(
                &mut reply,
                arp.sha,
                gw_mac,
                ArpPacket {
                    oper: ARP_OP_REPLY,
                    sha: gw_mac,
                    spa: gw_ip,
                    tha: arp.sha,
                    tpa: arp.spa,
                },
            ) {
                let _ = rx.push(&reply[..len]);
            }
        }
    }
}

impl EfviDevice for MockEfviDevice {
    fn open_driver_handle(&self) -> Result<()> {
        self.check_fail(EfviInitStep::DriverHandle)?;
        self.live_dh.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
    fn close_driver_handle(&self) {
        self.live_dh.fetch_sub(1, Ordering::AcqRel);
    }
    fn alloc_pd(&self) -> Result<()> {
        self.check_fail(EfviInitStep::ProtectionDomain)?;
        self.live_pd.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
    fn free_pd(&self) {
        self.live_pd.fetch_sub(1, Ordering::AcqRel);
    }
    fn alloc_vi(&self, _rx_q: u16, _tx_q: u16) -> Result<()> {
        self.check_fail(EfviInitStep::VirtualInterface)?;
        self.live_vi.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
    fn free_vi(&self) {
        self.live_vi.fetch_sub(1, Ordering::AcqRel);
    }
    fn alloc_memreg(&self, _dma_backing: &PinnedDmaBuffer) -> Result<()> {
        self.check_fail(EfviInitStep::Memreg)?;
        self.live_memreg.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
    fn free_memreg(&self) {
        self.live_memreg.fetch_sub(1, Ordering::AcqRel);
    }
    fn install_filter(&self, _mac: [u8; 6], _ip: Ipv4Addr) -> Result<()> {
        self.check_fail(EfviInitStep::Filter)?;
        self.live_filter.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
    fn remove_filter(&self) {
        self.live_filter.fetch_sub(1, Ordering::AcqRel);
    }

    fn port_id(&self) -> u16 {
        self.port_id
    }
    fn mac_addr(&self) -> [u8; 6] {
        self.mac
    }
    fn max_mtu(&self) -> usize {
        self.max_mtu
    }
    fn max_tx_queue_size(&self) -> u16 {
        self.max_tx_queue_size
    }
    fn max_rx_queue_size(&self) -> u16 {
        self.max_rx_queue_size
    }
    fn is_link_up(&self) -> bool {
        self.link_up.load(Ordering::Acquire)
    }

    fn transmit(&self, frame: &[u8]) -> EfviTxResult {
        if !self.is_link_up() || self.inject_eagain.load(Ordering::Acquire) {
            return EfviTxResult::Eagain;
        }
        if self.inject_tx_error.load(Ordering::Acquire) {
            return EfviTxResult::Error;
        }
        let mut rx = self.rx_ring.lock().expect("efvi rx_ring poisoned");
        if self.inject_corrupt_checksum.load(Ordering::Acquire) && frame.len() >= 34 {
            let mask = rx.slots.len() - 1;
            let next_tail = (rx.tail + 1) & mask;
            if next_tail == rx.head {
                return EfviTxResult::Eagain;
            }
            let idx = rx.tail;
            rx.slots[idx].data[..frame.len()].copy_from_slice(frame);
            rx.slots[idx].data[24] ^= 0xFF;
            rx.slots[idx].len = frame.len();
            rx.tail = next_tail;
            return EfviTxResult::Sent;
        }
        if rx.push(frame) {
            self.maybe_respond_gateway_arp(frame, &mut rx);
            EfviTxResult::Sent
        } else {
            EfviTxResult::Eagain
        }
    }

    fn poll_events(&self, out: &mut [EfviRxSlot]) -> usize {
        self.rx_ring
            .lock()
            .expect("efvi rx_ring poisoned")
            .pop_batch(out)
    }
}

/// Virtual L2 switch interconnecting multiple [`MockEfviSwitchPort`] nodes.
pub struct MockEfviSwitch {
    ports: Mutex<Vec<Arc<EfviSwitchPortInner>>>,
}

struct EfviSwitchPortInner {
    port_id: u16,
    mac: [u8; 6],
    max_mtu: usize,
    rx_ring: Mutex<EfviRingState>,
}

pub struct MockEfviSwitchPort {
    switch: Arc<MockEfviSwitch>,
    inner: Arc<EfviSwitchPortInner>,
}

impl MockEfviSwitch {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            ports: Mutex::new(Vec::with_capacity(16)),
        })
    }

    pub fn add_port(
        self: &Arc<Self>,
        port_id: u16,
        mac: [u8; 6],
        max_mtu: usize,
    ) -> Arc<MockEfviSwitchPort> {
        let inner = Arc::new(EfviSwitchPortInner {
            port_id,
            mac,
            max_mtu,
            rx_ring: Mutex::new(EfviRingState::new(EFVI_RING_SLOTS)),
        });
        self.ports
            .lock()
            .expect("efvi switch ports poisoned")
            .push(Arc::clone(&inner));
        Arc::new(MockEfviSwitchPort {
            switch: Arc::clone(self),
            inner,
        })
    }

    fn route_frame(&self, src_port_id: u16, frame: &[u8]) {
        let Some(eth) = parse_eth_header(frame) else {
            return;
        };
        let is_bcast = eth.dst_mac == [0xFF; 6];
        let ports = self.ports.lock().expect("efvi switch ports poisoned");
        for p in ports.iter() {
            if is_bcast {
                if p.port_id != src_port_id {
                    let _ = p.rx_ring.lock().expect("efvi rx_ring poisoned").push(frame);
                }
            } else if p.mac == eth.dst_mac {
                let _ = p.rx_ring.lock().expect("efvi rx_ring poisoned").push(frame);
                break;
            }
        }
    }
}

impl EfviDevice for MockEfviSwitchPort {
    fn open_driver_handle(&self) -> Result<()> {
        Ok(())
    }
    fn close_driver_handle(&self) {}
    fn alloc_pd(&self) -> Result<()> {
        Ok(())
    }
    fn free_pd(&self) {}
    fn alloc_vi(&self, _rx_q: u16, _tx_q: u16) -> Result<()> {
        Ok(())
    }
    fn free_vi(&self) {}
    fn alloc_memreg(&self, _dma_backing: &PinnedDmaBuffer) -> Result<()> {
        Ok(())
    }
    fn free_memreg(&self) {}
    fn install_filter(&self, _mac: [u8; 6], _ip: Ipv4Addr) -> Result<()> {
        Ok(())
    }
    fn remove_filter(&self) {}

    fn port_id(&self) -> u16 {
        self.inner.port_id
    }
    fn mac_addr(&self) -> [u8; 6] {
        self.inner.mac
    }
    fn max_mtu(&self) -> usize {
        self.inner.max_mtu
    }
    fn is_link_up(&self) -> bool {
        true
    }

    fn transmit(&self, frame: &[u8]) -> EfviTxResult {
        self.switch.route_frame(self.inner.port_id, frame);
        EfviTxResult::Sent
    }

    fn poll_events(&self, out: &mut [EfviRxSlot]) -> usize {
        self.inner
            .rx_ring
            .lock()
            .expect("efvi rx_ring poisoned")
            .pop_batch(out)
    }
}

/// Lock-free fixed-capacity TX buffer handle pool (`52` `EF_VI_TX_NOBUFS`).
pub struct EfviTxPool {
    capacity: usize,
    available: AtomicUsize,
    next_handle: AtomicUsize,
    forced_empty: AtomicBool,
    c_nobufs: Option<AtomicCounter>,
}

impl EfviTxPool {
    pub fn new(capacity: usize, c_nobufs: Option<AtomicCounter>) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            available: AtomicUsize::new(cap),
            next_handle: AtomicUsize::new(0),
            forced_empty: AtomicBool::new(false),
            c_nobufs,
        }
    }

    pub fn set_forced_empty(&self, empty: bool) {
        self.forced_empty.store(empty, Ordering::Release);
    }

    #[inline]
    pub fn try_alloc(&self) -> Option<u32> {
        if self.forced_empty.load(Ordering::Acquire) {
            if let Some(c) = self.c_nobufs {
                c.increment();
            }
            return None;
        }
        let mut cur = self.available.load(Ordering::Acquire);
        loop {
            if cur == 0 {
                if let Some(c) = self.c_nobufs {
                    c.increment();
                }
                return None;
            }
            match self.available.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let id = (self.next_handle.fetch_add(1, Ordering::Relaxed) % self.capacity) as u32;
                    return Some(id);
                }
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    pub fn free(&self, _h: u32) {
        let mut cur = self.available.load(Ordering::Acquire);
        while cur < self.capacity {
            match self.available.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }
}

#[derive(Clone, Copy)]
struct EfviArpEntry {
    in_use: bool,
    is_static: bool,
    ip: Ipv4Addr,
    mac: [u8; 6],
    resolved: bool,
    updated_ns: i64,
    last_req_ns: i64,
}

impl Default for EfviArpEntry {
    fn default() -> Self {
        Self {
            in_use: false,
            is_static: false,
            ip: Ipv4Addr::UNSPECIFIED,
            mac: [0u8; 6],
            resolved: false,
            updated_ns: 0,
            last_req_ns: 0,
        }
    }
}

struct EfviArpTable {
    src_ip: Ipv4Addr,
    gateway_ip: Option<Ipv4Addr>,
    subnet_mask: Ipv4Addr,
    src_mac: [u8; 6],
    timeout_ns: i64,
    entries: Vec<EfviArpEntry>,
    generation: AtomicU64,
}

impl EfviArpTable {
    fn new(
        src_ip: Ipv4Addr,
        gateway_ip: Option<Ipv4Addr>,
        subnet_mask: Ipv4Addr,
        src_mac: [u8; 6],
        timeout_ms: u64,
        overrides: &[StaticMacOverride],
    ) -> Self {
        let mut entries = Vec::with_capacity(EFVI_ARP_CAPACITY);
        entries.resize_with(EFVI_ARP_CAPACITY, EfviArpEntry::default);
        let mut table = Self {
            src_ip,
            gateway_ip,
            subnet_mask,
            src_mac,
            timeout_ns: (timeout_ms as i64).saturating_mul(1_000_000),
            entries,
            generation: AtomicU64::new(1),
        };
        for ov in overrides {
            table.upsert(ov.ip, ov.mac, 0, true);
        }
        table
    }

    #[inline]
    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    #[inline]
    fn next_hop(&self, dst_ip: Ipv4Addr) -> Ipv4Addr {
        let mask = u32::from(self.subnet_mask);
        if (u32::from(dst_ip) & mask) == (u32::from(self.src_ip) & mask) {
            dst_ip
        } else {
            self.gateway_ip.unwrap_or(dst_ip)
        }
    }

    fn resolve_or_request_with_expiry(
        &mut self,
        dst_ip: Ipv4Addr,
        now_ns: i64,
        dev: &dyn EfviDevice,
        scratch: &mut [u8],
    ) -> Option<([u8; 6], i64)> {
        if dst_ip == self.src_ip {
            return Some((self.src_mac, i64::MAX));
        }
        let target_ip = self.next_hop(dst_ip);
        if target_ip == self.src_ip {
            return Some((self.src_mac, i64::MAX));
        }

        if let Some(idx) = self.find(target_ip) {
            let e = self.entries[idx];
            let expired = !e.is_static
                && e.resolved
                && self.timeout_ns > 0
                && now_ns.saturating_sub(e.updated_ns) > self.timeout_ns;
            if e.resolved && !expired {
                let expiry = if e.is_static || self.timeout_ns <= 0 {
                    i64::MAX
                } else {
                    e.updated_ns.saturating_add(self.timeout_ns)
                };
                return Some((e.mac, expiry));
            }
            if now_ns.saturating_sub(e.last_req_ns) >= EFVI_ARP_RETRY_NS {
                self.send_request(target_ip, dev, scratch);
                self.entries[idx].last_req_ns = now_ns;
            }
            return None;
        }

        self.send_request(target_ip, dev, scratch);
        if let Some(slot) = self.alloc_slot() {
            self.entries[slot] = EfviArpEntry {
                in_use: true,
                is_static: false,
                ip: target_ip,
                mac: [0u8; 6],
                resolved: false,
                updated_ns: now_ns,
                last_req_ns: now_ns,
            };
        }
        None
    }

    fn on_arp_packet_queued(
        &mut self,
        arp: ArpPacket,
        now_ns: i64,
        reply_out: &mut [u8],
    ) -> Option<usize> {
        if !(arp.oper == ARP_OP_REQUEST || arp.oper == ARP_OP_REPLY)
            || !is_valid_unicast_mac(&arp.sha)
            || !is_valid_arp_peer_ip(arp.spa, self.src_ip)
        {
            return None;
        }
        let solicited = match arp.oper {
            ARP_OP_REQUEST => arp.tpa == self.src_ip,
            ARP_OP_REPLY => arp.tpa == self.src_ip && self.find(arp.spa).is_some(),
            _ => false,
        };
        if solicited {
            self.upsert(arp.spa, arp.sha, now_ns, false);
        }
        if arp.oper == ARP_OP_REQUEST && arp.tpa == self.src_ip {
            let reply = ArpPacket {
                oper: ARP_OP_REPLY,
                sha: self.src_mac,
                spa: self.src_ip,
                tha: arp.sha,
                tpa: arp.spa,
            };
            return encode_arp_frame(reply_out, arp.sha, self.src_mac, reply);
        }
        None
    }

    fn send_request(&self, target_ip: Ipv4Addr, dev: &dyn EfviDevice, scratch: &mut [u8]) {
        let req = ArpPacket {
            oper: ARP_OP_REQUEST,
            sha: self.src_mac,
            spa: self.src_ip,
            tha: [0u8; 6],
            tpa: target_ip,
        };
        if let Some(len) = encode_arp_frame(scratch, EFVI_ARP_BROADCAST_MAC, self.src_mac, req) {
            let _ = dev.transmit(&scratch[..len]);
        }
    }

    fn find(&self, ip: Ipv4Addr) -> Option<usize> {
        self.entries.iter().position(|e| e.in_use && e.ip == ip)
    }

    fn alloc_slot(&mut self) -> Option<usize> {
        if let Some(i) = self.entries.iter().position(|e| !e.in_use) {
            return Some(i);
        }
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.in_use && !e.is_static)
            .min_by_key(|(_, e)| e.updated_ns)
            .map(|(i, _)| i)
    }

    fn upsert(&mut self, ip: Ipv4Addr, mac: [u8; 6], now_ns: i64, is_static: bool) {
        if let Some(idx) = self.find(ip) {
            if self.entries[idx].is_static && !is_static {
                return;
            }
            self.entries[idx].mac = mac;
            self.entries[idx].resolved = true;
            self.entries[idx].updated_ns = now_ns;
            if is_static {
                self.entries[idx].is_static = true;
            }
            self.generation.fetch_add(1, Ordering::Release);
            return;
        }
        if let Some(idx) = self.alloc_slot() {
            self.entries[idx] = EfviArpEntry {
                in_use: true,
                is_static,
                ip,
                mac,
                resolved: true,
                updated_ns: now_ns,
                last_req_ns: now_ns,
            };
            self.generation.fetch_add(1, Ordering::Release);
        }
    }
}

/// EF_VI counters (`50..=60` exclusively, `09` §3.3).
pub struct EfviCounters {
    pub port_info: Option<AtomicCounter>,
    pub tx_nobufs: Option<AtomicCounter>,
    pub tx_eagain: Option<AtomicCounter>,
    pub tx_error: Option<AtomicCounter>,
    pub rx_discard: Option<AtomicCounter>,
    pub rx_invalid: Option<AtomicCounter>,
    pub rx_pkts: Option<AtomicCounter>,
    pub rx_bytes: Option<AtomicCounter>,
    pub tx_pkts: Option<AtomicCounter>,
    pub tx_bytes: Option<AtomicCounter>,
    alloc: CounterAlloc,
}

impl EfviCounters {
    #[allow(clippy::too_many_arguments)]
    pub fn allocate(
        cm: &mut CountersManager,
        cfg: &EfviConfig,
        mac: [u8; 6],
        rx_q: u16,
        tx_q: u16,
        mtu: usize,
        link_up: bool,
        affinity: (usize, usize, usize),
    ) -> Self {
        let mut alloc = CounterAlloc::new();
        let pk = cfg.port_id.to_le_bytes();
        let port_label = format!(
            "EF_VI - local: {}/{} rx: 1/{rx_q} tx: 1/{tx_q} {mtu} affinity={}/{}/{}",
            cfg.src_ipv4,
            format_mac(mac),
            affinity.0,
            affinity.1,
            affinity.2
        );
        let port_info = alloc.alloc_or_degrade(cm, EF_VI_PORT_INFO_TYPE_ID, &pk, &port_label);
        if let Some(c) = port_info {
            c.set(i64::from(link_up));
        }

        let tx_nobufs = alloc.alloc_or_degrade(cm, EF_VI_TX_NOBUFS_TYPE_ID, &pk, "EF_VI TX no buffers");
        let tx_eagain = alloc.alloc_or_degrade(cm, EF_VI_TX_EAGAIN_TYPE_ID, &pk, "EF_VI TX EAGAIN");
        let tx_error = alloc.alloc_or_degrade(cm, EF_VI_TX_ERROR_TYPE_ID, &pk, "EF_VI TX error");
        let rx_discard = alloc.alloc_or_degrade(cm, EF_VI_RX_DISCARD_TYPE_ID, &pk, "EF_VI RX discard");
        let rx_invalid = alloc.alloc_or_degrade(cm, EF_VI_RX_INVALID_TYPE_ID, &pk, "EF_VI RX invalid");
        let rx_pkts = alloc.alloc_or_degrade(cm, EF_VI_RX_PKTS_TYPE_ID, &pk, "EF_VI RX packets");
        let rx_bytes = alloc.alloc_or_degrade(cm, EF_VI_RX_BYTES_TYPE_ID, &pk, "EF_VI RX bytes");
        let tx_pkts = alloc.alloc_or_degrade(cm, EF_VI_TX_PKTS_TYPE_ID, &pk, "EF_VI TX packets");
        let tx_bytes = alloc.alloc_or_degrade(cm, EF_VI_TX_BYTES_TYPE_ID, &pk, "EF_VI TX bytes");

        Self {
            port_info,
            tx_nobufs,
            tx_eagain,
            tx_error,
            rx_discard,
            rx_invalid,
            rx_pkts,
            rx_bytes,
            tx_pkts,
            tx_bytes,
            alloc,
        }
    }

    pub fn alloc_transport(
        &mut self,
        cm: &mut CountersManager,
        role: &str,
        bind_addr: SocketAddr,
        ttl: u8,
        affinity: Option<usize>,
    ) -> Option<AtomicCounter> {
        let aff_str = affinity
            .map(|c| c.to_string())
            .unwrap_or_else(|| "none".to_string());
        let label = format!("EF_VI transport: {role} bind {bind_addr} ttl {ttl} affinity={aff_str}");
        let key = format!("{role}:{bind_addr}");
        let c = self
            .alloc
            .alloc_or_degrade(cm, EF_VI_TRANSPORT_TYPE_ID, key.as_bytes(), &label);
        if let Some(counter) = c {
            counter.set(1);
        }
        c
    }

    pub fn is_degraded(&self) -> bool {
        self.alloc.is_degraded()
    }

    pub fn release_all(&mut self, cm: &mut CountersManager) {
        self.alloc.free_all(cm);
    }
}

struct EfviBinding {
    port: u16,
    is_sender: bool,
    ring: Arc<SenderRxForwardingRing>,
}

/// Process-wide single-port EF_VI runtime owning pinned DMA memory, RAII NIC resources, and `50..=60` counters.
pub struct EfviRuntime {
    config: EfviConfig,
    // Declare NIC resources before `_dma_backing` so filters/memreg drop before DMA memory is freed.
    _resources: Mutex<Option<EfviResources>>,
    _dma_backing: PinnedDmaBuffer,
    device: Arc<dyn EfviDevice>,
    effective_mtu: usize,
    effective_tx_queue_size: u16,
    effective_rx_queue_size: u16,
    tx_pool: Arc<EfviTxPool>,
    arp: Arc<Mutex<EfviArpTable>>,
    arp_gen: AtomicU64,
    pending_arp_replies: Mutex<crate::transport::l2::PendingArpReplyQueue>,
    has_pending_arp: AtomicBool,
    cached_now_ns: AtomicI64,
    counters: Mutex<EfviCounters>,
    bindings: Mutex<Vec<EfviBinding>>,
    reassembler: Mutex<Ipv4Reassembler>,
    rx_slots: Mutex<Vec<EfviRxSlot>>,
    arp_scratch: Mutex<Box<[u8]>>,
    next_ephemeral_port: AtomicU16,
    next_ip_id: AtomicU16,
    last_maint_ns: AtomicI64,
    closed: AtomicBool,

    c_port_info: Option<AtomicCounter>,
    c_tx_eagain: Option<AtomicCounter>,
    c_tx_error: Option<AtomicCounter>,
    c_rx_discard: Option<AtomicCounter>,
    c_rx_invalid: Option<AtomicCounter>,
    c_rx_pkts: Option<AtomicCounter>,
    c_rx_bytes: Option<AtomicCounter>,
    c_tx_pkts: Option<AtomicCounter>,
    c_tx_bytes: Option<AtomicCounter>,
}

impl EfviRuntime {
    pub fn open(
        config: EfviConfig,
        device_factory: Option<EfviDeviceFactory>,
        counters_manager: &mut CountersManager,
        affinity: (usize, usize, usize),
    ) -> Result<Arc<Self>> {
        Self::open_with_privilege_drop(config, device_factory, counters_manager, affinity, true)
    }

    pub(crate) fn open_with_privilege_drop(
        config: EfviConfig,
        device_factory: Option<EfviDeviceFactory>,
        counters_manager: &mut CountersManager,
        affinity: (usize, usize, usize),
        drop_privileges: bool,
    ) -> Result<Arc<Self>> {
        config.validate()?;

        let device: Arc<dyn EfviDevice> = if let Some(factory) = device_factory {
            factory(&config)?
        } else {
            return Err(AeronError::Configuration(
                "EF_VI transport requires a hardware efvi-sys backend (not implemented in this build) or an explicit EfviDeviceFactory".into(),
            ));
        };

        let dev_mtu = device.max_mtu().max(MIN_BYPASS_MTU);
        let effective_mtu = if config.mtu > dev_mtu {
            eprintln!(
                "aeron-driver efvi: clamping configured MTU {} to device max MTU {}",
                config.mtu, dev_mtu
            );
            dev_mtu
        } else {
            config.mtu
        };
        let effective_tx_q = config.tx_queue_size.min(device.max_tx_queue_size().max(1));
        let effective_rx_q = config.rx_queue_size.min(device.max_rx_queue_size().max(1));

        let slot_size = 2048usize.max(effective_mtu.saturating_add(64));
        let dma_len = config
            .mbuf_pool_size
            .checked_mul(slot_size)
            .ok_or_else(|| AeronError::Configuration("efvi DMA buffer size overflow".into()))?;
        let page_size = agrona::io_util::IoUtil::page_size().max(4096);
        let page_aligned_len = dma_len
            .max(page_size)
            .checked_add(page_size - 1)
            .map(|n| (n / page_size) * page_size)
            .ok_or_else(|| AeronError::Configuration("efvi DMA buffer size overflow".into()))?;
        let dma_backing = PinnedDmaBuffer::alloc_page_aligned(page_aligned_len)?;
        let mac = device.mac_addr();
        let link_up = device.is_link_up();

        // 5-stage RAII open; partial failure unwinds allocated steps on Drop before any privilege drop.
        let resources = EfviResources::open(
            Arc::clone(&device),
            effective_rx_q,
            effective_tx_q,
            &dma_backing,
            mac,
            config.src_ipv4,
        )?;

        if drop_privileges {
            config.drop_privileges_if_configured()?;
        }

        let counters = EfviCounters::allocate(
            counters_manager,
            &config,
            mac,
            effective_rx_q,
            effective_tx_q,
            effective_mtu,
            link_up,
            affinity,
        );
        let tx_pool = Arc::new(EfviTxPool::new(config.mbuf_pool_size, counters.tx_nobufs));
        let arp = Arc::new(Mutex::new(EfviArpTable::new(
            config.src_ipv4,
            config.gateway_ipv4,
            config.subnet_mask,
            mac,
            config.arp_timeout_ms,
            &config.mac_overrides,
        )));

        let mut rx_slots = Vec::with_capacity(EFVI_RX_BURST_BATCH);
        rx_slots.resize_with(EFVI_RX_BURST_BATCH, EfviRxSlot::new);

        let c_port_info = counters.port_info;
        let c_tx_eagain = counters.tx_eagain;
        let c_tx_error = counters.tx_error;
        let c_rx_discard = counters.rx_discard;
        let c_rx_invalid = counters.rx_invalid;
        let c_rx_pkts = counters.rx_pkts;
        let c_rx_bytes = counters.rx_bytes;
        let c_tx_pkts = counters.tx_pkts;
        let c_tx_bytes = counters.tx_bytes;

        Ok(Arc::new(Self {
            config,
            _dma_backing: dma_backing,
            _resources: Mutex::new(Some(resources)),
            device,
            effective_mtu,
            effective_tx_queue_size: effective_tx_q,
            effective_rx_queue_size: effective_rx_q,
            tx_pool,
            arp,
            arp_gen: AtomicU64::new(1),
            pending_arp_replies: Mutex::new(crate::transport::l2::PendingArpReplyQueue::new()),
            has_pending_arp: AtomicBool::new(false),
            cached_now_ns: AtomicI64::new(0),
            counters: Mutex::new(counters),
            bindings: Mutex::new(Vec::with_capacity(EFVI_MAX_PORT_BINDINGS)),
            reassembler: Mutex::new(Ipv4Reassembler::new()),
            rx_slots: Mutex::new(rx_slots),
            arp_scratch: Mutex::new(vec![0u8; 128].into_boxed_slice()),
            next_ephemeral_port: AtomicU16::new(51000),
            next_ip_id: AtomicU16::new(1),
            last_maint_ns: AtomicI64::new(0),
            closed: AtomicBool::new(false),
            c_port_info,
            c_tx_eagain,
            c_tx_error,
            c_rx_discard,
            c_rx_invalid,
            c_rx_pkts,
            c_rx_bytes,
            c_tx_pkts,
            c_tx_bytes,
        }))
    }

    #[inline]
    pub fn config(&self) -> &EfviConfig {
        &self.config
    }

    #[inline]
    pub fn device(&self) -> &Arc<dyn EfviDevice> {
        &self.device
    }

    #[inline]
    pub fn tx_pool(&self) -> &Arc<EfviTxPool> {
        &self.tx_pool
    }

    #[inline]
    pub fn effective_mtu(&self) -> usize {
        self.effective_mtu
    }

    #[inline]
    pub fn effective_tx_queue_size(&self) -> u16 {
        self.effective_tx_queue_size
    }

    #[inline]
    pub fn effective_rx_queue_size(&self) -> u16 {
        self.effective_rx_queue_size
    }

    #[inline]
    pub fn dma_backing_info(&self) -> (usize, usize) {
        (self._dma_backing.as_ptr() as usize, self._dma_backing.len())
    }

    pub fn ensure_single_port(&self, port_id: u16) -> Result<()> {
        if port_id != self.config.port_id {
            return Err(AeronError::Configuration(format!(
                "only one EF_VI port per driver is supported (configured port={}, requested port={port_id})",
                self.config.port_id
            )));
        }
        Ok(())
    }

    pub fn counters_degraded(&self) -> bool {
        self.counters
            .lock()
            .expect("efvi counters poisoned")
            .is_degraded()
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            if let Some(c) = self.c_port_info {
                c.set(0);
            }
            let _ = self._resources.lock().expect("efvi resources poisoned").take();
        }
    }

    pub fn release_counters(&self, cm: &mut CountersManager) {
        self.counters
            .lock()
            .expect("efvi counters poisoned")
            .release_all(cm);
    }

    pub fn alloc_local_addr(&self, requested: SocketAddr) -> Result<SocketAddr> {
        let req_port = requested.port();
        let bindings = self.bindings.lock().expect("efvi bindings poisoned");
        let port = if req_port != 0 {
            req_port
        } else {
            let mut cand = self.next_ephemeral_port.fetch_add(1, Ordering::Relaxed);
            for _ in 0..16384 {
                if cand < 51000 {
                    cand = 51000;
                }
                if !bindings.iter().any(|b| b.port == cand) {
                    break;
                }
                cand = cand.wrapping_add(1);
            }
            cand
        };
        Ok(SocketAddr::V4(SocketAddrV4::new(self.config.src_ipv4, port)))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_send_transport(
        self: &Arc<Self>,
        requested_local: SocketAddr,
        mtu: usize,
        tos: u8,
        ttl: u8,
        affinity: Option<usize>,
        counters_manager: &mut CountersManager,
        tx_bytes_counter: Option<AtomicCounter>,
    ) -> Result<Box<dyn Transport>> {
        let local_addr = self.alloc_local_addr(requested_local)?;
        let ring = Arc::new(SenderRxForwardingRing::new(self.config.rx_ring_size)?);
        self.register_binding(local_addr.port(), true, Arc::clone(&ring))?;
        let cfg_counter = self
            .counters
            .lock()
            .expect("efvi counters poisoned")
            .alloc_transport(counters_manager, "SENDER", local_addr, ttl, affinity);

        Ok(Box::new(EfviTransportHandle {
            runtime: Arc::clone(self),
            local_addr,
            mtu: mtu.min(self.effective_mtu),
            tos,
            ttl,
            is_sender: true,
            ring,
            tx_frame_buf: vec![0u8; MAX_FRAME_LEN].into_boxed_slice(),
            arp_scratch: [0u8; 128],
            last_arp: None,
            tx_bytes_counter,
            rx_bytes_counter: None,
            cfg_counter,
            closed: false,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_receive_transport(
        self: &Arc<Self>,
        requested_local: SocketAddr,
        mtu: usize,
        ttl: u8,
        affinity: Option<usize>,
        counters_manager: &mut CountersManager,
        rx_bytes_counter: Option<AtomicCounter>,
    ) -> Result<Box<dyn Transport>> {
        let local_addr = self.alloc_local_addr(requested_local)?;
        let ring = Arc::new(SenderRxForwardingRing::new(self.config.rx_ring_size)?);
        self.register_binding(local_addr.port(), false, Arc::clone(&ring))?;
        let cfg_counter = self
            .counters
            .lock()
            .expect("efvi counters poisoned")
            .alloc_transport(counters_manager, "RECEIVER", local_addr, ttl, affinity);

        Ok(Box::new(EfviTransportHandle {
            runtime: Arc::clone(self),
            local_addr,
            mtu: mtu.min(self.effective_mtu),
            tos: 0,
            ttl,
            is_sender: false,
            ring,
            tx_frame_buf: vec![0u8; MAX_FRAME_LEN].into_boxed_slice(),
            arp_scratch: [0u8; 128],
            last_arp: None,
            tx_bytes_counter: None,
            rx_bytes_counter,
            cfg_counter,
            closed: false,
        }))
    }

    fn register_binding(
        &self,
        port: u16,
        is_sender: bool,
        ring: Arc<SenderRxForwardingRing>,
    ) -> Result<()> {
        let mut bindings = self.bindings.lock().expect("efvi bindings poisoned");
        if let Some(existing) = bindings
            .iter_mut()
            .find(|b| b.port == port && b.is_sender == is_sender)
        {
            existing.ring = ring;
            return Ok(());
        }
        if bindings.len() >= EFVI_MAX_PORT_BINDINGS {
            return Err(AeronError::InvalidChannel(
                "EF_VI port binding capacity exhausted".into(),
            ));
        }
        bindings.push(EfviBinding {
            port,
            is_sender,
            ring,
        });
        Ok(())
    }

    fn unregister_binding(&self, port: u16, is_sender: bool) {
        let mut bindings = self.bindings.lock().expect("efvi bindings poisoned");
        bindings.retain(|b| !(b.port == port && b.is_sender == is_sender));
    }

    #[inline]
    fn inc_invalid(&self) {
        if let Some(c) = self.c_rx_invalid {
            c.increment();
        }
    }

    #[inline]
    fn inc_discard(&self) {
        if let Some(c) = self.c_rx_discard {
            c.increment();
        }
    }

    /// Allocation-free Receiver RX eventq poller (`55` discard vs `56` invalid).
    pub fn poll_rx<F>(&self, now_ns: i64, classify_forward: F) -> usize
    where
        F: Fn(i16) -> bool,
    {
        if self.closed.load(Ordering::Acquire) {
            return 0;
        }
        self.cached_now_ns.store(now_ns, Ordering::Relaxed);
        let mut slots = self.rx_slots.lock().expect("efvi rx_slots poisoned");
        let n = self.device.poll_events(&mut slots);
        if n == 0 {
            return 0;
        }
        if let Some(c) = self.c_rx_pkts {
            c.get_and_add(n as i64);
        }

        let mut handled = 0usize;
        let mut rx_bytes_total = 0i64;
        let bindings = self.bindings.lock().expect("efvi bindings poisoned");

        for slot in slots.iter().take(n) {
            let frame = slot.as_slice();
            rx_bytes_total += frame.len() as i64;
            let Some(eth) = parse_eth_header(frame) else {
                self.inc_invalid();
                continue;
            };

            match eth.ether_type {
                ETH_TYPE_ARP => {
                    if let Some(arp) = parse_arp_payload(&frame[14..]) {
                        let mut scratch = self.arp_scratch.lock().expect("efvi arp_scratch poisoned");
                        let reply_len = {
                            let mut table = self.arp.lock().expect("efvi arp poisoned");
                            let len = table.on_arp_packet_queued(arp, now_ns, &mut scratch);
                            self.arp_gen.store(table.generation(), Ordering::Release);
                            len
                        };
                        if let Some(len) = reply_len {
                            self.pending_arp_replies
                                .lock()
                                .expect("efvi pending_arp_replies poisoned")
                                .push(&scratch[..len]);
                            self.has_pending_arp.store(true, Ordering::Release);
                        }
                        handled += 1;
                    } else {
                        self.inc_invalid();
                    }
                }
                ETH_TYPE_IPV4 => {
                    let ip_slice = &frame[14..];
                    let hdr = match parse_ipv4_header(ip_slice) {
                        Ok(h) => h,
                        Err(Ipv4ParseError::BadChecksum | Ipv4ParseError::Malformed) => {
                            self.inc_invalid();
                            continue;
                        }
                    };
                    if hdr.protocol != IP_PROTO_UDP {
                        self.inc_discard();
                        continue;
                    }

                    let payload_in_ip = &ip_slice[hdr.ihl_bytes..hdr.total_len];
                    if hdr.more_fragments || hdr.frag_offset_bytes > 0 {
                        let mut reasm = self.reassembler.lock().expect("efvi reassembler poisoned");
                        let total_len = match reasm.ingest(&hdr, payload_in_ip, now_ns) {
                            ReassembleOutcome::Pending => continue,
                            ReassembleOutcome::Exceeded => {
                                self.inc_discard();
                                continue;
                            }
                            ReassembleOutcome::Complete(len) => len,
                        };
                        let full_udp_slice = reasm.completed_payload(total_len);
                        let Some((udp_hdr, _)) = parse_udp_header(full_udp_slice) else {
                            self.inc_invalid();
                            continue;
                        };
                        handled += self.dispatch_udp_slice(
                            &hdr,
                            &udp_hdr,
                            full_udp_slice,
                            &bindings,
                            &classify_forward,
                        );
                    } else {
                        let Some((udp_hdr, _)) = parse_udp_header(payload_in_ip) else {
                            self.inc_invalid();
                            continue;
                        };
                        handled += self.dispatch_udp_slice(
                            &hdr,
                            &udp_hdr,
                            payload_in_ip,
                            &bindings,
                            &classify_forward,
                        );
                    }
                }
                _ => {
                    self.inc_discard();
                }
            }
        }

        if rx_bytes_total > 0 {
            if let Some(c) = self.c_rx_bytes {
                c.get_and_add(rx_bytes_total);
            }
        }

        handled
    }

    #[inline]
    fn dispatch_udp_slice<F>(
        &self,
        hdr: &Ipv4Header,
        udp_hdr: &UdpHeader,
        full_udp_slice: &[u8],
        bindings: &[EfviBinding],
        classify_forward: &F,
    ) -> usize
    where
        F: Fn(i16) -> bool,
    {
        if udp_hdr.checksum != 0 && full_udp_slice.len() >= udp_hdr.length {
            let saved = u16::from_be_bytes([full_udp_slice[6], full_udp_slice[7]]);
            if !verify_udp_checksum(
                hdr.src_ip,
                hdr.dst_ip,
                &full_udp_slice[..udp_hdr.length],
                saved,
            ) {
                self.inc_invalid();
                return 0;
            }
        }

        let udp_payload = &full_udp_slice[8..udp_hdr.length];
        let src_sock = SocketAddrV4::new(hdr.src_ip, udp_hdr.src_port);
        let dst_sock = SocketAddrV4::new(hdr.dst_ip, udp_hdr.dst_port);

        let hdr_type = if udp_payload.len() >= MIN_HEADER_LENGTH {
            let buf = unsafe { AtomicBuffer::from_slice(udp_payload) };
            frame_type(buf, 0)
        } else {
            -1
        };

        let mut sender_binding = None;
        let mut receiver_binding = None;
        for b in bindings {
            if b.port == udp_hdr.dst_port {
                if b.is_sender {
                    sender_binding = Some(b);
                } else {
                    receiver_binding = Some(b);
                }
            }
        }
        let forward_control = classify_forward(hdr_type);

        if forward_control {
            if let Some(b) = sender_binding {
                if b.ring.enqueue(dst_sock, src_sock, udp_payload) {
                    return 1;
                }
                self.inc_discard();
                return 0;
            }
        }
        if let Some(b) = receiver_binding {
            if b.ring.enqueue(dst_sock, src_sock, udp_payload) {
                return 1;
            }
            self.inc_discard();
            return 0;
        }
        self.inc_discard();
        0
    }

    /// Drains any queued ARP replies on the TX path without heap allocation.
    pub fn flush_pending_arp_replies(&self) -> usize {
        if self.closed.load(Ordering::Acquire) || !self.has_pending_arp.load(Ordering::Acquire) {
            return 0;
        }
        let mut drained = [(0u8, [0u8; 64]); crate::transport::l2::PENDING_ARP_CAP];
        let count = {
            let mut q = self
                .pending_arp_replies
                .lock()
                .expect("efvi pending_arp_replies poisoned");
            let n = q.drain_into(&mut drained);
            self.has_pending_arp.store(false, Ordering::Release);
            n
        };
        let mut sent_total = 0usize;
        for (len, frame) in drained.iter().take(count) {
            let flen = (*len as usize).min(frame.len());
            if flen > 0 && self.device.transmit(&frame[..flen]) == EfviTxResult::Sent {
                sent_total += 1;
            }
        }
        sent_total
    }

    pub fn poll_sender_rx(&self, now_ns: i64) -> usize {
        self.cached_now_ns.store(now_ns, Ordering::Relaxed);
        self.flush_pending_arp_replies()
    }

    pub fn maintenance(&self, now_ns: i64) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        self.cached_now_ns.store(now_ns, Ordering::Relaxed);
        let prev = self.last_maint_ns.load(Ordering::Acquire);
        if prev != 0 && now_ns.saturating_sub(prev) < EFVI_MAINT_INTERVAL_NS {
            return;
        }
        if self
            .last_maint_ns
            .compare_exchange(prev, now_ns, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        if let Some(c) = self.c_port_info {
            c.set(i64::from(self.device.is_link_up()));
        }
        let expired = self
            .reassembler
            .lock()
            .expect("efvi reassembler poisoned")
            .expire_timeouts(now_ns);
        if expired > 0 {
            if let Some(c) = self.c_rx_discard {
                c.get_and_add(expired as i64);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_udp_datagram(
        &self,
        local_port: u16,
        tos: u8,
        ttl: u8,
        mtu: usize,
        packet: &[u8],
        dest: SocketAddr,
        frame_buf: &mut [u8],
        arp_scratch: &mut [u8],
        last_arp: &mut Option<(Ipv4Addr, [u8; 6], i64, u64)>,
        bytes_counter: Option<&AtomicCounter>,
    ) -> usize {
        if self.closed.load(Ordering::Acquire) || packet.is_empty() {
            return 0;
        }
        let max_l2_frame_len = ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN + UDP_HEADER_LEN + mtu;
        if packet.len() > u16::MAX as usize - IPV4_MIN_HEADER_LEN - UDP_HEADER_LEN {
            return 0;
        }
        let SocketAddr::V4(dest_v4) = dest else {
            return 0;
        };

        if self.has_pending_arp.load(Ordering::Acquire) {
            let _ = self.flush_pending_arp_replies();
        }

        let Some(handle) = self.tx_pool.try_alloc() else {
            return 0;
        };

        if !self.device.is_link_up() {
            if let Some(c) = self.c_tx_eagain {
                c.increment();
            }
            self.tx_pool.free(handle);
            return 0;
        }

        let cached_now = self.cached_now_ns.load(Ordering::Relaxed);
        let now_ns = if cached_now != 0 {
            cached_now
        } else {
            SystemNanoClock.nano_time()
        };
        let cur_gen = self.arp_gen.load(Ordering::Acquire);
        let dst_mac = match *last_arp {
            Some((c_ip, c_mac, c_expiry, c_gen))
                if c_ip == *dest_v4.ip() && c_gen == cur_gen && now_ns <= c_expiry =>
            {
                c_mac
            }
            _ => {
                let mut arp = self.arp.lock().expect("efvi arp poisoned");
                match arp.resolve_or_request_with_expiry(
                    *dest_v4.ip(),
                    now_ns,
                    self.device.as_ref(),
                    arp_scratch,
                ) {
                    Some((m, expiry)) => {
                        let new_gen = arp.generation();
                        self.arp_gen.store(new_gen, Ordering::Release);
                        *last_arp = Some((*dest_v4.ip(), m, expiry, new_gen));
                        m
                    }
                    None => {
                        self.tx_pool.free(handle);
                        return 0;
                    }
                }
            }
        };

        let ip_id = self.next_ip_id.fetch_add(1, Ordering::Relaxed);
        let mut wire_pkts = 0i64;
        let mut wire_bytes = 0i64;
        let mut tx_fail: Option<EfviTxResult> = None;
        let frags_ok = encode_udp_ipv4_fragments(
            frame_buf,
            max_l2_frame_len,
            dst_mac,
            self.device.mac_addr(),
            self.config.src_ipv4,
            *dest_v4.ip(),
            local_port,
            dest_v4.port(),
            tos,
            ttl,
            ip_id,
            packet,
            |frame| match self.device.transmit(frame) {
                EfviTxResult::Sent => {
                    wire_pkts += 1;
                    wire_bytes += frame.len() as i64;
                    true
                }
                other => {
                    tx_fail = Some(other);
                    false
                }
            },
        );
        self.tx_pool.free(handle);

        if wire_pkts > 0 {
            if let Some(c) = self.c_tx_pkts {
                c.get_and_add(wire_pkts);
            }
            if let Some(c) = self.c_tx_bytes {
                c.get_and_add(wire_bytes);
            }
        }
        if frags_ok.is_none() || tx_fail.is_some() {
            match tx_fail {
                Some(EfviTxResult::Eagain) => {
                    if let Some(c) = self.c_tx_eagain {
                        c.increment();
                    }
                }
                Some(EfviTxResult::Error) => {
                    if let Some(c) = self.c_tx_error {
                        c.increment();
                    }
                }
                _ => {}
            }
            return 0;
        }
        if let Some(c) = bytes_counter {
            c.get_and_add(packet.len() as i64);
        }
        packet.len()
    }
}

/// [`Transport`] implementation backed by [`EfviRuntime`].
pub struct EfviTransportHandle {
    runtime: Arc<EfviRuntime>,
    local_addr: SocketAddr,
    mtu: usize,
    tos: u8,
    ttl: u8,
    is_sender: bool,
    ring: Arc<SenderRxForwardingRing>,
    tx_frame_buf: Box<[u8]>,
    arp_scratch: [u8; 128],
    last_arp: Option<(Ipv4Addr, [u8; 6], i64, u64)>,
    tx_bytes_counter: Option<AtomicCounter>,
    rx_bytes_counter: Option<AtomicCounter>,
    cfg_counter: Option<AtomicCounter>,
    closed: bool,
}

impl Transport for EfviTransportHandle {
    fn name(&self) -> &'static str {
        "efvi"
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn send(&mut self, packet: &[u8], dest: SocketAddr) -> usize {
        if self.closed {
            return 0;
        }
        self.runtime.send_udp_datagram(
            self.local_addr.port(),
            self.tos,
            self.ttl,
            self.mtu,
            packet,
            dest,
            &mut self.tx_frame_buf,
            &mut self.arp_scratch,
            &mut self.last_arp,
            self.tx_bytes_counter.as_ref(),
        )
    }

    fn poll_recv(&mut self, sink: &mut dyn FnMut(&[u8], SocketAddr)) -> usize {
        if self.closed {
            return 0;
        }
        let mut rx_bytes = 0i64;
        let count = self.ring.drain(EFVI_RX_BURST_BATCH, |_dest, src, payload| {
            rx_bytes += payload.len() as i64;
            sink(payload, SocketAddr::V4(src));
        });
        if rx_bytes > 0 {
            if let Some(c) = self.rx_bytes_counter {
                c.get_and_add(rx_bytes);
            }
        }
        count
    }

    fn maintenance(&mut self, now_ns: i64) {
        if !self.closed {
            self.runtime.maintenance(now_ns);
        }
    }

    fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            if let Some(ref c) = self.cfg_counter {
                c.set(0);
            }
            self.runtime
                .unregister_binding(self.local_addr.port(), self.is_sender);
        }
    }
}

impl Drop for EfviTransportHandle {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(all(target_os = "linux", feature = "efvi-sys"))]
pub mod linux_sys {
    use std::os::raw::{c_char, c_int, c_uint, c_void};

    #[link(name = "ciul1")]
    extern "C" {
        pub fn ef_driver_open(dh_out: *mut c_int) -> c_int;
        pub fn ef_driver_close(dh: c_int) -> c_int;
        pub fn ef_pd_alloc_by_name(
            pd_out: *mut c_void,
            dh: c_int,
            intf_name: *const c_char,
            flags: c_uint,
        ) -> c_int;
        pub fn ef_pd_free(pd: *mut c_void, dh: c_int) -> c_int;
        pub fn ef_vi_alloc_from_pd(
            vi_out: *mut c_void,
            dh: c_int,
            pd: *mut c_void,
            pd_dh: c_int,
            evq_capacity: c_int,
            rxq_capacity: c_int,
            txq_capacity: c_int,
            evq_opt: *mut c_void,
            dh_evq: c_int,
            flags: c_uint,
        ) -> c_int;
        pub fn ef_vi_free(vi: *mut c_void, dh: c_int) -> c_int;
        pub fn ef_memreg_alloc(
            mr_out: *mut c_void,
            dh: c_int,
            pd: *mut c_void,
            pd_dh: c_int,
            p_mem: *mut c_void,
            len_bytes: usize,
        ) -> c_int;
        pub fn ef_memreg_free(mr: *mut c_void, dh: c_int) -> c_int;
        pub fn ef_filter_spec_init(fs: *mut c_void, flags: c_uint);
        pub fn ef_vi_filter_add(
            vi: *mut c_void,
            dh: c_int,
            fs: *const c_void,
            cookie: *mut c_void,
        ) -> c_int;
        pub fn ef_vi_filter_del(vi: *mut c_void, dh: c_int, cookie: *mut c_void) -> c_int;
        pub fn ef_eventq_poll(vi: *mut c_void, evs: *mut c_void, evs_len: c_int) -> c_int;
    }
}

fn non_empty_opt(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn parse_u16(key: &str, raw: &str) -> Result<u16> {
    raw.trim()
        .parse()
        .map_err(|_| AeronError::Configuration(format!("invalid u16 for {key}: '{raw}'")))
}

fn parse_u64(key: &str, raw: &str) -> Result<u64> {
    raw.trim()
        .parse()
        .map_err(|_| AeronError::Configuration(format!("invalid u64 for {key}: '{raw}'")))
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
