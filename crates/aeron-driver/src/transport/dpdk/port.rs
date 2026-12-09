use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::transport::dpdk::packet::{
    encode_arp_frame, internet_checksum, parse_arp_payload, parse_eth_header, ArpPacket,
    ARP_OP_REPLY, ARP_OP_REQUEST, ETH_TYPE_ARP, MAX_FRAME_LEN,
};

pub const RX_RING_SLOTS: usize = 256;
pub const MAX_XSTATS: usize = 16;

#[derive(Clone)]
pub struct RxPacketSlot {
    pub len: usize,
    pub data: [u8; MAX_FRAME_LEN],
}

impl Default for RxPacketSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl RxPacketSlot {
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

#[derive(Debug, Clone, Copy, Default)]
pub struct EthStatsSnapshot {
    pub ipackets: u64,
    pub opackets: u64,
    pub imissed: u64,
    pub ierrors: u64,
    pub oerrors: u64,
    pub rx_nombuf: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct XstatEntry {
    pub id: u64,
    pub value: u64,
}

pub trait DpdkPort: Send + Sync {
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
    fn link_speed_mbps(&self) -> u32;
    fn tx_burst(&self, queue_id: u16, frames: &[&[u8]]) -> usize;
    fn rx_burst(&self, queue_id: u16, out: &mut [RxPacketSlot]) -> usize;
    fn poll_eth_stats(&self) -> EthStatsSnapshot;
    fn poll_xstats(&self, out: &mut [XstatEntry]) -> usize;
}

struct RingState {
    slots: Vec<RxPacketSlot>,
    head: usize,
    tail: usize,
    dropped: u64,
}

impl RingState {
    fn new(capacity_pow2: usize) -> Self {
        let cap = capacity_pow2.max(16).next_power_of_two();
        let mut slots = Vec::with_capacity(cap);
        for _ in 0..cap {
            slots.push(RxPacketSlot::new());
        }
        Self {
            slots,
            head: 0,
            tail: 0,
            dropped: 0,
        }
    }

    fn push(&mut self, frame: &[u8]) -> bool {
        if frame.len() > MAX_FRAME_LEN {
            self.dropped += 1;
            return false;
        }
        let mask = self.slots.len() - 1;
        let next_tail = (self.tail + 1) & mask;
        if next_tail == self.head {
            self.dropped += 1;
            return false;
        }
        let idx = self.tail;
        self.slots[idx].data[..frame.len()].copy_from_slice(frame);
        self.slots[idx].len = frame.len();
        self.tail = next_tail;
        true
    }

    fn pop_batch(&mut self, out: &mut [RxPacketSlot]) -> usize {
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

/// Zero-allocation in-memory loopback PMD implementing [`DpdkPort`] for tests and macOS builds.
pub struct MockLoopbackPmd {
    port_id: u16,
    mac: [u8; 6],
    max_mtu: usize,
    max_tx_queue_size: u16,
    max_rx_queue_size: u16,
    link_speed_mbps: u32,
    link_up: AtomicBool,
    inject_drop_tx: AtomicBool,
    inject_corrupt_checksum: AtomicBool,
    rx_ring: Mutex<RingState>,
    gateway_arp: Mutex<Option<(Ipv4Addr, [u8; 6])>>,
    ipackets: AtomicU64,
    opackets: AtomicU64,
    injected_imissed: AtomicU64,
    injected_ierrors: AtomicU64,
    injected_oerrors: AtomicU64,
    injected_rx_nombuf: AtomicU64,
    injected_xstat_err: AtomicU64,
}

impl MockLoopbackPmd {
    pub fn new(port_id: u16, mac: [u8; 6], max_mtu: usize) -> Self {
        Self {
            port_id,
            mac,
            max_mtu,
            max_tx_queue_size: 4096,
            max_rx_queue_size: 4096,
            link_speed_mbps: 100_000,
            link_up: AtomicBool::new(true),
            inject_drop_tx: AtomicBool::new(false),
            inject_corrupt_checksum: AtomicBool::new(false),
            rx_ring: Mutex::new(RingState::new(RX_RING_SLOTS)),
            gateway_arp: Mutex::new(None),
            ipackets: AtomicU64::new(0),
            opackets: AtomicU64::new(0),
            injected_imissed: AtomicU64::new(0),
            injected_ierrors: AtomicU64::new(0),
            injected_oerrors: AtomicU64::new(0),
            injected_rx_nombuf: AtomicU64::new(0),
            injected_xstat_err: AtomicU64::new(0),
        }
    }

    pub fn with_queue_limits(mut self, max_tx_q: u16, max_rx_q: u16) -> Self {
        self.max_tx_queue_size = max_tx_q.max(1);
        self.max_rx_queue_size = max_rx_q.max(1);
        self
    }

    pub fn set_link_up(&self, up: bool) {
        self.link_up.store(up, Ordering::Release);
    }

    pub fn set_inject_drop_tx(&self, drop_tx: bool) {
        self.inject_drop_tx.store(drop_tx, Ordering::Release);
    }

    pub fn set_inject_corrupt_checksum(&self, corrupt: bool) {
        self.inject_corrupt_checksum.store(corrupt, Ordering::Release);
    }

    pub fn set_gateway_arp_responder(&self, gateway_ip: Ipv4Addr, gateway_mac: [u8; 6]) {
        *self.gateway_arp.lock().expect("gateway_arp poisoned") = Some((gateway_ip, gateway_mac));
    }

    pub fn set_injected_xstats(
        &self,
        imissed: u64,
        ierrors: u64,
        oerrors: u64,
        rx_nombuf: u64,
        xstat_err: u64,
    ) {
        self.injected_imissed.store(imissed, Ordering::Release);
        self.injected_ierrors.store(ierrors, Ordering::Release);
        self.injected_oerrors.store(oerrors, Ordering::Release);
        self.injected_rx_nombuf.store(rx_nombuf, Ordering::Release);
        self.injected_xstat_err.store(xstat_err, Ordering::Release);
    }

    /// Injects a raw L2 frame directly into the RX ring without allocating.
    pub fn inject_rx_frame(&self, frame: &[u8]) -> bool {
        let ok = self.rx_ring.lock().expect("rx_ring poisoned").push(frame);
        if ok {
            self.ipackets.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    fn maybe_respond_gateway_arp(&self, frame: &[u8], rx: &mut RingState) {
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

impl DpdkPort for MockLoopbackPmd {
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

    fn link_speed_mbps(&self) -> u32 {
        self.link_speed_mbps
    }

    fn tx_burst(&self, _queue_id: u16, frames: &[&[u8]]) -> usize {
        if !self.is_link_up() || self.inject_drop_tx.load(Ordering::Acquire) {
            return 0;
        }
        let mut rx = self.rx_ring.lock().expect("rx_ring poisoned");
        let corrupt = self.inject_corrupt_checksum.load(Ordering::Acquire);
        let mut sent = 0usize;
        for &frame in frames {
            if frame.len() > MAX_FRAME_LEN {
                continue;
            }
            if corrupt && frame.len() >= 34 {
                // Corrupt IPv4 header checksum byte inside pre-allocated slot without allocating.
                let mask = rx.slots.len() - 1;
                let next_tail = (rx.tail + 1) & mask;
                if next_tail != rx.head {
                    let idx = rx.tail;
                    rx.slots[idx].data[..frame.len()].copy_from_slice(frame);
                    rx.slots[idx].data[24] ^= 0xFF;
                    rx.slots[idx].len = frame.len();
                    rx.tail = next_tail;
                    sent += 1;
                }
            } else if rx.push(frame) {
                sent += 1;
                self.maybe_respond_gateway_arp(frame, &mut rx);
            }
        }
        self.opackets.fetch_add(sent as u64, Ordering::Relaxed);
        sent
    }

    fn rx_burst(&self, _queue_id: u16, out: &mut [RxPacketSlot]) -> usize {
        let count = self.rx_ring.lock().expect("rx_ring poisoned").pop_batch(out);
        if count > 0 {
            self.ipackets.fetch_add(count as u64, Ordering::Relaxed);
        }
        count
    }

    fn poll_eth_stats(&self) -> EthStatsSnapshot {
        let dropped = self.rx_ring.lock().expect("rx_ring poisoned").dropped;
        EthStatsSnapshot {
            ipackets: self.ipackets.load(Ordering::Relaxed),
            opackets: self.opackets.load(Ordering::Relaxed),
            imissed: self.injected_imissed.load(Ordering::Relaxed) + dropped,
            ierrors: self.injected_ierrors.load(Ordering::Relaxed),
            oerrors: self.injected_oerrors.load(Ordering::Relaxed),
            rx_nombuf: self.injected_rx_nombuf.load(Ordering::Relaxed),
        }
    }

    fn poll_xstats(&self, out: &mut [XstatEntry]) -> usize {
        if out.is_empty() {
            return 0;
        }
        out[0] = XstatEntry {
            id: 0,
            value: self.injected_xstat_err.load(Ordering::Relaxed),
        };
        1
    }
}

/// Virtual L2 switch interconnecting multiple [`MockSwitchPort`] instances without heap allocation in hot paths.
pub struct MockDpdkSwitch {
    ports: Mutex<Vec<Arc<SwitchPortInner>>>,
}

struct SwitchPortInner {
    port_id: u16,
    mac: [u8; 6],
    max_mtu: usize,
    link_up: AtomicBool,
    rx_ring: Mutex<RingState>,
    ipackets: AtomicU64,
    opackets: AtomicU64,
}

pub struct MockSwitchPort {
    switch: Arc<MockDpdkSwitch>,
    inner: Arc<SwitchPortInner>,
}

impl MockDpdkSwitch {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            ports: Mutex::new(Vec::with_capacity(16)),
        })
    }

    pub fn add_port(self: &Arc<Self>, port_id: u16, mac: [u8; 6], max_mtu: usize) -> Arc<MockSwitchPort> {
        let inner = Arc::new(SwitchPortInner {
            port_id,
            mac,
            max_mtu,
            link_up: AtomicBool::new(true),
            rx_ring: Mutex::new(RingState::new(RX_RING_SLOTS)),
            ipackets: AtomicU64::new(0),
            opackets: AtomicU64::new(0),
        });
        self.ports
            .lock()
            .expect("switch ports poisoned")
            .push(Arc::clone(&inner));
        Arc::new(MockSwitchPort {
            switch: Arc::clone(self),
            inner,
        })
    }

    fn route_frame(&self, src_port_id: u16, frame: &[u8]) {
        let Some(eth) = parse_eth_header(frame) else {
            return;
        };
        let is_broadcast = eth.dst_mac == [0xFF; 6];
        let ports = self.ports.lock().expect("switch ports poisoned");
        for p in ports.iter() {
            if !p.link_up.load(Ordering::Acquire) {
                continue;
            }
            if is_broadcast {
                if p.port_id != src_port_id {
                    let _ = p.rx_ring.lock().expect("rx_ring poisoned").push(frame);
                }
            } else if p.mac == eth.dst_mac {
                let _ = p.rx_ring.lock().expect("rx_ring poisoned").push(frame);
                break;
            }
        }
    }
}

impl DpdkPort for MockSwitchPort {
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
        self.inner.link_up.load(Ordering::Acquire)
    }

    fn link_speed_mbps(&self) -> u32 {
        100_000
    }

    fn tx_burst(&self, _queue_id: u16, frames: &[&[u8]]) -> usize {
        if !self.is_link_up() {
            return 0;
        }
        let mut sent = 0usize;
        for &frame in frames {
            self.switch.route_frame(self.inner.port_id, frame);
            sent += 1;
        }
        self.inner.opackets.fetch_add(sent as u64, Ordering::Relaxed);
        sent
    }

    fn rx_burst(&self, _queue_id: u16, out: &mut [RxPacketSlot]) -> usize {
        let count = self.inner.rx_ring.lock().expect("rx_ring poisoned").pop_batch(out);
        if count > 0 {
            self.inner.ipackets.fetch_add(count as u64, Ordering::Relaxed);
        }
        count
    }

    fn poll_eth_stats(&self) -> EthStatsSnapshot {
        let dropped = self.inner.rx_ring.lock().expect("rx_ring poisoned").dropped;
        EthStatsSnapshot {
            ipackets: self.inner.ipackets.load(Ordering::Relaxed),
            opackets: self.inner.opackets.load(Ordering::Relaxed),
            imissed: dropped,
            ierrors: 0,
            oerrors: 0,
            rx_nombuf: 0,
        }
    }

    fn poll_xstats(&self, _out: &mut [XstatEntry]) -> usize {
        0
    }
}

/// Builds an ICMP Echo Request Ethernet/IPv4 frame into `out`, returning total frame length.
#[allow(clippy::too_many_arguments)]
pub fn encode_icmp_echo_frame(
    out: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    icmp_type: u8,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> Option<usize> {
    let icmp_len = 8 + payload.len();
    let ip_total_len = 20 + icmp_len;
    let total_len = 14 + ip_total_len;
    if out.len() < total_len {
        return None;
    }
    out[0..6].copy_from_slice(&dst_mac);
    out[6..12].copy_from_slice(&src_mac);
    out[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    let ip = &mut out[14..34];
    ip[0] = 0x45;
    ip[1] = 0;
    ip[2..4].copy_from_slice(&(ip_total_len as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&seq.to_be_bytes());
    ip[6..8].copy_from_slice(&0u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 1; // ICMP
    ip[10..12].copy_from_slice(&0u16.to_be_bytes());
    ip[12..16].copy_from_slice(&src_ip.octets());
    ip[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let icmp = &mut out[34..total_len];
    icmp[0] = icmp_type;
    icmp[1] = 0;
    icmp[2..4].copy_from_slice(&0u16.to_be_bytes());
    icmp[4..6].copy_from_slice(&ident.to_be_bytes());
    icmp[6..8].copy_from_slice(&seq.to_be_bytes());
    icmp[8..].copy_from_slice(payload);
    let icmp_csum = internet_checksum(icmp);
    icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());

    Some(total_len)
}

#[cfg(all(target_os = "linux", feature = "dpdk-sys"))]
pub mod linux_sys {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_uint, c_void};

    #[repr(C, align(8))]
    pub struct RteEthLink {
        pub link_speed: u32,
        pub flags: u16,
        pub _pad: u16,
    }

    #[repr(C)]
    pub struct RteEthStats {
        pub ipackets: u64,
        pub opackets: u64,
        pub ibytes: u64,
        pub obytes: u64,
        pub imissed: u64,
        pub ierrors: u64,
        pub oerrors: u64,
        pub rx_nombuf: u64,
        pub q_ipackets: [u64; 16],
        pub q_opackets: [u64; 16],
        pub q_ibytes: [u64; 16],
        pub q_obytes: [u64; 16],
        pub q_errors: [u64; 16],
    }

    impl Default for RteEthStats {
        fn default() -> Self {
            unsafe { std::mem::zeroed() }
        }
    }

    const _: () = assert!(std::mem::size_of::<RteEthStats>() == 704);

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    pub struct RteEthXstat {
        pub id: u64,
        pub value: u64,
    }

    #[link(name = "rte_eal")]
    extern "C" {
        pub fn rte_eal_init(argc: c_int, argv: *mut *mut c_char) -> c_int;
    }

    #[link(name = "rte_ethdev")]
    extern "C" {
        pub fn rte_eth_dev_count_avail() -> u16;
        pub fn rte_eth_dev_configure(
            port_id: u16,
            nb_rx_queue: u16,
            nb_tx_queue: u16,
            eth_conf: *const c_void,
        ) -> c_int;
        pub fn rte_eth_rx_queue_setup(
            port_id: u16,
            rx_queue_id: u16,
            nb_rx_desc: u16,
            socket_id: c_uint,
            rx_conf: *const c_void,
            mb_pool: *mut c_void,
        ) -> c_int;
        pub fn rte_eth_tx_queue_setup(
            port_id: u16,
            tx_queue_id: u16,
            nb_tx_desc: u16,
            socket_id: c_uint,
            tx_conf: *const c_void,
        ) -> c_int;
        pub fn rte_eth_dev_start(port_id: u16) -> c_int;
        pub fn rte_eth_link_get_nowait(port_id: u16, eth_link: *mut RteEthLink) -> c_int;
        pub fn rte_eth_stats_get(port_id: u16, stats: *mut RteEthStats) -> c_int;
        pub fn rte_eth_xstats_get(port_id: u16, xstats: *mut RteEthXstat, n: c_uint) -> c_int;
    }

    #[link(name = "rte_mbuf")]
    extern "C" {
        pub fn rte_pktmbuf_pool_create(
            name: *const c_char,
            n: c_uint,
            cache_size: c_uint,
            priv_size: u16,
            data_room_size: u16,
            socket_id: c_int,
        ) -> *mut c_void;
    }

    pub fn init_eal(args: &[String]) -> Result<i32, String> {
        let mut cbufs: Vec<Vec<u8>> = Vec::with_capacity(args.len() + 1);
        cbufs.push(CString::new("aeronmd_dpdk").unwrap().into_bytes_with_nul());
        for a in args {
            cbufs.push(
                CString::new(a.as_str())
                    .map_err(|e| e.to_string())?
                    .into_bytes_with_nul(),
            );
        }
        let mut ptrs: Vec<*mut c_char> = cbufs
            .iter_mut()
            .map(|b| b.as_mut_ptr().cast::<c_char>())
            .collect();
        let argc = ptrs.len() as c_int;
        ptrs.push(std::ptr::null_mut());
        let rc = unsafe { rte_eal_init(argc, ptrs.as_mut_ptr()) };
        if rc < 0 {
            Err(format!("rte_eal_init failed with {rc}"))
        } else {
            Ok(rc)
        }
    }
}
