use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aeron_common::clock::{NanoClock, SystemNanoClock};
use aeron_common::concurrent::{AtomicCounter, CountersManager};
use aeron_common::error::{AeronError, Result};
use aeron_common::protocol::{frame_type, MIN_HEADER_LENGTH};

use crate::context::Context;
use crate::transport::dpdk::arp::ArpTable;
use crate::transport::dpdk::config::DpdkConfig;
use crate::transport::dpdk::counters::DpdkCounters;
use crate::transport::dpdk::mempool::DpdkMempool;
use crate::transport::dpdk::packet::{
    encode_udp_ipv4_fragments, parse_arp_payload, parse_eth_header, parse_ipv4_header,
    parse_udp_header, Ipv4ParseError, Ipv4Reassembler, ReassembleOutcome, ETH_HEADER_LEN,
    ETH_TYPE_ARP, ETH_TYPE_IPV4, IPV4_MIN_HEADER_LEN, IP_PROTO_UDP, MAX_FRAME_LEN, UDP_HEADER_LEN,
};
use crate::transport::dpdk::port::{DpdkPort, RxPacketSlot, XstatEntry, MAX_XSTATS};
use crate::transport::l2::{verify_udp_checksum, PendingArpReplyQueue, PENDING_ARP_CAP};
use crate::transport::provider::{SenderRxForwardingRing, Transport, MIN_BYPASS_MTU};

pub const RX_BURST_BATCH: usize = 32;
pub const MAX_PORT_BINDINGS: usize = 128;
const MAINT_STATS_INTERVAL_NS: i64 = 1_000_000_000;

struct MbufFreeGuard<'a>(&'a DpdkMempool, u32);

impl Drop for MbufFreeGuard<'_> {
    fn drop(&mut self) {
        self.0.free(self.1);
    }
}

pub type DpdkPortFactory = Arc<dyn Fn(&DpdkConfig) -> Result<Arc<dyn DpdkPort>> + Send + Sync>;

struct PortBinding {
    port: u16,
    is_sender: bool,
    ring: Arc<SenderRxForwardingRing>,
}

/// Process-wide single-port DPDK runtime shared by `Sender`, `Receiver`, and `DriverConductor`.
pub struct DpdkRuntime {
    config: DpdkConfig,
    port: Arc<dyn DpdkPort>,
    effective_mtu: usize,
    effective_tx_queue_size: u16,
    effective_rx_queue_size: u16,
    tx_sender_mempool: Arc<DpdkMempool>,
    tx_receiver_mempool: Arc<DpdkMempool>,
    rx_mempool: Arc<DpdkMempool>,
    arp: Arc<Mutex<ArpTable>>,
    arp_gen: AtomicU64,
    pending_arp_replies: Mutex<PendingArpReplyQueue>,
    has_pending_arp: AtomicBool,
    cached_now_ns: AtomicI64,
    counters: Mutex<DpdkCounters>,
    bindings: Mutex<Vec<PortBinding>>,
    reassembler: Mutex<Ipv4Reassembler>,
    rx_slots: Mutex<Vec<RxPacketSlot>>,
    arp_scratch: Mutex<Box<[u8]>>,
    next_ephemeral_port: AtomicU16,
    next_ip_id: AtomicU16,
    last_stats_ns: AtomicI64,
    closed: AtomicBool,

    c_port_info: Option<AtomicCounter>,
    c_rx_nobufs: Option<AtomicCounter>,
    c_tx_eagain: Option<AtomicCounter>,
    c_tx_error: Option<AtomicCounter>,
    c_rx_error: Option<AtomicCounter>,
    c_tx_pkts: Option<AtomicCounter>,
    c_rx_pkts: Option<AtomicCounter>,
    c_tx_bytes: Option<AtomicCounter>,
    c_rx_bytes: Option<AtomicCounter>,
    c_missed_packets: Option<AtomicCounter>,
    c_rx_sender_discard: Option<AtomicCounter>,
    c_poller: Option<AtomicCounter>,
    c_queue_drop_count: Option<AtomicCounter>,
    c_checksum_failure: Option<AtomicCounter>,
    c_fragmented_packets: Option<AtomicCounter>,
    c_rx_mempool_available: Option<AtomicCounter>,
    c_extended_stats: Option<AtomicCounter>,
    c_rx_unsupported_ethertype: Option<AtomicCounter>,
    c_rx_unsupported_protocol: Option<AtomicCounter>,
    c_rx_receiver_discard: Option<AtomicCounter>,
    c_invalid_packets: Option<AtomicCounter>,
    prev_imissed: AtomicUsize,
    prev_ierrors: AtomicUsize,
    prev_oerrors: AtomicUsize,
    prev_rx_nombuf: AtomicUsize,
}

impl DpdkRuntime {
    pub fn open(
        config: DpdkConfig,
        port_factory: Option<DpdkPortFactory>,
        counters_manager: &mut CountersManager,
        invalid_packets_counter: Option<AtomicCounter>,
    ) -> Result<Arc<Self>> {
        Self::open_with_privilege_drop(
            config,
            port_factory,
            counters_manager,
            invalid_packets_counter,
            true,
        )
    }

    pub(crate) fn open_with_privilege_drop(
        config: DpdkConfig,
        port_factory: Option<DpdkPortFactory>,
        counters_manager: &mut CountersManager,
        invalid_packets_counter: Option<AtomicCounter>,
        drop_privileges: bool,
    ) -> Result<Arc<Self>> {
        config.validate()?;

        let port: Arc<dyn DpdkPort> = if let Some(factory) = port_factory {
            factory(&config)?
        } else {
            return Err(AeronError::Configuration(
                "DPDK transport requires a hardware dpdk-sys PMD backend (not implemented in this build) or an explicit DpdkPortFactory".into(),
            ));
        };

        if drop_privileges {
            // Privileged setup done (port opened); drop privileges afterwards if requested.
            config.drop_privileges_if_configured()?;
        }

        let dev_mtu = port.max_mtu().max(MIN_BYPASS_MTU);
        let effective_mtu = if config.mtu > dev_mtu {
            eprintln!(
                "aeron-driver dpdk: clamping configured MTU {} to device max MTU {}",
                config.mtu, dev_mtu
            );
            dev_mtu
        } else {
            config.mtu
        };

        let effective_tx_queue_size = config.tx_queue_size.min(port.max_tx_queue_size().max(1));
        let effective_rx_queue_size = config.rx_queue_size.min(port.max_rx_queue_size().max(1));

        let mac = port.mac_addr();
        let link_up = port.is_link_up();
        let counters = DpdkCounters::allocate(
            counters_manager,
            &config,
            mac,
            effective_rx_queue_size,
            effective_tx_queue_size,
            effective_mtu,
            link_up,
        );

        let tx_sender_mempool = Arc::new(DpdkMempool::new(
            config.mbuf_pool_size,
            counters.tx_sender_mempool_available,
            counters.tx_nobufs,
        ));
        let tx_receiver_mempool = Arc::new(DpdkMempool::new(
            config.mbuf_pool_size,
            counters.tx_receiver_mempool_available,
            counters.tx_nobufs,
        ));
        let rx_mempool = Arc::new(DpdkMempool::new(
            config.mbuf_pool_size,
            counters.rx_mempool_available,
            counters.rx_nobufs,
        ));

        let arp = Arc::new(Mutex::new(ArpTable::new(
            config.src_ipv4,
            config.gateway_ipv4,
            config.subnet_mask,
            mac,
            config.arp_timeout_ms,
            &config.mac_overrides,
            None,
            counters.arp_miss,
            None,
        )));

        let mut rx_slots = Vec::with_capacity(RX_BURST_BATCH);
        rx_slots.resize_with(RX_BURST_BATCH, RxPacketSlot::new);

        let c_port_info = counters.port_info;
        let c_rx_nobufs = counters.rx_nobufs;
        let c_tx_eagain = counters.tx_eagain;
        let c_tx_error = counters.tx_error;
        let c_rx_error = counters.rx_error;
        let c_tx_pkts = counters.tx_pkts;
        let c_rx_pkts = counters.rx_pkts;
        let c_tx_bytes = counters.tx_bytes;
        let c_rx_bytes = counters.rx_bytes;
        let c_missed_packets = counters.missed_packets;
        let c_rx_sender_discard = counters.rx_sender_discard;
        let c_poller = counters.poller;
        let c_queue_drop_count = counters.queue_drop_count;
        let c_checksum_failure = counters.checksum_failure;
        let c_fragmented_packets = counters.fragmented_packets;
        let c_rx_mempool_available = counters.rx_mempool_available;
        let c_extended_stats = counters.extended_stats;
        let c_rx_unsupported_ethertype = counters.rx_unsupported_ethertype;
        let c_rx_unsupported_protocol = counters.rx_unsupported_protocol;
        let c_rx_receiver_discard = counters.rx_receiver_discard;

        Ok(Arc::new(Self {
            config,
            port,
            effective_mtu,
            effective_tx_queue_size,
            effective_rx_queue_size,
            tx_sender_mempool,
            tx_receiver_mempool,
            rx_mempool,
            arp,
            arp_gen: AtomicU64::new(1),
            pending_arp_replies: Mutex::new(PendingArpReplyQueue::new()),
            has_pending_arp: AtomicBool::new(false),
            cached_now_ns: AtomicI64::new(0),
            counters: Mutex::new(counters),
            bindings: Mutex::new(Vec::with_capacity(MAX_PORT_BINDINGS)),
            reassembler: Mutex::new(Ipv4Reassembler::new()),
            rx_slots: Mutex::new(rx_slots),
            arp_scratch: Mutex::new(vec![0u8; 128].into_boxed_slice()),
            next_ephemeral_port: AtomicU16::new(49152),
            next_ip_id: AtomicU16::new(1),
            last_stats_ns: AtomicI64::new(0),
            closed: AtomicBool::new(false),
            c_port_info,
            c_rx_nobufs,
            c_tx_eagain,
            c_tx_error,
            c_rx_error,
            c_tx_pkts,
            c_rx_pkts,
            c_tx_bytes,
            c_rx_bytes,
            c_missed_packets,
            c_rx_sender_discard,
            c_poller,
            c_queue_drop_count,
            c_checksum_failure,
            c_fragmented_packets,
            c_rx_mempool_available,
            c_extended_stats,
            c_rx_unsupported_ethertype,
            c_rx_unsupported_protocol,
            c_rx_receiver_discard,
            c_invalid_packets: invalid_packets_counter,
            prev_imissed: AtomicUsize::new(0),
            prev_ierrors: AtomicUsize::new(0),
            prev_oerrors: AtomicUsize::new(0),
            prev_rx_nombuf: AtomicUsize::new(0),
        }))
    }

    #[inline]
    pub fn config(&self) -> &DpdkConfig {
        &self.config
    }

    #[inline]
    pub fn port(&self) -> &Arc<dyn DpdkPort> {
        &self.port
    }

    #[inline]
    pub fn mempool(&self) -> &Arc<DpdkMempool> {
        &self.tx_sender_mempool
    }

    #[inline]
    pub fn tx_sender_mempool(&self) -> &Arc<DpdkMempool> {
        &self.tx_sender_mempool
    }

    #[inline]
    pub fn tx_receiver_mempool(&self) -> &Arc<DpdkMempool> {
        &self.tx_receiver_mempool
    }

    #[inline]
    pub fn rx_mempool(&self) -> &Arc<DpdkMempool> {
        &self.rx_mempool
    }

    #[inline]
    pub fn arp(&self) -> &Arc<Mutex<ArpTable>> {
        &self.arp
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

    pub fn ensure_single_port(&self, port_id: u16) -> Result<()> {
        if port_id != self.config.port_id {
            return Err(AeronError::Configuration(format!(
                "only one DPDK port per driver is supported (configured port={}, requested port={port_id})",
                self.config.port_id
            )));
        }
        Ok(())
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        if let Some(ref c) = self.c_port_info {
            c.set(0);
        }
    }

    pub fn release_counters(&self, cm: &mut CountersManager) {
        self.counters
            .lock()
            .expect("dpdk counters poisoned")
            .release_all(cm);
    }

    pub fn counters_degraded(&self) -> bool {
        self.counters
            .lock()
            .expect("dpdk counters poisoned")
            .is_degraded()
    }

    pub fn alloc_local_addr(&self, requested: SocketAddr) -> Result<SocketAddr> {
        let req_port = requested.port();
        let bindings = self.bindings.lock().expect("bindings poisoned");
        let port = if req_port != 0 {
            req_port
        } else {
            let mut candidate = self.next_ephemeral_port.fetch_add(1, Ordering::Relaxed);
            for _ in 0..16384 {
                if candidate < 49152 {
                    candidate = 49152;
                }
                if !bindings.iter().any(|b| b.port == candidate) {
                    break;
                }
                candidate = candidate.wrapping_add(1);
            }
            candidate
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
            .expect("dpdk counters poisoned")
            .alloc_transport(counters_manager, "SENDER", local_addr, ttl, affinity);

        Ok(Box::new(DpdkTransportHandle {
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
            .expect("dpdk counters poisoned")
            .alloc_transport(counters_manager, "RECEIVER", local_addr, ttl, affinity);

        Ok(Box::new(DpdkTransportHandle {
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
        let mut bindings = self.bindings.lock().expect("bindings poisoned");
        if let Some(existing) = bindings
            .iter_mut()
            .find(|b| b.port == port && b.is_sender == is_sender)
        {
            existing.ring = ring;
            return Ok(());
        }
        if bindings.len() >= MAX_PORT_BINDINGS {
            return Err(AeronError::InvalidChannel(
                "DPDK port binding capacity exhausted".into(),
            ));
        }
        bindings.push(PortBinding {
            port,
            is_sender,
            ring,
        });
        Ok(())
    }

    fn unregister_binding(&self, port: u16, is_sender: bool) {
        let mut bindings = self.bindings.lock().expect("bindings poisoned");
        bindings.retain(|b| !(b.port == port && b.is_sender == is_sender));
    }

    #[inline]
    fn record_malformed_packet(&self) {
        if let Some(ref c) = self.c_rx_error {
            c.increment();
        }
        if let Some(ref c) = self.c_invalid_packets {
            c.increment();
        }
    }

    /// Allocation-free Receiver RX burst poller.
    pub fn poll_rx<F>(&self, now_ns: i64, classify_forward: F) -> usize
    where
        F: Fn(i16) -> bool,
    {
        if self.closed.load(Ordering::Acquire) {
            return 0;
        }
        self.cached_now_ns.store(now_ns, Ordering::Relaxed);
        let mut slots = self.rx_slots.lock().expect("rx_slots poisoned");
        let n = self.port.rx_burst(0, &mut slots);
        if n == 0 {
            return 0;
        }
        if let Some(ref c) = self.c_poller {
            c.increment();
        }
        if let Some(ref c) = self.c_rx_pkts {
            c.get_and_add(n as i64);
        }

        let mut handled = 0usize;
        let mut rx_bytes_total = 0i64;
        let bindings = self.bindings.lock().expect("bindings poisoned");

        for slot in slots.iter().take(n) {
            let Some(rx_mbuf_id) = self.rx_mempool.try_alloc() else {
                continue;
            };
            let _rx_guard = MbufFreeGuard(&self.rx_mempool, rx_mbuf_id);
            let frame = slot.as_slice();
            rx_bytes_total += frame.len() as i64;
            let Some(eth) = parse_eth_header(frame) else {
                self.record_malformed_packet();
                continue;
            };

            match eth.ether_type {
                ETH_TYPE_ARP => {
                    if let Some(arp) = parse_arp_payload(&frame[14..]) {
                        let mut scratch = self.arp_scratch.lock().expect("arp_scratch poisoned");
                        let reply_len = {
                            let mut table = self.arp.lock().expect("arp poisoned");
                            let len = table.on_arp_packet_queued(arp, now_ns, &mut scratch);
                            self.arp_gen.store(table.generation(), Ordering::Release);
                            len
                        };
                        if let Some(len) = reply_len {
                            self.pending_arp_replies
                                .lock()
                                .expect("pending_arp_replies poisoned")
                                .push(&scratch[..len]);
                            self.has_pending_arp.store(true, Ordering::Release);
                        }
                        handled += 1;
                    } else {
                        self.record_malformed_packet();
                    }
                }
                ETH_TYPE_IPV4 => {
                    let ip_slice = &frame[14..];
                    let hdr = match parse_ipv4_header(ip_slice) {
                        Ok(h) => h,
                        Err(Ipv4ParseError::BadChecksum) => {
                            if let Some(ref c) = self.c_checksum_failure {
                                c.increment();
                            }
                            continue;
                        }
                        Err(Ipv4ParseError::Malformed) => {
                            self.record_malformed_packet();
                            continue;
                        }
                    };

                    if hdr.protocol != IP_PROTO_UDP {
                        if let Some(ref c) = self.c_rx_unsupported_protocol {
                            c.increment();
                        }
                        continue;
                    }

                    let payload_in_ip = &ip_slice[hdr.ihl_bytes..hdr.total_len];
                    if hdr.more_fragments || hdr.frag_offset_bytes > 0 {
                        if let Some(ref c) = self.c_fragmented_packets {
                            c.increment();
                        }
                        let mut reasm = self.reassembler.lock().expect("reassembler poisoned");
                        let total_len = match reasm.ingest(&hdr, payload_in_ip, now_ns) {
                            ReassembleOutcome::Pending => continue,
                            ReassembleOutcome::Exceeded => {
                                if let Some(ref c) = self.c_queue_drop_count {
                                    c.increment();
                                }
                                continue;
                            }
                            ReassembleOutcome::Complete(len) => len,
                        };
                        let full_udp_slice = reasm.completed_payload(total_len);
                        let Some((udp_hdr, _)) = parse_udp_header(full_udp_slice) else {
                            self.record_malformed_packet();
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
                            self.record_malformed_packet();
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
                    if let Some(ref c) = self.c_rx_unsupported_ethertype {
                        c.increment();
                    }
                }
            }
        }

        if rx_bytes_total > 0 {
            if let Some(ref c) = self.c_rx_bytes {
                c.get_and_add(rx_bytes_total);
            }
        }

        handled
    }

    #[inline]
    fn dispatch_udp_slice<F>(
        &self,
        hdr: &crate::transport::dpdk::packet::Ipv4Header,
        udp_hdr: &crate::transport::dpdk::packet::UdpHeader,
        full_udp_slice: &[u8],
        bindings: &[PortBinding],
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
                if let Some(ref c) = self.c_checksum_failure {
                    c.increment();
                }
                return 0;
            }
        }

        let udp_payload = &full_udp_slice[8..udp_hdr.length];
        let src_sock = SocketAddrV4::new(hdr.src_ip, udp_hdr.src_port);
        let dst_sock = SocketAddrV4::new(hdr.dst_ip, udp_hdr.dst_port);

        let hdr_type = if udp_payload.len() >= MIN_HEADER_LENGTH {
            let buf = unsafe { aeron_common::concurrent::AtomicBuffer::from_slice(udp_payload) };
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
                if let Some(ref c) = self.c_queue_drop_count {
                    c.increment();
                }
                return 0;
            }
        }
        if let Some(b) = receiver_binding {
            if b.ring.enqueue(dst_sock, src_sock, udp_payload) {
                return 1;
            }
            if let Some(ref c) = self.c_queue_drop_count {
                c.increment();
            }
            return 0;
        }
        if sender_binding.is_some() || forward_control {
            if let Some(ref c) = self.c_rx_sender_discard {
                c.increment();
            }
        } else if let Some(ref c) = self.c_rx_receiver_discard {
            c.increment();
        }
        0
    }

    /// Drains any queued ARP replies on the TX path without heap allocation.
    pub fn flush_pending_arp_replies(&self) -> usize {
        if self.closed.load(Ordering::Acquire) || !self.has_pending_arp.load(Ordering::Acquire) {
            return 0;
        }
        let mut drained = [(0u8, [0u8; 64]); PENDING_ARP_CAP];
        let count = {
            let mut q = self
                .pending_arp_replies
                .lock()
                .expect("pending_arp_replies poisoned");
            let n = q.drain_into(&mut drained);
            self.has_pending_arp.store(false, Ordering::Release);
            n
        };
        let mut sent_total = 0usize;
        for (len, frame) in drained.iter().take(count) {
            let flen = (*len as usize).min(frame.len());
            if flen > 0 && self.port.tx_burst(0, &[&frame[..flen]]) > 0 {
                self.arp.lock().expect("arp poisoned").record_arp_tx();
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
        let prev = self.last_stats_ns.load(Ordering::Acquire);
        if prev != 0 && now_ns.saturating_sub(prev) < MAINT_STATS_INTERVAL_NS {
            return;
        }
        if self
            .last_stats_ns
            .compare_exchange(prev, now_ns, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        if let Some(ref c) = self.c_port_info {
            c.set(i64::from(self.port.is_link_up()));
        }
        if let Some(ref c) = self.c_rx_mempool_available {
            c.set(self.rx_mempool.available() as i64);
        }

        let expired = self
            .reassembler
            .lock()
            .expect("reassembler poisoned")
            .expire_timeouts(now_ns);
        if expired > 0 {
            if let Some(ref c) = self.c_queue_drop_count {
                c.get_and_add(expired as i64);
            }
        }

        let stats = self.port.poll_eth_stats();
        let prev_im = self.prev_imissed.swap(stats.imissed as usize, Ordering::AcqRel) as u64;
        if stats.imissed > prev_im {
            if let Some(ref c) = self.c_missed_packets {
                c.get_and_add((stats.imissed - prev_im) as i64);
            }
        }
        let prev_ie = self.prev_ierrors.swap(stats.ierrors as usize, Ordering::AcqRel) as u64;
        if stats.ierrors > prev_ie {
            if let Some(ref c) = self.c_rx_error {
                c.get_and_add((stats.ierrors - prev_ie) as i64);
            }
        }
        let prev_oe = self.prev_oerrors.swap(stats.oerrors as usize, Ordering::AcqRel) as u64;
        if stats.oerrors > prev_oe {
            if let Some(ref c) = self.c_tx_error {
                c.get_and_add((stats.oerrors - prev_oe) as i64);
            }
        }
        let prev_rn = self.prev_rx_nombuf.swap(stats.rx_nombuf as usize, Ordering::AcqRel) as u64;
        if stats.rx_nombuf > prev_rn {
            if let Some(ref c) = self.c_rx_nobufs {
                c.get_and_add((stats.rx_nombuf - prev_rn) as i64);
            }
        }

        let mut xstats = [XstatEntry::default(); MAX_XSTATS];
        let xcount = self.port.poll_xstats(&mut xstats);
        let xerr_sum: u64 = xstats[..xcount].iter().map(|x| x.value).sum();
        let combined_xstats = stats
            .imissed
            .saturating_add(stats.ierrors)
            .saturating_add(stats.oerrors)
            .saturating_add(stats.rx_nombuf)
            .saturating_add(xerr_sum);
        if let Some(ref c) = self.c_extended_stats {
            c.set(combined_xstats as i64);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_udp_datagram(
        &self,
        local_port: u16,
        tos: u8,
        ttl: u8,
        mtu: usize,
        is_sender: bool,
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

        let mempool = if is_sender {
            &self.tx_sender_mempool
        } else {
            &self.tx_receiver_mempool
        };
        let Some(mbuf_id) = mempool.try_alloc() else {
            return 0;
        };

        if !self.port.is_link_up() {
            if let Some(ref c) = self.c_tx_eagain {
                c.increment();
            }
            mempool.free(mbuf_id);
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
                let mut arp = self.arp.lock().expect("arp poisoned");
                match arp.resolve_or_request_with_expiry(
                    *dest_v4.ip(),
                    now_ns,
                    self.port.as_ref(),
                    arp_scratch,
                ) {
                    Some((m, expiry)) => {
                        let new_gen = arp.generation();
                        self.arp_gen.store(new_gen, Ordering::Release);
                        *last_arp = Some((*dest_v4.ip(), m, expiry, new_gen));
                        m
                    }
                    None => {
                        mempool.free(mbuf_id);
                        return 0;
                    }
                }
            }
        };

        let ip_id = self.next_ip_id.fetch_add(1, Ordering::Relaxed);
        let mut wire_pkts = 0i64;
        let mut wire_bytes = 0i64;
        let mut tx_eagain = false;
        let frags_ok = encode_udp_ipv4_fragments(
            frame_buf,
            max_l2_frame_len,
            dst_mac,
            self.port.mac_addr(),
            self.config.src_ipv4,
            *dest_v4.ip(),
            local_port,
            dest_v4.port(),
            tos,
            ttl,
            ip_id,
            packet,
            |frame| {
                let sent_pkts = self.port.tx_burst(0, &[frame]);
                if sent_pkts == 0 {
                    tx_eagain = true;
                    return false;
                }
                wire_pkts += 1;
                wire_bytes += frame.len() as i64;
                true
            },
        );
        mempool.free(mbuf_id);

        if wire_pkts > 0 {
            if let Some(ref c) = self.c_tx_pkts {
                c.get_and_add(wire_pkts);
            }
            if let Some(ref c) = self.c_tx_bytes {
                c.get_and_add(wire_bytes);
            }
        }
        if frags_ok.is_none() || tx_eagain {
            if tx_eagain {
                if let Some(ref c) = self.c_tx_eagain {
                    c.increment();
                }
            }
            return 0;
        }
        if let Some(c) = bytes_counter {
            c.get_and_add(packet.len() as i64);
        }
        packet.len()
    }
}

pub struct DpdkTransportHandle {
    runtime: Arc<DpdkRuntime>,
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

impl Transport for DpdkTransportHandle {
    fn name(&self) -> &'static str {
        "dpdk"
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
            self.is_sender,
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
        let count = self.ring.drain(RX_BURST_BATCH, |_dest, src, payload| {
            rx_bytes += payload.len() as i64;
            sink(payload, SocketAddr::V4(src));
        });
        if rx_bytes > 0 {
            if let Some(ref c) = self.rx_bytes_counter {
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

impl Drop for DpdkTransportHandle {
    fn drop(&mut self) {
        self.close();
    }
}

pub fn ensure_dpdk_context(ctx: &Context, cfg: &DpdkConfig) -> Result<(usize, usize, usize)> {
    let cores = crate::transport::provider::validate_bypass_context(ctx)?;
    cfg.validate_eal_affinities(cores)?;
    Ok(cores)
}
