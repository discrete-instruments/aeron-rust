use std::net::SocketAddr;

use aeron_common::concurrent::{AtomicCounter, CountersManager};
use aeron_common::counters::{
    DPDK_ARP_MISS_TYPE_ID, DPDK_BYTES_TYPE_ID, DPDK_CHECKSUM_FAILURE_TYPE_ID, DPDK_ERROR_TYPE_ID,
    DPDK_EXTENDED_STATS_TYPE_ID, DPDK_FRAGMENTED_PACKETS_TYPE_ID, DPDK_MEMPOOL_AVAILABLE_TYPE_ID,
    DPDK_MISSED_PACKETS_TYPE_ID, DPDK_NOBUFS_TYPE_ID, DPDK_PKTS_TYPE_ID, DPDK_POLLER_TYPE_ID,
    DPDK_PORT_INFO_TYPE_ID, DPDK_QUEUE_DROP_COUNT_TYPE_ID, DPDK_RX_RECEIVER_DISCARD_TYPE_ID,
    DPDK_RX_SENDER_DISCARD_TYPE_ID, DPDK_RX_UNSUPPORTED_ETHERNET_TYPE_TYPE_ID,
    DPDK_RX_UNSUPPORTED_PROTOCOL_TYPE_ID, DPDK_TRANSPORT_TYPE_ID, DPDK_TX_EAGAIN_TYPE_ID,
};

use crate::transport::dpdk::config::{format_mac, DpdkConfig};
use crate::transport::provider::CounterAlloc;

/// All DPDK driver counters matching `docs/extensions/02-transport-kernel-bypass-dpdk.md` §5 (`75..=79, 82..=95`).
///
/// Counter type IDs `80` and `81` are intentionally absent.
pub struct DpdkCounters {
    pub port_info: Option<AtomicCounter>,
    pub tx_nobufs: Option<AtomicCounter>,
    pub rx_nobufs: Option<AtomicCounter>,
    pub tx_eagain: Option<AtomicCounter>,
    pub tx_error: Option<AtomicCounter>,
    pub rx_error: Option<AtomicCounter>,
    pub tx_pkts: Option<AtomicCounter>,
    pub rx_pkts: Option<AtomicCounter>,
    pub tx_bytes: Option<AtomicCounter>,
    pub rx_bytes: Option<AtomicCounter>,
    pub missed_packets: Option<AtomicCounter>,
    pub arp_miss: Option<AtomicCounter>,
    pub rx_sender_discard: Option<AtomicCounter>,
    pub poller: Option<AtomicCounter>,
    pub queue_drop_count: Option<AtomicCounter>,
    pub checksum_failure: Option<AtomicCounter>,
    pub fragmented_packets: Option<AtomicCounter>,
    pub rx_mempool_available: Option<AtomicCounter>,
    pub tx_sender_mempool_available: Option<AtomicCounter>,
    pub tx_receiver_mempool_available: Option<AtomicCounter>,
    pub extended_stats: Option<AtomicCounter>,
    pub rx_unsupported_ethertype: Option<AtomicCounter>,
    pub rx_unsupported_protocol: Option<AtomicCounter>,
    pub rx_receiver_discard: Option<AtomicCounter>,
    alloc: CounterAlloc,
}

impl DpdkCounters {
    pub fn allocate(
        cm: &mut CountersManager,
        cfg: &DpdkConfig,
        mac: [u8; 6],
        effective_rx_q: u16,
        effective_tx_q: u16,
        effective_mtu: usize,
        link_up: bool,
    ) -> Self {
        let mut alloc = CounterAlloc::new();
        let port = cfg.port_id;
        let port_key = port.to_le_bytes();

        let port_info_label = format!(
            "DPDK - local: {}/{} rx: 1/{} tx: 1/{} {}",
            cfg.src_ipv4,
            format_mac(mac),
            effective_rx_q,
            effective_tx_q,
            effective_mtu
        );
        let port_info =
            alloc.alloc_or_degrade(cm, DPDK_PORT_INFO_TYPE_ID, &port_key, &port_info_label);
        if let Some(ref c) = port_info {
            c.set(i64::from(link_up));
        }

        let p = cfg.port_id;
        let tx_nobufs = alloc.alloc_or_degrade(
            cm,
            DPDK_NOBUFS_TYPE_ID,
            &port_key,
            &format!("DPDK TX no buffers (port {p})"),
        );
        let rx_nobufs = alloc.alloc_or_degrade(
            cm,
            DPDK_NOBUFS_TYPE_ID,
            &port_key,
            &format!("DPDK RX no buffers (port {p})"),
        );
        let tx_eagain = alloc.alloc_or_degrade(
            cm,
            DPDK_TX_EAGAIN_TYPE_ID,
            &port_key,
            &format!("DPDK TX EAGAIN (port {p})"),
        );
        let tx_error = alloc.alloc_or_degrade(
            cm,
            DPDK_ERROR_TYPE_ID,
            &port_key,
            &format!("DPDK TX ERROR (port {p})"),
        );
        let rx_error = alloc.alloc_or_degrade(
            cm,
            DPDK_ERROR_TYPE_ID,
            &port_key,
            &format!("DPDK RX ERROR (port {p})"),
        );
        let tx_pkts = alloc.alloc_or_degrade(
            cm,
            DPDK_PKTS_TYPE_ID,
            &port_key,
            &format!("DPDK TX packets (port {p})"),
        );
        let rx_pkts = alloc.alloc_or_degrade(
            cm,
            DPDK_PKTS_TYPE_ID,
            &port_key,
            &format!("DPDK RX packets (port {p})"),
        );
        let tx_bytes = alloc.alloc_or_degrade(
            cm,
            DPDK_BYTES_TYPE_ID,
            &port_key,
            &format!("DPDK TX Bytes (port {p})"),
        );
        let rx_bytes = alloc.alloc_or_degrade(
            cm,
            DPDK_BYTES_TYPE_ID,
            &port_key,
            &format!("DPDK RX Bytes (port {p})"),
        );
        let missed_packets = alloc.alloc_or_degrade(
            cm,
            DPDK_MISSED_PACKETS_TYPE_ID,
            &port_key,
            &format!("DPDK RX Missed (port {p})"),
        );
        let arp_miss = alloc.alloc_or_degrade(
            cm,
            DPDK_ARP_MISS_TYPE_ID,
            &port_key,
            &format!("DPDK ARP Misses (port {p})"),
        );
        let rx_sender_discard = alloc.alloc_or_degrade(
            cm,
            DPDK_RX_SENDER_DISCARD_TYPE_ID,
            &port_key,
            &format!("DPDK RX Sender DISCARD (port {p})"),
        );
        let poller = alloc.alloc_or_degrade(
            cm,
            DPDK_POLLER_TYPE_ID,
            &port_key,
            &format!("DPDK poll count {p}"),
        );
        let queue_drop_count = alloc.alloc_or_degrade(
            cm,
            DPDK_QUEUE_DROP_COUNT_TYPE_ID,
            &port_key,
            &format!("DPDK RX Sender Queue Drop (port {p})"),
        );
        let checksum_failure = alloc.alloc_or_degrade(
            cm,
            DPDK_CHECKSUM_FAILURE_TYPE_ID,
            &port_key,
            &format!("DPDK Checksum Failures (port {p})"),
        );
        let fragmented_packets = alloc.alloc_or_degrade(
            cm,
            DPDK_FRAGMENTED_PACKETS_TYPE_ID,
            &port_key,
            &format!("DPDK Fragmented Packets (port {p})"),
        );
        let rx_mempool_available = alloc.alloc_or_degrade(
            cm,
            DPDK_MEMPOOL_AVAILABLE_TYPE_ID,
            &port_key,
            &format!("DPDK RX Mempool Available (port {p})"),
        );
        let tx_sender_mempool_available = alloc.alloc_or_degrade(
            cm,
            DPDK_MEMPOOL_AVAILABLE_TYPE_ID,
            &port_key,
            &format!("DPDK TX Sender Mempool Available (port {p})"),
        );
        let tx_receiver_mempool_available = alloc.alloc_or_degrade(
            cm,
            DPDK_MEMPOOL_AVAILABLE_TYPE_ID,
            &port_key,
            &format!("DPDK TX Receiver Mempool Available (port {p})"),
        );
        for c in [
            &rx_mempool_available,
            &tx_sender_mempool_available,
            &tx_receiver_mempool_available,
        ]
        .into_iter()
        .flatten()
        {
            c.set(cfg.mbuf_pool_size as i64);
        }
        let extended_stats = alloc.alloc_or_degrade(
            cm,
            DPDK_EXTENDED_STATS_TYPE_ID,
            &port_key,
            &format!("DPDK xstats (port {p})"),
        );
        let rx_unsupported_ethertype = alloc.alloc_or_degrade(
            cm,
            DPDK_RX_UNSUPPORTED_ETHERNET_TYPE_TYPE_ID,
            &port_key,
            &format!("DPDK RX Unsupported Ethernet Type (port {p})"),
        );
        let rx_unsupported_protocol = alloc.alloc_or_degrade(
            cm,
            DPDK_RX_UNSUPPORTED_PROTOCOL_TYPE_ID,
            &port_key,
            &format!("DPDK RX Unsupported Protocol (port {p})"),
        );
        let rx_receiver_discard = alloc.alloc_or_degrade(
            cm,
            DPDK_RX_RECEIVER_DISCARD_TYPE_ID,
            &port_key,
            &format!("DPDK RX Receiver DISCARD (port {p})"),
        );

        Self {
            port_info,
            tx_nobufs,
            rx_nobufs,
            tx_eagain,
            tx_error,
            rx_error,
            tx_pkts,
            rx_pkts,
            tx_bytes,
            rx_bytes,
            missed_packets,
            arp_miss,
            rx_sender_discard,
            poller,
            queue_drop_count,
            checksum_failure,
            fragmented_packets,
            rx_mempool_available,
            tx_sender_mempool_available,
            tx_receiver_mempool_available,
            extended_stats,
            rx_unsupported_ethertype,
            rx_unsupported_protocol,
            rx_receiver_discard,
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
        let label = format_transport_label(role, bind_addr, ttl, affinity);
        let key = format!("{role}:{bind_addr}");
        let counter =
            self.alloc
                .alloc_or_degrade(cm, DPDK_TRANSPORT_TYPE_ID, key.as_bytes(), &label);
        if let Some(ref c) = counter {
            c.set(1);
        }
        counter
    }

    #[inline]
    pub fn is_degraded(&self) -> bool {
        self.alloc.is_degraded()
    }

    pub fn allocated_ids(&self) -> &[i32] {
        self.alloc.allocated_ids()
    }

    pub fn release_all(&mut self, cm: &mut CountersManager) {
        self.alloc.free_all(cm);
    }
}

pub fn format_transport_label(
    role: &str,
    bind_addr: SocketAddr,
    ttl: u8,
    affinity: Option<usize>,
) -> String {
    let aff_str = affinity
        .map(|c| c.to_string())
        .unwrap_or_else(|| "none".to_string());
    format!("DPDK transport: {role} bind {bind_addr} ttl {ttl} affinity={aff_str}")
}
