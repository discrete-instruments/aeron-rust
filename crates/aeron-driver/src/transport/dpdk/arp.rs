use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};

use aeron_common::concurrent::AtomicCounter;

use crate::transport::dpdk::config::StaticMacOverride;
use crate::transport::dpdk::packet::{encode_arp_frame, ArpPacket, ARP_OP_REPLY, ARP_OP_REQUEST};
use crate::transport::dpdk::port::DpdkPort;

pub const ARP_TABLE_CAPACITY: usize = 256;
const ARP_BROADCAST_MAC: [u8; 6] = [0xFF; 6];
const ARP_RETRY_NS: i64 = 1_000_000_000;

#[derive(Clone, Copy)]
struct ArpEntry {
    in_use: bool,
    is_static: bool,
    ip: Ipv4Addr,
    mac: [u8; 6],
    resolved: bool,
    updated_ns: i64,
    last_req_ns: i64,
    miss_counted: bool,
}

impl Default for ArpEntry {
    fn default() -> Self {
        Self {
            in_use: false,
            is_static: false,
            ip: Ipv4Addr::UNSPECIFIED,
            mac: [0u8; 6],
            resolved: false,
            updated_ns: 0,
            last_req_ns: 0,
            miss_counted: false,
        }
    }
}

/// Fixed-capacity allocation-free ARP cache and next-hop resolver (`84` tx / `85` miss / `86` rx).
pub struct ArpTable {
    src_ip: Ipv4Addr,
    gateway_ip: Option<Ipv4Addr>,
    subnet_mask: Ipv4Addr,
    src_mac: [u8; 6],
    timeout_ns: i64,
    entries: Vec<ArpEntry>,
    generation: AtomicU64,
    arp_tx_counter: Option<AtomicCounter>,
    arp_miss_counter: Option<AtomicCounter>,
    arp_rx_counter: Option<AtomicCounter>,
}

impl ArpTable {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        src_ip: Ipv4Addr,
        gateway_ip: Option<Ipv4Addr>,
        subnet_mask: Ipv4Addr,
        src_mac: [u8; 6],
        timeout_ms: u64,
        overrides: &[StaticMacOverride],
        arp_tx_counter: Option<AtomicCounter>,
        arp_miss_counter: Option<AtomicCounter>,
        arp_rx_counter: Option<AtomicCounter>,
    ) -> Self {
        let mut entries = Vec::with_capacity(ARP_TABLE_CAPACITY);
        entries.resize_with(ARP_TABLE_CAPACITY, ArpEntry::default);
        let mut table = Self {
            src_ip,
            gateway_ip,
            subnet_mask,
            src_mac,
            timeout_ns: (timeout_ms as i64).saturating_mul(1_000_000),
            entries,
            generation: AtomicU64::new(1),
            arp_tx_counter,
            arp_miss_counter,
            arp_rx_counter,
        };
        for ov in overrides {
            table.insert_static(ov.ip, ov.mac);
        }
        table
    }

    pub fn insert_static(&mut self, ip: Ipv4Addr, mac: [u8; 6]) {
        self.upsert_resolved(ip, mac, 0, true);
    }

    pub fn insert_dynamic(&mut self, ip: Ipv4Addr, mac: [u8; 6], now_ns: i64) {
        self.upsert_resolved(ip, mac, now_ns, false);
    }

    #[inline]
    pub fn next_hop(&self, dst_ip: Ipv4Addr) -> Ipv4Addr {
        let mask = u32::from(self.subnet_mask);
        if (u32::from(dst_ip) & mask) == (u32::from(self.src_ip) & mask) {
            dst_ip
        } else {
            self.gateway_ip.unwrap_or(dst_ip)
        }
    }

    /// Resolves `dst_ip` to a destination MAC without heap allocation.
    ///
    /// On cache miss, sends a non-blocking ARP request (throttled per target), increments
    /// `85` (`DPDK_ARP_MISS_TYPE_ID`) once for that pending miss, and returns `None`.
    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn resolve_or_request(
        &mut self,
        dst_ip: Ipv4Addr,
        now_ns: i64,
        port: &dyn DpdkPort,
        scratch: &mut [u8],
    ) -> Option<[u8; 6]> {
        self.resolve_or_request_with_expiry(dst_ip, now_ns, port, scratch)
            .map(|(mac, _)| mac)
    }

    pub fn resolve_or_request_with_expiry(
        &mut self,
        dst_ip: Ipv4Addr,
        now_ns: i64,
        port: &dyn DpdkPort,
        scratch: &mut [u8],
    ) -> Option<([u8; 6], i64)> {
        if dst_ip == self.src_ip {
            return Some((self.src_mac, i64::MAX));
        }
        let target_ip = self.next_hop(dst_ip);
        if target_ip == self.src_ip {
            return Some((self.src_mac, i64::MAX));
        }

        if let Some(idx) = self.find_index(target_ip) {
            let entry = self.entries[idx];
            let expired = !entry.is_static
                && entry.resolved
                && self.timeout_ns > 0
                && now_ns.saturating_sub(entry.updated_ns) > self.timeout_ns;
            if entry.resolved && !expired {
                let expiry = if entry.is_static || self.timeout_ns <= 0 {
                    i64::MAX
                } else {
                    entry.updated_ns.saturating_add(self.timeout_ns)
                };
                return Some((entry.mac, expiry));
            }
            if !entry.miss_counted {
                if let Some(ref c) = self.arp_miss_counter {
                    c.increment();
                }
                self.entries[idx].miss_counted = true;
            }
            if now_ns.saturating_sub(entry.last_req_ns) >= ARP_RETRY_NS {
                self.send_arp_request(target_ip, port, scratch);
                self.entries[idx].last_req_ns = now_ns;
            }
            return None;
        }

        // First miss for this target IP.
        if let Some(ref c) = self.arp_miss_counter {
            c.increment();
        }
        self.send_arp_request(target_ip, port, scratch);
        if let Some(slot) = self.alloc_slot() {
            self.entries[slot] = ArpEntry {
                in_use: true,
                is_static: false,
                ip: target_ip,
                mac: [0u8; 6],
                resolved: false,
                updated_ns: now_ns,
                last_req_ns: now_ns,
                miss_counted: true,
            };
        }
        None
    }

    /// Handles an incoming Ethernet ARP packet (`86` rx) and writes any ARP reply frame into
    /// `reply_out` for TX-side transmission without touching TX queues from the RX thread.
    pub fn on_arp_packet_queued(
        &mut self,
        arp: ArpPacket,
        now_ns: i64,
        reply_out: &mut [u8],
    ) -> Option<usize> {
        if let Some(ref c) = self.arp_rx_counter {
            c.increment();
        }
        if !(arp.oper == ARP_OP_REQUEST || arp.oper == ARP_OP_REPLY)
            || !crate::transport::l2::is_valid_unicast_mac(&arp.sha)
            || !crate::transport::l2::is_valid_arp_peer_ip(arp.spa, self.src_ip)
        {
            return None;
        }
        let solicited = match arp.oper {
            ARP_OP_REQUEST => arp.tpa == self.src_ip,
            ARP_OP_REPLY => arp.tpa == self.src_ip && self.find_index(arp.spa).is_some(),
            _ => false,
        };
        if solicited {
            self.upsert_resolved(arp.spa, arp.sha, now_ns, false);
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

    /// Handles an incoming Ethernet ARP packet (`86` rx, and `84` tx on request reply).
    pub fn on_arp_packet(&mut self, arp: ArpPacket, now_ns: i64, port: &dyn DpdkPort, scratch: &mut [u8]) {
        if let Some(len) = self.on_arp_packet_queued(arp, now_ns, scratch) {
            if port.tx_burst(0, &[&scratch[..len]]) > 0 {
                if let Some(ref c) = self.arp_tx_counter {
                    c.increment();
                }
            }
        }
    }

    pub fn record_arp_tx(&self) {
        if let Some(ref c) = self.arp_tx_counter {
            c.increment();
        }
    }

    pub fn lookup(&self, ip: Ipv4Addr) -> Option<[u8; 6]> {
        self.find_index(ip)
            .and_then(|idx| self.entries[idx].resolved.then_some(self.entries[idx].mac))
    }

    pub fn send_gratuitous_or_request(&self, target_ip: Ipv4Addr, port: &dyn DpdkPort, scratch: &mut [u8]) -> bool {
        self.send_arp_request(target_ip, port, scratch)
    }

    fn send_arp_request(&self, target_ip: Ipv4Addr, port: &dyn DpdkPort, scratch: &mut [u8]) -> bool {
        let req = ArpPacket {
            oper: ARP_OP_REQUEST,
            sha: self.src_mac,
            spa: self.src_ip,
            tha: [0u8; 6],
            tpa: target_ip,
        };
        if let Some(len) = encode_arp_frame(scratch, ARP_BROADCAST_MAC, self.src_mac, req) {
            if port.tx_burst(0, &[&scratch[..len]]) > 0 {
                if let Some(ref c) = self.arp_tx_counter {
                    c.increment();
                }
                return true;
            }
        }
        false
    }

    fn find_index(&self, ip: Ipv4Addr) -> Option<usize> {
        self.entries
            .iter()
            .position(|e| e.in_use && e.ip == ip)
    }

    fn alloc_slot(&mut self) -> Option<usize> {
        if let Some(pos) = self.entries.iter().position(|e| !e.in_use) {
            return Some(pos);
        }
        // Evict oldest dynamic entry if full.
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.in_use && !e.is_static)
            .min_by_key(|(_, e)| e.updated_ns)
            .map(|(idx, _)| idx)
    }

    fn upsert_resolved(&mut self, ip: Ipv4Addr, mac: [u8; 6], now_ns: i64, is_static: bool) {
        if let Some(idx) = self.find_index(ip) {
            if self.entries[idx].is_static && !is_static {
                return;
            }
            self.entries[idx].mac = mac;
            self.entries[idx].resolved = true;
            self.entries[idx].updated_ns = now_ns;
            self.entries[idx].miss_counted = false;
            if is_static {
                self.entries[idx].is_static = true;
            }
            self.generation.fetch_add(1, Ordering::Release);
            return;
        }
        if let Some(idx) = self.alloc_slot() {
            self.entries[idx] = ArpEntry {
                in_use: true,
                is_static,
                ip,
                mac,
                resolved: true,
                updated_ns: now_ns,
                last_req_ns: now_ns,
                miss_counted: false,
            };
            self.generation.fetch_add(1, Ordering::Release);
        }
    }
}
