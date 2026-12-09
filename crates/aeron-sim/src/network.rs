use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashSet};

use crate::rng::SimRng;

/// Logical simulation endpoint identifier (e.g. Sender vs Receiver).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EndpointId(pub u32);

/// Packet fault-injection parameters applied per directional link.
#[derive(Debug, Clone, Copy)]
pub struct FaultProfile {
    pub loss_rate: f64,
    pub dup_rate: f64,
    pub base_latency_ns: u64,
    pub jitter_ns: u64,
}

impl Default for FaultProfile {
    fn default() -> Self {
        Self {
            loss_rate: 0.0,
            dup_rate: 0.0,
            base_latency_ns: 1_000,
            jitter_ns: 0,
        }
    }
}

/// Cumulative delivery statistics from [`SimNetwork`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NetworkStats {
    pub sent: u64,
    pub delivered: u64,
    pub dropped_loss: u64,
    pub dropped_partition: u64,
    pub duplicated: u64,
    pub reordered: u64,
}

/// Delivered datagram popped from a [`SimTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveredPacket {
    pub src: EndpointId,
    pub dst: EndpointId,
    pub payload: Vec<u8>,
    pub delivered_at_ns: i64,
}

/// Abstract datagram transport used by deterministic simulation harnesses.
pub trait SimTransport {
    fn send(&mut self, src: EndpointId, dst: EndpointId, payload: Vec<u8>, now_ns: i64);
    fn poll_deliver(&mut self, now_ns: i64) -> Vec<DeliveredPacket>;
    fn is_idle(&self) -> bool;
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct ScheduledPacket {
    deliver_at_ns: i64,
    seq: u64,
    send_order: u64,
    src: EndpointId,
    dst: EndpointId,
    payload: Vec<u8>,
}

impl Ord for ScheduledPacket {
    fn cmp(&self, other: &Self) -> Ordering {
        self.deliver_at_ns
            .cmp(&other.deliver_at_ns)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

impl PartialOrd for ScheduledPacket {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Single-threaded deterministic packet switch supporting seeded loss, duplication, jitter reordering,
/// and asymmetric directional network partitions.
pub struct SimNetwork {
    rng: SimRng,
    profile: FaultProfile,
    queue: BinaryHeap<Reverse<ScheduledPacket>>,
    partitions: HashSet<(EndpointId, EndpointId)>,
    next_seq: u64,
    next_send_order: u64,
    last_delivered_order: u64,
    pub stats: NetworkStats,
}

impl SimNetwork {
    pub fn new(seed: u64, profile: FaultProfile) -> Self {
        Self {
            rng: SimRng::from_seed(seed),
            profile,
            queue: BinaryHeap::new(),
            partitions: HashSet::new(),
            next_seq: 0,
            next_send_order: 0,
            last_delivered_order: 0,
            stats: NetworkStats::default(),
        }
    }

    pub fn set_profile(&mut self, profile: FaultProfile) {
        self.profile = profile;
    }

    pub fn partition(&mut self, src: EndpointId, dst: EndpointId) {
        self.partitions.insert((src, dst));
    }

    pub fn heal(&mut self, src: EndpointId, dst: EndpointId) {
        self.partitions.remove(&(src, dst));
    }

    pub fn heal_all(&mut self) {
        self.partitions.clear();
    }

    fn enqueue_with_jitter(
        &mut self,
        src: EndpointId,
        dst: EndpointId,
        payload: Vec<u8>,
        now_ns: i64,
        send_order: u64,
    ) {
        let jitter = self.rng.gen_range_u64(self.profile.jitter_ns.saturating_add(1));
        let deliver_at_ns = now_ns
            .saturating_add_unsigned(self.profile.base_latency_ns)
            .saturating_add_unsigned(jitter);
        let seq = self.next_seq;
        self.next_seq += 1;
        self.queue.push(Reverse(ScheduledPacket {
            deliver_at_ns,
            seq,
            send_order,
            src,
            dst,
            payload,
        }));
    }
}

impl SimTransport for SimNetwork {
    fn send(&mut self, src: EndpointId, dst: EndpointId, payload: Vec<u8>, now_ns: i64) {
        self.stats.sent += 1;
        if self.partitions.contains(&(src, dst)) {
            self.stats.dropped_partition += 1;
            return;
        }
        if self.rng.chance(self.profile.loss_rate) {
            self.stats.dropped_loss += 1;
            return;
        }
        let order = self.next_send_order;
        self.next_send_order += 1;
        self.enqueue_with_jitter(src, dst, payload.clone(), now_ns, order);
        if self.rng.chance(self.profile.dup_rate) {
            self.stats.duplicated += 1;
            self.enqueue_with_jitter(src, dst, payload, now_ns, order);
        }
    }

    fn poll_deliver(&mut self, now_ns: i64) -> Vec<DeliveredPacket> {
        let mut out = Vec::new();
        while let Some(Reverse(top)) = self.queue.peek() {
            if top.deliver_at_ns > now_ns {
                break;
            }
            let Reverse(pkt) = self.queue.pop().unwrap();
            if pkt.send_order < self.last_delivered_order {
                self.stats.reordered += 1;
            }
            self.last_delivered_order = self.last_delivered_order.max(pkt.send_order);
            self.stats.delivered += 1;
            out.push(DeliveredPacket {
                src: pkt.src,
                dst: pkt.dst,
                payload: pkt.payload,
                delivered_at_ns: pkt.deliver_at_ns,
            });
        }
        out
    }

    fn is_idle(&self) -> bool {
        self.queue.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huge_latency_and_jitter_saturate_without_negative_wrap() {
        let mut net = SimNetwork::new(
            42,
            FaultProfile {
                base_latency_ns: u64::MAX,
                jitter_ns: 1000,
                loss_rate: 0.0,
                dup_rate: 0.0,
            },
        );
        net.send(EndpointId(0), EndpointId(1), vec![1, 2, 3], 1_000_000);
        assert!(net.poll_deliver(1_000_000).is_empty());
        let delivered = net.poll_deliver(i64::MAX);
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].delivered_at_ns, i64::MAX);
    }
}
