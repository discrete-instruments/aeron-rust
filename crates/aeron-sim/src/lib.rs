pub mod clock;
pub mod harness;
pub mod network;
pub mod rng;

pub use clock::SimClock;
pub use harness::{SimStreamConfig, SimulatedStream, StreamTrace};
pub use network::{DeliveredPacket, EndpointId, FaultProfile, NetworkStats, SimNetwork, SimTransport};
pub use rng::SimRng;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miri_friendly_stream_recovers_under_loss_and_duplication() {
        let mut sim = SimulatedStream::new(SimStreamConfig {
            seed: 42,
            term_length: 64 * 1024,
            mtu_length: 1408,
            receiver_window: 32 * 1024,
            use_cubic: false,
            fault_profile: FaultProfile {
                loss_rate: 0.15,
                dup_rate: 0.10,
                base_latency_ns: 1_000,
                jitter_ns: 2_000,
            },
            ..Default::default()
        })
        .unwrap();

        let mut received = Vec::new();
        for i in 0u32..40 {
            let payload = format!("msg-{i:04}").into_bytes();
            let mut spins = 0usize;
            while sim.offer(&payload).is_err() {
                spins += 1;
                assert!(
                    spins <= 50_000,
                    "offer backpressured forever: {:?}",
                    sim.trace()
                );
                sim.step(1_000);
                received.extend(sim.poll_subscriber(64));
            }
            sim.step(500);
            received.extend(sim.poll_subscriber(64));
        }
        for _ in 0..200 {
            if received.len() == 40 {
                break;
            }
            sim.step(1_000);
            received.extend(sim.poll_subscriber(64));
        }
        assert_eq!(received.len(), 40);
        for (i, msg) in received.iter().enumerate() {
            assert_eq!(*msg, format!("msg-{i:04}").into_bytes());
        }
    }
}
