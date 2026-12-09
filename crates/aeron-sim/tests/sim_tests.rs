use aeron_common::error::OfferError;
use aeron_sim::{FaultProfile, SimStreamConfig, SimulatedStream, StreamTrace};

fn run_seed(seed: u64, count: usize, profile: FaultProfile) -> (StreamTrace, Vec<Vec<u8>>) {
    let mut sim = SimulatedStream::new(SimStreamConfig {
        seed,
        term_length: 64 * 1024,
        mtu_length: 1408,
        receiver_window: 32 * 1024,
        use_cubic: true,
        fault_profile: profile,
        ..Default::default()
    })
    .unwrap();

    let mut received = Vec::with_capacity(count);
    for i in 0..count {
        let mut msg = vec![(i & 0xFF) as u8; if i % 7 == 0 { 2200 } else { 512 }];
        let tag = (i as u32).to_le_bytes();
        msg[..4].copy_from_slice(&tag);
        let mut spins = 0usize;
        while sim.offer(&msg).is_err() {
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
    for _ in 0..2_000 {
        if received.len() == count && sim.trace().sender_position == sim.trace().sender_append_pos {
            break;
        }
        sim.step(1_000);
        received.extend(sim.poll_subscriber(64));
    }
    (sim.trace(), received)
}

#[test]
fn sim_01_identical_seed_produces_identical_trace() {
    let profile = FaultProfile {
        loss_rate: 0.15,
        dup_rate: 0.10,
        base_latency_ns: 1_000,
        jitter_ns: 4_000,
    };
    let (t1, m1) = run_seed(0xDEAD_BEEF_CAFE_0001, 150, profile);
    let (t2, m2) = run_seed(0xDEAD_BEEF_CAFE_0001, 150, profile);
    assert_eq!(t1, t2);
    assert_eq!(m1, m2);
    assert_eq!(m1.len(), 150);
}

#[test]
fn sim_02_loss_reordering_duplication_full_recovery_across_10_seeds() {
    let profile = FaultProfile {
        loss_rate: 0.15,
        dup_rate: 0.10,
        base_latency_ns: 1_000,
        jitter_ns: 5_000,
    };
    let count = 240; // spans >2 term rotations on 64K terms with mixed/fragmented payloads
    for seed in 1u64..=10 {
        let (trace, msgs) = run_seed(seed * 7919, count, profile);
        assert_eq!(msgs.len(), count, "seed={seed} dropped messages: {trace:?}");
        for (i, msg) in msgs.iter().enumerate() {
            let expected_len = if i % 7 == 0 { 2200 } else { 512 };
            assert_eq!(msg.len(), expected_len);
            assert_eq!(&msg[..4], &(i as u32).to_le_bytes());
        }
    }
}

#[test]
fn sim_03_asymmetric_partition_and_heal_recovers_stream() {
    let mut sim = SimulatedStream::new(SimStreamConfig {
        seed: 99,
        fault_profile: FaultProfile {
            loss_rate: 0.0,
            dup_rate: 0.0,
            base_latency_ns: 1_000,
            jitter_ns: 0,
        },
        ..Default::default()
    })
    .unwrap();

    // Send initial batch cleanly
    for i in 0u32..10 {
        sim.offer(&i.to_le_bytes()).unwrap();
        sim.step(1_000);
    }
    sim.step(1_000);
    let mut rx = sim.poll_subscriber(64);
    assert_eq!(rx.len(), 10);

    // Cut data path Sender -> Receiver only (asymmetric partition)
    sim.partition_data(true);
    for i in 10u32..25 {
        sim.offer(&i.to_le_bytes()).unwrap();
        sim.step(1_000);
    }
    assert_eq!(sim.poll_subscriber(64).len(), 0);
    assert!(sim.trace().net_stats.dropped_partition > 0);

    // Heal partition -> Receiver heartbeat triggers gap detection -> NAK -> Retransmit
    sim.partition_data(false);
    for _ in 0..500 {
        sim.step(2_000);
        rx.extend(sim.poll_subscriber(64));
        if rx.len() == 25 {
            break;
        }
    }
    assert_eq!(rx.len(), 25);
    for (i, payload) in rx.iter().enumerate() {
        assert_eq!(payload.as_slice(), &(i as u32).to_le_bytes());
    }
}

#[test]
fn sim_04_slow_consumer_backpressure_and_cubic_cc() {
    let mut sim = SimulatedStream::new(SimStreamConfig {
        seed: 777,
        term_length: 64 * 1024,
        mtu_length: 1408,
        receiver_window: 8 * 1024,
        use_cubic: true,
        fault_profile: FaultProfile::default(),
        ..Default::default()
    })
    .unwrap();

    // Pause subscriber so consumption position stops moving -> backpressure must occur
    sim.pause_subscriber(true);
    let chunk = [0xABu8; 1024];
    let mut accepted = 0usize;
    let mut saw_back_pressure = false;
    for _ in 0..100 {
        match sim.offer(&chunk) {
            Ok(_) => {
                accepted += 1;
                sim.step(500);
            }
            Err(OfferError::BackPressured) => {
                saw_back_pressure = true;
                break;
            }
            Err(other) => panic!("unexpected offer error: {other:?}"),
        }
    }
    assert!(saw_back_pressure, "expected BackPressured while subscriber paused");
    assert!(accepted > 0);

    // Resume subscriber and verify stream drains completely
    sim.pause_subscriber(false);
    let mut drained = Vec::new();
    for _ in 0..500 {
        sim.step(1_000);
        drained.extend(sim.poll_subscriber(64));
        if drained.len() == accepted {
            break;
        }
    }
    assert_eq!(drained.len(), accepted);
}

#[test]
fn sim_05_term_id_wraparound_and_virtual_clock_liveness_timeout() {
    let mut sim = SimulatedStream::new(SimStreamConfig {
        seed: 555,
        initial_term_id: i32::MAX - 1,
        term_length: 64 * 1024,
        mtu_length: 1408,
        receiver_window: 32 * 1024,
        use_cubic: false,
        fault_profile: FaultProfile {
            loss_rate: 0.05,
            dup_rate: 0.05,
            base_latency_ns: 1_000,
            jitter_ns: 1_000,
        },
        ..Default::default()
    })
    .unwrap();

    let count = 200usize; // > 3 * 64KB = crosses i32::MAX -> i32::MIN -> i32::MIN + 1
    let mut rx = Vec::with_capacity(count);
    let payload_template = vec![0xCDu8; 1024];
    for i in 0..count {
        let mut msg = payload_template.clone();
        msg[..4].copy_from_slice(&(i as u32).to_le_bytes());
        let mut spins = 0usize;
        while sim.offer(&msg).is_err() {
            spins += 1;
            assert!(
                spins <= 50_000,
                "offer backpressured forever: {:?}",
                sim.trace()
            );
            sim.step(1_000);
            rx.extend(sim.poll_subscriber(64));
        }
        sim.step(500);
        rx.extend(sim.poll_subscriber(64));
    }
    for _ in 0..1_000 {
        if rx.len() == count {
            break;
        }
        sim.step(1_000);
        rx.extend(sim.poll_subscriber(64));
    }
    assert_eq!(rx.len(), count);
    for (i, msg) in rx.iter().enumerate() {
        assert_eq!(&msg[..4], &(i as u32).to_le_bytes());
    }

    // Virtual-clock MarkFile liveness timeout without any thread::sleep
    let hb = sim.clock().nano_time();
    assert!(!sim.check_liveness_timeout(hb, 5_000_000_000));
    sim.clock().advance_ns(5_000_000_001);
    assert!(sim.check_liveness_timeout(hb, 5_000_000_000));
}
