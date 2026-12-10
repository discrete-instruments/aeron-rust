use std::net::UdpSocket;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[allow(deprecated)]
use aeron_ats::crypto::{derive_key_32, SessionCipher};
use aeron_client::{Aeron, Context as ClientContext};
use aeron_common::ats::{CipherSuite, KeyAgreementType};
use aeron_common::concurrent::{BusySpinIdleStrategy, IdleStrategy};
use aeron_common::logbuffer::Header;
use aeron_driver::{Context as DriverContext, MediaDriver, ThreadingMode};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("aeron-bench-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    p
}

fn free_udp_port() -> Option<u16> {
    UdpSocket::bind("127.0.0.1:0")
        .ok()
        .and_then(|s| s.local_addr().ok())
        .map(|a| a.port())
}

fn percentile_us(sorted_ns: &[u64], pct: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_ns.len() - 1) as f64) * pct).round() as usize;
    sorted_ns[idx.min(sorted_ns.len() - 1)] as f64 / 1000.0
}

fn bench_ipc_oneway() {
    let dir = temp_dir("ipc_1w");
    let ctx = DriverContext::new()
        .set_aeron_dir(&dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .set_threading_mode(ThreadingMode::Shared)
        .set_ipc_term_buffer_length(1024 * 1024);
    let mut driver = MediaDriver::launch(ctx).expect("launch driver");
    let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(&dir)).expect("connect");
    let mut pub_ = aeron.add_exclusive_publication("aeron:ipc", 1001).expect("add pub");
    let sub = aeron.add_subscription("aeron:ipc", 1001).expect("add sub");

    let dl = Instant::now() + Duration::from_secs(5);
    while (!pub_.is_connected() || !sub.is_connected()) && Instant::now() < dl {
        std::thread::yield_now();
    }

    let payload = [0xABu8; 64];
    let warmup = 5_000usize;
    let count = 50_000usize;
    let mut idle = BusySpinIdleStrategy;

    let mut sent = 0usize;
    let mut recv = 0usize;
    while recv < warmup {
        if sent < warmup && pub_.offer(&payload).is_ok() {
            sent += 1;
        }
        recv += sub.poll(|_, _| {}, 16);
    }

    let start = Instant::now();
    sent = 0;
    recv = 0;
    while recv < count {
        if sent < count && pub_.offer(&payload).is_ok() {
            sent += 1;
        }
        let n = sub.poll(|_, _| {}, 16);
        recv += n;
        if n == 0 {
            idle.idle(0);
        }
    }
    let elapsed_ns = start.elapsed().as_nanos() as f64;
    let ns_per_msg = elapsed_ns / count as f64;
    let mps = (count as f64 * 1e9) / elapsed_ns;
    println!("IPC_64B_ONEWAY: ns_per_msg={ns_per_msg:.1} throughput_msg_per_s={mps:.0}");

    drop(pub_);
    drop(sub);
    drop(aeron);
    driver.close();
}

fn bench_rtt(label: &str, ch_ping: &str, ch_pong: &str, warmup: usize, iters: usize) {
    let dir = temp_dir(label);
    let ctx = DriverContext::new()
        .set_aeron_dir(&dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .set_threading_mode(ThreadingMode::SharedNetwork)
        .set_ipc_term_buffer_length(256 * 1024)
        .set_publication_term_buffer_length(256 * 1024);
    let mut driver = MediaDriver::launch(ctx).expect("launch driver");

    let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(&dir)).expect("connect");
    let mut pub_ping = aeron.add_exclusive_publication(ch_ping, 2001).expect("pub_ping");
    let sub_pong = aeron.add_subscription(ch_pong, 2002).expect("sub_pong");

    let aeron_pong = Aeron::connect(ClientContext::new().set_aeron_dir(&dir)).expect("connect pong");
    let sub_ping = aeron_pong.add_subscription(ch_ping, 2001).expect("sub_ping");
    let mut pub_pong = aeron_pong.add_exclusive_publication(ch_pong, 2002).expect("pub_pong");

    let dl = Instant::now() + Duration::from_secs(5);
    while (!pub_ping.is_connected()
        || !sub_pong.is_connected()
        || !pub_pong.is_connected()
        || !sub_ping.is_connected())
        && Instant::now() < dl
    {
        std::thread::yield_now();
    }
    if !pub_ping.is_connected() || !pub_pong.is_connected() {
        println!("{label}: SKIPPED (not connected - likely sandbox UDP)");
        drop(pub_pong);
        drop(sub_ping);
        drop(aeron_pong);
        drop(pub_ping);
        drop(sub_pong);
        drop(aeron);
        driver.close();
        return;
    }

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_pong = stop.clone();
    let pong_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 64];
        while !stop_pong.load(Ordering::Acquire) {
            let n = sub_ping.poll(
                |data: &[u8], _hdr: &Header| {
                    let len = data.len().min(buf.len());
                    buf[..len].copy_from_slice(&data[..len]);
                    while pub_pong.offer(&buf[..len]).is_err() {
                        if stop_pong.load(Ordering::Acquire) {
                            return;
                        }
                        std::hint::spin_loop();
                    }
                },
                1,
            );
            if n == 0 {
                std::hint::spin_loop();
            }
        }
    });

    let msg = [0xCDu8; 64];
    for _ in 0..warmup {
        while pub_ping.offer(&msg).is_err() {
            std::hint::spin_loop();
        }
        let mut got = false;
        while !got {
            if sub_pong.poll(|_, _| got = true, 1) == 0 {
                std::hint::spin_loop();
            }
        }
    }

    let mut samples_ns = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        while pub_ping.offer(&msg).is_err() {
            std::hint::spin_loop();
        }
        let mut got = false;
        while !got {
            if sub_pong.poll(|_, _| got = true, 1) == 0 {
                std::hint::spin_loop();
            }
        }
        samples_ns.push(t0.elapsed().as_nanos() as u64);
    }

    stop.store(true, Ordering::Release);
    let _ = pong_thread.join();

    samples_ns.sort_unstable();
    println!(
        "{label}: p50={:.2}us p99={:.2}us p99.9={:.2}us",
        percentile_us(&samples_ns, 0.50),
        percentile_us(&samples_ns, 0.99),
        percentile_us(&samples_ns, 0.999)
    );

    drop(pub_ping);
    drop(sub_pong);
    drop(aeron);
    driver.close();
}

#[allow(deprecated)]
fn bench_ats_aead() {
    let key = derive_key_32(
        &[0x42u8; 32],
        b"bench",
        1,
        1,
        KeyAgreementType::HybridSecP384r1MlKem1024,
    );
    let cipher = SessionCipher::new(CipherSuite::Aes256GcmSha384, key);
    let aad = [0x11u8; 32];
    let pt = [0x22u8; 256];
    let mut out = Vec::with_capacity(512);

    for _ in 0..1_000 {
        cipher.encrypt_datagram(&aad, &pt, &mut out).unwrap();
        let dec = cipher.decrypt_datagram(&aad, &out[32..]).unwrap();
        std::hint::black_box(dec);
    }

    let iters = 20_000usize;
    let start = Instant::now();
    for _ in 0..iters {
        cipher.encrypt_datagram(&aad, &pt, &mut out).unwrap();
        let dec = cipher.decrypt_datagram(&aad, &out[32..]).unwrap();
        std::hint::black_box(dec);
    }
    let ns_per_op = start.elapsed().as_nanos() as f64 / iters as f64;
    println!("ATS_AES256GCM_256B_TXRX: ns_per_op={ns_per_op:.1}");
}

fn main() {
    bench_ipc_oneway();
    bench_rtt("IPC_64B_RTT", "aeron:ipc", "aeron:ipc", 500, 5_000);
    if let (Some(p1), Some(p2)) = (free_udp_port(), free_udp_port()) {
        let ch1 = format!("aeron:udp?endpoint=127.0.0.1:{p1}");
        let ch2 = format!("aeron:udp?endpoint=127.0.0.1:{p2}");
        bench_rtt("UDP_64B_RTT", &ch1, &ch2, 200, 2_000);
    }
    bench_ats_aead();
}
