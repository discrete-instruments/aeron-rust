use std::process::Command;

use aeron_benchmarks::HdrHistogram;

#[test]
fn hdr_histogram_percentiles_and_coordinated_omission() {
    let mut hist = HdrHistogram::new();
    for v in 1..=1000u64 {
        hist.record_value(v * 100);
    }
    assert_eq!(hist.total_count(), 1000);
    assert_eq!(hist.min(), 100);
    assert_eq!(hist.max(), 100_000);

    let p50 = hist.value_at_percentile(50.0);
    let p99 = hist.value_at_percentile(99.0);
    let p999 = hist.value_at_percentile(99.9);
    assert!((49_500..=50_500).contains(&p50), "p50={p50}");
    assert!((98_000..=99_600).contains(&p99), "p99={p99}");
    assert!((99_000..=100_000).contains(&p999), "p999={p999}");

    // Coordinated omission backfill: 100ms stall at 10ms expected interval backfills 9 samples.
    let mut co = HdrHistogram::new();
    co.record_corrected_value(100_000_000, 10_000_000);
    assert_eq!(co.total_count(), 10);
    assert_eq!(co.min(), 10_000_000);
    assert_eq!(co.max(), 100_000_000);
}

#[test]
fn benchmark_binaries_quick_smoke() {
    for (name, bin) in [
        ("bench-ping-pong", env!("CARGO_BIN_EXE_bench-ping-pong")),
        ("bench-ipc-throughput", env!("CARGO_BIN_EXE_bench-ipc-throughput")),
        ("bench-streaming-publisher", env!("CARGO_BIN_EXE_bench-streaming-publisher")),
    ] {
        let out = Command::new(bin).arg("--quick").output().unwrap();
        assert!(
            out.status.success(),
            "{name} --quick failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("msgs/s") && stdout.contains("p99="),
            "{name} unexpected output: {stdout}"
        );
    }

    for (name, bin) in [
        ("bench-basic-publisher", env!("CARGO_BIN_EXE_bench-basic-publisher")),
        ("bench-basic-subscriber", env!("CARGO_BIN_EXE_bench-basic-subscriber")),
    ] {
        let ver = Command::new(bin).arg("--version").output().unwrap();
        assert!(ver.status.success(), "{name} --version failed");
        let help = Command::new(bin).arg("--help").output().unwrap();
        assert!(help.status.success(), "{name} --help failed");
    }
}
