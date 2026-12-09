use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aeron_client::{Aeron, Context as ClientContext};
use aeron_common::clock::SystemEpochClock;
use aeron_common::concurrent::error_log::DistinctErrorLog;
use aeron_common::concurrent::AtomicCounter;
use aeron_common::counters::SYSTEM_COUNTER_ID_AERON_VERSION;
use aeron_common::mapped_file::MappedFile;
use aeron_driver::loss_report::LossReport;
use aeron_driver::{Context as DriverContext, MediaDriver, ThreadingMode};
use aeron_tools::{
    compute_backlogs, inspect_cnc, parse_tool_cli_args, read_counters, read_errors,
    read_loss_report,
};

static SEQ: AtomicUsize = AtomicUsize::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("aeron_tools_{prefix}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn cli_flag_parsing_variants() {
    let args = vec![
        "-Daeron.dir=/tmp/demo".to_string(),
        "--json".to_string(),
        "--type".to_string(),
        "4".to_string(),
        "--since".to_string(),
        "100".to_string(),
        "--count".to_string(),
        "2".to_string(),
    ];
    let opts = parse_tool_cli_args(&args).unwrap();
    assert_eq!(opts.aeron_dir, PathBuf::from("/tmp/demo"));
    assert!(opts.json);
    assert_eq!(opts.type_filter, Some(4));
    assert_eq!(opts.since_ms, 100);
    assert_eq!(opts.count, Some(2));
}

#[test]
fn all_five_diagnostic_binaries_work_against_live_driver() {
    let dir = TempDir::new("live");
    let aeron_dir = dir.0.join("aeron");

    let d_ctx = DriverContext::new()
        .set_aeron_dir(&aeron_dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .set_threading_mode(ThreadingMode::Shared)
        .set_ipc_term_buffer_length(64 * 1024);
    let _driver = MediaDriver::launch(d_ctx).expect("launch media driver");

    let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(&aeron_dir)).unwrap();
    let sub = aeron.add_subscription("aeron:ipc", 1001).unwrap();
    let pub_ = aeron.add_publication("aeron:ipc", 1001).unwrap();
    for _ in 0..200 {
        if pub_.is_connected() && sub.is_connected() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(pub_.offer(b"tools-hello").is_ok());

    // Record a synthetic error observation directly in cnc.dat error log for error-stat.
    let cnc_path = aeron_dir.join("cnc.dat");
    let mapped_cnc = MappedFile::map_existing(&cnc_path, false).unwrap();
    let err_buf =
        aeron_common::cnc::create_error_log_buffer(unsafe { mapped_cnc.as_atomic_buffer() });
    let err_log = DistinctErrorLog::new(err_buf, Arc::new(SystemEpochClock));
    assert!(err_log.record(1, "synthetic diagnostic error"));
    drop(mapped_cnc);

    // Record a loss-report.dat entry for loss-stat.
    let counters = aeron.counters_reader();
    let dummy_counter = AtomicCounter::new(counters.values_buffer(), 0).unwrap();
    let loss_report = LossReport::create(&aeron_dir, 64 * 1024, dummy_counter).unwrap();
    let _ = loss_report.create_entry(
        512,
        1_700_000_000_123,
        pub_.session_id(),
        1001,
        "aeron:udp?endpoint=127.0.0.1:40123",
        "127.0.0.1:40124",
    );

    // Library API checks.
    let counters_list = read_counters(&aeron_dir, None, Some(SYSTEM_COUNTER_ID_AERON_VERSION)).unwrap();
    assert_eq!(counters_list.len(), 1);
    let errs = read_errors(&aeron_dir, 0).unwrap();
    assert!(!errs.is_empty());
    let losses = read_loss_report(&aeron_dir).unwrap();
    assert_eq!(losses.len(), 1);
    assert_eq!(losses[0].total_bytes_lost, 512);
    let backlogs = compute_backlogs(&aeron_dir).unwrap();
    assert!(!backlogs.is_empty());
    let cnc_report = inspect_cnc(&aeron_dir).unwrap();
    assert_eq!(cnc_report.regions.len(), 6);

    let dir_str = aeron_dir.to_str().unwrap();
    for (name, bin) in [
        ("aeron-stat", env!("CARGO_BIN_EXE_aeron-stat")),
        ("error-stat", env!("CARGO_BIN_EXE_error-stat")),
        ("loss-stat", env!("CARGO_BIN_EXE_loss-stat")),
        ("backlog-stat", env!("CARGO_BIN_EXE_backlog-stat")),
        ("cnc-inspect", env!("CARGO_BIN_EXE_cnc-inspect")),
    ] {
        let ver = Command::new(bin).arg("--version").output().unwrap();
        assert!(ver.status.success(), "{name} --version failed");
        let help = Command::new(bin).arg("--help").output().unwrap();
        assert!(help.status.success(), "{name} --help failed");

        let out = Command::new(bin).args(["--dir", dir_str]).output().unwrap();
        assert!(
            out.status.success(),
            "{name} text failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json_out = Command::new(bin)
            .args(["--dir", dir_str, "--json"])
            .output()
            .unwrap();
        assert!(
            json_out.status.success(),
            "{name} --json failed: {}",
            String::from_utf8_lossy(&json_out.stderr)
        );
        let json_txt = String::from_utf8_lossy(&json_out.stdout);
        assert!(
            json_txt.trim_start().starts_with('[') || json_txt.trim_start().starts_with('{'),
            "{name} --json did not emit JSON: {json_txt}"
        );
    }
}
