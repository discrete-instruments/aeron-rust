use std::cell::RefCell;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aeron_client::{Aeron, Context as ClientContext, FragmentAssembler};
use aeron_common::channel_uri::IPC_CHANNEL;
use aeron_driver::{Context as DriverContext, MediaDriver, ThreadingMode};

static TEST_DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let id = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("aeron-samples-test-{name}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn wait_success(&mut self, timeout: Duration, label: &str) {
        let child = self.0.as_mut().expect("child already taken");
        let dl = Instant::now() + timeout;
        loop {
            match child.try_wait().expect("poll child status") {
                Some(status) => {
                    let _ = self.0.take();
                    assert!(status.success(), "{label} exited with {status}");
                    return;
                }
                None if Instant::now() < dl => std::thread::sleep(Duration::from_millis(20)),
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = self.0.take();
                    panic!("{label} timed out after {timeout:?}");
                }
            }
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn wait_for_file(path: &Path, timeout: Duration) {
    let dl = Instant::now() + timeout;
    while !path.is_file() {
        assert!(Instant::now() < dl, "timed out waiting for {}", path.display());
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn alloc_udp_port() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp port");
    sock.local_addr().unwrap().port()
}

fn launch_shared_driver(dir: &Path) -> MediaDriver {
    MediaDriver::launch(
        DriverContext::new()
            .set_aeron_dir(dir)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Shared)
            .set_ipc_term_buffer_length(64 * 1024)
            .set_publication_term_buffer_length(64 * 1024)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true),
    )
    .expect("launch MediaDriver")
}

#[test]
fn all_sample_binaries_report_help_and_version() {
    let bins = [
        env!("CARGO_BIN_EXE_basic-publisher"),
        env!("CARGO_BIN_EXE_basic-subscriber"),
        env!("CARGO_BIN_EXE_streaming-publisher"),
        env!("CARGO_BIN_EXE_rate-subscriber"),
        env!("CARGO_BIN_EXE_ping"),
        env!("CARGO_BIN_EXE_pong"),
        env!("CARGO_BIN_EXE_mdc-publisher"),
        env!("CARGO_BIN_EXE_archive-sample"),
        env!("CARGO_BIN_EXE_cluster-sample"),
    ];
    for bin in bins {
        let help = Command::new(bin).arg("--help").output().expect("run --help");
        assert!(help.status.success(), "{bin} --help failed: {}", help.status);
        let ver = Command::new(bin).arg("--version").output().expect("run --version");
        assert!(ver.status.success(), "{bin} --version failed: {}", ver.status);
    }
}

#[test]
fn basic_pub_sub_ipc_roundtrip() {
    let tmp = TempDir::new("basic");
    let aeron_dir = tmp.path().join("aeron");
    let ready = tmp.path().join("sub.ready");
    let mut driver = launch_shared_driver(&aeron_dir);

    let mut sub = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_basic-subscriber"))
            .args([
                "--dir",
                &aeron_dir.to_string_lossy(),
                "--channel",
                IPC_CHANNEL,
                "--stream",
                "1001",
                "--messages",
                "10",
                "--timeout-secs",
                "10",
                "--quiet",
                "--ready-file",
                &ready.to_string_lossy(),
            ])
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn basic-subscriber"),
    );
    wait_for_file(&ready, Duration::from_secs(5));

    let mut pub_ = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_basic-publisher"))
            .args([
                "--dir",
                &aeron_dir.to_string_lossy(),
                "--channel",
                IPC_CHANNEL,
                "--stream",
                "1001",
                "--messages",
                "10",
                "--interval-ms",
                "0",
                "--linger-ms",
                "50",
                "--timeout-secs",
                "10",
            ])
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn basic-publisher"),
    );

    pub_.wait_success(Duration::from_secs(12), "basic-publisher");
    sub.wait_success(Duration::from_secs(12), "basic-subscriber");
    driver.close();
}

#[test]
fn streaming_publisher_and_rate_subscriber_ipc() {
    let tmp = TempDir::new("stream");
    let aeron_dir = tmp.path().join("aeron");
    let ready = tmp.path().join("rate.ready");
    let mut driver = launch_shared_driver(&aeron_dir);

    let mut sub = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_rate-subscriber"))
            .args([
                "--dir",
                &aeron_dir.to_string_lossy(),
                "--channel",
                IPC_CHANNEL,
                "--stream",
                "1001",
                "--messages",
                "200",
                "--timeout-secs",
                "10",
                "--ready-file",
                &ready.to_string_lossy(),
            ])
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn rate-subscriber"),
    );
    wait_for_file(&ready, Duration::from_secs(5));

    let mut pub_ = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_streaming-publisher"))
            .args([
                "--dir",
                &aeron_dir.to_string_lossy(),
                "--channel",
                IPC_CHANNEL,
                "--stream",
                "1001",
                "--messages",
                "200",
                "--linger-ms",
                "50",
                "--timeout-secs",
                "10",
            ])
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn streaming-publisher"),
    );

    pub_.wait_success(Duration::from_secs(12), "streaming-publisher");
    sub.wait_success(Duration::from_secs(12), "rate-subscriber");
    driver.close();
}

#[test]
fn ping_and_pong_ipc_roundtrip() {
    let tmp = TempDir::new("pingpong");
    let aeron_dir = tmp.path().join("aeron");
    let ready = tmp.path().join("pong.ready");
    let mut driver = launch_shared_driver(&aeron_dir);

    let mut pong = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_pong"))
            .args([
                "--dir",
                &aeron_dir.to_string_lossy(),
                "--ping-channel",
                IPC_CHANNEL,
                "--pong-channel",
                IPC_CHANNEL,
                "--ping-stream",
                "1002",
                "--pong-stream",
                "1003",
                "--messages",
                "60",
                "--timeout-secs",
                "10",
                "--ready-file",
                &ready.to_string_lossy(),
            ])
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn pong"),
    );
    wait_for_file(&ready, Duration::from_secs(5));

    let mut ping = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_ping"))
            .args([
                "--dir",
                &aeron_dir.to_string_lossy(),
                "--ping-channel",
                IPC_CHANNEL,
                "--pong-channel",
                IPC_CHANNEL,
                "--ping-stream",
                "1002",
                "--pong-stream",
                "1003",
                "--warmup",
                "10",
                "--messages",
                "50",
                "--timeout-secs",
                "10",
            ])
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn ping"),
    );

    ping.wait_success(Duration::from_secs(12), "ping");
    pong.wait_success(Duration::from_secs(12), "pong");
    driver.close();
}

#[test]
fn mdc_publisher_manual_udp_delivery() {
    let tmp = TempDir::new("mdc");
    let aeron_dir = tmp.path().join("aeron");
    let port = alloc_udp_port();
    let mut driver = launch_shared_driver(&aeron_dir);
    let client = Aeron::connect(ClientContext::new().set_aeron_dir(&aeron_dir)).unwrap();
    let dest = format!("127.0.0.1:{port}");
    let sub_chan = format!("aeron:udp?endpoint={dest}");
    let sub = client.add_subscription(&sub_chan, 1001).unwrap();

    let mut pub_ = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_mdc-publisher"))
            .args([
                "--dir",
                &aeron_dir.to_string_lossy(),
                "--mode",
                "manual",
                "--destination",
                &dest,
                "--stream",
                "1001",
                "--messages",
                "20",
                "--linger-ms",
                "50",
                "--timeout-secs",
                "10",
            ])
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn mdc-publisher"),
    );

    let received = RefCell::new(Vec::new());
    let mut asm = FragmentAssembler::new(|data, _| {
        received
            .borrow_mut()
            .push(u64::from_le_bytes(data[..8].try_into().unwrap()));
    });
    let dl = Instant::now() + Duration::from_secs(10);
    while received.borrow().len() < 20 && Instant::now() < dl {
        if sub.poll(|d, h| asm.on_fragment(d, h), 16) == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    let received = received.into_inner();
    assert_eq!(received.len(), 20);
    assert_eq!(received[0], 0);
    assert_eq!(received[19], 19);

    pub_.wait_success(Duration::from_secs(10), "mdc-publisher");
    drop(sub);
    drop(client);
    driver.close();
}

#[test]
fn archive_sample_records_and_replays() {
    let mut child = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_archive-sample"))
            .args(["--messages", "25", "--timeout-secs", "15"])
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn archive-sample"),
    );
    child.wait_success(Duration::from_secs(18), "archive-sample");
}

#[test]
fn cluster_sample_echoes_messages() {
    let mut child = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_cluster-sample"))
            .args(["--messages", "10", "--timeout-secs", "15"])
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn cluster-sample"),
    );
    child.wait_success(Duration::from_secs(18), "cluster-sample");
}
