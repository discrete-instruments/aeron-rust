use std::collections::HashSet;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use aeron_client::{Aeron, ConcurrentPublication, ExclusivePublication};
use aeron_common::error::OfferError;
use aeron_driver::{Context as DriverContext, MediaDriver, ThreadingMode};

static SYS_DIR_SEQ: AtomicUsize = AtomicUsize::new(1);
static ALLOCATED_PORTS: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();

pub struct TestDir {
    path: PathBuf,
}

impl TestDir {
    pub fn new(name: &str) -> Self {
        let seq = SYS_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let raw = std::env::temp_dir().join(format!("aeron-sys-{name}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&raw);
        std::fs::create_dir_all(&raw).expect("create system test temp dir");
        // Canonicalize so Rust and child processes (e.g., Java on macOS /var -> /private/var) match.
        let path = std::fs::canonicalize(&raw).unwrap_or(raw);
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn sub(&self, name: &str) -> PathBuf {
        let p = self.path.join(name);
        std::fs::create_dir_all(&p).expect("create subdir");
        p
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub struct ChildGuard(Option<Child>);

impl ChildGuard {
    pub fn new(child: Child) -> Self {
        Self(Some(child))
    }

    pub fn wait_or_terminate(&mut self, timeout: Duration) {
        if let Some(child) = self.0.as_mut() {
            let dl = Instant::now() + timeout;
            while Instant::now() < dl {
                if let Ok(Some(_)) = child.try_wait() {
                    self.0 = None;
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        self.terminate();
    }

    pub fn wait_success(&mut self, timeout: Duration, label: &str) {
        let child = self.0.as_mut().expect("child already reaped");
        let dl = Instant::now() + timeout;
        loop {
            match child.try_wait().expect("poll child exit status") {
                Some(status) => {
                    let _ = self.0.take();
                    assert!(status.success(), "{label} exited with {status}");
                    return;
                }
                None if Instant::now() < dl => std::thread::sleep(Duration::from_millis(10)),
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = self.0.take();
                    panic!("{label} timed out after {timeout:?}");
                }
            }
        }
    }

    pub fn terminate(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.terminate();
    }
}

pub fn alloc_udp_ports(n: usize) -> Vec<u16> {
    let lock = ALLOCATED_PORTS.get_or_init(|| Mutex::new(HashSet::new()));
    let mut used = lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut sockets = Vec::with_capacity(n);
    let mut ports = Vec::with_capacity(n);
    let mut attempts = 0usize;
    while ports.len() < n {
        attempts += 1;
        assert!(attempts < n * 64 + 64, "exhausted unique UDP port attempts");
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp port");
        let port = sock.local_addr().unwrap().port();
        if used.insert(port) {
            ports.push(port);
            sockets.push(sock);
        }
    }
    drop(sockets);
    ports
}

pub fn launch_driver(
    dir: &Path,
    configure: impl FnOnce(DriverContext) -> DriverContext,
) -> MediaDriver {
    let ctx = DriverContext::new()
        .set_aeron_dir(dir)
        .small_buffers()
        .set_threading_mode(ThreadingMode::Shared)
        .set_ipc_term_buffer_length(64 * 1024)
        .set_publication_term_buffer_length(64 * 1024)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true);
    MediaDriver::launch(configure(ctx)).expect("launch MediaDriver")
}

pub fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while !pred() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    true
}

pub fn wait_for_file(path: &Path, timeout: Duration) {
    assert!(
        wait_until(timeout, || path.is_file()),
        "timed out waiting for {}",
        path.display()
    );
}

#[inline]
pub fn is_retryable_offer(err: &OfferError) -> bool {
    matches!(
        err,
        OfferError::BackPressured | OfferError::NotConnected | OfferError::AdminAction
    )
}

pub fn offer_retry_exclusive(pub_: &mut ExclusivePublication, data: &[u8], timeout: Duration) -> i64 {
    let dl = Instant::now() + timeout;
    loop {
        match pub_.offer(data) {
            Ok(pos) => return pos,
            Err(e) if is_retryable_offer(&e) && Instant::now() < dl => std::thread::yield_now(),
            Err(e) => panic!("exclusive offer failed: {e}"),
        }
    }
}

pub fn offer_retry_concurrent(pub_: &ConcurrentPublication, data: &[u8], timeout: Duration) -> i64 {
    let dl = Instant::now() + timeout;
    loop {
        match pub_.offer(data) {
            Ok(pos) => return pos,
            Err(e) if is_retryable_offer(&e) && Instant::now() < dl => std::thread::yield_now(),
            Err(e) => panic!("concurrent offer failed: {e}"),
        }
    }
}

#[inline]
pub fn read_system_counter(aeron: &Aeron, counter_id: i32) -> i64 {
    aeron
        .counters_reader()
        .get_counter_value(counter_id)
        .unwrap_or(0)
}

pub fn make_seq_payload(seq: u64, len: usize) -> Vec<u8> {
    assert!(len >= 8, "payload length must fit 8-byte sequence header");
    let mut buf = vec![0xA5u8; len];
    buf[..8].copy_from_slice(&seq.to_le_bytes());
    buf
}

pub fn verify_seq_payload(data: &[u8], expected_seq: u64, expected_len: usize) {
    assert_eq!(data.len(), expected_len, "payload length mismatch at seq {expected_seq}");
    let actual_seq = u64::from_le_bytes(data[..8].try_into().unwrap());
    assert_eq!(actual_seq, expected_seq, "payload sequence mismatch");
    assert!(
        data[8..].iter().all(|&b| b == 0xA5),
        "payload body corruption at seq {expected_seq}"
    );
}

#[derive(Clone)]
pub struct JavaInteropEnv {
    pub java: PathBuf,
    pub javac: PathBuf,
    pub jar: PathBuf,
}

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

pub fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

fn works_command(bin: &Path, arg: &str) -> bool {
    matches!(
        Command::new(bin)
            .arg(arg)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
        Ok(s) if s.success()
    )
}

fn try_jdk_bin_dir(bin_dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let java = bin_dir.join(exe_name("java"));
    let javac = bin_dir.join(exe_name("javac"));
    if java.is_file() && javac.is_file() && works_command(&java, "-version") && works_command(&javac, "-version") {
        Some((java, javac))
    } else {
        None
    }
}

fn find_jdk() -> Option<(PathBuf, PathBuf)> {
    if let Some(home) = std::env::var_os("JAVA_HOME") {
        if let Some(tools) = try_jdk_bin_dir(&PathBuf::from(home).join("bin")) {
            return Some(tools);
        }
    }
    let path_java = PathBuf::from(exe_name("java"));
    let path_javac = PathBuf::from(exe_name("javac"));
    if works_command(&path_java, "-version") && works_command(&path_javac, "-version") {
        return Some((path_java, path_javac));
    }
    for candidate in [
        "/Library/Java/JavaVirtualMachines/jdk-17.jdk/Contents/Home/bin",
        "/opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home/bin",
        "/opt/homebrew/opt/openjdk/bin",
    ] {
        if let Some(tools) = try_jdk_bin_dir(Path::new(candidate)) {
            return Some(tools);
        }
    }
    None
}

fn find_aeron_jar(root: &Path) -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("AERON_JAVA_JAR") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    let libs_dir = root.join("aeron-all").join("build").join("libs");
    let entries = std::fs::read_dir(libs_dir).ok()?;
    let mut matches: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .filter(|p| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            p.is_file()
                && name.starts_with("aeron-all-")
                && name.ends_with(".jar")
                && !name.ends_with("-sources.jar")
                && !name.ends_with("-javadoc.jar")
        })
        .collect();
    matches.sort();
    matches.pop()
}

pub fn require_java_env() -> Option<JavaInteropEnv> {
    let required = std::env::var("AERON_INTEROP_REQUIRE_JAVA").ok().as_deref() == Some("1");
    let root = repo_root();
    let Some((java, javac)) = find_jdk() else {
        if required {
            panic!("AERON_INTEROP_REQUIRE_JAVA=1 set, but no working JDK 17+ was found");
        }
        eprintln!("skipping Java interop test: JDK not found");
        return None;
    };
    let Some(jar) = find_aeron_jar(&root) else {
        if required {
            panic!(
                "AERON_INTEROP_REQUIRE_JAVA=1 set, but aeron-all-*.jar was not found under {}/aeron-all/build/libs (or AERON_JAVA_JAR)",
                root.display()
            );
        }
        eprintln!("skipping Java interop test: aeron-all-*.jar not built");
        return None;
    };
    Some(JavaInteropEnv { java, javac, jar })
}

pub fn compile_java_source(env: &JavaInteropEnv, java_file: &str, classes_dir: &Path) {
    let java_src = Path::new(env!("CARGO_MANIFEST_DIR")).join("java").join(java_file);
    std::fs::create_dir_all(classes_dir).expect("create java classes dir");
    let out = Command::new(&env.javac)
        .args([
            "-cp",
            &env.jar.to_string_lossy(),
            "-d",
            &classes_dir.to_string_lossy(),
            &java_src.to_string_lossy(),
        ])
        .output()
        .unwrap_or_else(|e| panic!("invoke javac on {java_file}: {e}"));
    assert!(
        out.status.success(),
        "javac {java_file} failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

pub fn spawn_java_class(
    env: &JavaInteropEnv,
    classes_dir: &Path,
    main_class: &str,
    args: &[&str],
) -> ChildGuard {
    let cp = std::env::join_paths([classes_dir, env.jar.as_path()]).expect("join Java classpath");
    let child = Command::new(&env.java)
        .args([
            "--add-opens=java.base/jdk.internal.misc=ALL-UNNAMED",
            "--add-opens=java.base/java.util.zip=ALL-UNNAMED",
            "--add-opens=java.base/sun.nio.ch=ALL-UNNAMED",
            "-cp",
        ])
        .arg(cp)
        .arg(main_class)
        .args(args)
        .spawn()
        .unwrap_or_else(|e| panic!("spawn Java {main_class}: {e}"));
    ChildGuard::new(child)
}
