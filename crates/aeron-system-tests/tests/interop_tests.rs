use std::cell::Cell;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aeron_client::{Aeron, CncFile, Context as ClientContext, FragmentAssembler};
use aeron_common::channel_uri::IPC_CHANNEL;
use aeron_common::cnc::CNC_VERSION;
use aeron_system_tests::{
    alloc_udp_ports, launch_driver, make_seq_payload, offer_retry_exclusive, verify_seq_payload,
    wait_for_file, wait_until, ChildGuard, TestDir,
};

struct JdkTools {
    java: PathBuf,
    javac: PathBuf,
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn exe_name(base: &str) -> String {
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

fn try_jdk_bin_dir(bin_dir: &Path) -> Option<JdkTools> {
    let java = bin_dir.join(exe_name("java"));
    let javac = bin_dir.join(exe_name("javac"));
    if java.is_file() && javac.is_file() && works_command(&java, "-version") && works_command(&javac, "-version") {
        Some(JdkTools { java, javac })
    } else {
        None
    }
}

fn find_jdk() -> Option<JdkTools> {
    if let Some(home) = std::env::var_os("JAVA_HOME") {
        if let Some(tools) = try_jdk_bin_dir(&PathBuf::from(home).join("bin")) {
            return Some(tools);
        }
    }
    let path_java = PathBuf::from(exe_name("java"));
    let path_javac = PathBuf::from(exe_name("javac"));
    if works_command(&path_java, "-version") && works_command(&path_javac, "-version") {
        return Some(JdkTools {
            java: path_java,
            javac: path_javac,
        });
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

fn find_file_recursive(dir: &Path, name: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_file_recursive(&path, name) {
                return Some(found);
            }
        } else if path.file_name().and_then(|n| n.to_str()) == Some(name) && path.is_file() {
            return Some(path);
        }
    }
    None
}

fn find_c_aeronmd(root: &Path) -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("AERON_C_AERONMD") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    find_file_recursive(&root.join("cppbuild"), &exe_name("aeronmd"))
}

fn find_c_samples(root: &Path, c_aeronmd: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut candidates = Vec::new();
    if let Some(dir) = std::env::var_os("AERON_C_SAMPLES_DIR") {
        candidates.push(PathBuf::from(dir));
    }
    if let Some(parent) = c_aeronmd.parent() {
        candidates.push(parent.to_path_buf());
    }
    candidates.push(root.join("cppbuild").join("binaries"));

    let pub_name = exe_name("basic_publisher");
    let sub_name = exe_name("basic_subscriber");
    for base in candidates {
        let pub_bin = base.join(&pub_name);
        let sub_bin = base.join(&sub_name);
        if pub_bin.is_file() && sub_bin.is_file() {
            return Some((pub_bin, sub_bin));
        }
        if let (Some(p), Some(s)) = (
            find_file_recursive(&base, &pub_name),
            find_file_recursive(&base, &sub_name),
        ) {
            return Some((p, s));
        }
    }
    None
}

fn require_java_env() -> Option<(JdkTools, PathBuf)> {
    let required = std::env::var("AERON_INTEROP_REQUIRE_JAVA").ok().as_deref() == Some("1");
    let root = repo_root();
    let Some(jdk) = find_jdk() else {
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
    Some((jdk, jar))
}

fn require_c_aeronmd() -> Option<PathBuf> {
    let required = std::env::var("AERON_INTEROP_REQUIRE_C").ok().as_deref() == Some("1");
    let root = repo_root();
    match find_c_aeronmd(&root) {
        Some(bin) => Some(bin),
        None if required => {
            panic!(
                "AERON_INTEROP_REQUIRE_C=1 set, but C aeronmd was not found under {}/cppbuild (or AERON_C_AERONMD)",
                root.display()
            );
        }
        None => {
            eprintln!("skipping C interop test: C aeronmd binary not found");
            None
        }
    }
}

fn compile_java_helper(jdk: &JdkTools, jar: &Path, classes_dir: &Path) {
    let java_src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("java")
        .join("InteropClient.java");
    std::fs::create_dir_all(classes_dir).expect("create java classes dir");
    let out = Command::new(&jdk.javac)
        .args([
            "-cp",
            &jar.to_string_lossy(),
            "-d",
            &classes_dir.to_string_lossy(),
            &java_src.to_string_lossy(),
        ])
        .output()
        .expect("invoke javac on InteropClient.java");
    assert!(
        out.status.success(),
        "javac failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn spawn_java(jdk: &JdkTools, jar: &Path, classes_dir: &Path, args: &[&str]) -> ChildGuard {
    let cp = std::env::join_paths([classes_dir, jar]).expect("join Java classpath");
    let child = Command::new(&jdk.java)
        .args([
            "--add-opens=java.base/jdk.internal.misc=ALL-UNNAMED",
            "--add-opens=java.base/java.util.zip=ALL-UNNAMED",
            "--add-opens=java.base/sun.nio.ch=ALL-UNNAMED",
            "-cp",
        ])
        .arg(cp)
        .arg("InteropClient")
        .args(args)
        .spawn()
        .expect("spawn Java InteropClient");
    ChildGuard::new(child)
}

struct JavaDriverProcess {
    guard: ChildGuard,
    stop_file: PathBuf,
}

impl JavaDriverProcess {
    fn launch(jdk: &JdkTools, jar: &Path, tmp: &TestDir, tag: &str) -> (Self, PathBuf) {
        let classes_dir = tmp.sub(&format!("{tag}_classes"));
        compile_java_helper(jdk, jar, &classes_dir);
        let aeron_dir = tmp.path().join(format!("{tag}_aeron"));
        let ready_file = tmp.path().join(format!("{tag}.ready"));
        let stop_file = tmp.path().join(format!("{tag}.stop"));

        let guard = spawn_java(
            jdk,
            jar,
            &classes_dir,
            &[
                "driver",
                &aeron_dir.to_string_lossy(),
                &ready_file.to_string_lossy(),
                &stop_file.to_string_lossy(),
            ],
        );
        wait_for_file(&ready_file, Duration::from_secs(20));
        wait_for_file(&aeron_dir.join("cnc.dat"), Duration::from_secs(10));
        (Self { guard, stop_file }, aeron_dir)
    }
}

impl Drop for JavaDriverProcess {
    fn drop(&mut self) {
        let _ = std::fs::write(&self.stop_file, b"stop\n");
        self.guard.wait_or_terminate(Duration::from_secs(5));
    }
}

fn verify_cnc_compat(aeron_dir: &Path) {
    let cnc = CncFile::open(aeron_dir).expect("open external cnc.dat");
    assert_eq!(cnc.cnc_version(), CNC_VERSION);
    let reader = cnc.counters_reader().expect("open external counters_reader");
    assert!(reader.max_counter_id() > 0);
}

fn verify_rust_roundtrip_on_dir(aeron_dir: &Path, channel: &str, stream_id: i32, payload_len: usize) {
    let cli = Aeron::connect(ClientContext::new().set_aeron_dir(aeron_dir)).unwrap();
    let sub = cli.add_subscription(channel, stream_id).unwrap();
    let mut pub_ = cli.add_exclusive_publication(channel, stream_id).unwrap();
    assert!(wait_until(Duration::from_secs(10), || {
        pub_.is_connected() && sub.is_connected()
    }));

    let count = 20u64;
    for seq in 0..count {
        offer_retry_exclusive(
            &mut pub_,
            &make_seq_payload(seq, payload_len),
            Duration::from_secs(5),
        );
    }
    let recv = Cell::new(0u64);
    let mut asm = FragmentAssembler::new(|d, _| {
        let cur = recv.get();
        verify_seq_payload(d, cur, payload_len);
        recv.set(cur + 1);
    });
    assert!(wait_until(Duration::from_secs(10), || {
        sub.poll(|d, h| asm.on_fragment(d, h), 16);
        recv.get() == count
    }));
}

#[test]
#[ignore = "requires JDK 17+ and built aeron-all-*.jar; run with --ignored"]
fn interop_rust_client_against_java_driver() {
    let Some((jdk, jar)) = require_java_env() else {
        return;
    };
    let tmp = TestDir::new("interop_rs_cli_java_drv");
    let (_jdrv, java_dir) = JavaDriverProcess::launch(&jdk, &jar, &tmp, "jdrv");
    verify_cnc_compat(&java_dir);

    let port = alloc_udp_ports(1)[0];
    verify_rust_roundtrip_on_dir(&java_dir, IPC_CHANNEL, 3001, 64);
    verify_rust_roundtrip_on_dir(
        &java_dir,
        &format!("aeron:udp?endpoint=127.0.0.1:{port}"),
        3002,
        64,
    );
    verify_rust_roundtrip_on_dir(
        &java_dir,
        &format!("aeron:udp?endpoint=127.0.0.1:{port}"),
        3003,
        3000,
    );
}

#[test]
#[ignore = "requires JDK 17+ and built aeron-all-*.jar; run with --ignored"]
fn interop_java_client_against_rust_driver() {
    let Some((jdk, jar)) = require_java_env() else {
        return;
    };
    let tmp = TestDir::new("interop_java_cli_rs_drv");
    let classes_dir = tmp.sub("classes");
    compile_java_helper(&jdk, &jar, &classes_dir);

    let rs_dir = tmp.sub("rs_aeron");
    let _rdrv = launch_driver(&rs_dir, |c| c);
    let port = alloc_udp_ports(1)[0];
    let udp_ch = format!("aeron:udp?endpoint=127.0.0.1:{port}");

    for (label, ch, stream, size) in [
        ("ipc64", IPC_CHANNEL.to_string(), "3101", "64"),
        ("udp64", udp_ch.clone(), "3102", "64"),
        ("udp3000", udp_ch, "3103", "3000"),
    ] {
        let ready = tmp.path().join(format!("{label}.ready"));
        let done = tmp.path().join(format!("{label}.done"));
        let mut sub = spawn_java(
            &jdk,
            &jar,
            &classes_dir,
            &[
                "sub",
                &rs_dir.to_string_lossy(),
                &ch,
                stream,
                "20",
                size,
                "15",
                &ready.to_string_lossy(),
                &done.to_string_lossy(),
            ],
        );
        wait_for_file(&ready, Duration::from_secs(10));

        let mut pub_ = spawn_java(
            &jdk,
            &jar,
            &classes_dir,
            &[
                "pub",
                &rs_dir.to_string_lossy(),
                &ch,
                stream,
                "20",
                size,
                "15",
                &done.to_string_lossy(),
            ],
        );
        sub.wait_success(Duration::from_secs(20), &format!("Java sub {label}"));
        pub_.wait_success(Duration::from_secs(20), &format!("Java pub {label}"));
    }
}

#[test]
#[ignore = "requires JDK 17+ and built aeron-all-*.jar; run with --ignored"]
fn interop_udp_bidirectional_rust_driver_and_java_driver() {
    let Some((jdk, jar)) = require_java_env() else {
        return;
    };
    let tmp = TestDir::new("interop_bidi_java");
    let classes_dir = tmp.sub("classes");
    compile_java_helper(&jdk, &jar, &classes_dir);

    let (_jdrv, java_dir) = JavaDriverProcess::launch(&jdk, &jar, &tmp, "jdrv");
    let rs_dir = tmp.sub("rs_aeron");
    let _rdrv = launch_driver(&rs_dir, |c| c);
    let rs_cli = Aeron::connect(ClientContext::new().set_aeron_dir(&rs_dir)).unwrap();
    let ports = alloc_udp_ports(4);

    // Direction A: Rust driver pub -> Java driver sub (64 B and 3000 B fragmented)
    for (idx, size) in [(0usize, 64usize), (1usize, 3000usize)] {
        let ch = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[idx]);
        let ready = tmp.path().join(format!("r2j_{idx}.ready"));
        let done = tmp.path().join(format!("r2j_{idx}.done"));
        let size_s = size.to_string();
        let stream_s = (3200 + idx).to_string();

        let mut j_sub = spawn_java(
            &jdk,
            &jar,
            &classes_dir,
            &[
                "sub",
                &java_dir.to_string_lossy(),
                &ch,
                &stream_s,
                "25",
                &size_s,
                "15",
                &ready.to_string_lossy(),
                &done.to_string_lossy(),
            ],
        );
        wait_for_file(&ready, Duration::from_secs(10));

        let mut rs_pub = rs_cli
            .add_exclusive_publication(&ch, (3200 + idx) as i32)
            .unwrap();
        assert!(wait_until(Duration::from_secs(10), || rs_pub.is_connected()));
        for seq in 0..25u64 {
            offer_retry_exclusive(
                &mut rs_pub,
                &make_seq_payload(seq, size),
                Duration::from_secs(5),
            );
        }
        wait_for_file(&done, Duration::from_secs(15));
        j_sub.wait_success(Duration::from_secs(10), "Java subscriber");
    }

    // Direction B: Java driver pub -> Rust driver sub (64 B and 3000 B fragmented)
    for (idx, size) in [(2usize, 64usize), (3usize, 3000usize)] {
        let ch = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[idx]);
        let size_s = size.to_string();
        let stream_s = (3210 + idx).to_string();
        let rs_sub = rs_cli
            .add_subscription(&ch, (3210 + idx) as i32)
            .unwrap();

        let mut j_pub = spawn_java(
            &jdk,
            &jar,
            &classes_dir,
            &[
                "pub",
                &java_dir.to_string_lossy(),
                &ch,
                &stream_s,
                "25",
                &size_s,
                "15",
            ],
        );

        let recv = Cell::new(0u64);
        let mut asm = FragmentAssembler::new(|d, _| {
            let cur = recv.get();
            verify_seq_payload(d, cur, size);
            recv.set(cur + 1);
        });
        assert!(wait_until(Duration::from_secs(15), || {
            rs_sub.poll(|d, h| asm.on_fragment(d, h), 16);
            recv.get() == 25
        }));
        j_pub.wait_success(Duration::from_secs(15), "Java publisher");
    }
}

fn spawn_c_aeronmd(c_aeronmd: &Path, aeron_dir: &Path) -> ChildGuard {
    let guard = ChildGuard::new(
        Command::new(c_aeronmd)
            .args([
                &format!("-Daeron.dir={}", aeron_dir.display()),
                "-Daeron.dir.delete.on.start=true",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn C aeronmd"),
    );
    wait_for_file(&aeron_dir.join("cnc.dat"), Duration::from_secs(15));
    guard
}

#[test]
#[ignore = "requires built C aeronmd (cppbuild or AERON_C_AERONMD); run with --ignored"]
fn interop_rust_client_against_c_aeronmd() {
    let Some(c_aeronmd) = require_c_aeronmd() else {
        return;
    };
    let tmp = TestDir::new("interop_rs_cli_c_drv");
    let c_dir = tmp.path().join("c_aeron");
    let _cdrv = spawn_c_aeronmd(&c_aeronmd, &c_dir);
    verify_cnc_compat(&c_dir);

    let port = alloc_udp_ports(1)[0];
    verify_rust_roundtrip_on_dir(&c_dir, IPC_CHANNEL, 3301, 64);
    verify_rust_roundtrip_on_dir(
        &c_dir,
        &format!("aeron:udp?endpoint=127.0.0.1:{port}"),
        3302,
        64,
    );
    verify_rust_roundtrip_on_dir(
        &c_dir,
        &format!("aeron:udp?endpoint=127.0.0.1:{port}"),
        3303,
        3000,
    );
}

#[test]
#[ignore = "requires built C aeronmd (cppbuild or AERON_C_AERONMD); run with --ignored"]
fn interop_udp_bidirectional_rust_driver_and_c_aeronmd() {
    let Some(c_aeronmd) = require_c_aeronmd() else {
        return;
    };
    let tmp = TestDir::new("interop_bidi_c");
    let c_dir = tmp.path().join("c_aeron");
    let rs_dir = tmp.sub("rs_aeron");
    let _cdrv = spawn_c_aeronmd(&c_aeronmd, &c_dir);
    let _rdrv = launch_driver(&rs_dir, |c| c);

    let c_cli = Aeron::connect(ClientContext::new().set_aeron_dir(&c_dir)).unwrap();
    let rs_cli = Aeron::connect(ClientContext::new().set_aeron_dir(&rs_dir)).unwrap();
    let ports = alloc_udp_ports(4);

    // Rust driver pub -> C aeronmd sub
    for (idx, size) in [(0usize, 64usize), (1usize, 3000usize)] {
        let ch = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[idx]);
        let stream = 3400 + idx as i32;
        let c_sub = c_cli.add_subscription(&ch, stream).unwrap();
        let mut rs_pub = rs_cli.add_exclusive_publication(&ch, stream).unwrap();
        assert!(wait_until(Duration::from_secs(10), || {
            rs_pub.is_connected() && c_sub.is_connected()
        }));

        for seq in 0..25u64 {
            offer_retry_exclusive(&mut rs_pub, &make_seq_payload(seq, size), Duration::from_secs(5));
        }
        let recv = Cell::new(0u64);
        let mut asm = FragmentAssembler::new(|d, _| {
            let cur = recv.get();
            verify_seq_payload(d, cur, size);
            recv.set(cur + 1);
        });
        assert!(wait_until(Duration::from_secs(10), || {
            c_sub.poll(|d, h| asm.on_fragment(d, h), 16);
            recv.get() == 25
        }));
    }

    // C aeronmd pub -> Rust driver sub
    for (idx, size) in [(2usize, 64usize), (3usize, 3000usize)] {
        let ch = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[idx]);
        let stream = 3410 + idx as i32;
        let rs_sub = rs_cli.add_subscription(&ch, stream).unwrap();
        let mut c_pub = c_cli.add_exclusive_publication(&ch, stream).unwrap();
        assert!(wait_until(Duration::from_secs(10), || {
            c_pub.is_connected() && rs_sub.is_connected()
        }));

        for seq in 0..25u64 {
            offer_retry_exclusive(&mut c_pub, &make_seq_payload(seq, size), Duration::from_secs(5));
        }
        let recv = Cell::new(0u64);
        let mut asm = FragmentAssembler::new(|d, _| {
            let cur = recv.get();
            verify_seq_payload(d, cur, size);
            recv.set(cur + 1);
        });
        assert!(wait_until(Duration::from_secs(10), || {
            rs_sub.poll(|d, h| asm.on_fragment(d, h), 16);
            recv.get() == 25
        }));
    }
}

#[test]
#[ignore = "requires built C basic_publisher and basic_subscriber samples; run with --ignored"]
fn interop_c_samples_against_rust_driver() {
    let Some(c_aeronmd) = require_c_aeronmd() else {
        return;
    };
    let root = repo_root();
    let required = std::env::var("AERON_INTEROP_REQUIRE_C").ok().as_deref() == Some("1");
    let Some((c_pub_bin, c_sub_bin)) = find_c_samples(&root, &c_aeronmd) else {
        if required {
            panic!("AERON_INTEROP_REQUIRE_C=1 set, but C basic_publisher/basic_subscriber were not found");
        }
        eprintln!("skipping C samples interop test: basic_publisher/basic_subscriber not built");
        return;
    };

    let tmp = TestDir::new("interop_c_samples");
    let rs_dir = tmp.sub("rs_aeron");
    let _rdrv = launch_driver(&rs_dir, |c| c);
    let rs_cli = Aeron::connect(ClientContext::new().set_aeron_dir(&rs_dir)).unwrap();
    let rs_dir_s = rs_dir.to_string_lossy().into_owned();

    // 1. C basic_publisher -> Rust subscriber over Rust MediaDriver
    let rs_sub = rs_cli.add_subscription(IPC_CHANNEL, 3501).unwrap();
    let mut c_pub = ChildGuard::new(
        Command::new(&c_pub_bin)
            .args(["-p", &rs_dir_s, "-c", IPC_CHANNEL, "-s", "3501", "-m", "8", "-l", "0ns"])
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn C basic_publisher"),
    );

    let mut got_hello = false;
    assert!(wait_until(Duration::from_secs(10), || {
        rs_sub.poll(
            |data, _| {
                if data.starts_with(b"Hello World! ") {
                    got_hello = true;
                }
            },
            8,
        );
        got_hello
    }));
    // Upstream `basic_publisher.c` leaves `status = EXIT_FAILURE` unconditionally, so terminate it.
    c_pub.terminate();

    // 2. Rust publisher -> C basic_subscriber over Rust MediaDriver
    let mut c_sub_child = Command::new(&c_sub_bin)
        .args(["-p", &rs_dir_s, "-c", IPC_CHANNEL, "-s", "3502"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn C basic_subscriber");
    let stdout = c_sub_child.stdout.take().expect("piped C subscriber stdout");
    let collected = Arc::new(Mutex::new(String::new()));
    let collected_c = Arc::clone(&collected);
    let reader_handle = std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            collected_c
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push_str(&line);
            line.clear();
        }
    });
    let mut c_sub = ChildGuard::new(c_sub_child);

    let mut rs_pub = rs_cli.add_exclusive_publication(IPC_CHANNEL, 3502).unwrap();
    assert!(wait_until(Duration::from_secs(10), || rs_pub.is_connected()));
    let mut payload = b"rust-to-c-hello ".to_vec();
    payload.resize(256, b'.');
    let mut sent = 0usize;
    // Upstream `basic_subscriber.c` prints without `fflush(stdout)`, so flush pipe buffering via volume.
    assert!(wait_until(Duration::from_secs(10), || {
        if sent < 256 && rs_pub.offer(&payload).is_ok() {
            sent += 1;
        }
        collected
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains("rust-to-c-hello")
    }));
    c_sub.terminate();
    let _ = reader_handle.join();
}
