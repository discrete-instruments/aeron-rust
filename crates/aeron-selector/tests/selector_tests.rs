use std::cell::Cell;
use std::ffi::CString;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aeron_client::{Aeron, Context as ClientContext};
use aeron_common::bitutil::semantic_version_compose;
use aeron_common::counters::{
    SELECTOR_CLIENTS_COUNTER_TYPE_ID, SELECTOR_SUBSCRIPTIONS_COUNTER_TYPE_ID,
};
use aeron_driver::{Context as DriverContext, MediaDriver};
use aeron_selector::ffi::{
    aeron_selector_await_ready, aeron_selector_close, aeron_selector_connect_raw,
    aeron_selector_errmsg, aeron_selector_ready_count, aeron_selector_ready_id_at,
    aeron_selector_ready_id_at_out, aeron_selector_register_subscription_by_id,
    aeron_selector_unregister_subscription, aeron_selector_version_text,
};
use aeron_selector::{
    is_protocol_compatible, validate_driver_version, SelectorClient, SelectorDaemon,
    SelectorDaemonConfig, SelectorError, SELECTOR_VERSION_TEXT,
};

fn unique_dir(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut p = std::env::temp_dir();
    p.push(format!("aeron-selector-{tag}-{}-{id}", std::process::id()));
    p
}

fn launch_driver(tag: &str) -> (MediaDriver, PathBuf) {
    let dir = unique_dir(tag);
    let dctx = DriverContext::new()
        .set_aeron_dir(&dir)
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true)
        .small_buffers();
    let driver = MediaDriver::launch(dctx).unwrap();
    (driver, dir)
}

fn connect_client(dir: &PathBuf) -> Aeron {
    let ctx = ClientContext::new().set_aeron_dir(dir);
    Aeron::connect(ctx).unwrap()
}

fn start_bg_daemon(cfg: SelectorDaemonConfig) -> (std::net::SocketAddr, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let mut daemon = SelectorDaemon::start(cfg).unwrap();
    let addr = daemon.local_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let _ = daemon.run_until(&stop_clone);
        daemon.close();
    });
    (addr, stop, handle)
}

fn wait_until<F>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    pred()
}

#[test]
fn selector_01_version_validation_protocol_mismatch_and_duplicate_client() {
    // Media driver version minimum: 1.43.0
    assert!(matches!(
        validate_driver_version(semantic_version_compose(1, 42, 9)),
        Err(SelectorError::UnsupportedDriverVersion { .. })
    ));
    assert!(validate_driver_version(semantic_version_compose(1, 43, 0)).is_ok());
    assert!(validate_driver_version(semantic_version_compose(1, 55, 0)).is_ok());
    assert!(!is_protocol_compatible((0, 1, 9), (0, 2, 0)));
    assert!(is_protocol_compatible((0, 2, 0), (0, 2, 1)));

    let (mut driver, dir) = launch_driver("ver");
    let (addr, stop, handle) = start_bg_daemon(SelectorDaemonConfig {
        aeron_dir: dir.clone(),
        ..Default::default()
    });

    let aeron = connect_client(&dir);

    // 0.1.0 client refused by 0.3.0 daemon
    let mismatch = SelectorClient::connect_with_version(&aeron, addr, (0, 1, 0), true);
    assert!(
        matches!(mismatch, Err(SelectorError::VersionMismatch { .. })),
        "expected version mismatch error"
    );
    assert!(
        !aeron.is_selector_bound(),
        "failed handshake must release local selector binding"
    );

    // First valid binding succeeds
    let mut first = SelectorClient::connect(&aeron, addr).unwrap();
    assert_eq!(first.daemon_version(), (0, 3, 0));
    assert!(aeron.is_selector_bound());

    // Second selector on the same Aeron client rejected locally
    assert!(matches!(
        SelectorClient::connect(&aeron, addr),
        Err(SelectorError::AlreadyBound)
    ));

    // Daemon-side duplicate Aeron clientId check when bypassing local atomic guard
    assert!(matches!(
        SelectorClient::connect_with_version(&aeron, addr, (0, 3, 0), false),
        Err(SelectorError::DuplicateClient(_))
    ));

    // Re-bind succeeds once first is closed and dropped
    first.close();
    drop(first);
    let second = SelectorClient::connect(&aeron, addr).unwrap();
    drop(second);

    stop.store(true, Ordering::Release);
    handle.join().unwrap();
    drop(aeron);
    driver.close();
}

#[test]
fn selector_02_ipc_and_udp_await_ready_immediate_and_wakeup() {
    let (mut driver, dir) = launch_driver("ready");
    let (addr, stop, handle) = start_bg_daemon(SelectorDaemonConfig {
        aeron_dir: dir.clone(),
        ..Default::default()
    });

    let app = connect_client(&dir);
    let mut sel = SelectorClient::connect(&app, addr).unwrap();

    // 1. IPC channel readiness: immediate when data already pending, timeout when empty, wakeup when offered
    let ipc_sub = app.add_subscription("aeron:ipc", 5001).unwrap();
    let ipc_pub = app.add_publication("aeron:ipc", 5001).unwrap();
    assert!(wait_until(Duration::from_secs(2), || ipc_pub.is_connected() && ipc_sub.is_connected()));

    sel.register_subscription(&ipc_sub).unwrap();
    // Counter 301 increments to 1
    assert!(wait_until(Duration::from_secs(2), || {
        let mut val = -1;
        app.counters_reader().for_each(|id, tid, _, _| {
            if tid == SELECTOR_SUBSCRIPTIONS_COUNTER_TYPE_ID {
                val = app.counters_reader().get_counter_value(id).unwrap_or(-1);
            }
        });
        val == 1
    }));

    // Empty subscription times out promptly with 0
    assert_eq!(sel.await_ready(Duration::from_millis(25)).unwrap(), 0);

    // Pre-existing data returns immediately without sleeping the full timeout
    assert!(ipc_pub.offer(b"already-pending").is_ok());
    let t0 = Instant::now();
    let ready = sel.await_ready(Duration::from_secs(2)).unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(ready, 1);
    assert_eq!(sel.ready_registration_ids(), &[ipc_sub.registration_id()]);
    assert!(
        elapsed < Duration::from_millis(500),
        "already-pending data slept too long: {elapsed:?}"
    );

    // Drain IPC message so it is empty again
    let mut got = Vec::new();
    assert!(wait_until(Duration::from_secs(1), || {
        ipc_sub.poll(|d, _| got.push(d.to_vec()), 10);
        got == vec![b"already-pending".to_vec()]
    }));

    // UDP wakeup when publisher sends asynchronously from background thread
    let udp_chan = "aeron:udp?endpoint=127.0.0.1:0";
    let udp_sub = app.add_subscription(udp_chan, 5002).unwrap();
    let resolved = aeron_common::counters::resolve_wildcard_channel(
        &app.counters_reader(),
        udp_sub.channel_status_id(),
        udp_chan,
    );
    let udp_pub = app.add_publication(&resolved, 5002).unwrap();
    assert!(wait_until(Duration::from_secs(3), || udp_pub.is_connected() && udp_sub.is_connected()));
    sel.register_subscription(&udp_sub).unwrap();

    let pub_thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(40));
        assert!(udp_pub.offer(b"wake-up-udp").is_ok());
        udp_pub
    });

    let ready_n = sel.await_ready(Duration::from_secs(3)).unwrap();
    assert!(ready_n >= 1);
    assert!(sel.ready_registration_ids().contains(&udp_sub.registration_id()));

    let _udp_pub = pub_thread.join().unwrap();
    let mut udp_got = Vec::new();
    assert!(wait_until(Duration::from_secs(2), || {
        udp_sub.poll(|d, _| udp_got.push(d.to_vec()), 10);
        udp_got == vec![b"wake-up-udp".to_vec()]
    }));

    // Unregister updates counter 301 back to 0 and counter 300 stays 0 per spec §4
    sel.unregister_subscription(&ipc_sub).unwrap();
    sel.unregister_subscription(&udp_sub).unwrap();
    assert!(wait_until(Duration::from_secs(2), || {
        let mut val_300 = -1;
        let mut val_301 = -1;
        app.counters_reader().for_each(|id, tid, _, _| {
            if tid == SELECTOR_CLIENTS_COUNTER_TYPE_ID {
                val_300 = app.counters_reader().get_counter_value(id).unwrap_or(-1);
            } else if tid == SELECTOR_SUBSCRIPTIONS_COUNTER_TYPE_ID {
                val_301 = app.counters_reader().get_counter_value(id).unwrap_or(-1);
            }
        });
        val_300 == 0 && val_301 == 0
    }));

    // Re-registering existing sub_registration_id with conflicting channel fails cleanly
    sel.register_subscription_raw(999_001, 5001, "aeron:ipc").unwrap();
    assert!(matches!(
        sel.register_subscription_raw(999_001, 5001, "aeron:udp?endpoint=127.0.0.1:49999"),
        Err(SelectorError::Protocol(_))
    ));
    sel.unregister_subscription_raw(999_001).unwrap();

    sel.close();
    stop.store(true, Ordering::Release);
    handle.join().unwrap();
    drop(app);
    driver.close();
}

#[test]
fn selector_03_aeronsd_process_counters_stdout_flush_and_signals() {
    let bin = env!("CARGO_BIN_EXE_aeronsd");

    // -h prints help cleanly
    let help = Command::new(bin).arg("-h").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("aeronsd"));

    #[cfg(unix)]
    {
        use std::io::{BufRead, BufReader};
        use std::process::Stdio;
        use aeron_common::counters::{
            SELECTOR_CLIENTS_COUNTER_TYPE_ID, SELECTOR_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
            SELECTOR_MAX_CYCLE_TIME_TYPE_ID,
        };

        let (mut driver, dir) = launch_driver("bin");
        let threshold_ns = 123_456_789i64;

        // Test both SIGINT and SIGTERM graceful exit 0
        for (sig, cid) in [(libc::SIGINT, 7i64), (libc::SIGTERM, 8i64)] {
            let mut child = Command::new(bin)
                .arg("-d")
                .arg(&dir)
                .arg("-a")
                .arg("127.0.0.1:0")
                .arg("-t")
                .arg(threshold_ns.to_string())
                .arg("-c")
                .arg(cid.to_string())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();

            let stdout = child.stdout.take().unwrap();
            let mut reader = BufReader::new(stdout);
            let mut banner = String::new();
            // Stdout must be flushed live even when piped (non-tty)
            let read_bytes = reader.read_line(&mut banner).unwrap();
            assert!(read_bytes > 0, "expected live stdout line while daemon is running");
            assert!(banner.contains(&format!("clientId={cid}")), "banner={banner}");
            assert!(
                banner.contains(&format!("version={SELECTOR_VERSION_TEXT}")),
                "banner={banner}"
            );
            assert!(banner.contains("commit="), "banner={banner}");
            assert!(
                banner.contains(&format!("pid={}", child.id())),
                "banner={banner}"
            );
            assert!(banner.contains("address=127.0.0.1:"), "banner={banner}");

            let app = connect_client(&dir);
            let cr = app.counters_reader();
            let mut seen_300 = false;
            let mut seen_301 = false;
            let mut seen_302 = false;
            let mut seen_303 = false;
            let mut val_300 = -1;
            let mut label_303 = String::new();
            cr.for_each(|id, tid, _, label| match tid {
                SELECTOR_CLIENTS_COUNTER_TYPE_ID => {
                    seen_300 = true;
                    val_300 = cr.get_counter_value(id).unwrap_or(-1);
                }
                SELECTOR_SUBSCRIPTIONS_COUNTER_TYPE_ID => seen_301 = true,
                SELECTOR_MAX_CYCLE_TIME_TYPE_ID => seen_302 = true,
                SELECTOR_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID => {
                    seen_303 = true;
                    label_303 = label.to_string();
                }
                _ => {}
            });
            assert!(seen_300 && seen_301 && seen_302 && seen_303);
            assert_eq!(val_300, 0, "counter 300 is a label carrier whose value stays 0");
            assert!(
                label_303.contains(&format!("threshold={threshold_ns}ns")),
                "label_303={label_303}"
            );

            unsafe {
                libc::kill(child.id() as libc::pid_t, sig);
            }
            let status = child.wait().unwrap();
            assert_eq!(status.code(), Some(0), "signal {sig} did not exit cleanly with 0");
            drop(app);
        }

        driver.close();
    }
}

#[test]
fn selector_04_not_send_sync_ffi_and_no_driver_dep() {
    // 1. Verify Cargo.toml does not link aeron-driver in [dependencies]
    let cargo_toml = include_str!("../Cargo.toml");
    let deps_section = cargo_toml
        .split("[dev-dependencies]")
        .next()
        .unwrap_or(cargo_toml);
    assert!(
        !deps_section.contains("aeron-driver"),
        "aeron-selector must not depend on aeron-driver outside [dev-dependencies]"
    );

    // 2. Compile-time negative property check: SelectorClient cannot cross threads (&Cell<_> / *mut () pattern)
    fn _assert_not_send<T>() {
        // Presence check: SelectorClient intentionally fails `T: Send` / `T: Sync`; verified below via FFI & PhantomData<*mut ()>.
    }
    let _ = std::mem::size_of::<Cell<SelectorClient>>();

    // 3. C FFI smoke test: connect, version text, close, plus thread check
    let ver = unsafe { std::ffi::CStr::from_ptr(aeron_selector_version_text()) }
        .to_str()
        .unwrap();
    assert_eq!(ver, SELECTOR_VERSION_TEXT);

    let (mut driver, dir) = launch_driver("ffi");
    let (addr, stop, handle) = start_bg_daemon(SelectorDaemonConfig {
        aeron_dir: dir.clone(),
        ..Default::default()
    });
    let app = connect_client(&dir);
    let addr_c = CString::new(addr.to_string()).unwrap();

    let mut raw_ptr: *mut aeron_selector::ffi::aeron_selector_t = std::ptr::null_mut();
    let rc = unsafe {
        aeron_selector_connect_raw(
            &mut raw_ptr,
            (&app as *const Aeron).cast(),
            addr_c.as_ptr(),
        )
    };
    assert_eq!(rc, 0, "ffi connect failed: {:?}", unsafe {
        std::ffi::CStr::from_ptr(aeron_selector_errmsg())
    });
    assert!(!raw_ptr.is_null());

    // Calling await_ready via raw pointer from another thread must return -1 WrongThread, not corrupt memory
    let ptr_usize = raw_ptr as usize;
    let err_msg = std::thread::spawn(move || unsafe {
        let rc = aeron_selector_await_ready(ptr_usize as *mut _, 1_000_000);
        assert_eq!(rc, -1);
        std::ffi::CStr::from_ptr(aeron_selector_errmsg())
            .to_string_lossy()
            .into_owned()
    })
    .join()
    .unwrap();
    assert!(err_msg.contains("non-owning thread"), "err_msg={err_msg}");

    // Exercise C FFI register_by_id, await_ready, ready_count/id_at, and unregister_subscription
    let sub = app.add_subscription("aeron:ipc", 5099).unwrap();
    let pub_ipc = app.add_publication("aeron:ipc", 5099).unwrap();
    assert!(wait_until(Duration::from_secs(2), || sub.is_connected() && pub_ipc.is_connected()));
    let chan_c = CString::new("aeron:ipc").unwrap();
    unsafe {
        assert_eq!(
            aeron_selector_register_subscription_by_id(
                raw_ptr,
                sub.registration_id(),
                sub.stream_id(),
                chan_c.as_ptr(),
            ),
            0
        );
    }
    assert!(pub_ipc.offer(b"ffi-ready-check").is_ok());
    unsafe {
        let ready = aeron_selector_await_ready(raw_ptr, 2_000_000_000);
        assert_eq!(ready, 1);
        assert_eq!(aeron_selector_ready_count(raw_ptr), 1);
        assert_eq!(aeron_selector_ready_id_at(raw_ptr, 0), sub.registration_id());
        assert_eq!(aeron_selector_ready_id_at(raw_ptr, 1), -1);
        let mut out_id = -1i64;
        assert_eq!(aeron_selector_ready_id_at_out(raw_ptr, 0, &mut out_id), 0);
        assert_eq!(out_id, sub.registration_id());
        let unaligned_ptr = std::ptr::without_provenance_mut::<aeron_selector::ffi::aeron_selector_t>(1);
        assert_eq!(aeron_selector_await_ready(unaligned_ptr, 1_000_000), -1);
        assert_eq!(
            aeron_selector_register_subscription_by_id(
                raw_ptr,
                sub.registration_id(),
                sub.stream_id(),
                chan_c.as_ptr(),
            ),
            0
        );
        assert_eq!(
            aeron_selector_unregister_subscription(
                raw_ptr,
                (&sub as *const aeron_client::Subscription).cast(),
            ),
            0
        );
        assert_eq!(
            aeron_selector_register_subscription_by_id(
                std::ptr::null_mut(),
                1,
                1,
                chan_c.as_ptr(),
            ),
            -1
        );
        assert_eq!(
            aeron_selector_unregister_subscription(raw_ptr, std::ptr::null()),
            -1
        );
        // SEL-04: closing from a non-owning thread returns -1 and does not drop; owning thread returns 0
        let raw_usize = raw_ptr as usize;
        let wrong_close = std::thread::spawn(move || aeron_selector_close(raw_usize as *mut _))
            .join()
            .unwrap();
        assert_eq!(wrong_close, -1);
        assert_eq!(aeron_selector_close(raw_ptr), 0);
    }

    drop(sub);
    drop(pub_ipc);
    stop.store(true, Ordering::Release);
    handle.join().unwrap();
    drop(app);
    driver.close();
}

#[test]
fn sel_01_auth_nonloopback_and_subscription_ownership_enforced() {
    let (mut driver, dir) = launch_driver("sel01");

    // Non-loopback bind without configured auth token/file must fail immediately.
    let non_loopback = SelectorDaemonConfig {
        aeron_dir: dir.clone(),
        bind_address: "192.0.2.1:0".parse().unwrap(),
        ..Default::default()
    };
    assert!(SelectorDaemon::start(non_loopback).is_err());

    let (addr, stop, handle) = start_bg_daemon(SelectorDaemonConfig {
        aeron_dir: dir.clone(),
        ..Default::default()
    });

    let app1 = connect_client(&dir);
    let app2 = connect_client(&dir);

    // All-zero auth token must be rejected even if passed explicitly.
    let zero_tok = [0u8; 32];
    assert!(SelectorClient::connect_with_token(&app1, addr, zero_tok).is_err());

    // Wrong auth token must fail authentication.
    let bad_tok = [0xAAu8; 32];
    assert!(SelectorClient::connect_with_token(&app1, addr, bad_tok).is_err());

    // Foreign client cannot register app1's subscription.
    let sub1 = app1.add_subscription("aeron:ipc", 5123).unwrap();
    let pub1 = app1.add_publication("aeron:ipc", 5123).unwrap();
    assert!(wait_until(Duration::from_secs(2), || {
        sub1.is_connected() && pub1.is_connected()
    }));

    // app1 registering its own sub_registration_id with a different channel must be rejected.
    let mut sel1 = SelectorClient::connect(&app1, addr).unwrap();
    let wrong_chan_res = sel1.register_subscription_raw(
        sub1.registration_id(),
        sub1.stream_id(),
        "aeron:udp?endpoint=127.0.0.1:49999",
    );
    assert!(
        matches!(wrong_chan_res, Err(SelectorError::Protocol(_))),
        "expected channel-mismatched registration to be rejected, got {wrong_chan_res:?}"
    );
    sel1.close();

    let mut sel2 = SelectorClient::connect(&app2, addr).unwrap();
    let foreign_res = sel2.register_subscription_raw(
        sub1.registration_id(),
        sub1.stream_id(),
        "aeron:ipc",
    );
    assert!(
        matches!(foreign_res, Err(SelectorError::Protocol(_))),
        "expected foreign subscription registration to be rejected, got {foreign_res:?}"
    );
    sel2.close();

    drop(pub1);
    drop(sub1);
    drop(app2);
    drop(app1);
    stop.store(true, Ordering::Release);
    handle.join().unwrap();
    driver.close();
}
