use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aeron_archive::{ArchiveContext, ArchiveThreadingMode, ArchivingMediaDriver};
use aeron_client::Aeron;
use aeron_cluster::counters::{ConsensusModuleState, ElectionState};
use aeron_cluster::{
    Cluster, ClusterRole, ClusterTimeUnit, ClusteredService, ClusteredServiceContainer,
    ClusteredServiceContainerContext, ConsensusModule, ConsensusModuleContext, RecordingLog,
    ToggleState, CONSENSUS_MODULE_SERVICE_ID, ENTRY_TYPE_SNAPSHOT,
};
use aeron_common::concurrent::AtomicCounter;
use aeron_common::counters::{
    is_legacy_ats_counter, CLUSTER_CONTROL_TOGGLE_TYPE_ID, CLUSTER_ELECTION_STATE_TYPE_ID,
    CLUSTER_NODE_ROLE_TYPE_ID,
};
use aeron_common::properties::PropertyStore;
use aeron_driver::Context as DriverContext;
use aeron_insights::cli;
use aeron_insights::{
    collect_crypto_inventory, collect_metrics, format_prometheus_text, load_observable_sources,
    parse_custom_counters_csv, parse_prometheus_float, push_once, CustomCounterKind,
    HttpExporterConfig, HttpExporterServer, InsightsError, MetricFamily, MetricType,
    ObservableSource, PushExporterConfig,
};

fn unique_dir(name: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "aeron-rust-insights-{name}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn alloc_udp_ports(n: usize) -> Vec<u16> {
    let socks: Vec<UdpSocket> = (0..n)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    socks.iter().map(|s| s.local_addr().unwrap().port()).collect()
}

#[derive(Default)]
struct NoOpService;

impl ClusteredService for NoOpService {
    fn on_start(&mut self, _cluster: &mut Cluster, _snapshot: Option<&aeron_client::Image>) {}
    fn on_session_open(&mut self, _cluster: &mut Cluster, _session_id: i64, _ts: i64) {}
    fn on_session_close(
        &mut self,
        _cluster: &mut Cluster,
        _sid: i64,
        _ts: i64,
        _r: aeron_cluster::CloseReason,
    ) {
    }
    fn on_session_message(
        &mut self,
        _cluster: &mut Cluster,
        _sid: i64,
        _ts: i64,
        _data: &[u8],
        _h: &aeron_client::Header,
    ) {
    }
    fn on_timer_event(&mut self, _cluster: &mut Cluster, _corr_id: i64, _ts: i64) {}
    fn on_take_snapshot(
        &mut self,
        _cluster: &mut Cluster,
        _pub: &mut aeron_client::ExclusivePublication,
    ) {
    }
    fn on_role_change(&mut self, _cluster: &mut Cluster, _new_role: ClusterRole) {}
    fn on_terminate(&mut self, _cluster: &mut Cluster) {}
    fn on_new_leadership_term_event(
        &mut self,
        _cluster: &mut Cluster,
        _term_id: i64,
        _log_pos: i64,
        _ts: i64,
        _base: i64,
        _leader_id: i32,
        _log_sid: i32,
        _tu: ClusterTimeUnit,
        _ver: i32,
    ) {
    }
}

fn find_family<'a>(families: &'a [MetricFamily], name: &str) -> Option<&'a MetricFamily> {
    families.iter().find(|f| f.name == name)
}

#[test]
fn insights_01_sources_non_recursive_scan_and_mandatory_exporter_configs() {
    let dir = unique_dir("sources");
    let _g = DirGuard(dir.clone());

    std::fs::write(
        dir.join("driver.properties"),
        "type=driver\nversion=0\ndirectory=/tmp/drv\n",
    )
    .unwrap();
    std::fs::write(dir.join("README.txt"), "type=driver\n").unwrap();
    let nested = dir.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(
        nested.join("sub.properties"),
        "type=archive\nversion=0\nid=99\ndirectory=/tmp/arch\n",
    )
    .unwrap();

    let sources = load_observable_sources(dir.to_str().unwrap()).unwrap();
    assert_eq!(sources.len(), 1);
    assert!(matches!(sources[0], ObservableSource::Driver { .. }));

    // Empty PropertyStore fails both HTTP and Push configs (aeron.observable.sources mandatory).
    let empty = PropertyStore::new();
    assert!(HttpExporterConfig::from_properties(&empty).is_err());
    assert!(PushExporterConfig::from_properties(&empty).is_err());

    // Push config rejects omitting any of the 4 required properties.
    let base_keys = [
        ("aeron.observable.sources", dir.to_str().unwrap()),
        ("aeron.insights.exporter.pushgateway.address", "127.0.0.1:9091"),
        ("aeron.insights.exporter.job", "aeron-cluster"),
        ("aeron.insights.exporter.instance", "node-0"),
    ];
    for omitted in 0..4 {
        let mut s = PropertyStore::new();
        for (i, (k, v)) in base_keys.iter().enumerate() {
            if i != omitted {
                s.set_override(*k, *v);
            }
        }
        assert!(
            PushExporterConfig::from_properties(&s).is_err(),
            "missing key {} should fail",
            base_keys[omitted].0
        );
    }

    let mut valid_push = PropertyStore::new();
    for (k, v) in base_keys {
        valid_push.set_override(k, v);
    }
    let cfg = PushExporterConfig::from_properties(&valid_push).unwrap();
    assert_eq!(cfg.job, "aeron-cluster");
    assert_eq!(cfg.instance, "node-0");

    // Verify spec §10 item 13: honor_labels: true documented on push path.
    let export_src = include_str!("../src/export.rs");
    assert!(export_src.contains("honor_labels: true"));
}

#[test]
fn insights_02_prometheus_float_round_trip_and_custom_counters_validation() {
    let mut s1 = BTreeMap::new();
    s1.insert("agent", "conductor".to_string());
    let family = MetricFamily {
        name: "test_doubles".into(),
        help: "Test float serialization edge cases.".into(),
        metric_type: MetricType::Gauge,
        samples: vec![
            aeron_insights::MetricSample {
                labels: BTreeMap::new(),
                value: 1.25e-7,
            },
            aeron_insights::MetricSample {
                labels: BTreeMap::new(),
                value: 3.5e12,
            },
            aeron_insights::MetricSample {
                labels: s1,
                value: f64::NAN,
            },
            aeron_insights::MetricSample {
                labels: {
                    let mut l = BTreeMap::new();
                    l.insert("agent", "inf_pos".into());
                    l
                },
                value: f64::INFINITY,
            },
            aeron_insights::MetricSample {
                labels: {
                    let mut l = BTreeMap::new();
                    l.insert("agent", "inf_neg".into());
                    l
                },
                value: f64::NEG_INFINITY,
            },
        ],
    };

    let text = format_prometheus_text(&[family]);
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .collect();
    assert_eq!(lines.len(), 5);

    let v0 = parse_prometheus_float(lines[0].split_whitespace().last().unwrap()).unwrap();
    assert!((v0 - 1.25e-7).abs() < 1e-16);
    let v1 = parse_prometheus_float(lines[1].split_whitespace().last().unwrap()).unwrap();
    assert!((v1 - 3.5e12).abs() < 1e-3);
    assert!(parse_prometheus_float(lines[2].split_whitespace().last().unwrap())
        .unwrap()
        .is_nan());
    assert_eq!(
        parse_prometheus_float(lines[3].split_whitespace().last().unwrap()).unwrap(),
        f64::INFINITY
    );
    assert_eq!(
        parse_prometheus_float(lines[4].split_whitespace().last().unwrap()).unwrap(),
        f64::NEG_INFINITY
    );

    // Custom counters reject typeId <= 1000 (including 1000).
    for bad_id in [0, 999, 1000] {
        let csv = format!("{bad_id},orders_total,Total orders processed.,counter\n");
        assert!(
            parse_custom_counters_csv(&csv).is_err(),
            "typeId {bad_id} must be rejected"
        );
    }

    let ok_csv = "1001,orders_processed_total,Orders processed successfully.,counter\n\
                  1002,queue_depth,Current queue depth.,gauge\n";
    let parsed = parse_custom_counters_csv(ok_csv).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].prometheus_name, "custom_orders_processed_total");
    assert_eq!(parsed[0].kind, CustomCounterKind::Counter);
    assert_eq!(parsed[1].prometheus_name, "custom_queue_depth");
    assert_eq!(parsed[1].kind, CustomCounterKind::Gauge);
}

#[test]
fn insights_03_live_metrics_snapshot_invalidation_exporters_and_cli() {
    let dir = unique_dir("live");
    let _g = DirGuard(dir.clone());
    let ports = alloc_udp_ports(4);
    let cl_in = format!("127.0.0.1:{}", ports[0]);
    let cl_cons = format!("127.0.0.1:{}", ports[1]);
    let cl_log = format!("127.0.0.1:{}", ports[2]);
    let cl_arch = format!("127.0.0.1:{}", ports[3]);

    let drv_dir = dir.join("driver");
    let arch_dir = dir.join("archive");
    let cl_dir = dir.join("cluster0");
    let src_dir = dir.join("sources");
    std::fs::create_dir_all(&src_dir).unwrap();

    let d_ctx = DriverContext::new()
        .set_aeron_dir(&drv_dir)
        .small_buffers()
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true);
    let a_ctx = ArchiveContext::new()
        .archive_id(0)
        .small_buffers()
        .threading_mode(ArchiveThreadingMode::Shared)
        .archive_dir(&arch_dir)
        .control_channel(format!("aeron:udp?endpoint={cl_arch}"))
        .recording_events_enabled(false)
        .delete_archive_on_start(true);
    let _amd = ArchivingMediaDriver::launch(d_ctx, a_ctx).unwrap();

    let member_str = format!("0,{cl_in},{cl_cons},{cl_log},{cl_in},{cl_arch}");
    let cm_ctx = ConsensusModuleContext::new()
        .cluster_id(0)
        .member_id(0)
        .appointed_leader_id(0)
        .service_count(1)
        .aeron_dir(&drv_dir)
        .cluster_dir(&cl_dir)
        .cluster_members(&member_str)
        .ingress_channel("aeron:ipc")
        .log_channel("aeron:ipc");
    let _cm = ConsensusModule::launch(cm_ctx).unwrap();
    let _svc = ClusteredServiceContainer::launch(
        ClusteredServiceContainerContext::new()
            .service_id(0)
            .aeron_dir(&drv_dir)
            .cluster_dir(&cl_dir),
        NoOpService,
    )
    .unwrap();

    let aeron = Aeron::connect(aeron_client::Context::new().set_aeron_dir(&drv_dir)).unwrap();
    let dl = Instant::now() + Duration::from_secs(5);
    loop {
        let reader = aeron.counters_reader();
        let cid = aeron_cluster::find_cluster_counter_id(&reader, CLUSTER_NODE_ROLE_TYPE_ID, 0);
        let elec_cid =
            aeron_cluster::find_cluster_counter_id(&reader, CLUSTER_ELECTION_STATE_TYPE_ID, 0);
        if cid >= 0
            && reader.get_counter_value(cid).unwrap_or(0) == 2
            && elec_cid >= 0
            && reader.get_counter_value(elec_cid).unwrap_or(0) == 17
        {
            break;
        }
        assert!(Instant::now() < dl, "timed out waiting for leader election");
        std::thread::sleep(Duration::from_millis(10));
    }

    // Add a custom counter (1001), a simulated DPDK counter (75, non-ATS), and a legacy ATS counter (76).
    let custom_counter = aeron
        .add_counter(1001, &0i32.to_le_bytes(), "custom test orders")
        .unwrap();
    custom_counter.set(42);
    let _dpdk_sim = aeron
        .add_counter(75, &0i32.to_le_bytes(), "DPDK port info eth0")
        .unwrap();
    let _ats_legacy_sim = aeron
        .add_counter(76, &0i32.to_le_bytes(), "ATS legacy discards test")
        .unwrap();

    // Populate observable source files (plus ignored nested dir).
    let prop_path = |p: &std::path::Path| p.to_string_lossy().replace('\\', "/");
    std::fs::write(
        src_dir.join("01-driver.properties"),
        format!("type=driver\nversion=0\ndirectory={}\n", prop_path(&drv_dir)),
    )
    .unwrap();
    std::fs::write(
        src_dir.join("02-archive.properties"),
        format!("type=archive\nversion=0\nid=0\ndirectory={}\n", prop_path(&arch_dir)),
    )
    .unwrap();
    std::fs::write(
        src_dir.join("03-cluster.properties"),
        format!("type=cluster\nversion=0\nid=0\ndirectory={}\n", prop_path(&cl_dir)),
    )
    .unwrap();
    let nested = src_dir.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(
        nested.join("ignored.properties"),
        "type=driver\nversion=0\ndirectory=/nonexistent\n",
    )
    .unwrap();

    let custom_defs = parse_custom_counters_csv(
        "1001,orders_total,Total application orders processed.,counter\n",
    )
    .unwrap();
    let sources = load_observable_sources(src_dir.to_str().unwrap()).unwrap();
    assert_eq!(sources.len(), 3);

    // Trigger a live cluster snapshot via Cluster control toggle.
    let reader = aeron.counters_reader();
    let toggle_cid =
        aeron_cluster::find_cluster_counter_id(&reader, CLUSTER_CONTROL_TOGGLE_TYPE_ID, 0);
    assert!(toggle_cid >= 0);
    let toggle_atomic = AtomicCounter::new(reader.values_buffer(), toggle_cid).unwrap();
    assert!(ToggleState::Snapshot.toggle(&toggle_atomic));

    let dl_snap = Instant::now() + Duration::from_secs(5);
    let mut last_seen = (0.0f64, 0.0f64, -1.0f64);
    loop {
        if let Ok(fams) = collect_metrics(&sources, &custom_defs) {
            let valid = find_family(&fams, "cluster_valid_snapshots")
                .and_then(|f| f.samples.first())
                .map(|s| s.value)
                .unwrap_or(0.0);
            let taken = find_family(&fams, "cluster_snapshots_taken_total")
                .and_then(|f| f.samples.first())
                .map(|s| s.value)
                .unwrap_or(0.0);
            let elec = find_family(&fams, "cluster_election_state")
                .and_then(|f| f.samples.first())
                .map(|s| s.value)
                .unwrap_or(-1.0);
            last_seen = (valid, taken, elec);
            if valid >= 1.0 && taken >= 1.0 && (elec - 17.0).abs() < 0.01 {
                break;
            }
        }
        assert!(
            Instant::now() < dl_snap,
            "timed out waiting for snapshot + election=17 (last={last_seen:?})"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let families = collect_metrics(&sources, &custom_defs).unwrap();

    // Spec §5.2 & §10 checks.
    let elec = find_family(&families, "cluster_election_state").unwrap();
    assert_eq!(elec.samples[0].value, 17.0);
    assert_eq!(elec.samples[0].labels.get("clusterId").map(String::as_str), Some("0"));

    let role = find_family(&families, "cluster_node_role").unwrap();
    assert_eq!(role.samples[0].value, 2.0);
    assert_eq!(role.samples[0].labels.get("clusterId").map(String::as_str), Some("0"));

    let hb = find_family(&families, "driver_heartbeat_age_seconds").unwrap();
    assert!(hb.samples[0].value >= 0.0);
    assert!(hb.samples[0].labels.is_empty());

    let bytes_sent = find_family(&families, "driver_bytes_sent_total").unwrap();
    assert!(bytes_sent.samples[0].labels.is_empty());

    let drv_errs = find_family(&families, "driver_errors_total").unwrap();
    assert!(drv_errs.samples[0].labels.is_empty());

    // Cardinality checks: driver agent, archiveId, archive agent (shared-threading => ONLY archive-conductor), clusterId + serviceId.
    let drv_cyc = find_family(&families, "driver_max_cycle_time_seconds").unwrap();
    assert!(drv_cyc.samples.iter().all(|s| s.labels.contains_key("agent")));
    assert!(find_family(&families, "driver_cycle_time_threshold_exceeded_total").is_some());
    assert!(find_family(&families, "driver_name_resolver_max_time_seconds").is_some());
    assert!(find_family(&families, "driver_name_resolver_time_threshold_exceeded_total").is_some());

    let arch_ctrl = find_family(&families, "archive_control_sessions").unwrap();
    assert_eq!(arch_ctrl.samples[0].labels.get("archiveId").map(String::as_str), Some("0"));

    let arch_cyc = find_family(&families, "archive_max_cycle_time_seconds").unwrap();
    assert_eq!(arch_cyc.samples.len(), 1);
    assert_eq!(arch_cyc.samples[0].labels.get("agent").map(String::as_str), Some("archive-conductor"));
    assert_eq!(arch_cyc.samples[0].labels.get("archiveId").map(String::as_str), Some("0"));
    assert!(!arch_cyc.samples.iter().any(|s| {
        matches!(
            s.labels.get("agent").map(String::as_str),
            Some("archive-recorder" | "archive-replayer")
        )
    }));
    assert!(find_family(&families, "archive_cycle_time_threshold_exceeded_total").is_some());

    // Cluster & service processing-time pairs + dual snapshot threshold metric.
    assert!(find_family(&families, "cluster_max_cycle_time_seconds").is_some());
    assert!(find_family(&families, "cluster_cycle_time_threshold_exceeded_total").is_some());
    assert!(find_family(&families, "cluster_max_snapshot_duration_seconds").is_some());
    let cm_snap_thresh = find_family(&families, "cluster_snapshot_duration_threshold_exceeded_total").unwrap();
    assert!(cm_snap_thresh.samples.iter().any(|s| s.labels.get("serviceId").map(String::as_str) == Some("0")));

    let svc_cyc = find_family(&families, "cluster_service_max_cycle_time_seconds").unwrap();
    assert_eq!(svc_cyc.samples[0].labels.get("clusterId").map(String::as_str), Some("0"));
    assert_eq!(svc_cyc.samples[0].labels.get("serviceId").map(String::as_str), Some("0"));
    assert!(find_family(&families, "cluster_service_cycle_time_threshold_exceeded_total").is_some());
    let svc_errs = find_family(&families, "cluster_service_errors_total").unwrap();
    assert_eq!(svc_errs.samples[0].labels.get("serviceId").map(String::as_str), Some("0"));
    let svc_snap_max = find_family(&families, "cluster_service_max_snapshot_duration_seconds").unwrap();
    assert_eq!(svc_snap_max.samples[0].labels.get("serviceId").map(String::as_str), Some("0"));
    let svc_snap_thresh = find_family(&families, "cluster_service_snapshot_duration_threshold_exceeded_total").unwrap();
    assert_eq!(svc_snap_thresh.samples[0].labels.get("serviceId").map(String::as_str), Some("0"));

    // Custom counter check.
    let custom_fam = find_family(&families, "custom_orders_total").unwrap();
    assert_eq!(custom_fam.samples[0].value, 42.0);

    // Snapshot invalidation check: cluster_valid_snapshots drops while cluster_snapshots_taken_total does not.
    let taken_before = find_family(&families, "cluster_snapshots_taken_total").unwrap().samples[0].value;
    let valid_before = find_family(&families, "cluster_valid_snapshots").unwrap().samples[0].value;
    assert!(valid_before >= 1.0);

    {
        let mut rlog = RecordingLog::open(&cl_dir, false, 0).unwrap();
        let idx = rlog
            .entries()
            .iter()
            .find(|e| e.is_valid && e.entry_type == ENTRY_TYPE_SNAPSHOT && e.service_id == CONSENSUS_MODULE_SERVICE_ID)
            .expect("valid CM snapshot entry")
            .entry_index;
        rlog.invalidate_entry(idx).unwrap();
    }
    let after_inval = collect_metrics(&sources, &custom_defs).unwrap();
    let taken_after = find_family(&after_inval, "cluster_snapshots_taken_total").unwrap().samples[0].value;
    let valid_after = find_family(&after_inval, "cluster_valid_snapshots").unwrap().samples[0].value;
    assert_eq!(taken_after, taken_before);
    assert_eq!(valid_after, valid_before - 1.0);

    // HTTP Exporter server check.
    let http_cfg = HttpExporterConfig {
        sources_spec: src_dir.to_string_lossy().into_owned(),
        listen_host: "127.0.0.1".into(),
        listen_port: 0,
        custom_counters_path: None,
    };
    let srv = HttpExporterServer::start(http_cfg, custom_defs.clone()).unwrap();
    let addr = srv.bound_addr();
    {
        let mut conn = TcpStream::connect(addr).unwrap();
        conn.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        conn.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("200 OK"), "unexpected HTTP response: {resp}");
        assert!(resp.contains("cluster_election_state{clusterId=\"0\"} 17"));
        assert!(resp.contains("custom_orders_total 42"));
    }
    {
        let mut conn = TcpStream::connect(addr).unwrap();
        conn.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        conn.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("200 OK"));
    }
    srv.shutdown();

    // Push Exporter client check against local mock Push Gateway listener.
    let gw_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_handle = std::thread::spawn(move || {
        let (mut sock, _) = gw_listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut req = String::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = sock.read(&mut buf) {
            if n == 0 {
                break;
            }
            req.push_str(&String::from_utf8_lossy(&buf[..n]));
            if req.contains("\r\n\r\n") && req.contains("cluster_election_state") {
                break;
            }
        }
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        req
    });
    let push_cfg = PushExporterConfig {
        sources_spec: src_dir.to_string_lossy().into_owned(),
        pushgateway_address: format!("http://{gw_addr}"),
        job: "aeron-job".into(),
        instance: "inst-0".into(),
        interval: Duration::from_secs(1),
        custom_counters_path: None,
    };
    push_once(&push_cfg, &sources, &custom_defs).unwrap();
    let push_req = gw_handle.join().unwrap();
    assert!(push_req.starts_with("PUT /metrics/job/aeron-job/instance/inst-0 HTTP/1.1"));
    assert!(push_req.contains("cluster_election_state{clusterId=\"0\"} 17"));

    // Crypto inventory filtering check: 75 ("DPDK") ignored, 76 ("ATS") recorded.
    let crypto_inv = collect_crypto_inventory(&sources).unwrap();
    assert_eq!(crypto_inv.legacy_counter_ids_seen, vec![76]);

    // CLI commands verification.
    let mut props = PropertyStore::new();
    props.set_override("aeron.observable.sources", src_dir.to_str().unwrap());

    let run_cli = |args: &[&str]| -> String {
        let mut out = Vec::new();
        let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        cli::run_command(&props, &owned, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    };

    let status_out = run_cli(&["cluster-status"]);
    assert!(status_out.contains("Cluster ID: 0"));
    assert!(status_out.contains("Consensus module state: ACTIVE"));
    assert!(status_out.contains("Cluster node role: LEADER"));
    assert!(status_out.contains("Cluster election state: CLOSED"));
    assert!(status_out.contains("Log position:"));

    let pt_out = run_cli(&["processing-time"]);
    assert!(pt_out.contains("===== Processing times for the Media Driver ====="));
    assert!(pt_out.contains("conductor: max="));
    assert!(pt_out.contains("===== Processing times for the Archive ====="));
    assert!(pt_out.contains("===== Processing times for the Cluster ====="));
    assert!(!pt_out.contains("[typeId=200]"));

    let loss_out = run_cli(&["loss"]);
    assert!(loss_out.contains("  #OBSERVATION_COUNT,TOTAL_BYTES_LOST,FIRST_OBSERVATION,LAST_OBSERVATION,SESSION_ID,STREAM_ID,CHANNEL,SOURCE"));
    assert!(loss_out.contains("Total number of NAKs received:"));

    let err_out = run_cli(&["errors"]);
    assert!(err_out.contains("No errors recorded for: Media Driver"));
    assert!(err_out.contains("No errors recorded for: Archive"));
    assert!(err_out.contains("No errors recorded for: Cluster ("));
    assert!(err_out.contains("No errors recorded for: Clustered Service 0"));

    let cnc_desc = run_cli(&["describe-file", drv_dir.join("cnc.dat").to_str().unwrap()]);
    assert!(cnc_desc.contains("Type: Media Driver Command and Control file"));
    assert!(cnc_desc.contains("Found "));
    assert!(cnc_desc.contains("counters"));

    let cat_desc = run_cli(&["describe-file", arch_dir.join("archive.catalog").to_str().unwrap()]);
    assert!(cat_desc.contains("Type: Archive Catalog File"));
    assert!(cat_desc.contains("Found "));

    let crypto_cli = run_cli(&["crypto-inventory"]);
    assert!(crypto_cli.contains("Legacy counter IDs (70..=79) seen: [76]"));
}

#[test]
fn insights_04_hardening_regressions() {
    let dir = unique_dir("insights-hardening");
    let _g = DirGuard(dir.clone());

    // SCREAMING_SNAKE_CASE enums.
    assert_eq!(ElectionState::CandidateBallot.as_str(), "CANDIDATE_BALLOT");
    assert_eq!(ConsensusModuleState::Active.as_str(), "ACTIVE");
    assert_eq!(ClusterRole::Leader.as_str(), "LEADER");

    // is_legacy_ats_counter helper + fail-closed empty crypto inventory.
    assert!(is_legacy_ats_counter(70, "ATS transports legacy"));
    assert!(!is_legacy_ats_counter(70, "ATS RSA key unknown"));
    assert!(is_legacy_ats_counter(76, "ATS dropped SM legacy"));
    assert!(!is_legacy_ats_counter(76, "DPDK transport eth0"));

    // Custom CSV parser: RFC-4180 quotes, header skip, duplicate & colon rejection.
    let csv = "typeId,name,help,type\n\
               1005,quoted_metric,\"Help text, with comma\",counter\n";
    let defs = parse_custom_counters_csv(csv).unwrap();
    assert_eq!(defs.len(), 1);
    assert_eq!(defs[0].help, "Help text, with comma");
    assert!(parse_custom_counters_csv("1005,bad:name,help,counter\n").is_err());
    assert!(parse_custom_counters_csv("1005,a,h,counter\n1005,b,h,counter\n").is_err());
    assert!(parse_custom_counters_csv("1005,dup,h,counter\n1006,dup,h,counter\n").is_err());

    // ObservableSource validation: version != 0 and missing id rejected.
    let bad_ver = dir.join("bad_ver.properties");
    std::fs::write(&bad_ver, "type=driver\nversion=1\ndirectory=/tmp/drv\n").unwrap();
    assert!(ObservableSource::from_properties_file(&bad_ver).is_err());
    let missing_arch_id = dir.join("missing_arch_id.properties");
    std::fs::write(&missing_arch_id, "type=archive\nversion=0\ndirectory=/tmp/arch\n").unwrap();
    assert!(ObservableSource::from_properties_file(&missing_arch_id).is_err());

    // Dashboard JSON validity check.
    let dashboard_json = include_str!("../dashboards/aeron-cluster-insights.json");
    assert!(dashboard_json.contains("\"schemaVersion\": 39"));
    assert!(dashboard_json.contains("driver_sender_bpe_total"));
    assert!(dashboard_json.contains("insights_source_scrape_errors_total"));

    // Dedicated ArchiveThreadingMode + driver_sender_bpe_total + duplicate custom counter +
    // partially invalidated snapshot set + empty crypto fail-closed + describe-file.
    let drv_dir = dir.join("driver");
    let arch_dir = dir.join("archive");
    let cl_dir = dir.join("cluster");
    let src_dir = dir.join("sources");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&cl_dir).unwrap();

    let d_ctx = DriverContext::new()
        .set_aeron_dir(&drv_dir)
        .small_buffers()
        .set_dir_delete_on_start(true)
        .set_dir_delete_on_shutdown(true);
    let a_ctx = ArchiveContext::new()
        .archive_id(0)
        .small_buffers()
        .threading_mode(ArchiveThreadingMode::Dedicated)
        .archive_dir(&arch_dir)
        .control_channel_enabled(false)
        .recording_events_enabled(false)
        .delete_archive_on_start(true);
    let _amd = ArchivingMediaDriver::launch(d_ctx, a_ctx).unwrap();
    let aeron = Aeron::connect(aeron_client::Context::new().set_aeron_dir(&drv_dir)).unwrap();

    // Two counters sharing typeId=1005: must emit single unlabeled sample for lowest ID (value 11).
    let c_first = aeron
        .add_counter(1005, &1i32.to_le_bytes(), "dup first")
        .unwrap();
    c_first.set(11);
    let c_second = aeron
        .add_counter(1005, &2i32.to_le_bytes(), "dup second")
        .unwrap();
    c_second.set(22);

    // Partially invalidated snapshot set in recording.log (service 0 invalid, CM -1 valid).
    let mut rlog = RecordingLog::open(&cl_dir, true, 0).unwrap();
    rlog.append_snapshot(10, 1, 0, 1024, 1000, 0).unwrap();
    rlog.append_snapshot(11, 1, 0, 1024, 1000, CONSENSUS_MODULE_SERVICE_ID)
        .unwrap();
    rlog.invalidate_entry(0).unwrap();

    let prop_path = |p: &std::path::Path| p.to_string_lossy().replace('\\', "/");
    std::fs::write(
        src_dir.join("01-driver.properties"),
        format!("type=driver\nversion=0\ndirectory={}\n", prop_path(&drv_dir)),
    )
    .unwrap();
    std::fs::write(
        src_dir.join("02-archive.properties"),
        format!("type=archive\nversion=0\nid=0\ndirectory={}\n", prop_path(&arch_dir)),
    )
    .unwrap();
    std::fs::write(
        src_dir.join("03-cluster.properties"),
        format!("type=cluster\nversion=0\nid=0\ndirectory={}\n", prop_path(&cl_dir)),
    )
    .unwrap();

    // Poll briefly until dedicated recorder/replayer agents write initial max cycle time.
    let sources = load_observable_sources(src_dir.to_str().unwrap()).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    let fams = collect_metrics(&sources, &defs).unwrap();

    let arch_cyc = find_family(&fams, "archive_max_cycle_time_seconds").unwrap();
    let agents: Vec<_> = arch_cyc
        .samples
        .iter()
        .filter_map(|s| s.labels.get("agent").map(String::as_str))
        .collect();
    assert!(agents.contains(&"archive-conductor"));
    assert!(agents.contains(&"archive-recorder"));
    assert!(agents.contains(&"archive-replayer"));

    let bpe = find_family(&fams, "driver_sender_bpe_total").unwrap();
    assert!(bpe.samples.iter().any(|s| s.labels.is_empty()));

    let custom_fam = find_family(&fams, "custom_quoted_metric").unwrap();
    assert_eq!(custom_fam.samples.len(), 1);
    assert!(custom_fam.samples[0].labels.is_empty());
    assert_eq!(custom_fam.samples[0].value, 11.0);

    let valid_snaps = find_family(&fams, "cluster_valid_snapshots").unwrap();
    assert_eq!(valid_snaps.samples[0].value, 0.0);

    // Partial-scrape errors counter increments when cluster mark file is missing.
    let scrape_errs = find_family(&fams, "insights_source_scrape_errors_total").unwrap();
    assert!(scrape_errs.samples.iter().any(|s| s.value >= 1.0));

    // HTTP 405 Method Not Allowed and HEAD support.
    let http_cfg = HttpExporterConfig {
        sources_spec: src_dir.join("01-driver.properties").to_string_lossy().into_owned(),
        listen_host: "127.0.0.1".into(),
        listen_port: 0,
        custom_counters_path: None,
    };
    let srv = HttpExporterServer::start(http_cfg, Vec::new()).unwrap();
    let addr = srv.bound_addr();
    {
        let mut conn = TcpStream::connect(addr).unwrap();
        conn.write_all(b"POST /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        conn.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 405 Method Not Allowed"));
    }
    {
        let mut conn = TcpStream::connect(addr).unwrap();
        conn.write_all(b"HEAD /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        conn.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.ends_with("\r\n\r\n"));
    }
    srv.shutdown();

    // Push @base64 encoding when instance contains '/' + RemoteHttp error on 503.
    let gw = TcpListener::bind("127.0.0.1:0").unwrap();
    let gw_addr = gw.local_addr().unwrap();
    let gw_thread = std::thread::spawn(move || {
        let (mut sock, _) = gw.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0u8; 2048];
        let mut req = String::new();
        while let Ok(n) = sock.read(&mut buf) {
            if n == 0 {
                break;
            }
            req.push_str(&String::from_utf8_lossy(&buf[..n]));
            if req.contains("\r\n\r\n") && req.contains("insights_timestamp_seconds") {
                break;
            }
        }
        let _ = sock.write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        req
    });
    let push_cfg = PushExporterConfig {
        sources_spec: String::new(),
        pushgateway_address: format!("http://{gw_addr}"),
        job: "aeron".into(),
        instance: "rack/node-1".into(),
        interval: Duration::from_secs(1),
        custom_counters_path: None,
    };
    let push_err = push_once(&push_cfg, &sources[..1], &defs).unwrap_err();
    assert!(matches!(push_err, InsightsError::RemoteHttp { status: 503, .. }));
    let raw_req = gw_thread.join().unwrap();
    assert!(raw_req.contains("/metrics/job/aeron/instance@base64/"));

    // CLI describe-file (archive-mark.dat + directory) & crypto-inventory fail-closed.
    let mut props = PropertyStore::new();
    props.set_override(
        "aeron.observable.sources",
        src_dir.join("01-driver.properties").to_str().unwrap(),
    );
    let mut out = Vec::new();
    cli::run_command(&props, &["crypto-inventory".into()], &mut out).unwrap();
    let crypto_out = String::from_utf8(out).unwrap();
    assert!(crypto_out.contains("PQC/CNSA 2.0 ready: false"));

    let mut desc_arch = Vec::new();
    cli::run_command(
        &props,
        &[
            "describe-file".into(),
            arch_dir.join("archive-mark.dat").to_string_lossy().into_owned(),
        ],
        &mut desc_arch,
    )
    .unwrap();
    assert!(String::from_utf8(desc_arch)
        .unwrap()
        .contains("Type: Archive Mark File"));

    let mut desc_dir = Vec::new();
    cli::run_command(
        &props,
        &["describe-file".into(), drv_dir.to_string_lossy().into_owned()],
        &mut desc_dir,
    )
    .unwrap();
    assert!(String::from_utf8(desc_dir)
        .unwrap()
        .contains("Type: Directory"));
}
