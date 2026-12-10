use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use aeron_common::properties::PropertyStore;

use crate::custom_counters::{
    is_valid_prometheus_metric_name, resolve_custom_counters, CustomCounterDef,
};
use crate::http_parse::{
    encode_pushgateway_label, is_valid_prometheus_label_name, parse_pushgateway_url,
    percent_decode_path, sanitize_status_line, write_help_escaped, write_label_escaped,
};
use crate::metrics::{collect_metrics, MetricFamily};
use crate::observable::{load_observable_sources, log_msg, InsightsError, LogLevel, ObservableSource, Result};

const MAX_HTTP_REQ_HEADER_BYTES: u64 = 8192;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_CONCURRENT_HTTP_CONNS: usize = 16;

struct ActiveStreamsState {
    stopped: bool,
    streams: HashMap<u64, TcpStream>,
}

struct ActiveConnGuard {
    count: Arc<AtomicUsize>,
    conn_id: u64,
    active_streams: Arc<Mutex<ActiveStreamsState>>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.active_streams.lock() {
            st.streams.remove(&self.conn_id);
        }
        self.count.fetch_sub(1, Ordering::AcqRel);
    }
}

fn send_http_503(mut stream: TcpStream) {
    send_http_simple(&mut stream, "503 Service Unavailable", "");
}

/// Streams metric families in Prometheus text exposition format (`0.0.4`) into `out`.
pub fn format_prometheus_text_into(families: &[MetricFamily], out: &mut String) {
    for fam in families {
        if !is_valid_prometheus_metric_name(&fam.name) {
            continue;
        }
        out.push_str("# HELP ");
        out.push_str(&fam.name);
        out.push(' ');
        write_help_escaped(out, &fam.help);
        out.push('\n');
        let _ = writeln!(out, "# TYPE {} {}", fam.name, fam.metric_type.as_str());
        for sample in &fam.samples {
            out.push_str(&fam.name);
            let mut wrote_open = false;
            for (k, v) in &sample.labels {
                if !is_valid_prometheus_label_name(k) {
                    continue;
                }
                if !wrote_open {
                    out.push('{');
                    wrote_open = true;
                } else {
                    out.push(',');
                }
                out.push_str(k);
                out.push_str("=\"");
                write_label_escaped(out, v);
                out.push('"');
            }
            if wrote_open {
                out.push('}');
            }
            out.push(' ');
            write_prometheus_float(sample.value, out);
            out.push('\n');
        }
    }
}

/// Renders metric families in Prometheus text exposition format (`0.0.4`).
pub fn format_prometheus_text(families: &[MetricFamily]) -> String {
    let mut out = String::with_capacity(4096);
    format_prometheus_text_into(families, &mut out);
    out
}

fn write_prometheus_float(val: f64, out: &mut String) {
    if val.is_nan() {
        out.push_str("NaN");
    } else if val == f64::INFINITY {
        out.push_str("+Inf");
    } else if val == f64::NEG_INFINITY {
        out.push_str("-Inf");
    } else {
        let _ = write!(out, "{val}");
    }
}

pub fn format_prometheus_float(val: f64) -> String {
    let mut out = String::with_capacity(24);
    write_prometheus_float(val, &mut out);
    out
}

/// Parses a Prometheus float token (handles standard floats, scientific notation, `NaN`, `+Inf`, `-Inf`).
pub fn parse_prometheus_float(raw: &str) -> std::result::Result<f64, String> {
    match raw.trim() {
        "NaN" => Ok(f64::NAN),
        "+Inf" | "Inf" => Ok(f64::INFINITY),
        "-Inf" => Ok(f64::NEG_INFINITY),
        other => other
            .parse::<f64>()
            .map_err(|e| format!("invalid prometheus float '{other}': {e}")),
    }
}

#[derive(Debug, Clone)]
pub struct HttpExporterConfig {
    pub sources_spec: String,
    pub listen_host: String,
    pub listen_port: u16,
    pub custom_counters_path: Option<String>,
}

impl HttpExporterConfig {
    pub fn from_properties(store: &PropertyStore) -> Result<Self> {
        let sources_spec = store.get("aeron.observable.sources").ok_or_else(|| {
            InsightsError::Configuration(
                "missing mandatory aeron.observable.sources property".into(),
            )
        })?;
        let listen_host = store.get_or("aeron.insights.exporter.listen.host", "localhost");
        let port_i32 = store.get_i32("aeron.insights.exporter.listen.port", 8080)?;
        let listen_port = u16::try_from(port_i32).map_err(|_| {
            InsightsError::Configuration(format!("invalid listen port: {port_i32}"))
        })?;
        let custom_counters_path = store.get("aeron.insights.exporter.counters.custom");
        Ok(Self {
            sources_spec,
            listen_host,
            listen_port,
            custom_counters_path,
        })
    }
}

pub struct HttpExporterServer {
    bound_addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    active_streams: Arc<Mutex<ActiveStreamsState>>,
    handle: Option<JoinHandle<()>>,
}

impl HttpExporterServer {
    pub fn start(
        cfg: HttpExporterConfig,
        custom_counters: Vec<CustomCounterDef>,
    ) -> Result<Self> {
        load_observable_sources(&cfg.sources_spec)?;
        let resolved_custom = if custom_counters.is_empty() {
            resolve_custom_counters(cfg.custom_counters_path.as_deref())?
        } else {
            custom_counters
        };
        for c in &resolved_custom {
            if !is_valid_prometheus_metric_name(&c.prometheus_name) {
                return Err(InsightsError::Configuration(format!(
                    "invalid custom counter metric name '{}'",
                    c.prometheus_name
                )));
            }
        }
        let sources_spec = Arc::new(cfg.sources_spec);
        let custom_counters = Arc::new(resolved_custom);
        let listener = TcpListener::bind((cfg.listen_host.as_str(), cfg.listen_port))?;
        listener.set_nonblocking(true)?;
        let bound_addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let active_conns = Arc::new(AtomicUsize::new(0));
        let active_streams: Arc<Mutex<ActiveStreamsState>> = Arc::new(Mutex::new(ActiveStreamsState {
            stopped: false,
            streams: HashMap::new(),
        }));
        let worker_streams = Arc::clone(&active_streams);
        let next_conn_id = Arc::new(AtomicU64::new(1));

        let handle = std::thread::Builder::new()
            .name("aeron-insights-http".into())
            .spawn(move || {
                let mut workers: Vec<JoinHandle<()>> = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    workers.retain(|w| !w.is_finished());
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let acquired = loop {
                                let c = active_conns.load(Ordering::Acquire);
                                if c >= MAX_CONCURRENT_HTTP_CONNS {
                                    break false;
                                }
                                if active_conns
                                    .compare_exchange_weak(
                                        c,
                                        c + 1,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    )
                                    .is_ok()
                                {
                                    break true;
                                }
                            };
                            if !acquired {
                                send_http_503(stream);
                                continue;
                            }
                            let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
                            let mut aborted_on_stop = false;
                            if let Ok(mut st) = worker_streams.lock() {
                                if st.stopped || stop_flag.load(Ordering::Acquire) {
                                    aborted_on_stop = true;
                                } else if let Ok(dup) = stream.try_clone() {
                                    st.streams.insert(conn_id, dup);
                                }
                            }
                            if aborted_on_stop {
                                active_conns.fetch_sub(1, Ordering::AcqRel);
                                let _ = stream.shutdown(Shutdown::Both);
                                break;
                            }
                            let guard = ActiveConnGuard {
                                count: Arc::clone(&active_conns),
                                conn_id,
                                active_streams: Arc::clone(&worker_streams),
                            };
                            let req_sources_spec = Arc::clone(&sources_spec);
                            let req_custom = Arc::clone(&custom_counters);
                            let fallback = stream.try_clone().ok();
                            let spawn_res = std::thread::Builder::new()
                                .name("aeron-insights-req".into())
                                .spawn(move || {
                                    let _guard = guard;
                                    let mut body_scratch = String::with_capacity(4096);
                                    let mut req_line = String::with_capacity(256);
                                    let _ = handle_http_request(
                                        &mut stream,
                                        &req_sources_spec,
                                        &req_custom,
                                        &mut req_line,
                                        &mut body_scratch,
                                    );
                                });
                            match spawn_res {
                                Ok(worker_handle) => {
                                    drop(fallback);
                                    workers.push(worker_handle);
                                }
                                Err(_) => {
                                    if let Some(s) = fallback {
                                        send_http_503(s);
                                    }
                                }
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::Interrupted
                                    | std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::ConnectionAborted
                                    | std::io::ErrorKind::ConnectionRefused
                            ) => {}
                        Err(_) => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
                if let Ok(mut st) = worker_streams.lock() {
                    for (_, s) in st.streams.drain() {
                        let _ = s.shutdown(Shutdown::Both);
                    }
                }
                for worker in workers {
                    let _ = worker.join();
                }
            })?;

        Ok(Self {
            bound_addr,
            stop,
            active_streams,
            handle: Some(handle),
        })
    }

    pub fn bound_addr(&self) -> std::net::SocketAddr {
        self.bound_addr
    }

    pub fn shutdown(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(mut st) = self.active_streams.lock() {
            st.stopped = true;
            for (_, stream) in st.streams.drain() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for HttpExporterServer {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

fn send_http_simple(stream: &mut TcpStream, status: &str, body: &str) {
    let _ = stream.set_nonblocking(true);
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

enum HeaderReadOutcome {
    Complete(Vec<u8>),
    TimedOut,
    TooLarge,
    Incomplete,
    EofEmpty,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    if buf.starts_with(b"\r\n") || buf.starts_with(b"\n") {
        return Some(0);
    }
    for i in 0..buf.len() {
        if buf[i..].starts_with(b"\r\n\r\n") {
            return Some(i + 4);
        }
        if buf[i..].starts_with(b"\n\n") {
            return Some(i + 2);
        }
    }
    None
}

fn read_http_headers_until_deadline(
    stream: &mut TcpStream,
    deadline: Instant,
    max_bytes: usize,
) -> std::io::Result<HeaderReadOutcome> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(HeaderReadOutcome::TimedOut);
        }
        stream.set_read_timeout(Some(remaining))?;
        let to_read = tmp.len().min(max_bytes.saturating_add(1).saturating_sub(buf.len()));
        if to_read == 0 {
            return Ok(HeaderReadOutcome::TooLarge);
        }
        match stream.read(&mut tmp[..to_read]) {
            Ok(0) => {
                return Ok(if buf.is_empty() {
                    HeaderReadOutcome::EofEmpty
                } else {
                    HeaderReadOutcome::Incomplete
                });
            }
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(end_idx) = find_header_end(&buf) {
                    buf.truncate(end_idx);
                    return Ok(HeaderReadOutcome::Complete(buf));
                }
                if buf.len() >= max_bytes {
                    return Ok(HeaderReadOutcome::TooLarge);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Ok(HeaderReadOutcome::TimedOut);
            }
            Err(e) => return Err(e),
        }
    }
}

fn write_all_until_deadline(
    stream: &mut TcpStream,
    mut data: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    while !data.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "HTTP write deadline exceeded",
            ));
        }
        stream.set_write_timeout(Some(remaining))?;
        match stream.write(data) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "peer closed connection during HTTP write",
                ));
            }
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn handle_http_request(
    stream: &mut TcpStream,
    sources_spec: &str,
    custom: &[CustomCounterDef],
    req_line: &mut String,
    body_scratch: &mut String,
) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    let deadline = Instant::now() + HTTP_IO_TIMEOUT;

    let header_bytes = match read_http_headers_until_deadline(
        stream,
        deadline,
        MAX_HTTP_REQ_HEADER_BYTES as usize,
    )? {
        HeaderReadOutcome::Complete(b) => b,
        HeaderReadOutcome::EofEmpty => return Ok(()),
        HeaderReadOutcome::TimedOut => {
            send_http_simple(stream, "408 Request Timeout", "Request Timeout\n");
            return Ok(());
        }
        HeaderReadOutcome::TooLarge => {
            send_http_simple(
                stream,
                "431 Request Header Fields Too Large",
                "Request Header Fields Too Large\n",
            );
            return Ok(());
        }
        HeaderReadOutcome::Incomplete => {
            send_http_simple(stream, "400 Bad Request", "Bad Request\n");
            return Ok(());
        }
    };

    let Some(nl_pos) = header_bytes.iter().position(|&b| b == b'\n') else {
        send_http_simple(stream, "400 Bad Request", "Bad Request\n");
        return Ok(());
    };
    let mut first_line_bytes = &header_bytes[..nl_pos];
    if first_line_bytes.ends_with(b"\r") {
        first_line_bytes = &first_line_bytes[..first_line_bytes.len() - 1];
    }
    req_line.clear();
    let Ok(first_line) = std::str::from_utf8(first_line_bytes) else {
        send_http_simple(stream, "400 Bad Request", "Bad Request\n");
        return Ok(());
    };
    req_line.push_str(first_line);

    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(raw_target), Some(http_ver), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        send_http_simple(stream, "400 Bad Request", "Bad Request\n");
        return Ok(());
    };
    if !http_ver.starts_with("HTTP/1.") {
        send_http_simple(stream, "400 Bad Request", "Bad Request\n");
        return Ok(());
    }
    let raw_path = raw_target.split('?').next().unwrap_or("/");
    let path = percent_decode_path(raw_path);
    body_scratch.clear();

    let (status, content_type, extra_hdrs, body): (&str, &str, &str, &str) =
        if !matches!(method, "GET" | "HEAD") {
            (
                "405 Method Not Allowed",
                "text/plain; charset=utf-8",
                "Allow: GET, HEAD\r\n",
                "Method Not Allowed\n",
            )
        } else if path == "/health" {
            ("200 OK", "text/plain; charset=utf-8", "", "OK\n")
        } else if path == "/metrics" || path == "/" {
            let scrape_res = load_observable_sources(sources_spec)
                .and_then(|sources| collect_metrics(&sources, custom));
            match scrape_res {
                Ok(families) => {
                    format_prometheus_text_into(&families, body_scratch);
                    (
                        "200 OK",
                        "text/plain; version=0.0.4; charset=utf-8",
                        "",
                        body_scratch.as_str(),
                    )
                }
                Err(e) => {
                    log_msg(LogLevel::Warn, &format!("HTTP /metrics scrape failed: {e}"));
                    (
                        "500 Internal Server Error",
                        "text/plain; charset=utf-8",
                        "",
                        "Internal Server Error\n",
                    )
                }
            }
        } else {
            ("404 Not Found", "text/plain; charset=utf-8", "", "Not Found\n")
        };

    let write_deadline = Instant::now() + HTTP_IO_TIMEOUT;
    let hdr = format!(
        "HTTP/1.1 {status}\r\n{extra_hdrs}Content-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    write_all_until_deadline(stream, hdr.as_bytes(), write_deadline)?;
    if method != "HEAD" {
        write_all_until_deadline(stream, body.as_bytes(), write_deadline)?;
    }
    Ok(())
}

/// Push Gateway client (`honor_labels: true` is required on the Prometheus scrape of Push Gateway
/// so pushed metrics are attributed to `job` / `instance` instead of the gateway itself).
///
/// Security note: only cleartext `http://` transport is currently implemented; deploy over a
/// trusted local/loopback interface or an authenticated TLS tunnel when crossing untrusted networks.
#[derive(Debug, Clone)]
pub struct PushExporterConfig {
    pub sources_spec: String,
    pub pushgateway_address: String,
    pub job: String,
    pub instance: String,
    pub interval: Duration,
    pub custom_counters_path: Option<String>,
}

impl PushExporterConfig {
    pub fn from_properties(store: &PropertyStore) -> Result<Self> {
        let sources_spec = store.get("aeron.observable.sources").ok_or_else(|| {
            InsightsError::Configuration("missing mandatory aeron.observable.sources".into())
        })?;
        let pushgateway_address = store
            .get("aeron.insights.exporter.pushgateway.address")
            .ok_or_else(|| {
                InsightsError::Configuration(
                    "missing mandatory aeron.insights.exporter.pushgateway.address".into(),
                )
            })?;
        let job = store
            .get("aeron.insights.exporter.job")
            .ok_or_else(|| {
                InsightsError::Configuration("missing mandatory aeron.insights.exporter.job".into())
            })?;
        if job.trim().is_empty() {
            return Err(InsightsError::Configuration(
                "aeron.insights.exporter.job must not be empty".into(),
            ));
        }
        let instance = store
            .get("aeron.insights.exporter.instance")
            .ok_or_else(|| {
                InsightsError::Configuration(
                    "missing mandatory aeron.insights.exporter.instance".into(),
                )
            })?;
        if instance.trim().is_empty() {
            return Err(InsightsError::Configuration(
                "aeron.insights.exporter.instance must not be empty".into(),
            ));
        }
        let interval_ns = store.get_duration_ns("aeron.insights.exporter.interval", 1_000_000_000)?;
        if interval_ns <= 0 {
            return Err(InsightsError::Configuration(format!(
                "aeron.insights.exporter.interval must be > 0, got {interval_ns}ns"
            )));
        }
        let custom_counters_path = store.get("aeron.insights.exporter.counters.custom");
        Ok(Self {
            sources_spec,
            pushgateway_address,
            job,
            instance,
            interval: Duration::from_nanos(interval_ns as u64),
            custom_counters_path,
        })
    }
}

/// Sends a single metric snapshot to Pushgateway over cleartext `http://`.
///
/// Only cleartext `http://` transport is supported; use loopback/private networking or wrap in TLS.
pub fn push_once(
    cfg: &PushExporterConfig,
    sources: &[ObservableSource],
    custom: &[CustomCounterDef],
) -> Result<()> {
    if cfg.job.trim().is_empty() || cfg.instance.trim().is_empty() {
        return Err(InsightsError::Configuration(
            "push exporter job and instance must not be empty".into(),
        ));
    }
    let families = collect_metrics(sources, custom)?;
    let body = format_prometheus_text(&families);
    let (host_port, base_path) =
        parse_pushgateway_url(&cfg.pushgateway_address).map_err(InsightsError::Configuration)?;

    let mut last_err = None;
    let mut connected = None;
    let connect_deadline = Instant::now() + HTTP_IO_TIMEOUT;
    for sock_addr in std::net::ToSocketAddrs::to_socket_addrs(&host_port.as_str())? {
        let rem = connect_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            last_err = Some(std::io::Error::new(
                ErrorKind::TimedOut,
                "pushgateway connect deadline exceeded",
            ));
            break;
        }
        match TcpStream::connect_timeout(&sock_addr, rem) {
            Ok(stream) => {
                connected = Some(stream);
                break;
            }
            Err(err) => last_err = Some(err),
        }
    }
    let mut stream = match connected {
        Some(s) => s,
        None => {
            return Err(last_err
                .unwrap_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "could not resolve pushgateway_address",
                    )
                })
                .into());
        }
    };
    let target = format!(
        "{base_path}/metrics/{}/{}",
        encode_pushgateway_label("job", &cfg.job),
        encode_pushgateway_label("instance", &cfg.instance)
    );
    let io_deadline = Instant::now() + HTTP_IO_TIMEOUT;
    let req_head = format!(
        "PUT {target} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    write_all_until_deadline(&mut stream, req_head.as_bytes(), io_deadline)?;
    write_all_until_deadline(&mut stream, body.as_bytes(), io_deadline)?;

    let mut resp_buf = Vec::with_capacity(256);
    let mut tmp = [0u8; 256];
    let max_resp_bytes = MAX_HTTP_REQ_HEADER_BYTES as usize;
    let status_end = loop {
        let rem = io_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "timed out waiting for pushgateway HTTP status line",
            )
            .into());
        }
        stream.set_read_timeout(Some(rem))?;
        let to_read = tmp.len().min(max_resp_bytes.saturating_sub(resp_buf.len()));
        if to_read == 0 {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "pushgateway HTTP status line exceeded limit",
            )
            .into());
        }
        match stream.read(&mut tmp[..to_read]) {
            Ok(0) => {
                if resp_buf.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "pushgateway closed connection before sending HTTP status line",
                    )
                    .into());
                }
                break resp_buf.len();
            }
            Ok(n) => {
                resp_buf.extend_from_slice(&tmp[..n]);
                if let Some(nl) = resp_buf.iter().position(|&b| b == b'\n') {
                    break nl;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    };
    let status_raw = String::from_utf8_lossy(&resp_buf[..status_end]);
    let status_trimmed = sanitize_status_line(&status_raw);
    let mut status_parts = status_trimmed.split_whitespace();
    let http_prefix_ok = status_parts.next().is_some_and(|v| v.starts_with("HTTP/1."));
    let status_code = status_parts.next();
    if !http_prefix_ok || !matches!(status_code, Some("200" | "202" | "204")) {
        let status = status_code.and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
        return Err(InsightsError::RemoteHttp {
            status,
            status_line: status_trimmed,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    static DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(prefix: &str) -> Self {
            let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "aeron_insights_export_{prefix}_{}_{seq}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn slow_client_does_not_block_concurrent_health_check() {
        let dir = TempDir::new("slow_client");
        let cfg = HttpExporterConfig {
            sources_spec: dir.0.to_string_lossy().into_owned(),
            listen_host: "127.0.0.1".into(),
            listen_port: 0,
            custom_counters_path: None,
        };
        let server = HttpExporterServer::start(cfg, Vec::new()).expect("start http server");
        let addr = server.bound_addr();

        // Hold an idle slow TCP client open without sending any HTTP request line.
        let _slow = TcpStream::connect(addr).expect("connect slow client");

        let start = Instant::now();
        let mut fast = TcpStream::connect(addr).expect("connect fast client");
        fast.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        fast.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        fast.read_to_string(&mut resp).unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "slow client blocked concurrent /health response ({:?})",
            start.elapsed()
        );
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "unexpected resp: {resp}");
        assert!(resp.ends_with("\r\n\r\nOK\n"));
        // 5. Intra-line byte-by-byte Slowloris (no \n) must still hit cumulative 408 (~3s)
        {
            let t0 = Instant::now();
            let mut c = TcpStream::connect(addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
            for &b in b"GET /health HTTP/1.1" {
                std::thread::sleep(Duration::from_millis(400));
                if c.write_all(&[b]).is_err() {
                    break;
                }
            }
            let mut resp = String::new();
            let _ = c.read_to_string(&mut resp);
            assert!(t0.elapsed() < Duration::from_secs(5), "took {:?}", t0.elapsed());
            assert!(
                resp.starts_with("HTTP/1.1 408 Request Timeout"),
                "expected 408 Request Timeout for intra-line trickle, got: {resp}"
            );
        }

        // 6. Pushgateway URL parser rejects encoded traversal, backslash, truncated escapes, and bad host/ports.
        assert!(parse_pushgateway_url("http://127.0.0.1:9091/%2e%2e/admin").is_err());
        assert!(parse_pushgateway_url("http://127.0.0.1:9091/..%2fadmin").is_err());
        assert!(parse_pushgateway_url("http://127.0.0.1:9091/a\\b").is_err());
        assert!(parse_pushgateway_url("http://127.0.0.1:9091/%2").is_err());
        assert!(parse_pushgateway_url("http://[::1").is_err());
        assert!(parse_pushgateway_url("http://[::1]junk").is_err());
        assert!(parse_pushgateway_url("http://127.0.0.1:0").is_err());
        assert!(parse_pushgateway_url("http://[::1]:9091/prefix").is_ok());

        server.shutdown();
    }

    #[test]
    fn percent_encode_and_crlf_guard() {
        use crate::http_parse::percent_encode_path_segment;
        assert_eq!(percent_encode_path_segment("abc-XYZ_0.9~"), "abc-XYZ_0.9~");
        assert_eq!(
            percent_encode_path_segment("a/b c?d#e%f\r\n"),
            "a%2Fb%20c%3Fd%23e%25f%0D%0A"
        );

        let mut cfg = PushExporterConfig {
            sources_spec: String::new(),
            pushgateway_address: "127.0.0.1:9091\r\nX-Injected: 1".into(),
            job: "aeron".into(),
            instance: "inst-1".into(),
            interval: Duration::from_secs(1),
            custom_counters_path: None,
        };
        let err = push_once(&cfg, &[], &[]).expect_err("must reject CRLF in pushgateway_address");
        assert!(err.to_string().contains("CR/LF"));

        let mut https_cfg = cfg.clone();
        https_cfg.pushgateway_address = "https://127.0.0.1:9091".into();
        assert!(push_once(&https_cfg, &[], &[]).is_err());

        let mut space_cfg = cfg.clone();
        space_cfg.pushgateway_address = "127.0.0.1:9091/prefix evil".into();
        assert!(push_once(&space_cfg, &[], &[]).is_err());

        let mut mixed_case_cfg = cfg.clone();
        mixed_case_cfg.pushgateway_address = "Http://".into();
        let err = push_once(&mixed_case_cfg, &[], &[])
            .expect_err("must reject empty host after mixed-case scheme strip");
        assert!(err.to_string().contains("invalid characters or empty host"));

        cfg.pushgateway_address = "127.0.0.1:9091/prefix?x=1".into();
        assert!(push_once(&cfg, &[], &[]).is_err());

        // INS-02: reject @ in host, dot-segments in path, and base64-encode "."/".." labels
        assert_eq!(encode_pushgateway_label("instance", ".."), "instance@base64/Li4=");
        assert_eq!(encode_pushgateway_label("job", "."), "job@base64/Lg==");

        let mut userinfo_cfg = cfg.clone();
        userinfo_cfg.pushgateway_address = "127.0.0.1@evil:9091".into();
        assert!(push_once(&userinfo_cfg, &[], &[]).is_err());

        let mut dotseg_cfg = cfg.clone();
        dotseg_cfg.pushgateway_address = "127.0.0.1:9091/a/../b".into();
        assert!(push_once(&dotseg_cfg, &[], &[]).is_err());
    }

    #[test]
    fn ins_04_prometheus_escaping_escapes_cr_and_rejects_bad_names() {
        let mut help_out = String::new();
        write_help_escaped(&mut help_out, "line1\r\n# TYPE evil counter");
        assert!(!help_out.contains('\r'));
        assert!(!help_out.contains('\n'));
        assert_eq!(help_out, "line1\\r\\n# TYPE evil counter");

        let mut lbl_out = String::new();
        write_label_escaped(&mut lbl_out, "a\r\n\"b");
        assert_eq!(lbl_out, "a\\r\\n\\\"b");

        let bad_fam = MetricFamily {
            name: "bad metric name".into(),
            help: "bad".into(),
            metric_type: crate::metrics::MetricType::Gauge,
            samples: Vec::new(),
        };
        assert!(format_prometheus_text(&[bad_fam]).is_empty());
    }

    #[test]
    fn ins_01_and_ins_03_http_validation_opaque_500_and_cumulative_timeout() {
        let dir = TempDir::new("http-sec");
        let nonexistent_spec = dir.0.join("removed_aeron_dir");
        std::fs::create_dir_all(&nonexistent_spec).unwrap();
        let cfg = HttpExporterConfig {
            sources_spec: nonexistent_spec.to_string_lossy().into_owned(),
            listen_host: "127.0.0.1".into(),
            listen_port: 0,
            custom_counters_path: None,
        };
        let server = HttpExporterServer::start(cfg, Vec::new()).expect("start http server");
        let addr = server.bound_addr();

        // 1. Request line missing target -> 400 Bad Request
        {
            let mut c = TcpStream::connect(addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            c.write_all(b"GET\r\n\r\n").unwrap();
            let mut resp = String::new();
            c.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");
        }

        // 2. Request missing blank header terminator before half-close -> 400 Bad Request
        {
            let mut c = TcpStream::connect(addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            c.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n").unwrap();
            let _ = c.shutdown(Shutdown::Write);
            let mut resp = String::new();
            c.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");
        }

        // 3. /metrics scrape error returns opaque 500 without leaking filesystem path or Rust error
        {
            std::fs::remove_dir_all(&nonexistent_spec).unwrap();
            let mut c = TcpStream::connect(addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            c.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
            let mut resp = String::new();
            c.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 500 Internal Server Error"), "resp={resp}");
            assert!(resp.ends_with("\r\n\r\nInternal Server Error\n"), "resp={resp}");
            assert!(!resp.contains("removed_aeron_dir"), "leaked path in 500: {resp}");
        }

        // 4. Slowloris trickling header lines every 750ms must trigger cumulative 408 (~3s, not infinite)
        {
            let t0 = Instant::now();
            let mut c = TcpStream::connect(addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
            c.write_all(b"GET /health HTTP/1.1\r\n").unwrap();
            for i in 0..8 {
                std::thread::sleep(Duration::from_millis(700));
                if c.write_all(format!("X-Pad-{i}: a\r\n").as_bytes()).is_err() {
                    break;
                }
            }
            let mut resp = String::new();
            let _ = c.read_to_string(&mut resp);
            assert!(t0.elapsed() < Duration::from_secs(5), "took {:?}", t0.elapsed());
            assert!(
                resp.starts_with("HTTP/1.1 408 Request Timeout"),
                "expected 408 Request Timeout, got: {resp}"
            );
        }

        // 5. Intra-line byte-by-byte Slowloris (no \n) must still hit cumulative 408 (~3s)
        {
            let t0 = Instant::now();
            let mut c = TcpStream::connect(addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
            for &b in b"GET /health HTTP/1.1" {
                std::thread::sleep(Duration::from_millis(400));
                if c.write_all(&[b]).is_err() {
                    break;
                }
            }
            let mut resp = String::new();
            let _ = c.read_to_string(&mut resp);
            assert!(t0.elapsed() < Duration::from_secs(5), "took {:?}", t0.elapsed());
            assert!(
                resp.starts_with("HTTP/1.1 408 Request Timeout"),
                "expected 408 Request Timeout for intra-line trickle, got: {resp}"
            );
        }

        // 6. Pushgateway URL parser rejects encoded traversal, backslash, truncated escapes, and bad host/ports.
        assert!(parse_pushgateway_url("http://127.0.0.1:9091/%2e%2e/admin").is_err());
        assert!(parse_pushgateway_url("http://127.0.0.1:9091/..%2fadmin").is_err());
        assert!(parse_pushgateway_url("http://127.0.0.1:9091/a\\b").is_err());
        assert!(parse_pushgateway_url("http://127.0.0.1:9091/%2").is_err());
        assert!(parse_pushgateway_url("http://[::1").is_err());
        assert!(parse_pushgateway_url("http://[::1]junk").is_err());
        assert!(parse_pushgateway_url("http://127.0.0.1:0").is_err());
        assert!(parse_pushgateway_url("http://[::1]:9091/prefix").is_ok());

        server.shutdown();
    }
}
