use std::fmt::Write as _;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use aeron_common::properties::PropertyStore;

use crate::custom_counters::{resolve_custom_counters, CustomCounterDef};
use crate::metrics::{collect_metrics, MetricFamily};
use crate::observable::{load_observable_sources, log_msg, InsightsError, LogLevel, ObservableSource, Result};

const MAX_HTTP_REQ_HEADER_BYTES: u64 = 8192;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_CONCURRENT_HTTP_CONNS: usize = 16;

struct ActiveConnGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn send_http_503(mut stream: TcpStream) {
    let _ = stream.set_nonblocking(true);
    let _ = stream.write(
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
}

fn write_help_escaped(out: &mut String, help: &str) {
    for ch in help.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
}

fn write_label_escaped(out: &mut String, val: &str) {
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
}

/// Streams metric families in Prometheus text exposition format (`0.0.4`) into `out`.
pub fn format_prometheus_text_into(families: &[MetricFamily], out: &mut String) {
    for fam in families {
        out.push_str("# HELP ");
        out.push_str(&fam.name);
        out.push(' ');
        write_help_escaped(out, &fam.help);
        out.push('\n');
        let _ = writeln!(out, "# TYPE {} {}", fam.name, fam.metric_type.as_str());
        for sample in &fam.samples {
            out.push_str(&fam.name);
            if !sample.labels.is_empty() {
                out.push('{');
                for (i, (k, v)) in sample.labels.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(k);
                    out.push_str("=\"");
                    write_label_escaped(out, v);
                    out.push('"');
                }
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
        let sources_spec = Arc::new(cfg.sources_spec);
        let custom_counters = Arc::new(resolved_custom);
        let listener = TcpListener::bind((cfg.listen_host.as_str(), cfg.listen_port))?;
        listener.set_nonblocking(true)?;
        let bound_addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let active_conns = Arc::new(AtomicUsize::new(0));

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
                            let guard = ActiveConnGuard(Arc::clone(&active_conns));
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
                for worker in workers {
                    let _ = worker.join();
                }
            })?;

        Ok(Self {
            bound_addr,
            stop,
            handle: Some(handle),
        })
    }

    pub fn bound_addr(&self) -> std::net::SocketAddr {
        self.bound_addr
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for HttpExporterServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn percent_decode_path(raw: &str) -> std::borrow::Cow<'_, str> {
    if !raw.as_bytes().contains(&b'%') {
        return std::borrow::Cow::Borrowed(raw);
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    std::borrow::Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

fn handle_http_request(
    stream: &mut TcpStream,
    sources_spec: &str,
    custom: &[CustomCounterDef],
    req_line: &mut String,
    body_scratch: &mut String,
) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(HTTP_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(HTTP_IO_TIMEOUT))?;

    req_line.clear();
    let mut reader = BufReader::new(stream.try_clone()?.take(MAX_HTTP_REQ_HEADER_BYTES));
    if reader.read_line(req_line)? == 0 {
        return Ok(());
    }
    let mut hdr_line = String::with_capacity(128);
    loop {
        hdr_line.clear();
        if reader.read_line(&mut hdr_line)? == 0 || hdr_line == "\r\n" || hdr_line == "\n" {
            break;
        }
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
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
                    let _ = writeln!(body_scratch, "Internal Server Error: {e}");
                    (
                        "500 Internal Server Error",
                        "text/plain; charset=utf-8",
                        "",
                        body_scratch.as_str(),
                    )
                }
            }
        } else {
            ("404 Not Found", "text/plain; charset=utf-8", "", "Not Found\n")
        };

    let mut writer = BufWriter::new(stream);
    write!(
        writer,
        "HTTP/1.1 {status}\r\n{extra_hdrs}Content-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    if method != "HEAD" {
        writer.write_all(body.as_bytes())?;
    }
    writer.flush()
}

/// Push Gateway client (`honor_labels: true` is required on the Prometheus scrape of Push Gateway
/// so pushed metrics are attributed to `job` / `instance` instead of the gateway itself).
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

fn percent_encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn encode_pushgateway_label(key: &str, value: &str) -> String {
    if value.contains('/') {
        format!("{key}@base64/{}", base64url_encode(value.as_bytes()))
    } else {
        format!("{key}/{}", percent_encode_path_segment(value))
    }
}

fn normalize_host_port(host_port: &str) -> String {
    if host_port.starts_with('[') {
        if let Some(end) = host_port.find(']') {
            if host_port[end + 1..].starts_with(':') {
                return host_port.to_string();
            }
            return format!("{host_port}:80");
        }
    }
    if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    }
}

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
    let trimmed = cfg.pushgateway_address.trim();
    let addr = match trimmed.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
        Some((scheme, _)) => {
            return Err(InsightsError::Configuration(format!(
                "unsupported pushgateway scheme '{scheme}://'; only http:// is supported"
            )));
        }
        None => trimmed,
    }
    .trim_end_matches('/');

    let (host_port_raw, base_path) = match addr.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (addr, String::new()),
    };
    if host_port_raw.contains(['\r', '\n']) || base_path.contains(['\r', '\n']) {
        return Err(InsightsError::Configuration(
            "pushgateway_address must not contain CR/LF characters".into(),
        ));
    }
    if host_port_raw.is_empty()
        || host_port_raw
            .chars()
            .any(|c| c.is_control() || c.is_ascii_whitespace() || matches!(c, '?' | '#'))
        || base_path
            .chars()
            .any(|c| c.is_control() || c.is_ascii_whitespace() || matches!(c, '?' | '#'))
    {
        return Err(InsightsError::Configuration(
            "invalid characters or empty host in pushgateway_address".into(),
        ));
    }
    let host_port = normalize_host_port(host_port_raw);

    let mut last_err = None;
    let mut connected = None;
    for sock_addr in std::net::ToSocketAddrs::to_socket_addrs(&host_port.as_str())? {
        match TcpStream::connect_timeout(&sock_addr, HTTP_IO_TIMEOUT) {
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
    stream.set_read_timeout(Some(HTTP_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(HTTP_IO_TIMEOUT))?;
    let target = format!(
        "{base_path}/metrics/{}/{}",
        encode_pushgateway_label("job", &cfg.job),
        encode_pushgateway_label("instance", &cfg.instance)
    );
    let mut writer = BufWriter::new(&mut stream);
    write!(
        writer,
        "PUT {target} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    writer.write_all(body.as_bytes())?;
    writer.flush()?;
    drop(writer);

    let mut resp_reader = BufReader::new(stream.take(MAX_HTTP_REQ_HEADER_BYTES));
    let mut status_line = String::new();
    let bytes_read = resp_reader.read_line(&mut status_line)?;
    if bytes_read == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "pushgateway closed connection before sending HTTP status line",
        )
        .into());
    }
    let status_trimmed = status_line.trim_end();
    let status_code = status_trimmed.split_whitespace().nth(1);
    if !matches!(status_code, Some("200" | "202" | "204")) {
        let status = status_code.and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
        return Err(InsightsError::RemoteHttp {
            status,
            status_line: status_trimmed.to_string(),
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
        server.shutdown();
    }

    #[test]
    fn percent_encode_and_crlf_guard() {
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
    }
}
