use std::fmt::Write as _;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use aeron_common::properties::PropertyStore;

use crate::custom_counters::CustomCounterDef;
use crate::metrics::{collect_metrics, MetricFamily};
use crate::observable::{load_observable_sources, InsightsError, ObservableSource, Result};

const MAX_HTTP_REQ_HEADER_BYTES: u64 = 8192;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(3);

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
        let sources = load_observable_sources(&cfg.sources_spec)?;
        let listener = TcpListener::bind((cfg.listen_host.as_str(), cfg.listen_port))?;
        listener.set_nonblocking(true)?;
        let bound_addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();

        let handle = std::thread::Builder::new()
            .name("aeron-insights-http".into())
            .spawn(move || {
                let mut body_scratch = String::with_capacity(4096);
                let mut req_line = String::with_capacity(256);
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = handle_http_request(
                                &mut stream,
                                &sources,
                                &custom_counters,
                                &mut req_line,
                                &mut body_scratch,
                            );
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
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
    sources: &[ObservableSource],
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
    let raw_target = req_line.split_whitespace().nth(1).unwrap_or("/");
    let raw_path = raw_target.split('?').next().unwrap_or("/");
    let path = percent_decode_path(raw_path);
    body_scratch.clear();
    let (status, content_type, body): (&str, &str, &str) = if path == "/health" {
        ("200 OK", "text/plain; charset=utf-8", "OK\n")
    } else if path == "/metrics" || path == "/" {
        let families = collect_metrics(sources, custom)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        format_prometheus_text_into(&families, body_scratch);
        (
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            body_scratch.as_str(),
        )
    } else {
        ("404 Not Found", "text/plain; charset=utf-8", "Not Found\n")
    };
    let mut writer = BufWriter::new(stream);
    write!(
        writer,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    writer.write_all(body.as_bytes())?;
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
        let instance = store
            .get("aeron.insights.exporter.instance")
            .ok_or_else(|| {
                InsightsError::Configuration(
                    "missing mandatory aeron.insights.exporter.instance".into(),
                )
            })?;
        let interval_ns = store.get_duration_ns("aeron.insights.exporter.interval", 1_000_000_000)?;
        Ok(Self {
            sources_spec,
            pushgateway_address,
            job,
            instance,
            interval: Duration::from_nanos(interval_ns.max(1_000_000) as u64),
        })
    }
}

pub fn push_once(
    cfg: &PushExporterConfig,
    sources: &[ObservableSource],
    custom: &[CustomCounterDef],
) -> Result<()> {
    let families = collect_metrics(sources, custom)?;
    let body = format_prometheus_text(&families);
    let addr = cfg
        .pushgateway_address
        .trim()
        .strip_prefix("http://")
        .unwrap_or(cfg.pushgateway_address.trim())
        .trim_end_matches('/');

    let (host_port, base_path) = match addr.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (addr, String::new()),
    };

    let mut stream = TcpStream::connect(host_port)?;
    stream.set_read_timeout(Some(HTTP_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(HTTP_IO_TIMEOUT))?;
    let target = format!(
        "{base_path}/metrics/job/{}/instance/{}",
        cfg.job, cfg.instance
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

    let mut resp = String::new();
    let _ = stream.take(MAX_HTTP_REQ_HEADER_BYTES).read_to_string(&mut resp);
    let status_line = resp.lines().next().unwrap_or("");
    let status_code = status_line.split_whitespace().nth(1);
    if !matches!(status_code, Some("200" | "202" | "204"))
    {
        return Err(InsightsError::Configuration(format!(
            "pushgateway rejected metrics: '{status_line}'"
        )));
    }
    Ok(())
}
