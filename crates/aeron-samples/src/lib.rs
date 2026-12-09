use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aeron_common::channel_uri::default_aeron_dir;
use aeron_common::clock::{NanoClock, SystemNanoClock};
use aeron_common::error::OfferError;
use aeron_driver::{Context as DriverContext, MediaDriver, ThreadingMode};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static SAMPLE_DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

extern "C" fn on_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::Release);
}

/// Registers `SIGINT` (and `SIGTERM` on Unix) to toggle a shared atomic shutdown flag.
pub fn install_shutdown_handler() -> &'static AtomicBool {
    unsafe {
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        #[cfg(unix)]
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
    }
    &SHUTDOWN_REQUESTED
}

#[inline]
pub fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

pub fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let eq_prefix = format!("{flag}=");
    for i in 0..args.len() {
        if args[i] == flag {
            return args.get(i + 1).cloned();
        }
        if let Some(rest) = args[i].strip_prefix(&eq_prefix) {
            return Some(rest.to_string());
        }
    }
    None
}

pub fn flag_values(args: &[String], flag: &str) -> Vec<String> {
    let eq_prefix = format!("{flag}=");
    let mut values = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            if let Some(val) = args.get(i + 1) {
                values.push(val.clone());
                i += 2;
                continue;
            }
        } else if let Some(rest) = args[i].strip_prefix(&eq_prefix) {
            values.push(rest.to_string());
        }
        i += 1;
    }
    values
}

pub fn parse_flag<T: FromStr>(args: &[String], flag: &str) -> Result<Option<T>, String> {
    let Some(raw) = flag_value(args, flag) else {
        return Ok(None);
    };
    raw.parse::<T>()
        .map(Some)
        .map_err(|_| format!("invalid value for {flag}: '{raw}'"))
}

/// Manages either an external media driver directory or an embedded RAII `MediaDriver`.
pub struct SampleDriver {
    pub aeron_dir: PathBuf,
    cleanup_dir: bool,
    _driver: Option<MediaDriver>,
}

impl SampleDriver {
    pub fn open(
        embedded: bool,
        explicit_dir: Option<&Path>,
        tag: &str,
        term_length: usize,
    ) -> aeron_common::Result<Self> {
        if !embedded {
            let aeron_dir = match explicit_dir {
                Some(d) => d.to_path_buf(),
                None => std::env::var_os("AERON_DIR")
                    .map(PathBuf::from)
                    .unwrap_or_else(default_aeron_dir),
            };
            return Ok(Self {
                aeron_dir,
                cleanup_dir: false,
                _driver: None,
            });
        }

        let aeron_dir = match explicit_dir {
            Some(d) => d.to_path_buf(),
            None => unique_sample_dir(tag),
        };
        let cleanup_dir = explicit_dir.is_none();
        let d_ctx = DriverContext::new()
            .set_aeron_dir(&aeron_dir)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .set_threading_mode(ThreadingMode::Shared)
            .set_ipc_term_buffer_length(term_length)
            .set_publication_term_buffer_length(term_length);
        let driver = MediaDriver::launch(d_ctx)?;
        Ok(Self {
            aeron_dir,
            cleanup_dir,
            _driver: Some(driver),
        })
    }
}

impl Drop for SampleDriver {
    fn drop(&mut self) {
        drop(self._driver.take());
        if self.cleanup_dir {
            let _ = std::fs::remove_dir_all(&self.aeron_dir);
        }
    }
}

pub fn unique_sample_dir(tag: &str) -> PathBuf {
    let seq = SAMPLE_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = if Path::new("/dev/shm").is_dir() {
        PathBuf::from("/dev/shm")
    } else {
        std::env::temp_dir()
    };
    base.join(format!("aeron_sample_{tag}_{}_{seq}", std::process::id()))
}

pub fn write_ready_file(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, b"ready\n")?;
    #[cfg(windows)]
    let _ = std::fs::remove_file(path);
    std::fs::rename(tmp, path)
}

#[inline]
pub fn is_retryable_offer(err: &OfferError) -> bool {
    matches!(
        err,
        OfferError::BackPressured | OfferError::NotConnected | OfferError::AdminAction
    )
}

pub fn wait_until(timeout: Duration, shutdown: &AtomicBool, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while !pred() {
        if shutdown.load(Ordering::Acquire) || Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    true
}

pub fn percentile_sorted(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) as f64 * pct.clamp(0.0, 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Periodic message/byte throughput reporter.
pub struct RateReporter {
    label: &'static str,
    interval_ns: i64,
    start_ns: i64,
    last_report_ns: i64,
    interval_msgs: u64,
    interval_bytes: u64,
    total_msgs: u64,
    total_bytes: u64,
}

impl RateReporter {
    pub fn new(label: &'static str, interval_ms: u64) -> Self {
        let now_ns = SystemNanoClock.nano_time();
        Self {
            label,
            interval_ns: (interval_ms.max(1) as i64).saturating_mul(1_000_000),
            start_ns: now_ns,
            last_report_ns: now_ns,
            interval_msgs: 0,
            interval_bytes: 0,
            total_msgs: 0,
            total_bytes: 0,
        }
    }

    #[inline]
    pub fn on_message(&mut self, bytes: usize) {
        self.interval_msgs += 1;
        self.interval_bytes += bytes as u64;
        self.total_msgs += 1;
        self.total_bytes += bytes as u64;
    }

    #[inline]
    pub fn maybe_report(&mut self, now_ns: i64) {
        let delta_ns = now_ns.saturating_sub(self.last_report_ns);
        if delta_ns >= self.interval_ns {
            let secs = delta_ns as f64 / 1_000_000_000.0;
            let msgs_sec = self.interval_msgs as f64 / secs;
            let mb_sec = (self.interval_bytes as f64 / (1024.0 * 1024.0)) / secs;
            println!(
                "[{}] {:.0} msgs/sec, {:.2} MiB/sec (total={} msgs)",
                self.label, msgs_sec, mb_sec, self.total_msgs
            );
            self.last_report_ns = now_ns;
            self.interval_msgs = 0;
            self.interval_bytes = 0;
        }
    }

    pub fn report_final(&self, now_ns: i64) {
        let total_ns = now_ns.saturating_sub(self.start_ns).max(1);
        let secs = total_ns as f64 / 1_000_000_000.0;
        let msgs_sec = self.total_msgs as f64 / secs;
        let mb_sec = (self.total_bytes as f64 / (1024.0 * 1024.0)) / secs;
        println!(
            "[{} summary] msgs={} bytes={} elapsed={:.3}s avg={:.0} msgs/sec ({:.2} MiB/sec)",
            self.label, self.total_msgs, self.total_bytes, secs, msgs_sec, mb_sec
        );
    }

    pub fn total_messages(&self) -> u64 {
        self.total_msgs
    }
}
