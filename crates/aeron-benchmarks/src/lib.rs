pub mod histogram;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use aeron_common::bitutil::parse_size;
use aeron_common::clock::SystemNanoClock;
use aeron_driver::context::apply_thread_affinity;
use aeron_driver::{Context as DriverContext, MediaDriver, ThreadingMode};

pub use histogram::{HdrHistogram, LatencySummary, ResourceUsage};

static BENCH_DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

/// Optional RAII embedded media driver or handle pointing to an external `--external-driver` dir.
pub struct BenchDriver {
    pub aeron_dir: PathBuf,
    cleanup_dir: bool,
    _driver: Option<MediaDriver>,
}

impl BenchDriver {
    pub fn open_or_launch(
        external_dir: Option<&Path>,
        name: &str,
        term_length: usize,
    ) -> aeron_common::Result<Self> {
        if let Some(dir) = external_dir {
            return Ok(Self {
                aeron_dir: dir.to_path_buf(),
                cleanup_dir: false,
                _driver: None,
            });
        }
        let seq = BENCH_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = if Path::new("/dev/shm").is_dir() {
            PathBuf::from("/dev/shm")
        } else {
            std::env::temp_dir()
        };
        let aeron_dir = base.join(format!("aeron_bench_{name}_{}_{seq}", std::process::id()));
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
            cleanup_dir: true,
            _driver: Some(driver),
        })
    }
}

impl Drop for BenchDriver {
    fn drop(&mut self) {
        drop(self._driver.take());
        if self.cleanup_dir {
            let _ = std::fs::remove_dir_all(&self.aeron_dir);
        }
    }
}

/// Parses `--flag value` or `--flag=value` helpers cleanly across benchmark binaries.
pub fn find_flag(args: &[String], flag: &str) -> Option<String> {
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

#[inline]
pub fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

pub fn parse_bytes_arg(args: &[String], flag: &str, default: usize) -> usize {
    find_flag(args, flag)
        .and_then(|s| parse_size(&s).ok())
        .map(|v| v as usize)
        .unwrap_or(default)
}

#[inline]
pub fn pin_thread_if_requested(core: Option<usize>) {
    if let Some(c) = core {
        apply_thread_affinity(c);
    }
}

#[inline]
pub fn is_retryable_offer_error(err: &aeron_common::error::OfferError) -> bool {
    matches!(
        err,
        aeron_common::error::OfferError::BackPressured
            | aeron_common::error::OfferError::AdminAction
            | aeron_common::error::OfferError::NotConnected
    )
}

#[inline]
pub fn now_ns(_clock: &SystemNanoClock) -> i64 {
    static BENCH_EPOCH: OnceLock<Instant> = OnceLock::new();
    BENCH_EPOCH.get_or_init(Instant::now).elapsed().as_nanos() as i64
}

/// Waits up to `timeout` for `cond` to turn `true`.
pub fn wait_for(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let dl = Instant::now() + timeout;
    while Instant::now() < dl {
        if cond() {
            return true;
        }
        std::thread::yield_now();
    }
    false
}
