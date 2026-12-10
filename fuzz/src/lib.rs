use std::cell::UnsafeCell;
use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::mem::MaybeUninit;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const MAX_COV_MODULES: usize = 4096;

struct CovModules {
    count: AtomicUsize,
    entries: UnsafeCell<[MaybeUninit<(*mut u8, usize)>; MAX_COV_MODULES]>,
}

// SAFETY: `__sanitizer_cov_8bit_counters_init` is invoked by the sanitizer runtime during
// static initialization before `main`, and read-only afterward on the single fuzzing thread.
unsafe impl Sync for CovModules {}

static COV_MODULES: CovModules = CovModules {
    count: AtomicUsize::new(0),
    entries: UnsafeCell::new([const { MaybeUninit::uninit() }; MAX_COV_MODULES]),
};

pub static LAST_ITER: AtomicU64 = AtomicU64::new(0);

#[no_mangle]
pub unsafe extern "C" fn __sanitizer_cov_8bit_counters_init(start: *mut u8, stop: *mut u8) {
    if start.is_null() || stop.is_null() || stop <= start {
        return;
    }
    let len = stop.offset_from(start) as usize;
    let idx = COV_MODULES.count.fetch_add(1, Ordering::Relaxed);
    if idx < MAX_COV_MODULES {
        let arr = &mut *COV_MODULES.entries.get();
        arr[idx].write((start, len));
    }
}

fn collect_cov_slices() -> Vec<(*mut u8, usize)> {
    let n = COV_MODULES.count.load(Ordering::Acquire).min(MAX_COV_MODULES);
    let mut out = Vec::with_capacity(n);
    unsafe {
        let arr = &*COV_MODULES.entries.get();
        for item in arr.iter().take(n) {
            out.push(item.assume_init());
        }
    }
    out
}

#[inline(always)]
fn afl_bucket(count: u8) -> u8 {
    match count {
        0 => 0,
        1 => 1 << 0,
        2 => 1 << 1,
        3 => 1 << 2,
        4..=7 => 1 << 3,
        8..=15 => 1 << 4,
        16..=31 => 1 << 5,
        32..=127 => 1 << 6,
        128..=255 => 1 << 7,
    }
}

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    #[inline(always)]
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline(always)]
    fn gen_range(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }
}

fn parse_env_u64(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Ok(v) => {
            let trimmed = v.trim();
            if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).unwrap_or(default)
            } else {
                trimmed.parse::<u64>().unwrap_or(default)
            }
        }
        Err(_) => default,
    }
}

fn hash_bytes(data: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    data.hash(&mut h);
    h.finish()
}

pub fn peak_rss_mib() -> f64 {
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut ru) != 0 {
            return 0.0;
        }
        #[cfg(target_os = "macos")]
        {
            ru.ru_maxrss as f64 / (1024.0 * 1024.0)
        }
        #[cfg(not(target_os = "macos"))]
        {
            ru.ru_maxrss as f64 / 1024.0
        }
    }
}

const INTERESTING_U8: [u8; 9] = [0, 1, 2, 7, 8, 16, 32, 127, 255];
const INTERESTING_I16: [i16; 11] = [
    0,
    1,
    -1,
    100,
    101,
    110,
    111,
    112,
    200,
    i16::MIN,
    i16::MAX,
];
const INTERESTING_U16: [u16; 6] = [0x0001, 0x0100, 0x0102, 0x0103, 0x1302, 0xFFFF];
const INTERESTING_I32: [i32; 9] = [0, -1, 1, 8, 28, 32, 40, i32::MIN, i32::MAX];
const INTERESTING_I64: [i64; 5] = [0, -1, 1, i64::MIN, i64::MAX];

fn mutate_input(
    rng: &mut Rng,
    corpus: &[Vec<u8>],
    dict: &[&[u8]],
    max_len: usize,
    buf: &mut Vec<u8>,
) {
    buf.clear();
    if corpus.is_empty() {
        let len = rng.gen_range(max_len.min(64) + 1);
        buf.resize(len, 0);
        for b in buf.iter_mut() {
            *b = rng.next_u64() as u8;
        }
        return;
    }

    let base = &corpus[rng.gen_range(corpus.len())];
    buf.extend_from_slice(base);
    if buf.len() > max_len {
        buf.truncate(max_len);
    }

    let num_muts = 1 + rng.gen_range(8);
    for _ in 0..num_muts {
        match rng.gen_range(12) {
            0 if !buf.is_empty() => {
                // Single bit flip
                let idx = rng.gen_range(buf.len());
                buf[idx] ^= 1u8 << rng.gen_range(8);
            }
            1 if !buf.is_empty() => {
                // Byte flip / replace
                let idx = rng.gen_range(buf.len());
                if rng.gen_range(2) == 0 {
                    buf[idx] ^= 0xFF;
                } else {
                    buf[idx] = rng.next_u64() as u8;
                }
            }
            2 if !buf.is_empty() => {
                // Arithmetic +/- 1..=35
                let idx = rng.gen_range(buf.len());
                let delta = 1u8 + rng.gen_range(35) as u8;
                if rng.gen_range(2) == 0 {
                    buf[idx] = buf[idx].wrapping_add(delta);
                } else {
                    buf[idx] = buf[idx].wrapping_sub(delta);
                }
            }
            3 if !buf.is_empty() => {
                // Interesting u8
                let idx = rng.gen_range(buf.len());
                buf[idx] = INTERESTING_U8[rng.gen_range(INTERESTING_U8.len())];
            }
            4 if buf.len() >= 2 => {
                // Interesting i16 / u16 LE or BE
                let idx = rng.gen_range(buf.len() - 1);
                let bytes = if rng.gen_range(2) == 0 {
                    let v = INTERESTING_I16[rng.gen_range(INTERESTING_I16.len())];
                    if rng.gen_range(2) == 0 {
                        v.to_le_bytes()
                    } else {
                        v.to_be_bytes()
                    }
                } else {
                    let v = INTERESTING_U16[rng.gen_range(INTERESTING_U16.len())];
                    if rng.gen_range(2) == 0 {
                        v.to_le_bytes()
                    } else {
                        v.to_be_bytes()
                    }
                };
                buf[idx..idx + 2].copy_from_slice(&bytes);
            }
            5 if buf.len() >= 4 => {
                // Interesting i32 LE or BE
                let idx = rng.gen_range(buf.len() - 3);
                let v = INTERESTING_I32[rng.gen_range(INTERESTING_I32.len())];
                let bytes = if rng.gen_range(2) == 0 {
                    v.to_le_bytes()
                } else {
                    v.to_be_bytes()
                };
                buf[idx..idx + 4].copy_from_slice(&bytes);
            }
            6 if buf.len() >= 8 => {
                // Interesting i64 LE or BE
                let idx = rng.gen_range(buf.len() - 7);
                let v = INTERESTING_I64[rng.gen_range(INTERESTING_I64.len())];
                let bytes = if rng.gen_range(2) == 0 {
                    v.to_le_bytes()
                } else {
                    v.to_be_bytes()
                };
                buf[idx..idx + 8].copy_from_slice(&bytes);
            }
            7 if buf.len() > 1 => {
                // Delete slice
                let start = rng.gen_range(buf.len());
                let max_del = (buf.len() - start).min(64).max(1);
                let del = 1 + rng.gen_range(max_del);
                let end = (start + del).min(buf.len());
                buf.drain(start..end);
            }
            8 if buf.len() < max_len => {
                // Insert random bytes
                let pos = rng.gen_range(buf.len() + 1);
                let add = 1 + rng.gen_range((max_len - buf.len()).min(32));
                for i in 0..add {
                    let b = rng.next_u64() as u8;
                    buf.insert(pos + i, b);
                }
            }
            9 if !buf.is_empty() && buf.len() < max_len => {
                // Duplicate sub-slice
                let s = rng.gen_range(buf.len());
                let max_c = (buf.len() - s).min(64).min(max_len - buf.len()).max(1);
                let c = 1 + rng.gen_range(max_c);
                let chunk = buf[s..s + c].to_vec();
                let dst = rng.gen_range(buf.len() + 1);
                buf.splice(dst..dst, chunk);
            }
            10 if !dict.is_empty() => {
                // Dictionary splice or overwrite
                let tok = dict[rng.gen_range(dict.len())];
                if !tok.is_empty() {
                    if rng.gen_range(2) == 0 && buf.len() + tok.len() <= max_len {
                        let pos = rng.gen_range(buf.len() + 1);
                        buf.splice(pos..pos, tok.iter().copied());
                    } else if buf.len() >= tok.len() {
                        let pos = rng.gen_range(buf.len() - tok.len() + 1);
                        buf[pos..pos + tok.len()].copy_from_slice(tok);
                    }
                }
            }
            _ => {
                // Crossover with another corpus item
                let other = &corpus[rng.gen_range(corpus.len())];
                if !other.is_empty() && !buf.is_empty() {
                    let split_a = rng.gen_range(buf.len() + 1);
                    let split_b = rng.gen_range(other.len());
                    buf.truncate(split_a);
                    let take = (other.len() - split_b).min(max_len.saturating_sub(buf.len()));
                    buf.extend_from_slice(&other[split_b..split_b + take]);
                }
            }
        }
    }
}

fn update_coverage(cov_slices: &[(*mut u8, usize)], virgin: &mut [u8], unique_edges: &mut usize) -> bool {
    let mut new_cov = false;
    let mut offset = 0usize;
    for &(ptr, len) in cov_slices {
        let mut i = 0usize;
        while i + 8 <= len {
            let word = unsafe { (ptr.add(i) as *const u64).read_unaligned() };
            if word != 0 {
                for b in 0..8 {
                    let c = unsafe { *ptr.add(i + b) };
                    if c != 0 {
                        let bucket = afl_bucket(c);
                        let vidx = offset + i + b;
                        let v = virgin[vidx];
                        if (bucket & v) != 0 {
                            if v == 0xFF {
                                *unique_edges += 1;
                            }
                            virgin[vidx] = v & !bucket;
                            new_cov = true;
                        }
                    }
                }
            }
            i += 8;
        }
        while i < len {
            let c = unsafe { *ptr.add(i) };
            if c != 0 {
                let bucket = afl_bucket(c);
                let vidx = offset + i;
                let v = virgin[vidx];
                if (bucket & v) != 0 {
                    if v == 0xFF {
                        *unique_edges += 1;
                    }
                    virgin[vidx] = v & !bucket;
                    new_cov = true;
                }
            }
            i += 1;
        }
        offset += len;
    }
    new_cov
}

#[inline(always)]
fn reset_counters(cov_slices: &[(*mut u8, usize)]) {
    for &(ptr, len) in cov_slices {
        unsafe {
            std::ptr::write_bytes(ptr, 0, len);
        }
    }
}

fn minimize_crash<F>(orig: &[u8], f: &mut F) -> Vec<u8>
where
    F: FnMut(&[u8]),
{
    let mut best = orig.to_vec();
    let mut probes = 0usize;
    const MAX_PROBES: usize = 1500;

    // 1. Binary-chop chunks from the end and middle
    let mut chunk = (best.len() / 2).max(1);
    while chunk >= 1 && probes < MAX_PROBES {
        let mut i = 0usize;
        let mut reduced = false;
        while i < best.len() && probes < MAX_PROBES {
            let end = (i + chunk).min(best.len());
            if best.len() - (end - i) == 0 && best.len() > 1 {
                break;
            }
            let mut cand = Vec::with_capacity(best.len() - (end - i));
            cand.extend_from_slice(&best[..i]);
            cand.extend_from_slice(&best[end..]);
            probes += 1;
            if catch_unwind(AssertUnwindSafe(|| f(&cand))).is_err() {
                best = cand;
                reduced = true;
            } else {
                i += chunk;
            }
        }
        if !reduced || chunk == 1 {
            chunk /= 2;
        }
    }

    // 2. Simplify bytes toward 0 / ' ' while preserving panic
    for idx in 0..best.len() {
        if probes >= MAX_PROBES {
            break;
        }
        let orig_b = best[idx];
        for &trial in &[0u8, b' ', b'0'] {
            if orig_b == trial {
                continue;
            }
            best[idx] = trial;
            probes += 1;
            if catch_unwind(AssertUnwindSafe(|| f(&best))).is_err() {
                break;
            }
            best[idx] = orig_b;
        }
    }
    best
}

fn panic_payload_string(err: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = err.downcast_ref::<&'static str>() {
        (*s).to_string()
    } else if let Some(s) = err.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

fn find_fuzz_root() -> PathBuf {
    let manifest_fuzz = Path::new("fuzz");
    if manifest_fuzz.join("Cargo.toml").exists() {
        manifest_fuzz.to_path_buf()
    } else {
        PathBuf::from(".")
    }
}

pub fn run_target<F>(
    name: &str,
    seeds: Vec<Vec<u8>>,
    dict: &[&[u8]],
    max_len: usize,
    mut f: F,
) where
    F: FnMut(&[u8]),
{
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(repro_path) = args.first() {
        let data = fs::read(repro_path)
            .unwrap_or_else(|e| panic!("failed reading repro file {repro_path}: {e}"));
        f(&data);
        println!("REPRO OK target={name} file={repro_path} len={}", data.len());
        return;
    }

    let seconds = parse_env_u64("FUZZ_SECONDS", 30);
    let max_iters = std::env::var("FUZZ_MAX_ITERS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok());
    let seed = parse_env_u64("FUZZ_SEED", 0x4145_524F_4E5F_434F);
    let slow_ms = parse_env_u64("FUZZ_SLOW_MS", 500);
    let stop_on_crash = parse_env_u64("FUZZ_STOP_ON_CRASH", 1) != 0;
    let trace_last = parse_env_u64("FUZZ_TRACE_LAST", 0) != 0;

    let fuzz_root = find_fuzz_root();
    let corpus_dir = fuzz_root.join("corpus").join(name);
    let artifacts_dir = fuzz_root.join("artifacts").join(name);
    let _ = fs::create_dir_all(&corpus_dir);
    let _ = fs::create_dir_all(&artifacts_dir);

    let cov_slices = collect_cov_slices();
    let total_edges: usize = cov_slices.iter().map(|&(_, l)| l).sum();
    let virgin = vec![0xFFu8; total_edges];

    let mut initial_inputs = Vec::new();
    if let Ok(entries) = fs::read_dir(&corpus_dir) {
        let mut paths: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_file())
            .collect();
        paths.sort();
        for p in paths {
            if let Ok(bytes) = fs::read(&p) {
                initial_inputs.push(bytes);
            }
        }
    }
    initial_inputs.extend(seeds);
    if initial_inputs.is_empty() {
        initial_inputs.push(Vec::new());
    }

    eprintln!(
        "[fuzz] target={name} seed={seed:#x} seconds={seconds} total_edges={total_edges} initial_seeds={}",
        initial_inputs.len()
    );

    struct RunState<'a, F: FnMut(&[u8])> {
        name: &'a str,
        seed: u64,
        slow_ms: u64,
        stop_on_crash: bool,
        trace_last: bool,
        corpus_dir: PathBuf,
        artifacts_dir: PathBuf,
        cov_slices: Vec<(*mut u8, usize)>,
        total_edges: usize,
        virgin: Vec<u8>,
        unique_edges: usize,
        corpus: Vec<Vec<u8>>,
        crashes: usize,
        slow_units: usize,
        execs: u64,
        f: F,
    }

    impl<'a, F: FnMut(&[u8])> RunState<'a, F> {
        fn run_one(&mut self, input: &[u8]) -> bool {
            self.execs += 1;
            LAST_ITER.store(self.execs, Ordering::Relaxed);
            if self.trace_last {
                let _ = fs::write(self.artifacts_dir.join("last-input.bin"), input);
            }
            reset_counters(&self.cov_slices);
            let t0 = Instant::now();
            let res = catch_unwind(AssertUnwindSafe(|| (self.f)(input)));
            let dt_ms = t0.elapsed().as_millis() as u64;

            match res {
                Ok(()) => {
                    if self.total_edges == 0
                        || update_coverage(&self.cov_slices, &mut self.virgin, &mut self.unique_edges)
                    {
                        let h = hash_bytes(input);
                        let path = self.corpus_dir.join(format!("id-{:016x}.bin", h));
                        if !path.exists() {
                            let _ = fs::write(&path, input);
                        }
                        self.corpus.push(input.to_vec());
                    }
                    if dt_ms >= self.slow_ms {
                        self.slow_units += 1;
                        let h = hash_bytes(input);
                        let _ = fs::write(
                            self.artifacts_dir.join(format!("slow-{h:016x}-{dt_ms}ms.bin")),
                            input,
                        );
                    }
                    true
                }
                Err(err) => {
                    self.crashes += 1;
                    let msg = panic_payload_string(err);
                    let h = hash_bytes(input);
                    let crash_path = self.artifacts_dir.join(format!("crash-{h:016x}.bin"));
                    let min_bytes = minimize_crash(input, &mut self.f);
                    let min_path = self.artifacts_dir.join(format!("crash-{h:016x}.min.bin"));
                    let note_path = self.artifacts_dir.join(format!("crash-{h:016x}.txt"));
                    let _ = fs::write(&crash_path, input);
                    let _ = fs::write(&min_path, &min_bytes);
                    let _ = fs::write(
                        &note_path,
                        format!(
                            "target={}\nexec={}\nseed={:#x}\norig_len={}\nmin_len={}\npanic={msg}\n",
                            self.name,
                            self.execs,
                            self.seed,
                            input.len(),
                            min_bytes.len()
                        ),
                    );
                    eprintln!(
                        "[fuzz] CRASH target={} exec={} orig_len={} min_len={} saved={} panic={msg}",
                        self.name,
                        self.execs,
                        input.len(),
                        min_bytes.len(),
                        min_path.display()
                    );
                    !self.stop_on_crash
                }
            }
        }
    }

    let mut rng = Rng::new(seed);
    let mut state = RunState {
        name,
        seed,
        slow_ms,
        stop_on_crash,
        trace_last,
        corpus_dir,
        artifacts_dir,
        cov_slices,
        total_edges,
        virgin,
        unique_edges: 0,
        corpus: Vec::new(),
        crashes: 0,
        slow_units: 0,
        execs: 0,
        f,
    };
    let start = Instant::now();
    let deadline = start + Duration::from_secs(seconds);

    // Seed phase
    for s in &initial_inputs {
        if !state.run_one(s) {
            break;
        }
    }
    if state.corpus.is_empty() {
        state.corpus.push(Vec::new());
    }

    // Mutation loop
    let mut buf = Vec::with_capacity(max_len);
    while state.crashes == 0 || !state.stop_on_crash {
        if Instant::now() >= deadline {
            break;
        }
        if let Some(limit) = max_iters {
            if state.execs >= limit {
                break;
            }
        }
        mutate_input(&mut rng, &state.corpus, dict, max_len, &mut buf);
        if !state.run_one(&buf) {
            break;
        }
    }

    let elapsed = start.elapsed().as_secs_f64().max(1e-6);
    let rate = state.execs as f64 / elapsed;
    let rss = peak_rss_mib();
    println!(
        "SUMMARY target={name} execs={} secs={elapsed:.2} execs_per_sec={rate:.1} edges={}/{} corpus={} peak_rss_mib={rss:.2} crashes={} slow={}",
        state.execs,
        state.unique_edges,
        state.total_edges,
        state.corpus.len(),
        state.crashes,
        state.slow_units
    );
    if state.crashes > 0 {
        std::process::exit(1);
    }
}
