use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(miri))]
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{AeronError, Result};

pub const CACHE_LINE_LENGTH: usize = 64;
pub const SIZE_OF_BYTE: usize = 1;
pub const SIZE_OF_SHORT: usize = 2;
pub const SIZE_OF_INT: usize = 4;
pub const SIZE_OF_LONG: usize = 8;

pub const NULL_VALUE: i32 = -1;
pub const NULL_VALUE_I64: i64 = -1;

pub const AERON_VERSION_MAJOR: u8 = 1;
pub const AERON_VERSION_MINOR: u8 = 55;
pub const AERON_VERSION_PATCH: u8 = 0;
pub const AERON_VERSION_TXT: &str = "1.55.0-SNAPSHOT";

#[inline]
pub const fn align(value: usize, alignment: usize) -> usize {
    (value + (alignment - 1)) & !(alignment - 1)
}

#[inline]
pub const fn align_i32(value: i32, alignment: i32) -> i32 {
    (value + (alignment - 1)) & !(alignment - 1)
}

#[inline]
pub const fn align_u64(value: u64, alignment: u64) -> u64 {
    (value + (alignment - 1)) & !(alignment - 1)
}

#[inline]
pub const fn is_aligned(value: usize, alignment: usize) -> bool {
    (value & (alignment - 1)) == 0
}

#[inline]
pub const fn is_power_of_two(value: usize) -> bool {
    value > 0 && (value & (value - 1)) == 0
}

#[inline]
pub const fn is_power_of_two_i32(value: i32) -> bool {
    value > 0 && ((value as u32) & ((value as u32) - 1)) == 0
}

#[inline]
pub const fn find_next_power_of_two(value: i32) -> i32 {
    if value <= 1 {
        return 1;
    }
    let v = (value as u32).next_power_of_two();
    v as i32
}

#[inline]
pub const fn number_of_trailing_zeroes_i32(value: i32) -> usize {
    value.trailing_zeros() as usize
}

#[inline]
pub const fn semantic_version_compose(major: u8, minor: u8, patch: u8) -> i32 {
    ((major as i32) << 16) | ((minor as i32) << 8) | (patch as i32)
}

#[inline]
pub const fn semantic_version_major(version: i32) -> u8 {
    ((version >> 16) & 0xFF) as u8
}

#[inline]
pub const fn semantic_version_minor(version: i32) -> u8 {
    ((version >> 8) & 0xFF) as u8
}

#[inline]
pub const fn semantic_version_patch(version: i32) -> u8 {
    (version & 0xFF) as u8
}

pub fn semantic_version_to_string(version: i32) -> String {
    format!(
        "{}.{}.{}",
        semantic_version_major(version),
        semantic_version_minor(version),
        semantic_version_patch(version)
    )
}

pub fn format_version_info(version: &str, git_sha: &str) -> String {
    format!("aeron version={version} commit={git_sha}")
}

static RNG_STATE: AtomicU64 = AtomicU64::new(0);

/// Generate a randomised 32-bit integer using SplitMix64 seeded with wall clock, PID, and atomic counter.
pub fn randomised_int32() -> i32 {
    (randomised_int64() >> 32) as i32
}

/// Generate a randomised 64-bit integer using SplitMix64 seeded with wall clock, PID, and atomic counter.
pub fn randomised_int64() -> i64 {
    if RNG_STATE.load(Ordering::Relaxed) == 0 {
        #[cfg(not(miri))]
        let seed = {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x9E37_79B9_7F4A_7C15);
            let pid = std::process::id() as u64;
            let addr = (&RNG_STATE as *const AtomicU64) as usize as u64;
            (nanos ^ pid.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ addr).max(1)
        };
        #[cfg(miri)]
        let seed = 0x9E37_79B9_7F4A_7C15u64;
        let _ = RNG_STATE.compare_exchange(0, seed, Ordering::Relaxed, Ordering::Relaxed);
    }

    let mut x = RNG_STATE
        .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed)
        .wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x = x ^ (x >> 31);
    x as i64
}

/// Fill `buf` with cryptographically secure random bytes from the operating system CSPRNG.
pub fn fill_crypto_random(buf: &mut [u8]) -> std::io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        unsafe {
            libc::arc4random_buf(buf.as_mut_ptr() as *mut libc::c_void, buf.len());
        }
        Ok(())
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut off = 0usize;
        while off < buf.len() {
            let rc = unsafe {
                libc::getrandom(
                    buf[off..].as_mut_ptr() as *mut libc::c_void,
                    buf.len() - off,
                    0,
                )
            };
            if rc > 0 {
                off += rc as usize;
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                if err.raw_os_error() == Some(libc::ENOSYS) {
                    use std::io::Read;
                    let mut f = std::fs::File::open("/dev/urandom")?;
                    return f.read_exact(&mut buf[off..]);
                }
                return Err(err);
            }
        }
        return Ok(());
    }
    #[cfg(all(
        unix,
        not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
            target_os = "linux",
            target_os = "android"
        ))
    ))]
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom")?;
        return f.read_exact(buf);
    }
    #[cfg(windows)]
    {
        #[link(name = "advapi32")]
        extern "system" {
            fn SystemFunction036(random_buffer: *mut u8, random_buffer_length: u32) -> u8;
        }
        for chunk in buf.chunks_mut(u32::MAX as usize) {
            let ok = unsafe { SystemFunction036(chunk.as_mut_ptr(), chunk.len() as u32) };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        return Ok(());
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = buf;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "OS CSPRNG unsupported on this target",
        ))
    }
}

/// Generate a cryptographically random 64-bit unsigned integer from the OS CSPRNG.
pub fn crypto_random_u64() -> u64 {
    let mut bytes = [0u8; 8];
    fill_crypto_random(&mut bytes).expect("OS CSPRNG unavailable");
    u64::from_le_bytes(bytes)
}

/// Generate a cryptographically random 64-bit signed integer from the OS CSPRNG.
pub fn crypto_random_i64() -> i64 {
    crypto_random_u64() as i64
}

/// Parse a size string with optional case-insensitive `k`, `m`, or `g` suffix.
pub fn parse_size(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        return Err(AeronError::IllegalArgument("empty size string".into()));
    }

    let (num_str, shift) = match s.as_bytes().last().copied() {
        Some(b'k' | b'K') => (&s[..s.len() - 1], 10u32),
        Some(b'm' | b'M') => (&s[..s.len() - 1], 20u32),
        Some(b'g' | b'G') => (&s[..s.len() - 1], 30u32),
        _ => (s, 0u32),
    };

    let base: u64 = num_str
        .parse()
        .map_err(|_| AeronError::IllegalArgument(format!("invalid size: {s}")))?;

    base.checked_mul(1u64 << shift)
        .ok_or_else(|| AeronError::IllegalArgument(format!("size overflow: {s}")))
}

/// Parse a duration string with optional `ns`, `us`, `ms`, `s`, `m`, `h` suffix (bare integer = ns).
pub fn parse_duration_ns(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        return Err(AeronError::IllegalArgument("empty duration string".into()));
    }

    let lower = s.to_ascii_lowercase();
    let (num_str, mult): (&str, u64) = if let Some(prefix) = lower.strip_suffix("ns") {
        (prefix, 1)
    } else if let Some(prefix) = lower.strip_suffix("us") {
        (prefix, 1_000)
    } else if let Some(prefix) = lower.strip_suffix("ms") {
        (prefix, 1_000_000)
    } else if let Some(prefix) = lower.strip_suffix('s') {
        (prefix, 1_000_000_000)
    } else if let Some(prefix) = lower.strip_suffix('m') {
        (prefix, 60 * 1_000_000_000)
    } else if let Some(prefix) = lower.strip_suffix('h') {
        (prefix, 3_600 * 1_000_000_000)
    } else {
        (lower.as_str(), 1)
    };

    let base: u64 = num_str
        .trim()
        .parse()
        .map_err(|_| AeronError::IllegalArgument(format!("invalid duration: {s}")))?;

    base.checked_mul(mult)
        .ok_or_else(|| AeronError::IllegalArgument(format!("duration overflow: {s}")))
}

#[cfg(test)]
mod tests {
    use super::randomised_int32;
    use std::collections::HashSet;

    #[test]
    fn randomised_int32_produces_distinct_values() {
        let mut seen = HashSet::new();
        for _ in 0..100 {
            seen.insert(randomised_int32());
        }
        assert!(seen.len() >= 95, "expected distinct random values, got {}", seen.len());
    }
}
