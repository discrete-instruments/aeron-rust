use std::path::{Path, PathBuf};
use std::sync::Arc;

use agrona::buffer::AtomicBuffer as AgronaAtomicBuffer;
pub use agrona::buffer::BufferSlice;
use agrona::io_util::{IoUtil, MapMode, MappedFile as AgronaMappedFile};
pub use agrona::io_util::MemoryAdvice;

use crate::concurrent::AtomicBuffer;
use crate::error::{AeronError, Result};

/// A POSIX `MAP_SHARED` memory-mapped file backed by [`agrona::io_util::MappedFile`].
#[derive(Debug)]
pub struct MappedFile {
    inner: Arc<AgronaMappedFile>,
    path: PathBuf,
}

impl MappedFile {
    /// Create or truncate a file of `len` bytes, allocate storage if `!sparse`, map it `MAP_SHARED`,
    /// and optionally pre-touch every page.
    pub fn create_new(
        path: impl AsRef<Path>,
        len: usize,
        sparse: bool,
        pre_touch: bool,
    ) -> Result<Self> {
        if len == 0 {
            return Err(AeronError::IllegalArgument(
                "cannot memory-map zero-length file".into(),
            ));
        }

        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                IoUtil::ensure_directory_exists(parent, "mapped-file-parent")?;
            }
        }

        let _ = IoUtil::delete_if_exists(&path_buf);
        let mapped_res: Result<Arc<AgronaMappedFile>> = (|| {
            let mapped = if sparse {
                IoUtil::map_new_file(&path_buf, len, false)?
            } else {
                let f = IoUtil::create_empty_file(&path_buf, len as u64, true)?;
                f.sync_all()?;
                drop(f);
                IoUtil::map_existing_file(&path_buf, MapMode::ReadWrite)?
            };
            Ok(Arc::new(mapped))
        })();
        let inner = match mapped_res {
            Ok(inner) => inner,
            Err(e) => {
                let _ = IoUtil::delete_if_exists(&path_buf);
                return Err(e);
            }
        };

        if pre_touch {
            inner.pre_touch_write();
        }

        Ok(Self {
            inner,
            path: path_buf,
        })
    }

    /// Map an existing file. When `read_only` is true, maps with `PROT_READ`.
    pub fn map_existing(path: impl AsRef<Path>, read_only: bool) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let meta = std::fs::metadata(&path_buf)?;
        if meta.len() == 0 {
            return Err(AeronError::IllegalState(format!(
                "mapped file is empty: {}",
                path_buf.display()
            )));
        }

        let mode = if read_only {
            MapMode::ReadOnly
        } else {
            MapMode::ReadWrite
        };
        let inner = Arc::new(IoUtil::map_existing_file(&path_buf, mode)?);

        Ok(Self {
            inner,
            path: path_buf,
        })
    }

    /// Returns a non-owning [`AtomicBuffer`] view over this mapped file.
    ///
    /// # Safety
    /// `self` (or a cloned `inner_arc()`) must outlive all uses of the returned handle, and
    /// mutating/atomic-write methods must not be invoked when `self.is_read_only()` is true.
    #[inline]
    pub unsafe fn as_atomic_buffer(&self) -> AtomicBuffer {
        AtomicBuffer::from_unsafe_buffer(self.inner.as_unsafe_buffer())
    }

    #[inline]
    pub fn as_ptr(&self) -> *mut u8 {
        self.inner.raw_ptr()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.inner.capacity()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.capacity() == 0
    }

    #[inline]
    pub fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }

    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[inline]
    pub fn inner_arc(&self) -> Arc<AgronaMappedFile> {
        Arc::clone(&self.inner)
    }

    /// Creates an owned bounded slice keeping the underlying `MappedFile` alive via `Arc`.
    pub fn slice(&self, offset: usize, len: usize) -> Result<BufferSlice<Arc<AgronaMappedFile>>> {
        Ok(BufferSlice::new(Arc::clone(&self.inner), offset, len)?)
    }

    #[inline]
    pub fn page_size() -> usize {
        IoUtil::page_size()
    }

    /// Pre-touch mapped pages in memory (writable fault when mapped RW, read fault otherwise).
    pub fn pre_touch(&self) {
        if !self.inner.is_read_only() {
            self.inner.pre_touch_write();
        } else {
            self.inner.pre_touch();
        }
    }

    #[inline]
    pub fn pre_touch_read(&self) {
        self.inner.pre_touch();
    }

    #[inline]
    pub fn pre_touch_write(&self) {
        self.inner.pre_touch_write();
    }

    #[inline]
    pub fn advise(&self, advice: MemoryAdvice) -> Result<()> {
        Ok(self.inner.advise(advice)?)
    }

    #[inline]
    pub fn lock_memory(&self) -> Result<()> {
        Ok(self.inner.lock_memory()?)
    }

    #[inline]
    pub fn unlock_memory(&self) -> Result<()> {
        Ok(self.inner.unlock_memory()?)
    }

    /// Synchronously flush `[0..min(len, self.len()))` of the mapping to durable storage.
    pub fn sync_range(&self, len: usize) -> std::io::Result<()> {
        let sync_len = len.min(self.len());
        if sync_len == 0 {
            return Ok(());
        }
        #[cfg(unix)]
        {
            let rc = unsafe {
                libc::msync(
                    self.as_ptr() as *mut libc::c_void,
                    sync_len,
                    libc::MS_SYNC,
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            extern "system" {
                fn FlushViewOfFile(
                    lp_base_address: *const std::ffi::c_void,
                    dw_number_of_bytes_to_flush: usize,
                ) -> i32;
            }
            let ok = unsafe { FlushViewOfFile(self.as_ptr() as *const std::ffi::c_void, sync_len) };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        {
            Ok(())
        }
    }
}

/// Cross-platform positional read without changing the file cursor.
pub fn read_at(file: &std::fs::File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_read(buf, offset)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, buf, offset);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "positional read unsupported on this target",
        ))
    }
}

/// Cross-platform exact positional read without changing the file cursor.
pub fn read_exact_at(
    file: &std::fs::File,
    buf: &mut [u8],
    offset: u64,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let (mut buf, mut offset) = (buf, offset);
        while !buf.is_empty() {
            match file.seek_read(buf, offset) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "failed to fill whole buffer",
                    ));
                }
                Ok(n) => {
                    buf = &mut buf[n..];
                    offset = offset.saturating_add(n as u64);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, buf, offset);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "positional read unsupported on this target",
        ))
    }
}

/// Cross-platform positional full write without changing the file cursor.
pub fn write_all_at(file: &std::fs::File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let (mut buf, mut offset) = (buf, offset);
        while !buf.is_empty() {
            match file.seek_write(buf, offset) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "failed to write whole buffer",
                    ));
                }
                Ok(n) => {
                    buf = &buf[n..];
                    offset = offset.saturating_add(n as u64);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, buf, offset);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "positional write unsupported on this target",
        ))
    }
}

/// Materializes zero-filled backing storage across `[start_offset, target_len)` without
/// changing the file cursor or dropping advisory locks. Restores the prior length if the
/// file grew before a write failed (e.g. `ENOSPC`).
pub fn preallocate_zeroed_range(
    file: &std::fs::File,
    start_offset: u64,
    target_len: u64,
) -> std::io::Result<()> {
    if start_offset >= target_len {
        return Ok(());
    }
    const CHUNK_LEN: usize = 64 * 1024;
    let zeros = [0u8; CHUNK_LEN];
    let prev_len = file.metadata()?.len();
    let mut offset = start_offset;
    while offset < target_len {
        let remaining = target_len - offset;
        let to_write = remaining.min(CHUNK_LEN as u64) as usize;
        if let Err(err) = write_all_at(file, &zeros[..to_write], offset) {
            if file.metadata().map(|m| m.len() > prev_len).unwrap_or(false) {
                let _ = file.set_len(prev_len);
            }
            return Err(err);
        }
        offset += to_write as u64;
    }
    Ok(())
}

/// Non-blocking advisory file lock. Returns `Ok(true)` if acquired, `Ok(false)` on contention.
pub fn try_lock_file(file: &std::fs::File, exclusive: bool) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let op = if exclusive {
            libc::LOCK_EX
        } else {
            libc::LOCK_SH
        } | libc::LOCK_NB;
        let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
        if rc == 0 {
            return Ok(true);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            Ok(false)
        } else {
            Err(err)
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        #[repr(C)]
        struct Overlapped {
            internal: usize,
            internal_high: usize,
            offset: u32,
            offset_high: u32,
            h_event: *mut std::ffi::c_void,
        }
        const LOCKFILE_FAIL_IMMEDIATELY: u32 = 1;
        const LOCKFILE_EXCLUSIVE_LOCK: u32 = 2;
        const ERROR_LOCK_VIOLATION: i32 = 33;
        const ERROR_IO_PENDING: i32 = 997;

        extern "system" {
            fn LockFileEx(
                h_file: *mut std::ffi::c_void,
                dw_flags: u32,
                dw_reserved: u32,
                n_number_of_bytes_to_lock_low: u32,
                n_number_of_bytes_to_lock_high: u32,
                lp_overlapped: *mut Overlapped,
            ) -> i32;
        }

        let flags = LOCKFILE_FAIL_IMMEDIATELY
            | if exclusive {
                LOCKFILE_EXCLUSIVE_LOCK
            } else {
                0
            };
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: std::ptr::null_mut(),
        };
        let ok = unsafe {
            LockFileEx(
                file.as_raw_handle(),
                flags,
                0,
                1,
                0,
                &mut overlapped,
            )
        };
        if ok != 0 {
            return Ok(true);
        }
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(ERROR_LOCK_VIOLATION | ERROR_IO_PENDING)
        ) {
            Ok(false)
        } else {
            Err(err)
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, exclusive);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "file locking unsupported on this target",
        ))
    }
}

/// Returns usable bytes on the filesystem containing `path`.
pub fn usable_space(path: &Path) -> Result<u64> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| AeronError::IllegalArgument("path contains interior NUL byte".into()))?;

        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
        if rc != 0 {
            return Err(AeronError::Io(std::io::Error::last_os_error()));
        }

        #[allow(clippy::unnecessary_cast)]
        let block_size = if stat.f_frsize > 0 {
            stat.f_frsize as u64
        } else {
            stat.f_bsize as u64
        };
        Ok((stat.f_bavail as u64).saturating_mul(block_size))
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;

        extern "system" {
            fn GetDiskFreeSpaceExW(
                directory_name: *const u16,
                free_bytes_available: *mut u64,
                total_number_of_bytes: *mut u64,
                total_number_of_free_bytes: *mut u64,
            ) -> i32;
        }

        let mut wide: Vec<u16> = Vec::new();
        for unit in path.as_os_str().encode_wide() {
            if unit == 0 {
                return Err(AeronError::IllegalArgument(
                    "path contains interior NUL byte".into(),
                ));
            }
            wide.push(unit);
        }
        wide.push(0);

        let mut free_avail: u64 = 0;
        let rc = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_avail,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc == 0 {
            return Err(AeronError::Io(std::io::Error::last_os_error()));
        }
        Ok(free_avail)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(AeronError::IllegalState(
            "usable_space unsupported on this target".into(),
        ))
    }
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_test_path(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "aeron_mapped_file_{label}_{}_{id}.dat",
            std::process::id()
        ))
    }

    #[test]
    fn preallocate_zeroed_range_preserves_prefix_and_zero_fills_tail() {
        let path = unique_test_path("range");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();

        let prefix = *b"HEADER-MAGIC-123";
        write_all_at(&file, &prefix, 0).unwrap();

        // Span more than two 64 KiB chunks plus an unaligned tail.
        let target_len = (128 * 1024 + 321) as u64;
        preallocate_zeroed_range(&file, prefix.len() as u64, target_len).unwrap();
        assert_eq!(file.metadata().unwrap().len(), target_len);

        // No-op when start_offset >= target_len; must not shrink existing file.
        preallocate_zeroed_range(&file, target_len, target_len).unwrap();
        preallocate_zeroed_range(&file, target_len + 10, target_len).unwrap();
        assert_eq!(file.metadata().unwrap().len(), target_len);
        drop(file);

        let mut actual = Vec::new();
        std::fs::File::open(&path)
            .unwrap()
            .read_to_end(&mut actual)
            .unwrap();
        assert_eq!(actual.len(), target_len as usize);
        assert_eq!(&actual[..prefix.len()], &prefix);
        assert!(actual[prefix.len()..].iter().all(|&b| b == 0));

        let _ = std::fs::remove_file(&path);
    }
}
