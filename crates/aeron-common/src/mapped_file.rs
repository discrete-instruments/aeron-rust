use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agrona::buffer::{AtomicBuffer as AgronaAtomicBuffer, UnsafeBuffer};
pub use agrona::buffer::BufferSlice;
use agrona::io_util::IoUtil;
#[cfg(not(unix))]
use agrona::io_util::{MapMode, MappedFile as AgronaMappedFile};
pub use agrona::io_util::MemoryAdvice;

use crate::concurrent::AtomicBuffer;
use crate::error::{AeronError, Result};

static ZERO_BUF: [u8; 64 * 1024] = [0u8; 64 * 1024];

/// Open an existing regular file without following symlinks (`O_NOFOLLOW`) or blocking on FIFOs (`O_NONBLOCK`).
pub fn open_nofollow_regular(path: &Path, read: bool, write: bool) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(read).write(write);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("expected regular file: {}", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags >= 0 && (flags & libc::O_NONBLOCK) != 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) };
        }
    }
    Ok(file)
}

/// Create a new regular file exclusively (`create_new(true)` + `O_NOFOLLOW` on Unix).
pub fn create_new_nofollow(
    path: &Path,
    read: bool,
    write: bool,
    mode: Option<u32>,
) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(read).write(write).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
        if let Some(m) = mode {
            opts.mode(m);
        }
    }
    #[cfg(not(unix))]
    let _ = mode;
    opts.open(path)
}

/// Read an existing regular file without following symlinks and enforce a strict maximum byte cap.
pub fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    let file = open_nofollow_regular(path, true, false)?;
    let meta = file.metadata()?;
    if meta.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "file {} exceeds max allowed bytes ({} > {max_bytes})",
                path.display(),
                meta.len()
            ),
        ));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "file {} exceeds max allowed bytes (> {max_bytes})",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

/// Atomically write `data` to `path` using a CSPRNG temp filename created with `create_new(true)` and `O_NOFOLLOW`.
pub fn write_atomic_nofollow(path: &Path, data: &[u8], mode: Option<u32>) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to overwrite non-regular file: {}", path.display()),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing file name"))?;
    let rand_hi = crate::bitutil::crypto_random_u64();
    let rand_lo = crate::bitutil::crypto_random_u64();
    let tmp = parent.join(format!(".{file_name}.tmp.{rand_hi:016x}{rand_lo:016x}"));
    let mut file = create_new_nofollow(&tmp, false, true, mode)?;
    let write_res = (|| -> std::io::Result<()> {
        use std::io::Write;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    drop(file);
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Owned backing memory-mapped region supporting direct fd mapping without path-reopen TOCTOU.
#[cfg(unix)]
#[derive(Debug)]
pub struct MappedBacking {
    ptr: std::ptr::NonNull<u8>,
    len: usize,
    read_only: bool,
}

#[cfg(unix)]
unsafe impl Send for MappedBacking {}
#[cfg(unix)]
unsafe impl Sync for MappedBacking {}

#[cfg(unix)]
impl Drop for MappedBacking {
    fn drop(&mut self) {
        if self.len > 0 {
            unsafe {
                let _ = libc::munmap(self.ptr.as_ptr() as *mut libc::c_void, self.len);
            }
        }
    }
}

#[cfg(unix)]
unsafe impl AgronaAtomicBuffer for MappedBacking {
    #[inline]
    fn capacity(&self) -> usize {
        self.len
    }

    #[inline]
    fn raw_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    #[inline]
    fn is_writable(&self) -> bool {
        !self.read_only
    }

    #[inline]
    fn assert_writable(&self) {
        assert!(!self.read_only, "cannot mutably access a ReadOnly MappedFile");
    }
}

#[cfg(unix)]
impl MappedBacking {
    fn map_fd(fd: std::os::unix::io::RawFd, len: usize, read_only: bool) -> std::io::Result<Self> {
        if len == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cannot memory-map zero-length file",
            ));
        }
        let prot = if read_only {
            libc::PROT_READ
        } else {
            libc::PROT_READ | libc::PROT_WRITE
        };
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                prot,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if raw == libc::MAP_FAILED || raw.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            ptr: unsafe { std::ptr::NonNull::new_unchecked(raw as *mut u8) },
            len,
            read_only,
        })
    }

    #[inline]
    pub fn as_unsafe_buffer(&self) -> UnsafeBuffer {
        unsafe { UnsafeBuffer::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    #[inline]
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn pre_touch(&self) {
        use std::sync::atomic::{AtomicU8, Ordering};
        if self.len == 0 {
            return;
        }
        let step = IoUtil::page_size().max(1);
        let ptr = self.ptr.as_ptr();
        let last = self.len - 1;
        let mut off = 0usize;
        let mut last_touched = 0usize;
        while off < self.len {
            let b = unsafe { (&*(ptr.add(off) as *const AtomicU8)).load(Ordering::Relaxed) };
            std::hint::black_box(b);
            last_touched = off;
            off = off.saturating_add(step);
        }
        if last > last_touched {
            let tail = unsafe { (&*(ptr.add(last) as *const AtomicU8)).load(Ordering::Relaxed) };
            std::hint::black_box(tail);
        }
    }

    pub fn pre_touch_write(&self) {
        use std::sync::atomic::{AtomicU8, Ordering};
        self.assert_writable();
        if self.len == 0 {
            return;
        }
        let step = IoUtil::page_size().max(1);
        let ptr = self.ptr.as_ptr();
        let last = self.len - 1;
        let mut off = 0usize;
        let mut last_touched = 0usize;
        while off < self.len {
            unsafe { (&*(ptr.add(off) as *const AtomicU8)).fetch_or(0, Ordering::Relaxed) };
            last_touched = off;
            off = off.saturating_add(step);
        }
        if last > last_touched {
            unsafe { (&*(ptr.add(last) as *const AtomicU8)).fetch_or(0, Ordering::Relaxed) };
        }
    }

    pub fn advise(&self, advice: MemoryAdvice) -> std::io::Result<()> {
        if self.len == 0 {
            return Ok(());
        }
        let raw_advice = match advice {
            MemoryAdvice::Normal => Some(libc::MADV_NORMAL),
            MemoryAdvice::Random => Some(libc::MADV_RANDOM),
            MemoryAdvice::Sequential => Some(libc::MADV_SEQUENTIAL),
            MemoryAdvice::WillNeed => Some(libc::MADV_WILLNEED),
            MemoryAdvice::DontNeed => Some(libc::MADV_DONTNEED),
            #[cfg(target_os = "linux")]
            MemoryAdvice::HugePage => Some(libc::MADV_HUGEPAGE),
            #[cfg(target_os = "linux")]
            MemoryAdvice::NoHugePage => Some(libc::MADV_NOHUGEPAGE),
            #[cfg(target_os = "linux")]
            MemoryAdvice::DontDump => Some(libc::MADV_DONTDUMP),
            #[cfg(not(target_os = "linux"))]
            MemoryAdvice::HugePage | MemoryAdvice::NoHugePage | MemoryAdvice::DontDump => None,
        };
        if let Some(code) = raw_advice {
            let rc = unsafe { libc::madvise(self.ptr.as_ptr() as *mut libc::c_void, self.len, code) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }

    pub fn lock_memory(&self) -> std::io::Result<()> {
        if self.len == 0 {
            return Ok(());
        }
        let rc = unsafe { libc::mlock(self.ptr.as_ptr() as *const libc::c_void, self.len) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn unlock_memory(&self) -> std::io::Result<()> {
        if self.len == 0 {
            return Ok(());
        }
        let rc = unsafe { libc::munlock(self.ptr.as_ptr() as *const libc::c_void, self.len) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(unix))]
#[derive(Debug)]
pub struct MappedBacking(AgronaMappedFile);

#[cfg(not(unix))]
unsafe impl AgronaAtomicBuffer for MappedBacking {
    #[inline]
    fn capacity(&self) -> usize {
        self.0.capacity()
    }
    #[inline]
    fn raw_ptr(&self) -> *mut u8 {
        self.0.raw_ptr()
    }
    #[inline]
    fn is_writable(&self) -> bool {
        self.0.is_writable()
    }
    #[inline]
    fn assert_writable(&self) {
        self.0.assert_writable()
    }
}

#[cfg(not(unix))]
impl MappedBacking {
    #[inline]
    pub fn as_unsafe_buffer(&self) -> UnsafeBuffer {
        unsafe { self.0.as_unsafe_buffer() }
    }
    #[inline]
    pub fn is_read_only(&self) -> bool {
        self.0.is_read_only()
    }
    #[inline]
    pub fn pre_touch(&self) {
        self.0.pre_touch();
    }
    #[inline]
    pub fn pre_touch_write(&self) {
        self.0.pre_touch_write();
    }
    #[inline]
    pub fn advise(&self, advice: MemoryAdvice) -> std::io::Result<()> {
        self.0.advise(advice)
    }
    #[inline]
    pub fn lock_memory(&self) -> std::io::Result<()> {
        self.0.lock_memory()
    }
    #[inline]
    pub fn unlock_memory(&self) -> std::io::Result<()> {
        self.0.unlock_memory()
    }
}

/// A POSIX `MAP_SHARED` memory-mapped file.
#[derive(Debug)]
pub struct MappedFile {
    inner: Arc<MappedBacking>,
    path: PathBuf,
}

impl MappedFile {
    /// Map an already-opened regular [`File`].
    ///
    /// On Unix, maps the open file descriptor directly without reopening by path. On non-Unix targets,
    /// `agrona` v3.0.1 only exposes path-based mapping (`IoUtil::map_existing_file`), so it validates `mapped.capacity() >= len` after mapping.
    pub fn map_file(file: &File, path: PathBuf, read_only: bool) -> Result<Self> {
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(AeronError::IllegalArgument(format!(
                "mapped target is not a regular file: {}",
                path.display()
            )));
        }
        if meta.len() == 0 {
            return Err(AeronError::IllegalState(format!(
                "mapped file is empty: {}",
                path.display()
            )));
        }
        let len = usize::try_from(meta.len()).map_err(|_| {
            AeronError::IllegalArgument(format!("mapped file length overflows usize: {}", meta.len()))
        })?;
        #[cfg(unix)]
        let inner = {
            use std::os::unix::io::AsRawFd;
            Arc::new(MappedBacking::map_fd(file.as_raw_fd(), len, read_only)?)
        };
        #[cfg(not(unix))]
        let inner = {
            let mode = if read_only {
                MapMode::ReadOnly
            } else {
                MapMode::ReadWrite
            };
            let mapped = IoUtil::map_existing_file(&path, mode)?;
            if mapped.capacity() < len {
                return Err(AeronError::IllegalState(format!(
                    "mapped file length {} shorter than opened file length {len}: {}",
                    mapped.capacity(),
                    path.display()
                )));
            }
            Arc::new(MappedBacking(mapped))
        };
        Ok(Self { inner, path })
    }

    /// Create a file of `len` bytes (`create_new` + `O_NOFOLLOW`), allocate storage if `!sparse`,
    /// map it `MAP_SHARED`, and optionally pre-touch every page.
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

        match std::fs::symlink_metadata(&path_buf) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(AeronError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to replace symlink: {}", path_buf.display()),
                )));
            }
            Ok(_) => match std::fs::remove_file(&path_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(AeronError::Io(e)),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(AeronError::Io(e)),
        }

        let f = create_new_nofollow(&path_buf, true, true, None)?;
        let mapped_res: Result<Self> = (|| {
            if sparse {
                f.set_len(len as u64)?;
            } else {
                preallocate_zeroed_range(&f, 0, len as u64)?;
                f.sync_all()?;
            }
            Self::map_file(&f, path_buf.clone(), false)
        })();
        let mapped = match mapped_res {
            Ok(m) => m,
            Err(e) => {
                drop(f);
                let _ = std::fs::remove_file(&path_buf);
                return Err(e);
            }
        };

        if pre_touch {
            mapped.inner.pre_touch_write();
        }

        Ok(mapped)
    }

    /// Map an existing regular file without following symlinks. When `read_only` is true, maps with `PROT_READ`.
    pub fn map_existing(path: impl AsRef<Path>, read_only: bool) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let f = open_nofollow_regular(&path_buf, true, !read_only)?;
        Self::map_file(&f, path_buf, read_only)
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
    pub fn inner_arc(&self) -> Arc<MappedBacking> {
        Arc::clone(&self.inner)
    }

    /// Creates an owned bounded slice keeping the underlying `MappedFile` alive via `Arc`.
    pub fn slice(&self, offset: usize, len: usize) -> Result<BufferSlice<Arc<MappedBacking>>> {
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
    let prev_len = file.metadata()?.len();
    let mut offset = start_offset;
    while offset < target_len {
        let remaining = target_len - offset;
        let to_write = remaining.min(ZERO_BUF.len() as u64) as usize;
        if let Err(err) = write_all_at(file, &ZERO_BUF[..to_write], offset) {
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

    #[cfg(unix)]
    #[test]
    fn map_01_refuses_symlinks_in_create_new_and_map_existing() {
        let target = unique_test_path("symlink_target");
        let link = unique_test_path("symlink_link");
        let _ = std::fs::remove_file(&target);
        let _ = std::fs::remove_file(&link);
        std::fs::write(&target, b"important-target-data-0123456789").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(MappedFile::map_existing(&link, true).is_err());
        assert!(MappedFile::create_new(&link, 4096, false, false).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"important-target-data-0123456789");

        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
    }
}
