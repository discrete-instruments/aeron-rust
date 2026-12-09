use std::path::{Path, PathBuf};

use agrona::buffer::{AtomicBuffer as AgronaAtomicBuffer, DirectBuffer};
use agrona::io_util::{IoUtil, MapMode, MappedFile as AgronaMappedFile};

use crate::concurrent::AtomicBuffer;
use crate::error::{AeronError, Result};

/// A POSIX `MAP_SHARED` memory-mapped file backed by [`agrona::io_util::MappedFile`].
#[derive(Debug)]
pub struct MappedFile {
    inner: AgronaMappedFile,
    path: PathBuf,
}

unsafe impl Send for MappedFile {}
unsafe impl Sync for MappedFile {}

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
        let inner = if sparse {
            IoUtil::map_new_file(&path_buf, len, false)?
        } else {
            let f = IoUtil::create_empty_file(&path_buf, len as u64, true)?;
            f.sync_all()?;
            drop(f);
            IoUtil::map_existing_file(&path_buf, MapMode::ReadWrite)?
        };

        if pre_touch {
            pre_touch_ptr(unsafe { inner.as_unsafe_buffer() }.raw_ptr(), len);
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
        let inner = IoUtil::map_existing_file(&path_buf, mode)?;

        Ok(Self {
            inner,
            path: path_buf,
        })
    }

    #[inline]
    pub fn as_atomic_buffer(&self) -> AtomicBuffer {
        AtomicBuffer::from_unsafe_buffer(unsafe { self.inner.as_unsafe_buffer() })
    }

    #[inline]
    pub fn as_ptr(&self) -> *mut u8 {
        unsafe { self.inner.as_unsafe_buffer() }.raw_ptr()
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

    /// Pre-touch mapped pages in memory.
    pub fn pre_touch(&self) {
        if !self.inner.is_read_only() {
            pre_touch_ptr(self.as_ptr(), self.len());
        }
    }
}

fn pre_touch_ptr(ptr: *mut u8, len: usize) {
    let page_size = unsafe {
        let ps = libc::sysconf(libc::_SC_PAGESIZE);
        if ps > 0 {
            ps as usize
        } else {
            4096
        }
    };

    let mut offset = 0usize;
    while offset < len {
        unsafe {
            let p = ptr.add(offset) as *const std::sync::atomic::AtomicU8;
            (*p).fetch_or(0, std::sync::atomic::Ordering::Relaxed);
        }
        offset += page_size;
    }
}

/// Returns usable bytes on the filesystem containing `path`.
pub fn usable_space(path: &Path) -> Result<u64> {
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
