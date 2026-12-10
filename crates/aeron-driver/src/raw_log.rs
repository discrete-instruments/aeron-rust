use std::path::{Path, PathBuf};
use std::sync::Arc;

use aeron_common::concurrent::{AtomicBuffer, AtomicCounter, ErrorHandler};
use aeron_common::error::{AeronError, Result};
use aeron_common::logbuffer::descriptor::{
    compute_log_length, LOG_META_DATA_LENGTH, LOG_PAGE_SIZE_OFFSET, LOG_TERM_LENGTH_OFFSET,
    PARTITION_COUNT,
};
use aeron_common::logbuffer::LogBuffers;
use aeron_common::mapped_file::{usable_space, MemoryAdvice};
use aeron_common::MappedFile;

#[derive(Clone)]
pub struct MappedRawLog {
    file_name: String,
    log_buffers: LogBuffers,
    mapped_bytes_counter: Option<AtomicCounter>,
}

impl MappedRawLog {
    pub fn file_name(&self) -> &str {
        &self.file_name
    }

    pub fn log_buffers(&self) -> &LogBuffers {
        &self.log_buffers
    }

    #[inline]
    pub fn term_buffers(&self) -> &[AtomicBuffer; PARTITION_COUNT] {
        self.log_buffers.term_buffers()
    }

    #[inline]
    pub fn meta_data(&self) -> AtomicBuffer {
        self.log_buffers.meta_data()
    }

    #[inline]
    pub fn term_length(&self) -> usize {
        self.log_buffers.term_length()
    }

    pub fn free_file(&mut self) -> Result<()> {
        let _ = self.log_buffers.advise(MemoryAdvice::DontNeed);
        let path = self.log_buffers.file_path().map(Path::to_path_buf);
        let bytes = self.log_buffers.mapped_bytes() as i64;
        if let Some(counter) = self.mapped_bytes_counter.take() {
            counter.get_and_add(-bytes);
        }
        if let Some(p) = path {
            if let Err(e) = std::fs::remove_file(p) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }
}

pub struct FileStoreLogFactory {
    publications_dir: PathBuf,
    images_dir: PathBuf,
    file_page_size: usize,
    low_storage_warning_threshold: u64,
    check_storage: bool,
    pre_touch: bool,
    lock_memory: bool,
    error_handler: ErrorHandler,
    mapped_bytes_counter: AtomicCounter,
}

impl FileStoreLogFactory {
    pub fn new(
        aeron_dir: &Path,
        file_page_size: usize,
        low_storage_warning_threshold: u64,
        check_storage: bool,
        error_handler: ErrorHandler,
        mapped_bytes_counter: AtomicCounter,
    ) -> Result<Self> {
        let publications_dir = aeron_dir.join("publications");
        let images_dir = aeron_dir.join("images");
        std::fs::create_dir_all(&publications_dir)?;
        std::fs::create_dir_all(&images_dir)?;

        Ok(Self {
            publications_dir,
            images_dir,
            file_page_size,
            low_storage_warning_threshold,
            check_storage,
            pre_touch: false,
            lock_memory: false,
            error_handler,
            mapped_bytes_counter,
        })
    }

    pub fn with_vm_options(mut self, pre_touch: bool, lock_memory: bool) -> Self {
        self.pre_touch = pre_touch;
        self.lock_memory = lock_memory;
        self
    }

    pub fn new_publication(
        &self,
        correlation_id: i64,
        term_length: usize,
        sparse: bool,
    ) -> Result<MappedRawLog> {
        self.new_instance(&self.publications_dir, correlation_id, term_length, sparse)
    }

    pub fn new_image(
        &self,
        correlation_id: i64,
        term_length: usize,
        sparse: bool,
    ) -> Result<MappedRawLog> {
        self.new_instance(&self.images_dir, correlation_id, term_length, sparse)
    }

    fn new_instance(
        &self,
        root_dir: &Path,
        correlation_id: i64,
        term_length: usize,
        sparse: bool,
    ) -> Result<MappedRawLog> {
        let log_length = compute_log_length(term_length, self.file_page_size);
        self.check_storage(root_dir, log_length as u64)?;

        let path = root_dir.join(format!("{correlation_id}.logbuffer"));
        let mapped = Arc::new(MappedFile::create_new(&path, log_length, sparse, false)?);
        // Pre-touch before writing tail metadata: matches Java MappedRawLog when !sparse, and
        // avoids APFS's multi-mapping sparse-hole fault cliff on macOS without inflating cnc.dat
        // or materializing very large (> 64 MiB) sparse logs.
        if self.pre_touch || !sparse || (cfg!(target_os = "macos") && log_length <= 64 * 1024 * 1024) {
            mapped.pre_touch_write();
        }
        if self.pre_touch {
            let _ = mapped.advise(MemoryAdvice::WillNeed);
        }
        let meta_offset = log_length - LOG_META_DATA_LENGTH;
        let ab = unsafe { mapped.as_atomic_buffer() };
        ab.put_int(meta_offset + LOG_TERM_LENGTH_OFFSET, term_length as i32);
        ab.put_int(meta_offset + LOG_PAGE_SIZE_OFFSET, self.file_page_size as i32);
        if self.lock_memory {
            if let Err(e) = mapped.lock_memory() {
                (self.error_handler)(&e);
            }
        }
        self.mapped_bytes_counter
            .get_and_add(mapped.len() as i64);

        let log_buffers = LogBuffers::from_mapped(mapped)?;
        Ok(MappedRawLog {
            file_name: path.to_string_lossy().into_owned(),
            log_buffers,
            mapped_bytes_counter: Some(self.mapped_bytes_counter),
        })
    }

    fn check_storage(&self, dir: &Path, log_length: u64) -> Result<()> {
        if !self.check_storage {
            return Ok(());
        }
        let avail = usable_space(dir)?;
        if avail < log_length {
            return Err(AeronError::StorageSpace(format!(
                "insufficient usable storage for new log of length={log_length} usable={avail} in {}",
                dir.display()
            )));
        }
        if avail <= self.low_storage_warning_threshold {
            let err = AeronError::StorageSpace(format!(
                "space is running low: threshold={} usable={avail} in {}",
                self.low_storage_warning_threshold,
                dir.display()
            ));
            (self.error_handler)(&err);
        }
        Ok(())
    }
}

/// Zeroes dirty bytes in the previous term partition (`target_position - term_length`)
/// with a release store on the first 8 bytes (matching `aeron_ipc_publication_clean_buffer`).
pub fn clean_log_buffer(
    term_buffers: &[AtomicBuffer; PARTITION_COUNT],
    term_length: usize,
    position_bits_to_shift: usize,
    clean_position: &mut i64,
    target_position: i64,
) {
    let clean_limit = target_position.saturating_sub(term_length as i64);
    while clean_limit > *clean_position {
        let cur = *clean_position;
        let dirty_index =
            aeron_common::logbuffer::descriptor::index_by_position(cur, position_bits_to_shift);
        let bytes_to_clean = (clean_limit - cur) as usize;
        let term_offset = (cur as usize) & (term_length - 1);
        let bytes_left_in_term = term_length - term_offset;
        let length = bytes_to_clean.min(bytes_left_in_term);
        if length >= 8 {
            let buf = term_buffers[dirty_index];
            if length > 8 {
                // SAFETY: [clean_position, target_position - term_length) is at least one full term
                // behind active subscribers/sender and ahead of pub_limit, then published via release.
                unsafe { buf.write_bytes_plain(term_offset + 8, length - 8, 0) };
            }
            buf.put_long_release(term_offset, 0);
        } else if length > 0 {
            // SAFETY: same quiescent term-behind window as above.
            unsafe { term_buffers[dirty_index].write_bytes_plain(term_offset, length, 0) };
        }
        *clean_position = cur + length as i64;
    }
}
