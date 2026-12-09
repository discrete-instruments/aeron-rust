use std::path::Path;
use std::sync::Arc;

use crate::concurrent::{AlignedBuffer, AtomicBuffer};
use crate::error::{AeronError, Result};
use crate::logbuffer::descriptor::{
    check_term_length, term_length as read_term_length, LOG_META_DATA_LENGTH, PARTITION_COUNT,
};
use crate::mapped_file::{BufferSlice, MappedFile, MemoryAdvice};

#[derive(Clone)]
enum LogStorage {
    Mapped(Arc<MappedFile>),
    InMemory(Arc<AlignedBuffer>),
}

/// Manages the 3 term buffers and the 4KB metadata section for a log buffer file.
#[derive(Clone)]
pub struct LogBuffers {
    storage: LogStorage,
    term_buffers: [AtomicBuffer; PARTITION_COUNT],
    meta_data: AtomicBuffer,
    term_length: usize,
}

impl LogBuffers {
    pub fn open_existing(path: impl AsRef<Path>, pre_touch: bool) -> Result<Self> {
        let mapped = Arc::new(MappedFile::map_existing(path, false)?);
        if pre_touch {
            mapped.pre_touch();
        }
        Self::from_mapped(mapped)
    }

    pub fn from_mapped(mapped: Arc<MappedFile>) -> Result<Self> {
        let total_len = mapped.len();
        if total_len < LOG_META_DATA_LENGTH {
            return Err(AeronError::IllegalState(format!(
                "log buffer file too small: {total_len}"
            )));
        }

        let buf = mapped.as_atomic_buffer();
        let meta_offset = total_len - LOG_META_DATA_LENGTH;
        // Wait: in Aeron, the log length is align(3 * term_length + LOG_META_DATA_LENGTH, page_size).
        // Metadata is ALWAYS at `3 * term_length`, NOT necessarily `total_len - 4096` if page_size > 4096!
        // Let's check: when total_len < 3*TERM_MIN + 4096, fail; otherwise deduce term_length from
        // `3 * term_length`? Actually, wait: if we read term_length from metadata at `total_len - 4096` when
        // page_size == 4096 vs `3 * term_length`, wait: in Java `LogBuffers.java`:
        let term_len = Self::infer_term_length(buf, total_len, meta_offset)?;
        // Validate partition boundaries via safe BufferSlice views tied to `mapped`'s Arc.
        let _ = mapped.slice(0, term_len)?;
        let _ = mapped.slice(term_len, term_len)?;
        let _ = mapped.slice(term_len * 2, term_len)?;
        let _ = mapped.slice(term_len * 3, LOG_META_DATA_LENGTH)?;
        let term_buffers = [
            buf.sub_buffer(0, term_len),
            buf.sub_buffer(term_len, term_len),
            buf.sub_buffer(term_len * 2, term_len),
        ];
        let meta_data = buf.sub_buffer(term_len * 3, LOG_META_DATA_LENGTH);

        Ok(Self {
            storage: LogStorage::Mapped(mapped),
            term_buffers,
            meta_data,
            term_length: term_len,
        })
    }

    fn infer_term_length(
        buf: AtomicBuffer,
        total_len: usize,
        fallback_meta_offset: usize,
    ) -> Result<usize> {
        // First check if total_len == 3 * power_of_two + LOG_META_DATA_LENGTH (standard 4KB page size)
        let candidate = total_len - LOG_META_DATA_LENGTH;
        if candidate.is_multiple_of(PARTITION_COUNT) {
            let t = candidate / PARTITION_COUNT;
            if check_term_length(t).is_ok() {
                let meta = buf.sub_buffer(fallback_meta_offset, LOG_META_DATA_LENGTH);
                let stored = read_term_length(meta);
                if stored == t as i32 {
                    return Ok(t);
                }
                if stored == 0 {
                    return Ok(t);
                }
            }
        }
        // Fallback: scan downward from the largest power-of-two term length fitting `total_len`
        // so we read metadata offsets rather than payload bytes inside smaller terms.
        let mut t = crate::logbuffer::descriptor::TERM_MAX_LENGTH;
        while t >= crate::logbuffer::descriptor::TERM_MIN_LENGTH {
            if t * PARTITION_COUNT + LOG_META_DATA_LENGTH <= total_len {
                let meta_off = t * PARTITION_COUNT;
                let meta = buf.sub_buffer(meta_off, LOG_META_DATA_LENGTH);
                if read_term_length(meta) == t as i32 {
                    return Ok(t);
                }
            }
            t >>= 1;
        }
        Err(AeronError::IllegalState(format!(
            "unable to determine term_length for log buffer of length {total_len}"
        )))
    }

    pub fn from_in_memory(term_length: usize) -> Result<Self> {
        check_term_length(term_length)?;
        let total_len = term_length * PARTITION_COUNT + LOG_META_DATA_LENGTH;
        let aligned = Arc::new(AlignedBuffer::with_capacity(total_len));
        let buf = aligned.as_atomic_buffer();
        let term_buffers = [
            buf.sub_buffer(0, term_length),
            buf.sub_buffer(term_length, term_length),
            buf.sub_buffer(term_length * 2, term_length),
        ];
        let meta_data = buf.sub_buffer(term_length * 3, LOG_META_DATA_LENGTH);
        meta_data.put_int(crate::logbuffer::descriptor::LOG_TERM_LENGTH_OFFSET, term_length as i32);

        Ok(Self {
            storage: LogStorage::InMemory(aligned),
            term_buffers,
            meta_data,
            term_length,
        })
    }

    #[inline]
    pub fn term_buffers(&self) -> &[AtomicBuffer; PARTITION_COUNT] {
        &self.term_buffers
    }

    #[inline]
    pub fn meta_data(&self) -> AtomicBuffer {
        self.meta_data
    }

    #[inline]
    pub fn term_length(&self) -> usize {
        self.term_length
    }

    #[inline]
    pub fn mapped_bytes(&self) -> usize {
        match &self.storage {
            LogStorage::Mapped(m) => m.len(),
            LogStorage::InMemory(b) => b.len(),
        }
    }

    #[inline]
    pub fn file_path(&self) -> Option<&Path> {
        match &self.storage {
            LogStorage::Mapped(m) => Some(m.path()),
            LogStorage::InMemory(_) => None,
        }
    }

    /// Returns a bounded slice for term partition `partition_index` (`0..3`) when backed by a `MappedFile`.
    pub fn term_slice(
        &self,
        partition_index: usize,
    ) -> Option<BufferSlice<Arc<agrona::io_util::MappedFile>>> {
        if partition_index >= PARTITION_COUNT {
            return None;
        }
        match &self.storage {
            LogStorage::Mapped(m) => m
                .slice(partition_index * self.term_length, self.term_length)
                .ok(),
            LogStorage::InMemory(_) => None,
        }
    }

    /// Returns a bounded slice for the 4KB `LogMetaData` section when backed by a `MappedFile`.
    pub fn meta_data_slice(&self) -> Option<BufferSlice<Arc<agrona::io_util::MappedFile>>> {
        match &self.storage {
            LogStorage::Mapped(m) => m
                .slice(self.term_length * PARTITION_COUNT, LOG_META_DATA_LENGTH)
                .ok(),
            LogStorage::InMemory(_) => None,
        }
    }

    /// Applies VM access pattern advice (`Sequential`, `WillNeed`, `DontNeed`, etc.) off hot paths.
    pub fn advise(&self, advice: MemoryAdvice) -> Result<()> {
        match &self.storage {
            LogStorage::Mapped(m) => m.advise(advice),
            LogStorage::InMemory(_) => Ok(()),
        }
    }
}
