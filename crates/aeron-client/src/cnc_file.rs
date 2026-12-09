use std::path::{Path, PathBuf};

use aeron_common::cnc::{
    check_version, client_liveness_timeout_ns, cnc_file_path, cnc_version_volatile,
    create_counters_meta_data_buffer, create_counters_values_buffer, create_error_log_buffer,
    create_meta_data_buffer, create_to_driver_buffer, file_page_size, is_cnc_file_length_sufficient,
    pid, start_timestamp_ms, META_DATA_LENGTH,
};
use aeron_common::concurrent::error_log::read_error_log;
use aeron_common::concurrent::ring_buffer::ManyToOneRingBuffer;
use aeron_common::concurrent::{AtomicBuffer, CountersReader};
use aeron_common::error::{AeronError, Result};
use aeron_common::MappedFile;

/// Read-only inspection wrapper around an existing `cnc.dat` file.
pub struct CncFile {
    path: PathBuf,
    mapped: MappedFile,
}

impl CncFile {
    pub fn open(aeron_dir: &Path) -> Result<Self> {
        let path = cnc_file_path(aeron_dir);
        let mapped = MappedFile::map_existing(&path, true)?;
        let buf = unsafe { mapped.as_atomic_buffer() };
        if buf.len() < META_DATA_LENGTH {
            return Err(AeronError::IllegalState(format!(
                "cnc.dat too small: {} bytes",
                buf.len()
            )));
        }
        let meta = create_meta_data_buffer(buf);
        let version = cnc_version_volatile(meta);
        if version == 0 {
            return Err(AeronError::IllegalState("cnc.dat version is 0 (uninitialized)".into()));
        }
        check_version(version)?;
        if !is_cnc_file_length_sufficient(buf) {
            return Err(AeronError::IllegalState(
                "cnc.dat length insufficient for metadata".into(),
            ));
        }
        Ok(Self { path, mapped })
    }

    pub fn filename(&self) -> &Path {
        &self.path
    }

    pub fn cnc_version(&self) -> i32 {
        cnc_version_volatile(self.meta_data())
    }

    pub fn meta_data(&self) -> AtomicBuffer {
        create_meta_data_buffer(unsafe { self.mapped.as_atomic_buffer() })
    }

    pub fn counters_reader(&self) -> Result<CountersReader> {
        let buf = unsafe { self.mapped.as_atomic_buffer() };
        CountersReader::with_owner(
            create_counters_meta_data_buffer(buf),
            create_counters_values_buffer(buf),
            self.mapped.inner_arc(),
        )
    }

    pub fn error_log_buffer(&self) -> AtomicBuffer {
        create_error_log_buffer(unsafe { self.mapped.as_atomic_buffer() })
    }

    pub fn read_errors<F>(&self, since_timestamp: i64, reader: F) -> usize
    where
        F: FnMut(i32, i64, i64, &str),
    {
        read_error_log(self.error_log_buffer(), since_timestamp, reader)
    }

    pub fn driver_heartbeat_ms(&self) -> Result<i64> {
        let rb = ManyToOneRingBuffer::new(create_to_driver_buffer(unsafe {
            self.mapped.as_atomic_buffer()
        }))?;
        Ok(rb.consumer_heartbeat_time_value())
    }

    pub fn client_liveness_timeout_ns(&self) -> i64 {
        client_liveness_timeout_ns(self.meta_data())
    }

    pub fn start_timestamp_ms(&self) -> i64 {
        start_timestamp_ms(self.meta_data())
    }

    pub fn pid(&self) -> i64 {
        pid(self.meta_data())
    }

    pub fn file_page_size(&self) -> i32 {
        file_page_size(self.meta_data())
    }

    /// Reads loss-report records from `loss-report.dat` inside the same `aeron_dir`.
    pub fn loss_reporter_read<F>(&self, callback: F) -> Result<usize>
    where
        F: FnMut(i64, i64, i64, i64, i32, i32, &str, &str),
    {
        let Some(aeron_dir) = self.path.parent() else {
            return Ok(0);
        };
        let loss_path = aeron_dir.join("loss-report.dat");
        if !loss_path.exists() {
            return Ok(0);
        }
        let mapped = MappedFile::map_existing(&loss_path, true)?;
        let buf = unsafe { mapped.as_atomic_buffer() };
        Ok(aeron_common::cnc::read_loss_report_buffer(buf, callback))
    }
}
