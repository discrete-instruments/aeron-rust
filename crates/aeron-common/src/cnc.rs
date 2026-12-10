use std::path::{Path, PathBuf};

use crate::bitutil::{
    align, semantic_version_compose, semantic_version_major, semantic_version_to_string,
    CACHE_LINE_LENGTH, SIZE_OF_INT, SIZE_OF_LONG,
};
use crate::concurrent::AtomicBuffer;
use crate::error::{AeronError, Result};

pub const CNC_FILE: &str = "cnc.dat";
pub const CNC_VERSION: i32 = semantic_version_compose(0, 2, 0);

pub const CNC_VERSION_FIELD_OFFSET: usize = 0;
pub const TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET: usize = CNC_VERSION_FIELD_OFFSET + SIZE_OF_INT; // 4
pub const TO_CLIENTS_BUFFER_LENGTH_FIELD_OFFSET: usize = TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET + SIZE_OF_INT; // 8
pub const COUNTERS_METADATA_BUFFER_LENGTH_FIELD_OFFSET: usize = TO_CLIENTS_BUFFER_LENGTH_FIELD_OFFSET + SIZE_OF_INT; // 12
pub const COUNTERS_VALUES_BUFFER_LENGTH_FIELD_OFFSET: usize = COUNTERS_METADATA_BUFFER_LENGTH_FIELD_OFFSET + SIZE_OF_INT; // 16
pub const ERROR_LOG_BUFFER_LENGTH_FIELD_OFFSET: usize = COUNTERS_VALUES_BUFFER_LENGTH_FIELD_OFFSET + SIZE_OF_INT; // 20
pub const CLIENT_LIVENESS_TIMEOUT_FIELD_OFFSET: usize = ERROR_LOG_BUFFER_LENGTH_FIELD_OFFSET + SIZE_OF_INT; // 24
pub const START_TIMESTAMP_FIELD_OFFSET: usize = CLIENT_LIVENESS_TIMEOUT_FIELD_OFFSET + SIZE_OF_LONG; // 32
pub const PID_FIELD_OFFSET: usize = START_TIMESTAMP_FIELD_OFFSET + SIZE_OF_LONG; // 40
pub const FILE_PAGE_SIZE_FIELD_OFFSET: usize = PID_FIELD_OFFSET + SIZE_OF_LONG; // 48

pub const META_DATA_LENGTH: usize = CACHE_LINE_LENGTH * 2; // 128
pub const END_OF_METADATA_OFFSET: usize = META_DATA_LENGTH;

#[inline]
pub fn cnc_file_path(aeron_dir: &Path) -> PathBuf {
    aeron_dir.join(CNC_FILE)
}

#[inline]
pub const fn compute_cnc_file_length(total_length_of_buffers: usize, alignment: usize) -> usize {
    align(META_DATA_LENGTH + total_length_of_buffers, alignment)
}

#[allow(clippy::too_many_arguments)]
pub fn fill_meta_data(
    cnc_meta_data: AtomicBuffer,
    to_driver_buffer_length: i32,
    to_clients_buffer_length: i32,
    counters_metadata_buffer_length: i32,
    counters_values_buffer_length: i32,
    client_liveness_timeout_ns: i64,
    error_log_buffer_length: i32,
    start_timestamp_ms: i64,
    pid: i64,
    file_page_size: i32,
) {
    cnc_meta_data.put_int(TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET, to_driver_buffer_length);
    cnc_meta_data.put_int(TO_CLIENTS_BUFFER_LENGTH_FIELD_OFFSET, to_clients_buffer_length);
    cnc_meta_data.put_int(
        COUNTERS_METADATA_BUFFER_LENGTH_FIELD_OFFSET,
        counters_metadata_buffer_length,
    );
    cnc_meta_data.put_int(
        COUNTERS_VALUES_BUFFER_LENGTH_FIELD_OFFSET,
        counters_values_buffer_length,
    );
    cnc_meta_data.put_int(ERROR_LOG_BUFFER_LENGTH_FIELD_OFFSET, error_log_buffer_length);
    cnc_meta_data.put_long(CLIENT_LIVENESS_TIMEOUT_FIELD_OFFSET, client_liveness_timeout_ns);
    cnc_meta_data.put_long(START_TIMESTAMP_FIELD_OFFSET, start_timestamp_ms);
    cnc_meta_data.put_long(PID_FIELD_OFFSET, pid);
    cnc_meta_data.put_int(FILE_PAGE_SIZE_FIELD_OFFSET, file_page_size);
}

#[inline]
pub fn signal_cnc_ready(cnc_meta_data: AtomicBuffer) {
    cnc_meta_data.put_int_release(CNC_VERSION_FIELD_OFFSET, CNC_VERSION);
}

#[inline]
pub fn cnc_version_volatile(cnc_meta_data: AtomicBuffer) -> i32 {
    cnc_meta_data.get_int_volatile(CNC_VERSION_FIELD_OFFSET)
}

pub fn check_version(cnc_version: i32) -> Result<()> {
    if semantic_version_major(CNC_VERSION) != semantic_version_major(cnc_version) {
        return Err(AeronError::VersionMismatch(format!(
            "CnC version not compatible: app={} file={}",
            semantic_version_to_string(CNC_VERSION),
            semantic_version_to_string(cnc_version)
        )));
    }
    Ok(())
}

pub fn is_cnc_file_length_sufficient(cnc_buffer: AtomicBuffer) -> bool {
    if cnc_buffer.len() < META_DATA_LENGTH {
        return false;
    }

    let to_driver = cnc_buffer.get_int(TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET);
    let to_clients = cnc_buffer.get_int(TO_CLIENTS_BUFFER_LENGTH_FIELD_OFFSET);
    let counters_meta = cnc_buffer.get_int(COUNTERS_METADATA_BUFFER_LENGTH_FIELD_OFFSET);
    let counters_vals = cnc_buffer.get_int(COUNTERS_VALUES_BUFFER_LENGTH_FIELD_OFFSET);
    let error_log = cnc_buffer.get_int(ERROR_LOG_BUFFER_LENGTH_FIELD_OFFSET);

    if to_driver < 0 || to_clients < 0 || counters_meta < 0 || counters_vals < 0 || error_log < 0 {
        return false;
    }

    let required = META_DATA_LENGTH as u64
        + to_driver as u64
        + to_clients as u64
        + counters_meta as u64
        + counters_vals as u64
        + error_log as u64;

    (cnc_buffer.len() as u64) >= required
}

fn checked_section_len(cnc_buffer: AtomicBuffer, field_offset: usize, name: &str) -> usize {
    let raw = cnc_buffer.get_int(field_offset);
    usize::try_from(raw)
        .unwrap_or_else(|_| panic!("invalid negative CnC {name} length: {raw}"))
}

fn checked_offset_add(a: usize, b: usize) -> usize {
    a.checked_add(b).expect("CnC buffer offset overflow")
}

#[inline]
pub fn create_meta_data_buffer(cnc_buffer: AtomicBuffer) -> AtomicBuffer {
    cnc_buffer.sub_buffer(0, META_DATA_LENGTH)
}

#[inline]
pub fn create_to_driver_buffer(cnc_buffer: AtomicBuffer) -> AtomicBuffer {
    let len = checked_section_len(cnc_buffer, TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET, "to-driver");
    cnc_buffer.sub_buffer(META_DATA_LENGTH, len)
}

#[inline]
pub fn create_to_clients_buffer(cnc_buffer: AtomicBuffer) -> AtomicBuffer {
    let to_driver_len =
        checked_section_len(cnc_buffer, TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET, "to-driver");
    let len = checked_section_len(
        cnc_buffer,
        TO_CLIENTS_BUFFER_LENGTH_FIELD_OFFSET,
        "to-clients",
    );
    cnc_buffer.sub_buffer(checked_offset_add(META_DATA_LENGTH, to_driver_len), len)
}

#[inline]
pub fn create_counters_meta_data_buffer(cnc_buffer: AtomicBuffer) -> AtomicBuffer {
    let to_driver_len =
        checked_section_len(cnc_buffer, TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET, "to-driver");
    let to_clients_len = checked_section_len(
        cnc_buffer,
        TO_CLIENTS_BUFFER_LENGTH_FIELD_OFFSET,
        "to-clients",
    );
    let len = checked_section_len(
        cnc_buffer,
        COUNTERS_METADATA_BUFFER_LENGTH_FIELD_OFFSET,
        "counters-metadata",
    );
    let off = checked_offset_add(checked_offset_add(META_DATA_LENGTH, to_driver_len), to_clients_len);
    cnc_buffer.sub_buffer(off, len)
}

#[inline]
pub fn create_counters_values_buffer(cnc_buffer: AtomicBuffer) -> AtomicBuffer {
    let to_driver_len =
        checked_section_len(cnc_buffer, TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET, "to-driver");
    let to_clients_len = checked_section_len(
        cnc_buffer,
        TO_CLIENTS_BUFFER_LENGTH_FIELD_OFFSET,
        "to-clients",
    );
    let counters_meta_len = checked_section_len(
        cnc_buffer,
        COUNTERS_METADATA_BUFFER_LENGTH_FIELD_OFFSET,
        "counters-metadata",
    );
    let len = checked_section_len(
        cnc_buffer,
        COUNTERS_VALUES_BUFFER_LENGTH_FIELD_OFFSET,
        "counters-values",
    );
    let off = checked_offset_add(
        checked_offset_add(checked_offset_add(META_DATA_LENGTH, to_driver_len), to_clients_len),
        counters_meta_len,
    );
    cnc_buffer.sub_buffer(off, len)
}

#[inline]
pub fn create_error_log_buffer(cnc_buffer: AtomicBuffer) -> AtomicBuffer {
    let to_driver_len =
        checked_section_len(cnc_buffer, TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET, "to-driver");
    let to_clients_len = checked_section_len(
        cnc_buffer,
        TO_CLIENTS_BUFFER_LENGTH_FIELD_OFFSET,
        "to-clients",
    );
    let counters_meta_len = checked_section_len(
        cnc_buffer,
        COUNTERS_METADATA_BUFFER_LENGTH_FIELD_OFFSET,
        "counters-metadata",
    );
    let counters_val_len = checked_section_len(
        cnc_buffer,
        COUNTERS_VALUES_BUFFER_LENGTH_FIELD_OFFSET,
        "counters-values",
    );
    let len = checked_section_len(cnc_buffer, ERROR_LOG_BUFFER_LENGTH_FIELD_OFFSET, "error-log");
    let off = checked_offset_add(
        checked_offset_add(
            checked_offset_add(checked_offset_add(META_DATA_LENGTH, to_driver_len), to_clients_len),
            counters_meta_len,
        ),
        counters_val_len,
    );
    cnc_buffer.sub_buffer(off, len)
}

#[inline]
pub fn client_liveness_timeout_ns(cnc_meta_data: AtomicBuffer) -> i64 {
    cnc_meta_data.get_long(CLIENT_LIVENESS_TIMEOUT_FIELD_OFFSET)
}

#[inline]
pub fn start_timestamp_ms(cnc_meta_data: AtomicBuffer) -> i64 {
    cnc_meta_data.get_long(START_TIMESTAMP_FIELD_OFFSET)
}

#[inline]
pub fn pid(cnc_meta_data: AtomicBuffer) -> i64 {
    cnc_meta_data.get_long(PID_FIELD_OFFSET)
}

#[inline]
pub fn file_page_size(cnc_meta_data: AtomicBuffer) -> i32 {
    cnc_meta_data.get_int(FILE_PAGE_SIZE_FIELD_OFFSET)
}

fn read_slice_section_len(cnc: AtomicBuffer, field_offset: usize, name: &str) -> Result<usize> {
    let raw = cnc.get_int_volatile(field_offset);
    usize::try_from(raw).map_err(|_| {
        AeronError::IllegalState(format!("negative CnC {name} section length: {raw}"))
    })
}

fn checked_slice_off(a: usize, b: usize) -> Result<usize> {
    a.checked_add(b)
        .ok_or_else(|| AeronError::IllegalState("CnC section offset overflow".into()))
}

/// Shared mapped buffer slice backing a snapshotted CnC section.
pub type CncBufferSlice =
    crate::mapped_file::BufferSlice<std::sync::Arc<crate::mapped_file::MappedBacking>>;

/// Snapshot CnC version and counters section offsets/lengths once via volatile loads before slicing.
pub fn snapshot_counters_slices(
    mapped: &crate::mapped_file::MappedFile,
) -> Result<(CncBufferSlice, CncBufferSlice)> {
    if mapped.len() < META_DATA_LENGTH {
        return Err(AeronError::IllegalState("CnC file shorter than metadata header".into()));
    }
    let cnc = unsafe { mapped.as_atomic_buffer() };
    let version = cnc_version_volatile(cnc);
    if version <= 0 {
        return Err(AeronError::IllegalState(format!(
            "CnC metadata not ready (version={version})"
        )));
    }
    check_version(version)?;
    let to_driver_len =
        read_slice_section_len(cnc, TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET, "to-driver")?;
    let to_clients_len =
        read_slice_section_len(cnc, TO_CLIENTS_BUFFER_LENGTH_FIELD_OFFSET, "to-clients")?;
    let counters_meta_len = read_slice_section_len(
        cnc,
        COUNTERS_METADATA_BUFFER_LENGTH_FIELD_OFFSET,
        "counters-metadata",
    )?;
    let counters_vals_len = read_slice_section_len(
        cnc,
        COUNTERS_VALUES_BUFFER_LENGTH_FIELD_OFFSET,
        "counters-values",
    )?;
    let error_log_len =
        read_slice_section_len(cnc, ERROR_LOG_BUFFER_LENGTH_FIELD_OFFSET, "error-log")?;
    let meta_off = checked_slice_off(checked_slice_off(META_DATA_LENGTH, to_driver_len)?, to_clients_len)?;
    let vals_off = checked_slice_off(meta_off, counters_meta_len)?;
    let total_end = checked_slice_off(checked_slice_off(vals_off, counters_vals_len)?, error_log_len)?;
    if !meta_off.is_multiple_of(8) || !vals_off.is_multiple_of(8) {
        return Err(AeronError::IllegalState(format!(
            "CnC counters offsets are not 8-byte aligned (meta_off={meta_off}, vals_off={vals_off})"
        )));
    }
    if total_end > mapped.len() {
        return Err(AeronError::IllegalState(format!(
            "CnC file length {} smaller than declared sections {total_end}",
            mapped.len()
        )));
    }
    let meta_slice = mapped.slice(meta_off, counters_meta_len)?;
    let vals_slice = mapped.slice(vals_off, counters_vals_len)?;
    Ok((meta_slice, vals_slice))
}

#[inline]
pub fn meta_data_slice(
    mapped: &crate::mapped_file::MappedFile,
) -> Result<crate::mapped_file::BufferSlice<std::sync::Arc<crate::mapped_file::MappedBacking>>> {
    mapped.slice(0, META_DATA_LENGTH)
}

#[inline]
pub fn to_driver_slice(
    mapped: &crate::mapped_file::MappedFile,
) -> Result<crate::mapped_file::BufferSlice<std::sync::Arc<crate::mapped_file::MappedBacking>>> {
    if mapped.len() < META_DATA_LENGTH {
        return Err(AeronError::IllegalState("CnC file shorter than metadata header".into()));
    }
    let cnc = unsafe { mapped.as_atomic_buffer() };
    let len = read_slice_section_len(cnc, TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET, "to-driver")?;
    mapped.slice(META_DATA_LENGTH, len)
}

#[inline]
pub fn to_clients_slice(
    mapped: &crate::mapped_file::MappedFile,
) -> Result<crate::mapped_file::BufferSlice<std::sync::Arc<crate::mapped_file::MappedBacking>>> {
    if mapped.len() < META_DATA_LENGTH {
        return Err(AeronError::IllegalState("CnC file shorter than metadata header".into()));
    }
    let cnc = unsafe { mapped.as_atomic_buffer() };
    let to_driver_len =
        read_slice_section_len(cnc, TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET, "to-driver")?;
    let len = read_slice_section_len(cnc, TO_CLIENTS_BUFFER_LENGTH_FIELD_OFFSET, "to-clients")?;
    mapped.slice(checked_slice_off(META_DATA_LENGTH, to_driver_len)?, len)
}

#[inline]
pub fn counters_meta_data_slice(
    mapped: &crate::mapped_file::MappedFile,
) -> Result<crate::mapped_file::BufferSlice<std::sync::Arc<crate::mapped_file::MappedBacking>>> {
    if mapped.len() < META_DATA_LENGTH {
        return Err(AeronError::IllegalState("CnC file shorter than metadata header".into()));
    }
    let cnc = unsafe { mapped.as_atomic_buffer() };
    let to_driver_len =
        read_slice_section_len(cnc, TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET, "to-driver")?;
    let to_clients_len =
        read_slice_section_len(cnc, TO_CLIENTS_BUFFER_LENGTH_FIELD_OFFSET, "to-clients")?;
    let len = read_slice_section_len(
        cnc,
        COUNTERS_METADATA_BUFFER_LENGTH_FIELD_OFFSET,
        "counters-metadata",
    )?;
    let off = checked_slice_off(checked_slice_off(META_DATA_LENGTH, to_driver_len)?, to_clients_len)?;
    mapped.slice(off, len)
}

#[inline]
pub fn counters_values_slice(
    mapped: &crate::mapped_file::MappedFile,
) -> Result<crate::mapped_file::BufferSlice<std::sync::Arc<crate::mapped_file::MappedBacking>>> {
    if mapped.len() < META_DATA_LENGTH {
        return Err(AeronError::IllegalState("CnC file shorter than metadata header".into()));
    }
    let cnc = unsafe { mapped.as_atomic_buffer() };
    let to_driver_len =
        read_slice_section_len(cnc, TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET, "to-driver")?;
    let to_clients_len =
        read_slice_section_len(cnc, TO_CLIENTS_BUFFER_LENGTH_FIELD_OFFSET, "to-clients")?;
    let counters_meta_len = read_slice_section_len(
        cnc,
        COUNTERS_METADATA_BUFFER_LENGTH_FIELD_OFFSET,
        "counters-metadata",
    )?;
    let len = read_slice_section_len(
        cnc,
        COUNTERS_VALUES_BUFFER_LENGTH_FIELD_OFFSET,
        "counters-values",
    )?;
    let off = checked_slice_off(
        checked_slice_off(checked_slice_off(META_DATA_LENGTH, to_driver_len)?, to_clients_len)?,
        counters_meta_len,
    )?;
    mapped.slice(off, len)
}

#[inline]
pub fn error_log_slice(
    mapped: &crate::mapped_file::MappedFile,
) -> Result<crate::mapped_file::BufferSlice<std::sync::Arc<crate::mapped_file::MappedBacking>>> {
    if mapped.len() < META_DATA_LENGTH {
        return Err(AeronError::IllegalState("CnC file shorter than metadata header".into()));
    }
    let cnc = unsafe { mapped.as_atomic_buffer() };
    let to_driver_len =
        read_slice_section_len(cnc, TO_DRIVER_BUFFER_LENGTH_FIELD_OFFSET, "to-driver")?;
    let to_clients_len =
        read_slice_section_len(cnc, TO_CLIENTS_BUFFER_LENGTH_FIELD_OFFSET, "to-clients")?;
    let counters_meta_len = read_slice_section_len(
        cnc,
        COUNTERS_METADATA_BUFFER_LENGTH_FIELD_OFFSET,
        "counters-metadata",
    )?;
    let counters_vals_len = read_slice_section_len(
        cnc,
        COUNTERS_VALUES_BUFFER_LENGTH_FIELD_OFFSET,
        "counters-values",
    )?;
    let len = read_slice_section_len(cnc, ERROR_LOG_BUFFER_LENGTH_FIELD_OFFSET, "error-log")?;
    let off = checked_slice_off(
        checked_slice_off(
            checked_slice_off(checked_slice_off(META_DATA_LENGTH, to_driver_len)?, to_clients_len)?,
            counters_meta_len,
        )?,
        counters_vals_len,
    )?;
    mapped.slice(off, len)
}

fn read_raw_ascii_field(buf: AtomicBuffer, offset: usize) -> Option<(usize, String)> {
    let payload_off = offset.checked_add(SIZE_OF_INT)?;
    if payload_off > buf.len() {
        return None;
    }
    let raw_len = buf.get_int(offset);
    if raw_len < 0 {
        return None;
    }
    let len = raw_len as usize;
    let end = payload_off.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    let mut bytes = vec![0u8; len];
    buf.get_bytes(payload_off, &mut bytes);
    let text = String::from_utf8(bytes)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    Some((len, text))
}

/// Reads loss-report records from a memory-mapped `loss-report.dat` buffer.
pub fn read_loss_report_buffer<F>(buf: AtomicBuffer, mut callback: F) -> usize
where
    F: FnMut(i64, i64, i64, i64, i32, i32, &str, &str),
{
    const OBSERVATION_COUNT_OFFSET: usize = 0;
    const TOTAL_BYTES_LOST_OFFSET: usize = 8;
    const FIRST_OBSERVATION_OFFSET: usize = 16;
    const LAST_OBSERVATION_OFFSET: usize = 24;
    const SESSION_ID_OFFSET: usize = 32;
    const STREAM_ID_OFFSET: usize = 36;
    const CHANNEL_OFFSET: usize = 40;

    let mut count = 0usize;
    let mut offset = 0usize;
    while offset
        .checked_add(CHANNEL_OFFSET + SIZE_OF_INT)
        .is_some_and(|end| end <= buf.len())
    {
        let obs_count = buf.get_long_volatile(offset + OBSERVATION_COUNT_OFFSET);
        if obs_count <= 0 {
            break;
        }
        let total_bytes = buf.get_long_volatile(offset + TOTAL_BYTES_LOST_OFFSET);
        let first_ts = buf.get_long_relaxed(offset + FIRST_OBSERVATION_OFFSET);
        let last_ts = buf.get_long_volatile(offset + LAST_OBSERVATION_OFFSET);
        let session_id = buf.get_int(offset + SESSION_ID_OFFSET);
        let stream_id = buf.get_int(offset + STREAM_ID_OFFSET);

        let Some((raw_chan_len, channel)) = read_raw_ascii_field(buf, offset + CHANNEL_OFFSET)
        else {
            break;
        };
        let Some(chan_padded) = raw_chan_len
            .checked_add(SIZE_OF_INT)
            .map(|n| align(n, SIZE_OF_INT))
        else {
            break;
        };
        let Some(src_offset) = offset.checked_add(CHANNEL_OFFSET + chan_padded) else {
            break;
        };
        let Some((raw_src_len, source)) = read_raw_ascii_field(buf, src_offset) else {
            break;
        };
        callback(
            obs_count,
            total_bytes,
            first_ts,
            last_ts,
            session_id,
            stream_id,
            &channel,
            &source,
        );
        count += 1;
        let Some(entry_end) = src_offset.checked_add(SIZE_OF_INT + raw_src_len) else {
            break;
        };
        let Some(next_offset) = entry_end
            .checked_add(CACHE_LINE_LENGTH - 1)
            .map(|v| v & !(CACHE_LINE_LENGTH - 1))
        else {
            break;
        };
        offset = next_offset;
    }
    count
}
