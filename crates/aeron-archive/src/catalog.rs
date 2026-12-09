use agrona::collections::Prim2PrimHashMap;
use std::fs::OpenOptions;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aeron_common::bitutil::{
    align, semantic_version_major, semantic_version_to_string, CACHE_LINE_LENGTH,
};
use aeron_common::clock::EpochClock;
use aeron_common::logbuffer::descriptor::PAGE_MIN_SIZE;
use aeron_common::logbuffer::frame_descriptor::frame_length;
use aeron_common::protocol::{FRAME_ALIGNMENT, HDR_TYPE_DATA, HDR_TYPE_PAD};
use aeron_common::MappedFile;

use crate::checksum::Checksum;
use crate::codecs::{
    CatalogHeader, RecordingDescriptor, RecordingDescriptorHeader, RecordingState, NULL_POSITION,
    NULL_RECORDING_ID, NULL_TIMESTAMP,
};
use crate::error::{ArchiveError, ArchiveErrorCode, Result};
use crate::mark_file::{ARCHIVE_MARK_MAJOR_VERSION, ARCHIVE_SEMANTIC_VERSION};

pub const CATALOG_FILE_NAME: &str = "archive.catalog";
pub const RECORDING_SEGMENT_SUFFIX: &str = ".rec";
pub const DEFAULT_CATALOG_CAPACITY: usize = 1024 * 1024;
pub const MIN_CATALOG_CAPACITY: usize = CatalogHeader::BLOCK_LENGTH;
pub const CATALOG_MAX_LENGTH: usize = i32::MAX as usize;
pub const DESCRIPTOR_HEADER_LENGTH: usize = RecordingDescriptorHeader::BLOCK_LENGTH;
pub const DEFAULT_ALIGNMENT: usize = CACHE_LINE_LENGTH;

#[inline]
pub const fn segment_file_base_position(
    start_position: i64,
    position: i64,
    term_buffer_length: usize,
    segment_file_length: usize,
) -> i64 {
    let start_term_base = start_position - (start_position & ((term_buffer_length - 1) as i64));
    let length_from_base = position - start_term_base;
    let seg_offset = length_from_base & ((segment_file_length - 1) as i64);
    start_term_base + (length_from_base - seg_offset)
}

#[inline]
pub fn segment_file_name(recording_id: i64, segment_base_position: i64) -> String {
    format!("{recording_id}-{segment_base_position}{RECORDING_SEGMENT_SUFFIX}")
}

/// Lists all existing `.rec` segment files for `recording_id`, sorted ascending by base position.
pub fn list_segment_files(archive_dir: &Path, recording_id: i64) -> Result<Vec<(i64, PathBuf)>> {
    let prefix = format!("{recording_id}-");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(archive_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if let Some(rest) = name_str.strip_prefix(&prefix) {
            if let Some(pos_str) = rest.strip_suffix(RECORDING_SEGMENT_SUFFIX) {
                if let Ok(base_pos) = pos_str.parse::<i64>() {
                    out.push((base_pos, entry.path()));
                }
            }
        }
    }
    out.sort_by_key(|(pos, _)| *pos);
    Ok(out)
}

/// Persistent memory-mapped recording catalog (`archive.catalog`).
pub struct Catalog {
    archive_dir: PathBuf,
    catalog_path: PathBuf,
    mapped: Option<MappedFile>,
    capacity: usize,
    alignment: usize,
    next_recording_id: i64,
    next_descriptor_offset: usize,
    index: Prim2PrimHashMap<i64, i64>,
    ordered_ids: Vec<i64>,
    file_sync_level: i32,
    checksum: Option<Arc<dyn Checksum>>,
    epoch_clock: Arc<dyn EpochClock>,
}

impl Catalog {
    pub fn open(
        archive_dir: &Path,
        initial_capacity: usize,
        file_sync_level: i32,
        checksum: Option<Arc<dyn Checksum>>,
        epoch_clock: Arc<dyn EpochClock>,
    ) -> Result<Self> {
        std::fs::create_dir_all(archive_dir)?;
        let catalog_path = archive_dir.join(CATALOG_FILE_NAME);
        let existed = catalog_path.exists();
        let min_cap = initial_capacity.max(MIN_CATALOG_CAPACITY);

        let (mapped, capacity) = if existed {
            let meta_len = std::fs::metadata(&catalog_path)?.len() as usize;
            let cap = meta_len.max(min_cap);
            if cap > meta_len {
                let f = OpenOptions::new().read(true).write(true).open(&catalog_path)?;
                f.set_len(cap as u64)?;
            }
            (MappedFile::map_existing(&catalog_path, false)?, cap)
        } else {
            let cap = align(min_cap, PAGE_MIN_SIZE);
            (MappedFile::create_new(&catalog_path, cap, true, false)?, cap)
        };

        let mut cat = Self {
            archive_dir: archive_dir.to_path_buf(),
            catalog_path,
            mapped: Some(mapped),
            capacity,
            alignment: DEFAULT_ALIGNMENT,
            next_recording_id: 0,
            next_descriptor_offset: CatalogHeader::BLOCK_LENGTH,
            index: Prim2PrimHashMap::new(-1),
            ordered_ids: Vec::new(),
            file_sync_level,
            checksum,
            epoch_clock,
        };

        if existed {
            let buf = cat.mapped_buf();
            let hdr_slice = unsafe { buf.as_slice(0, CatalogHeader::BLOCK_LENGTH) };
            let hdr = CatalogHeader::decode(hdr_slice)?;
            if semantic_version_major(hdr.version) != ARCHIVE_MARK_MAJOR_VERSION {
                return Err(ArchiveError::Configuration(format!(
                    "incompatible catalog version={} (expected major {})",
                    semantic_version_to_string(hdr.version),
                    ARCHIVE_MARK_MAJOR_VERSION
                )));
            }
            cat.alignment = (hdr.alignment as usize).max(DEFAULT_ALIGNMENT);
            cat.next_recording_id = hdr.next_recording_id;
            cat.build_index_and_recover(false)?;
        } else {
            cat.write_catalog_header()?;
            cat.sync_if_configured();
        }

        Ok(cat)
    }

    /// Opens an existing `archive.catalog` in strict read-only mode without recovery writes.
    pub fn open_read_only(archive_dir: &Path) -> Result<Self> {
        let catalog_path = archive_dir.join(CATALOG_FILE_NAME);
        if !catalog_path.exists() {
            return Err(ArchiveError::Configuration(format!(
                "archive catalog does not exist at {}",
                catalog_path.display()
            )));
        }
        let meta_len = std::fs::metadata(&catalog_path)?.len() as usize;
        if meta_len < MIN_CATALOG_CAPACITY {
            return Err(ArchiveError::Configuration(format!(
                "archive catalog truncated at {}",
                catalog_path.display()
            )));
        }
        let mapped = MappedFile::map_existing(&catalog_path, true)?;
        let mut cat = Self {
            archive_dir: archive_dir.to_path_buf(),
            catalog_path,
            mapped: Some(mapped),
            capacity: meta_len,
            alignment: DEFAULT_ALIGNMENT,
            next_recording_id: 0,
            next_descriptor_offset: CatalogHeader::BLOCK_LENGTH,
            index: Prim2PrimHashMap::new(-1),
            ordered_ids: Vec::new(),
            file_sync_level: 0,
            checksum: None,
            epoch_clock: Arc::new(aeron_common::clock::SystemEpochClock),
        };
        let buf = cat.mapped_buf();
        let hdr_slice = unsafe { buf.as_slice(0, CatalogHeader::BLOCK_LENGTH) };
        let hdr = CatalogHeader::decode(hdr_slice)?;
        if semantic_version_major(hdr.version) != ARCHIVE_MARK_MAJOR_VERSION {
            return Err(ArchiveError::Configuration(format!(
                "incompatible catalog version={} (expected major {})",
                semantic_version_to_string(hdr.version),
                ARCHIVE_MARK_MAJOR_VERSION
            )));
        }
        cat.alignment = (hdr.alignment as usize).max(DEFAULT_ALIGNMENT);
        cat.next_recording_id = hdr.next_recording_id;
        cat.build_index_and_recover(true)?;
        Ok(cat)
    }

    #[inline]
    fn mapped_buf(&self) -> aeron_common::concurrent::AtomicBuffer {
        self.mapped
            .as_ref()
            .expect("catalog mapped file present")
            .as_atomic_buffer()
    }

    fn write_catalog_header(&self) -> Result<()> {
        let mut hdr_bytes = [0u8; CatalogHeader::BLOCK_LENGTH];
        CatalogHeader {
            version: ARCHIVE_SEMANTIC_VERSION,
            length: CatalogHeader::BLOCK_LENGTH as i32,
            next_recording_id: self.next_recording_id,
            alignment: self.alignment as i32,
        }
        .encode_into(&mut hdr_bytes);
        self.mapped_buf().put_bytes(0, &hdr_bytes);
        Ok(())
    }

    fn sync_if_configured(&self) {
        if self.file_sync_level > 0 {
            if let Some(m) = &self.mapped {
                let flags = if self.file_sync_level > 1 {
                    libc::MS_SYNC
                } else {
                    libc::MS_ASYNC
                };
                let sync_len = align(self.next_descriptor_offset, PAGE_MIN_SIZE).min(m.len());
                if sync_len > 0 {
                    unsafe {
                        libc::msync(m.as_ptr() as *mut libc::c_void, sync_len, flags);
                    }
                }
            }
        }
    }

    fn grow_catalog(&mut self, needed_bytes: usize) -> Result<()> {
        let min_new = self.next_descriptor_offset + needed_bytes;
        let mut new_cap = (self.capacity * 2).max(min_new);
        new_cap = align(new_cap, PAGE_MIN_SIZE).min(CATALOG_MAX_LENGTH);
        if new_cap < min_new {
            return Err(ArchiveError::Protocol {
                code: ArchiveErrorCode::StorageSpace,
                correlation_id: -1,
                relevant_id: -1,
                message: "archive catalog maximum capacity reached".into(),
            });
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.catalog_path)?;
        file.set_len(new_cap as u64)?;
        drop(file);
        let new_mapped = MappedFile::map_existing(&self.catalog_path, false)?;
        self.mapped = Some(new_mapped);
        self.capacity = new_cap;
        Ok(())
    }

    fn build_index_and_recover(&mut self, read_only: bool) -> Result<()> {
        let mut off = CatalogHeader::BLOCK_LENGTH;
        let mut unstopped: Vec<i64> = Vec::new();
        let mut max_id_plus_one = self.next_recording_id;

        while off + DESCRIPTOR_HEADER_LENGTH <= self.capacity {
            let hdr_bytes = unsafe {
                self.mapped_buf()
                    .as_slice(off, DESCRIPTOR_HEADER_LENGTH)
                    .to_vec()
            };
            let dh = RecordingDescriptorHeader::decode(&hdr_bytes)?;
            if dh.length <= 0 {
                break;
            }
            let body_len = dh.length as usize;
            let frame_len = align(DESCRIPTOR_HEADER_LENGTH + body_len, self.alignment);
            if off + frame_len > self.capacity {
                break;
            }
            let body_bytes = unsafe {
                self.mapped_buf()
                    .as_slice(off + DESCRIPTOR_HEADER_LENGTH, body_len)
                    .to_vec()
            };
            let desc = RecordingDescriptor::decode_body(
                &body_bytes,
                RecordingDescriptor::BLOCK_LENGTH as usize,
            )?;

            if let Some(cs) = &self.checksum {
                let actual = cs.compute(&body_bytes);
                if dh.checksum != 0 && dh.checksum != actual && dh.state == RecordingState::Valid {
                    return Err(ArchiveError::ChecksumMismatch {
                        position: off as i64,
                        expected: dh.checksum,
                        actual,
                    });
                }
            }

            if dh.state != RecordingState::Deleted {
                self.index.put(desc.recording_id, off as i64);
                self.ordered_ids.push(desc.recording_id);
            }
            max_id_plus_one = max_id_plus_one.max(desc.recording_id + 1);
            if dh.state == RecordingState::Valid && desc.stop_position == NULL_POSITION {
                unstopped.push(desc.recording_id);
            }
            off += frame_len;
        }

        self.next_descriptor_offset = off;
        if !read_only && max_id_plus_one > self.next_recording_id {
            self.next_recording_id = max_id_plus_one;
            self.write_catalog_header()?;
        }

        if !read_only {
            for rec_id in unstopped {
                if let Some(desc) = self.recording_descriptor(rec_id)? {
                    let recovered_stop = recover_stop_position(&self.archive_dir, &desc)?;
                    let now_ms = self.epoch_clock.time();
                    self.recording_stopped(rec_id, recovered_stop, now_ms)?;
                }
            }
        }

        Ok(())
    }

    #[inline]
    pub fn next_recording_id(&self) -> i64 {
        self.next_recording_id
    }

    #[inline]
    pub fn count(&self) -> usize {
        self.ordered_ids.len()
    }

    #[inline]
    pub fn entry_count(&self) -> usize {
        self.index.len()
    }

    #[inline]
    pub fn has_recording(&self, recording_id: i64) -> bool {
        self.index.contains_key(recording_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_new_recording(
        &mut self,
        start_position: i64,
        stop_position: i64,
        start_timestamp: i64,
        stop_timestamp: i64,
        initial_term_id: i32,
        segment_file_length: i32,
        term_buffer_length: i32,
        mtu_length: i32,
        session_id: i32,
        stream_id: i32,
        stripped_channel: &str,
        original_channel: &str,
        source_identity: &str,
    ) -> Result<i64> {
        let recording_id = self.next_recording_id;
        let desc = RecordingDescriptor {
            control_session_id: 0,
            correlation_id: 0,
            recording_id,
            start_timestamp,
            stop_timestamp,
            start_position,
            stop_position,
            initial_term_id,
            segment_file_length,
            term_buffer_length,
            mtu_length,
            session_id,
            stream_id,
            stripped_channel: stripped_channel.to_string(),
            original_channel: original_channel.to_string(),
            source_identity: source_identity.to_string(),
        };

        let mut body = Vec::with_capacity(desc.encoded_body_length());
        desc.encode_body_into(&mut body);
        let body_len = body.len();
        let frame_len = align(DESCRIPTOR_HEADER_LENGTH + body_len, self.alignment);

        if self.next_descriptor_offset + frame_len > self.capacity {
            self.grow_catalog(frame_len)?;
        }

        let offset = self.next_descriptor_offset;
        let buf = self.mapped_buf();
        buf.set_memory(offset, frame_len, 0);
        buf.put_bytes(offset + DESCRIPTOR_HEADER_LENGTH, &body);

        let cs = self.checksum.as_ref().map(|c| c.compute(&body)).unwrap_or(0);
        let mut hdr_bytes = [0u8; DESCRIPTOR_HEADER_LENGTH];
        RecordingDescriptorHeader {
            length: body_len as i32,
            state: RecordingState::Valid,
            checksum: cs,
        }
        .encode_into(&mut hdr_bytes);
        buf.put_bytes(offset, &hdr_bytes);

        self.next_recording_id = recording_id + 1;
        self.next_descriptor_offset = offset + frame_len;
        self.index.put(recording_id, offset as i64);
        self.ordered_ids.push(recording_id);

        self.write_catalog_header()?;
        self.sync_if_configured();

        Ok(recording_id)
    }

    pub fn recording_descriptor(&self, recording_id: i64) -> Result<Option<RecordingDescriptor>> {
        let Some(offset_i64) = self.index.get(recording_id) else {
            return Ok(None);
        };
        let offset = offset_i64 as usize;
        let buf = self.mapped_buf();
        let hdr_bytes = unsafe { buf.as_slice(offset, DESCRIPTOR_HEADER_LENGTH) };
        let dh = RecordingDescriptorHeader::decode(hdr_bytes)?;
        if dh.state != RecordingState::Valid || dh.length <= 0 {
            return Ok(None);
        }
        let body_slice = unsafe {
            buf.as_slice(offset + DESCRIPTOR_HEADER_LENGTH, dh.length as usize)
        };
        let desc = RecordingDescriptor::decode_body(
            body_slice,
            RecordingDescriptor::BLOCK_LENGTH as usize,
        )?;
        Ok(Some(desc))
    }

    pub fn list_recordings(
        &self,
        from_recording_id: i64,
        record_count: usize,
    ) -> Result<Vec<RecordingDescriptor>> {
        let mut out = Vec::new();
        for &id in &self.ordered_ids {
            if out.len() >= record_count {
                break;
            }
            if id >= from_recording_id {
                if let Some(desc) = self.recording_descriptor(id)? {
                    out.push(desc);
                }
            }
        }
        Ok(out)
    }

    pub fn list_recordings_for_uri(
        &self,
        from_recording_id: i64,
        record_count: usize,
        stream_id: i32,
        channel_fragment: &str,
    ) -> Result<Vec<RecordingDescriptor>> {
        let mut out = Vec::new();
        for &id in &self.ordered_ids {
            if out.len() >= record_count {
                break;
            }
            if id >= from_recording_id {
                if let Some(desc) = self.recording_descriptor(id)? {
                    if desc.stream_id == stream_id
                        && (channel_fragment.is_empty()
                            || desc.stripped_channel.contains(channel_fragment))
                    {
                        out.push(desc);
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn find_last_matching_recording(
        &self,
        min_recording_id: i64,
        session_id: i32,
        stream_id: i32,
        channel_fragment: &str,
    ) -> Result<i64> {
        for &id in self.ordered_ids.iter().rev() {
            if id < min_recording_id {
                break;
            }
            if let Some(desc) = self.recording_descriptor(id)? {
                if desc.stream_id == stream_id
                    && (session_id == aeron_common::bitutil::NULL_VALUE
                        || desc.session_id == session_id)
                    && (channel_fragment.is_empty()
                        || desc.stripped_channel.contains(channel_fragment))
                {
                    return Ok(id);
                }
            }
        }
        Ok(NULL_RECORDING_ID)
    }

    fn recompute_entry_checksum(&self, offset: usize) -> Result<()> {
        if let Some(cs) = &self.checksum {
            let buf = self.mapped_buf();
            let hdr_bytes = unsafe { buf.as_slice(offset, DESCRIPTOR_HEADER_LENGTH) };
            let dh = RecordingDescriptorHeader::decode(hdr_bytes)?;
            let body = unsafe {
                buf.as_slice(offset + DESCRIPTOR_HEADER_LENGTH, dh.length as usize)
            };
            let sum = cs.compute(body);
            buf.put_int_release(offset + 8, sum);
        }
        Ok(())
    }

    pub fn recording_stopped(
        &self,
        recording_id: i64,
        stop_position: i64,
        stop_timestamp_ms: i64,
    ) -> Result<()> {
        let Some(offset_i64) = self.index.get(recording_id) else {
            return Err(unknown_recording_err(recording_id));
        };
        let offset = offset_i64 as usize;
        let buf = self.mapped_buf();
        let body_off = offset + DESCRIPTOR_HEADER_LENGTH;
        buf.put_long_release(body_off + 32, stop_timestamp_ms);
        buf.put_long_release(body_off + 48, stop_position);
        self.recompute_entry_checksum(offset)?;
        self.sync_if_configured();
        Ok(())
    }

    pub fn update_stop_position(&self, recording_id: i64, stop_position: i64) -> Result<()> {
        let Some(offset_i64) = self.index.get(recording_id) else {
            return Err(unknown_recording_err(recording_id));
        };
        let offset = offset_i64 as usize;
        let buf = self.mapped_buf();
        buf.put_long_release(offset + DESCRIPTOR_HEADER_LENGTH + 48, stop_position);
        self.recompute_entry_checksum(offset)?;
        self.sync_if_configured();
        Ok(())
    }

    pub fn update_start_position(&self, recording_id: i64, start_position: i64) -> Result<()> {
        let Some(offset_i64) = self.index.get(recording_id) else {
            return Err(unknown_recording_err(recording_id));
        };
        let offset = offset_i64 as usize;
        let buf = self.mapped_buf();
        buf.put_long_release(offset + DESCRIPTOR_HEADER_LENGTH + 40, start_position);
        self.recompute_entry_checksum(offset)?;
        self.sync_if_configured();
        Ok(())
    }

    pub fn extend_recording(
        &self,
        recording_id: i64,
        session_id: i32,
        mtu_length: i32,
    ) -> Result<()> {
        let Some(offset_i64) = self.index.get(recording_id) else {
            return Err(unknown_recording_err(recording_id));
        };
        let offset = offset_i64 as usize;
        let buf = self.mapped_buf();
        let body_off = offset + DESCRIPTOR_HEADER_LENGTH;
        buf.put_long_release(body_off + 32, NULL_TIMESTAMP);
        buf.put_long_release(body_off + 48, NULL_POSITION);
        buf.put_int_release(body_off + 68, mtu_length);
        buf.put_int_release(body_off + 72, session_id);
        self.recompute_entry_checksum(offset)?;
        self.sync_if_configured();
        Ok(())
    }

    pub fn change_state(&mut self, recording_id: i64, state: RecordingState) -> Result<()> {
        let Some(offset_i64) = self.index.get(recording_id) else {
            return Err(unknown_recording_err(recording_id));
        };
        let offset = offset_i64 as usize;
        let buf = self.mapped_buf();
        buf.put_int_release(offset + 4, state as i32);
        if state == RecordingState::Deleted {
            self.index.remove(recording_id);
            self.ordered_ids.retain(|&id| id != recording_id);
        }
        self.sync_if_configured();
        Ok(())
    }

    pub fn update_channel(
        &mut self,
        recording_id: i64,
        new_stripped_channel: &str,
        new_original_channel: &str,
    ) -> Result<()> {
        let Some(offset_i64) = self.index.get(recording_id) else {
            return Err(unknown_recording_err(recording_id));
        };
        let offset = offset_i64 as usize;
        let mut desc = self
            .recording_descriptor(recording_id)?
            .ok_or_else(|| unknown_recording_err(recording_id))?;

        let old_hdr_bytes = unsafe {
            self.mapped_buf()
                .as_slice(offset, DESCRIPTOR_HEADER_LENGTH)
                .to_vec()
        };
        let old_dh = RecordingDescriptorHeader::decode(&old_hdr_bytes)?;
        let old_frame_len = align(
            DESCRIPTOR_HEADER_LENGTH + old_dh.length as usize,
            self.alignment,
        );

        desc.stripped_channel = new_stripped_channel.to_string();
        desc.original_channel = new_original_channel.to_string();
        let mut new_body = Vec::with_capacity(desc.encoded_body_length());
        desc.encode_body_into(&mut new_body);
        let new_frame_len = align(DESCRIPTOR_HEADER_LENGTH + new_body.len(), self.alignment);

        if new_frame_len > old_frame_len {
            let shift = new_frame_len - old_frame_len;
            if self.next_descriptor_offset + shift > self.capacity {
                self.grow_catalog(shift)?;
            }
            let src_start = offset + old_frame_len;
            let dst_start = offset + new_frame_len;
            let move_len = self.next_descriptor_offset.saturating_sub(src_start);
            if move_len > 0 {
                let buf = self.mapped_buf();
                let ptr = buf.as_ptr();
                unsafe {
                    std::ptr::copy(ptr.add(src_start), ptr.add(dst_start), move_len);
                }
            }
            self.next_descriptor_offset += shift;
            for &id in &self.ordered_ids {
                if let Some(entry_off) = self.index.get(id) {
                    if (entry_off as usize) > offset {
                        self.index.put(id, entry_off + shift as i64);
                    }
                }
            }
        }

        let stored_len = if new_frame_len <= old_frame_len {
            // Preserve the existing slot stride so sequential catalog scans remain aligned.
            old_frame_len - DESCRIPTOR_HEADER_LENGTH
        } else {
            new_body.len()
        };
        let slot_len = align(DESCRIPTOR_HEADER_LENGTH + stored_len, self.alignment);

        let buf = self.mapped_buf();
        buf.set_memory(offset, slot_len, 0);
        buf.put_bytes(offset + DESCRIPTOR_HEADER_LENGTH, &new_body);

        let cs = if let Some(cs) = &self.checksum {
            let sum_slice = unsafe { buf.as_slice(offset + DESCRIPTOR_HEADER_LENGTH, stored_len) };
            cs.compute(sum_slice)
        } else {
            0
        };
        let mut hdr_bytes = [0u8; DESCRIPTOR_HEADER_LENGTH];
        RecordingDescriptorHeader {
            length: stored_len as i32,
            state: RecordingState::Valid,
            checksum: cs,
        }
        .encode_into(&mut hdr_bytes);
        buf.put_bytes(offset, &hdr_bytes);
        self.sync_if_configured();
        Ok(())
    }
}

fn unknown_recording_err(recording_id: i64) -> ArchiveError {
    ArchiveError::Protocol {
        code: ArchiveErrorCode::UnknownRecording,
        correlation_id: -1,
        relevant_id: recording_id,
        message: format!("unknown recording: {recording_id}"),
    }
}

fn recover_stop_position(archive_dir: &Path, desc: &RecordingDescriptor) -> Result<i64> {
    let segs = list_segment_files(archive_dir, desc.recording_id)?;
    let Some((base_pos, path)) = segs.last() else {
        return Ok(desc.start_position);
    };
    let file = std::fs::File::open(path)?;
    let file_len = file.metadata()?.len() as usize;
    let start_off_in_seg = if desc.start_position > *base_pos {
        (desc.start_position - *base_pos) as usize
    } else {
        0
    };

    let mut pos = start_off_in_seg;
    let mut scan_buf = vec![0u8; 64 * 1024];
    'scan: while pos + 32 <= file_len {
        let chunk_len = (file_len - pos).min(scan_buf.len());
        file.read_exact_at(&mut scan_buf[..chunk_len], pos as u64)?;
        let mut local_off = 0usize;
        while local_off + 32 <= chunk_len {
            let ab = aeron_common::concurrent::AtomicBuffer::from_slice(&scan_buf[local_off..local_off + 32]);
            let flen = frame_length(ab, 0);
            if flen <= 0 {
                break 'scan;
            }
            let htype = aeron_common::protocol::frame_type(ab, 0);
            if htype != HDR_TYPE_DATA && htype != HDR_TYPE_PAD {
                break 'scan;
            }
            let aligned = align(flen as usize, FRAME_ALIGNMENT);
            if pos + aligned > file_len {
                break 'scan;
            }
            pos += aligned;
            local_off += aligned;
        }
    }

    Ok(*base_pos + pos as i64)
}
