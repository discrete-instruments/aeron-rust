use agrona::collections::Prim2PrimHashMap;
use std::fs::OpenOptions;
use std::io::Write;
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
            if cat.file_sync_level > 1 {
                sync_dir(&cat.archive_dir);
            }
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
        let _ = mapped.advise(aeron_common::MemoryAdvice::Sequential);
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
                let sync_len = align(self.next_descriptor_offset, PAGE_MIN_SIZE).min(m.len());
                if sync_len > 0 {
                    unsafe {
                        libc::msync(m.as_ptr() as *mut libc::c_void, sync_len, libc::MS_SYNC);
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
                if let Some(prev_off) = self.index.get(desc.recording_id) {
                    if !read_only {
                        self.mapped_buf()
                            .put_int_release(prev_off as usize + 4, RecordingState::Deleted as i32);
                    }
                } else {
                    self.ordered_ids.push(desc.recording_id);
                }
                self.index.put(desc.recording_id, off as i64);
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
            unstopped.sort_unstable();
            unstopped.dedup();
            for rec_id in unstopped {
                if let Some(desc) = self.recording_descriptor(rec_id)? {
                    if desc.stop_position == NULL_POSITION {
                        let recovered_stop = recover_stop_position(&self.archive_dir, &desc)?;
                        let now_ms = self.epoch_clock.time();
                        self.recording_stopped(rec_id, recovered_stop, now_ms)?;
                    }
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

    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline]
    pub fn alignment(&self) -> usize {
        self.alignment
    }

    #[inline]
    pub fn max_entries(&self) -> usize {
        let min_slot = align(
            DESCRIPTOR_HEADER_LENGTH + RecordingDescriptor::BLOCK_LENGTH as usize + 12,
            self.alignment.max(DEFAULT_ALIGNMENT),
        );
        self.capacity.saturating_sub(CatalogHeader::BLOCK_LENGTH) / min_slot.max(1)
    }

    #[inline]
    pub fn archive_dir(&self) -> &Path {
        &self.archive_dir
    }

    #[inline]
    pub fn all_recording_ids(&self) -> &[i64] {
        &self.ordered_ids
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
            // Crash-safe append-then-tombstone: never shift live slots with ptr::copy.
            if self.next_descriptor_offset + new_frame_len > self.capacity {
                self.grow_catalog(new_frame_len)?;
            }
            let new_offset = self.next_descriptor_offset;
            let buf = self.mapped_buf();
            buf.set_memory(new_offset, new_frame_len, 0);
            buf.put_bytes(new_offset + DESCRIPTOR_HEADER_LENGTH, &new_body);

            let cs = self.checksum.as_ref().map(|c| c.compute(&new_body)).unwrap_or(0);
            let mut hdr_bytes = [0u8; DESCRIPTOR_HEADER_LENGTH];
            RecordingDescriptorHeader {
                length: new_body.len() as i32,
                state: RecordingState::Invalid,
                checksum: cs,
            }
            .encode_into(&mut hdr_bytes);
            buf.put_bytes(new_offset, &hdr_bytes);
            buf.put_int_release(new_offset + 4, RecordingState::Valid as i32);

            self.next_descriptor_offset = new_offset + new_frame_len;
            self.sync_if_configured();

            buf.put_int_release(offset + 4, RecordingState::Deleted as i32);
            self.index.put(recording_id, new_offset as i64);
            self.sync_if_configured();
            return Ok(());
        }

        let stored_len = old_frame_len - DESCRIPTOR_HEADER_LENGTH;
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

    /// Rewrites `archive.catalog` to remove deleted/superseded entries, returning reclaimed slot count.
    pub fn compact(&mut self) -> Result<usize> {
        let mut total_slots = 0usize;
        let mut off = CatalogHeader::BLOCK_LENGTH;
        while off + DESCRIPTOR_HEADER_LENGTH <= self.next_descriptor_offset {
            let hdr_bytes = unsafe {
                self.mapped_buf()
                    .as_slice(off, DESCRIPTOR_HEADER_LENGTH)
                    .to_vec()
            };
            let dh = RecordingDescriptorHeader::decode(&hdr_bytes)?;
            if dh.length <= 0 {
                break;
            }
            let frame_len = align(DESCRIPTOR_HEADER_LENGTH + dh.length as usize, self.alignment);
            if off + frame_len > self.capacity {
                break;
            }
            total_slots += 1;
            off += frame_len;
        }

        let mut bodies = Vec::with_capacity(self.ordered_ids.len());
        let mut needed = CatalogHeader::BLOCK_LENGTH;
        for &id in &self.ordered_ids {
            if let Some(desc) = self.recording_descriptor(id)? {
                let mut body = Vec::with_capacity(desc.encoded_body_length());
                desc.encode_body_into(&mut body);
                needed += align(DESCRIPTOR_HEADER_LENGTH + body.len(), self.alignment);
                bodies.push(body);
            }
        }

        let new_cap = align(
            needed.max(self.capacity.min(DEFAULT_CATALOG_CAPACITY)).max(MIN_CATALOG_CAPACITY),
            PAGE_MIN_SIZE,
        );
        let mut compacted = vec![0u8; new_cap];
        let mut hdr_arr = [0u8; CatalogHeader::BLOCK_LENGTH];
        CatalogHeader {
            version: ARCHIVE_SEMANTIC_VERSION,
            length: CatalogHeader::BLOCK_LENGTH as i32,
            next_recording_id: self.next_recording_id,
            alignment: self.alignment as i32,
        }
        .encode_into(&mut hdr_arr);
        compacted[..CatalogHeader::BLOCK_LENGTH].copy_from_slice(&hdr_arr);

        let mut write_off = CatalogHeader::BLOCK_LENGTH;
        for body in &bodies {
            let frame_len = align(DESCRIPTOR_HEADER_LENGTH + body.len(), self.alignment);
            let cs = self.checksum.as_ref().map(|c| c.compute(body)).unwrap_or(0);
            let mut dh_arr = [0u8; DESCRIPTOR_HEADER_LENGTH];
            RecordingDescriptorHeader {
                length: body.len() as i32,
                state: RecordingState::Valid,
                checksum: cs,
            }
            .encode_into(&mut dh_arr);
            compacted[write_off..write_off + DESCRIPTOR_HEADER_LENGTH].copy_from_slice(&dh_arr);
            compacted[write_off + DESCRIPTOR_HEADER_LENGTH
                ..write_off + DESCRIPTOR_HEADER_LENGTH + body.len()]
                .copy_from_slice(body);
            write_off += frame_len;
        }

        let tmp_path = self.archive_dir.join(format!("{CATALOG_FILE_NAME}.tmp"));
        {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp_path)?;
            f.write_all(&compacted)?;
            f.sync_all()?;
        }

        // Drop old mapping before atomic replace.
        self.mapped.take();
        std::fs::rename(&tmp_path, &self.catalog_path)?;
        sync_dir(&self.archive_dir);

        let new_mapped = MappedFile::map_existing(&self.catalog_path, false)?;
        self.mapped = Some(new_mapped);
        self.capacity = new_cap;
        self.index.clear();
        self.ordered_ids.clear();
        self.next_descriptor_offset = CatalogHeader::BLOCK_LENGTH;
        self.build_index_and_recover(true)?;

        Ok(total_slots.saturating_sub(bodies.len()))
    }

    pub fn verify(&self, recording_id: Option<i64>) -> Result<CatalogVerifyReport> {
        let mut report = CatalogVerifyReport::default();
        let ids: Vec<i64> = if let Some(id) = recording_id {
            if !self.has_recording(id) {
                return Err(unknown_recording_err(id));
            }
            vec![id]
        } else {
            self.ordered_ids.clone()
        };

        let buf = self.mapped_buf();
        for id in ids {
            report.checked_recordings += 1;
            let Some(offset_i64) = self.index.get(id) else {
                report.errors.push(format!("missing index entry for recordingId={id}"));
                continue;
            };
            let off = offset_i64 as usize;
            let hdr_bytes = unsafe { buf.as_slice(off, DESCRIPTOR_HEADER_LENGTH) };
            let dh = RecordingDescriptorHeader::decode(hdr_bytes)?;
            let body_bytes =
                unsafe { buf.as_slice(off + DESCRIPTOR_HEADER_LENGTH, dh.length as usize) };
            if let Some(cs) = &self.checksum {
                if dh.checksum != 0 {
                    let actual = cs.compute(body_bytes);
                    if dh.checksum != actual {
                        report.errors.push(format!(
                            "recordingId={id}: catalog checksum mismatch expected={:#x} actual={actual:#x}",
                            dh.checksum
                        ));
                    }
                }
            }
            let desc = RecordingDescriptor::decode_body(
                body_bytes,
                RecordingDescriptor::BLOCK_LENGTH as usize,
            )?;
            let segs = list_segment_files(&self.archive_dir, id)?;
            if desc.stop_position != NULL_POSITION
                && desc.stop_position > desc.start_position
                && segs.is_empty()
            {
                report.errors.push(format!(
                    "recordingId={id}: missing segment files for [{}, {}]",
                    desc.start_position, desc.stop_position
                ));
                continue;
            }
            for (seg_base, seg_path) in segs {
                report.checked_segments += 1;
                if let Err(err) = verify_segment_file(&desc, seg_base, &seg_path) {
                    report.errors.push(err);
                }
            }
        }
        Ok(report)
    }

    /// Truncates a stopped recording's segments and catalog `stop_position` offline.
    pub fn truncate_recording_offline(&mut self, recording_id: i64, position: i64) -> Result<i64> {
        let desc = self
            .recording_descriptor(recording_id)?
            .ok_or_else(|| unknown_recording_err(recording_id))?;
        if desc.stop_position == NULL_POSITION {
            return Err(ArchiveError::Protocol {
                code: ArchiveErrorCode::ActiveRecording,
                correlation_id: -1,
                relevant_id: recording_id,
                message: format!("cannot truncate unstopped recordingId={recording_id}"),
            });
        }
        if position < desc.start_position
            || position > desc.stop_position
            || !aeron_common::bitutil::is_aligned(position as usize, FRAME_ALIGNMENT)
        {
            return Err(ArchiveError::Protocol {
                code: ArchiveErrorCode::InvalidPosition,
                correlation_id: -1,
                relevant_id: recording_id,
                message: format!(
                    "invalid truncate position={position} for [{}, {}]",
                    desc.start_position, desc.stop_position
                ),
            });
        }
        if position == desc.stop_position {
            return Ok(0);
        }

        let term_len = desc.term_buffer_length as usize;
        let seg_len = desc.segment_file_length as usize;
        let target_seg_base =
            segment_file_base_position(desc.start_position, position, term_len, seg_len);
        let seg_offset = (position - target_seg_base) as usize;

        let mut deleted = 0i64;
        for (seg_base, path) in list_segment_files(&self.archive_dir, recording_id)? {
            if seg_base > target_seg_base
                || (seg_base == target_seg_base && seg_offset == 0 && position == desc.start_position)
            {
                std::fs::remove_file(&path)?;
                deleted += 1;
            } else if seg_base == target_seg_base && seg_offset < seg_len {
                let mut f = OpenOptions::new().write(true).open(&path)?;
                use std::io::Seek;
                f.seek(std::io::SeekFrom::Start(seg_offset as u64))?;
                let zeros = vec![0u8; (seg_len - seg_offset).min(65_536)];
                let mut rem = seg_len - seg_offset;
                while rem > 0 {
                    let n = rem.min(zeros.len());
                    f.write_all(&zeros[..n])?;
                    rem -= n;
                }
                if self.file_sync_level > 0 {
                    f.sync_data()?;
                }
            }
        }
        if deleted > 0 && self.file_sync_level > 1 {
            sync_dir(&self.archive_dir);
        }
        self.update_stop_position(recording_id, position)?;
        Ok(deleted)
    }

    /// Migrates contiguous closed segments from `src_recording_id` to `dst_recording_id` offline.
    pub fn migrate_segments_offline(
        &mut self,
        src_recording_id: i64,
        dst_recording_id: i64,
    ) -> Result<i64> {
        let src_desc = self
            .recording_descriptor(src_recording_id)?
            .ok_or_else(|| unknown_recording_err(src_recording_id))?;
        let dst_desc = self
            .recording_descriptor(dst_recording_id)?
            .ok_or_else(|| unknown_recording_err(dst_recording_id))?;

        if src_desc.term_buffer_length != dst_desc.term_buffer_length
            || src_desc.segment_file_length != dst_desc.segment_file_length
            || src_desc.initial_term_id != dst_desc.initial_term_id
            || src_desc.stop_position == NULL_POSITION
            || src_desc.stop_position != dst_desc.start_position
        {
            return Err(ArchiveError::Protocol {
                code: ArchiveErrorCode::InvalidExtension,
                correlation_id: -1,
                relevant_id: dst_recording_id,
                message: "src and dst recordings have incompatible geometry or non-contiguous bounds"
                    .into(),
            });
        }

        let mut migrated = 0i64;
        let mut renamed: Vec<(PathBuf, PathBuf)> = Vec::new();
        for (seg_base, src_path) in list_segment_files(&self.archive_dir, src_recording_id)? {
            if seg_base >= src_desc.start_position && seg_base < dst_desc.start_position {
                let dst_path = self
                    .archive_dir
                    .join(segment_file_name(dst_recording_id, seg_base));
                if let Err(e) = std::fs::rename(&src_path, &dst_path) {
                    for (s, d) in renamed.into_iter().rev() {
                        let _ = std::fs::rename(&d, &s);
                    }
                    return Err(ArchiveError::Io(e));
                }
                renamed.push((src_path, dst_path));
                migrated += 1;
            }
        }
        if src_desc.start_position < dst_desc.start_position {
            self.update_start_position(dst_recording_id, src_desc.start_position)?;
        }
        self.update_start_position(src_recording_id, src_desc.stop_position)?;
        if migrated > 0 && self.file_sync_level > 1 {
            sync_dir(&self.archive_dir);
        }
        Ok(migrated)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CatalogVerifyReport {
    pub checked_recordings: usize,
    pub checked_segments: usize,
    pub errors: Vec<String>,
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

fn verify_segment_file(
    desc: &RecordingDescriptor,
    seg_base: i64,
    seg_path: &Path,
) -> std::result::Result<(), String> {
    let file = std::fs::File::open(seg_path)
        .map_err(|e| format!("recordingId={} open {}: {e}", desc.recording_id, seg_path.display()))?;
    let file_len = file
        .metadata()
        .map_err(|e| format!("recordingId={} stat {}: {e}", desc.recording_id, seg_path.display()))?
        .len() as usize;
    let start_off = if desc.start_position > seg_base {
        (desc.start_position - seg_base) as usize
    } else {
        0
    };
    let end_limit = if desc.stop_position != NULL_POSITION && desc.stop_position >= seg_base {
        ((desc.stop_position - seg_base) as usize).min(file_len)
    } else {
        file_len
    };
    let mut pos = start_off;
    let mut hdr = [0u8; 32];
    while pos + 32 <= end_limit {
        file.read_exact_at(&mut hdr, pos as u64)
            .map_err(|e| format!("recordingId={} read {}@{pos}: {e}", desc.recording_id, seg_path.display()))?;
        let ab = aeron_common::concurrent::AtomicBuffer::from_slice(&hdr);
        let flen = frame_length(ab, 0);
        if flen == 0 {
            break;
        }
        if flen < 0 {
            return Err(format!(
                "recordingId={} negative frame length {flen} in {}@{pos}",
                desc.recording_id,
                seg_path.display()
            ));
        }
        let htype = aeron_common::protocol::frame_type(ab, 0);
        if htype != HDR_TYPE_DATA && htype != HDR_TYPE_PAD {
            return Err(format!(
                "recordingId={} invalid frame type {htype} in {}@{pos}",
                desc.recording_id,
                seg_path.display()
            ));
        }
        let aligned = align(flen as usize, FRAME_ALIGNMENT);
        if pos + aligned > end_limit {
            return Err(format!(
                "recordingId={} truncated frame len={aligned} in {}@{pos} (end={end_limit})",
                desc.recording_id,
                seg_path.display()
            ));
        }
        pos += aligned;
    }
    Ok(())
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
