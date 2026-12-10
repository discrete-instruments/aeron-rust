use agrona::collections::Prim2PrimHashMap;
use std::cell::Cell;
use std::io::{ErrorKind, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aeron_common::bitutil::{
    align, crypto_random_u64, semantic_version_major, semantic_version_to_string, CACHE_LINE_LENGTH,
};
use aeron_common::clock::EpochClock;
use aeron_common::concurrent::AtomicBuffer;
use aeron_common::logbuffer::descriptor::PAGE_MIN_SIZE;
use aeron_common::logbuffer::frame_descriptor::frame_length;
use aeron_common::mapped_file::{
    create_new_nofollow, open_nofollow_regular, preallocate_zeroed_range, read_exact_at,
};
use aeron_common::protocol::{
    frame_type, DATA_HEADER_LENGTH, DATA_SESSION_ID_FIELD_OFFSET, FRAME_ALIGNMENT, HDR_TYPE_DATA,
    HDR_TYPE_PAD,
};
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
    let term_mask = (term_buffer_length.saturating_sub(1)) as i64;
    let start_term_base = start_position.saturating_sub(start_position & term_mask);
    let length_from_base = position.saturating_sub(start_term_base);
    let seg_mask = (segment_file_length.saturating_sub(1)) as i64;
    let seg_offset = length_from_base & seg_mask;
    start_term_base.saturating_add(length_from_base.saturating_sub(seg_offset))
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
                let is_canonical = pos_str == "0"
                    || (!pos_str.starts_with('0') && pos_str.bytes().all(|b| b.is_ascii_digit()));
                if is_canonical {
                    if let Ok(base_pos) = pos_str.parse::<i64>() {
                        out.push((base_pos, entry.path()));
                    }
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
    read_only: bool,
    checksum: Option<Arc<dyn Checksum>>,
    epoch_clock: Arc<dyn EpochClock>,
    _not_sync: PhantomData<Cell<()>>,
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
        let min_cap = initial_capacity.max(MIN_CATALOG_CAPACITY);

        let (mapped, capacity, existed) = match open_nofollow_regular(&catalog_path, true, true) {
            Ok(f) => {
                let raw_len = f.metadata()?.len();
                let meta_len = usize::try_from(raw_len).map_err(|_| {
                    ArchiveError::Configuration("archive catalog size overflows usize".into())
                })?;
                let cap = meta_len.max(min_cap);
                if cap > meta_len {
                    preallocate_zeroed_range(&f, raw_len, cap as u64)?;
                    f.sync_all()?;
                }
                let mapped = MappedFile::map_file(&f, catalog_path.clone(), false)?;
                if mapped.len() < cap || mapped.len() > CATALOG_MAX_LENGTH || i32::try_from(mapped.len()).is_err() {
                    return Err(ArchiveError::Configuration(format!(
                        "archive catalog size {} out of bounds (expected >= {cap}, <= i32::MAX)",
                        mapped.len()
                    )));
                }
                let mapped_len = mapped.len();
                (mapped, mapped_len, true)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let padded = min_cap
                    .checked_add(PAGE_MIN_SIZE - 1)
                    .map(|v| v & !(PAGE_MIN_SIZE - 1))
                    .ok_or_else(|| {
                        ArchiveError::Configuration("archive catalog capacity overflow".into())
                    })?;
                let _ = i32::try_from(padded).map_err(|_| {
                    ArchiveError::Configuration("archive catalog capacity exceeds i32::MAX".into())
                })?;
                let mapped = MappedFile::create_new(&catalog_path, padded, false, false)?;
                if mapped.len() < padded {
                    return Err(ArchiveError::Configuration(format!(
                        "archive catalog shorter than expected ({} < {padded})",
                        mapped.len()
                    )));
                }
                (mapped, padded, false)
            }
            Err(e) => return Err(e.into()),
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
            read_only: false,
            checksum,
            epoch_clock,
            _not_sync: PhantomData,
        };

        if existed {
            let buf = cat.mapped_buf();
            let mut hdr_bytes = [0u8; CatalogHeader::BLOCK_LENGTH];
            read_atomic_bytes(&buf, 0, &mut hdr_bytes)?;
            let hdr = CatalogHeader::decode(&hdr_bytes)?;
            if semantic_version_major(hdr.version) != ARCHIVE_MARK_MAJOR_VERSION {
                return Err(ArchiveError::Configuration(format!(
                    "incompatible catalog version={} (expected major {})",
                    semantic_version_to_string(hdr.version),
                    ARCHIVE_MARK_MAJOR_VERSION
                )));
            }
            cat.alignment = validate_alignment(hdr.alignment)?;
            cat.next_recording_id = hdr.next_recording_id;
            cat.build_index_and_recover(false)?;
        } else {
            cat.write_catalog_header()?;
            cat.sync_if_configured()?;
            if cat.file_sync_level > 1 {
                sync_dir(&cat.archive_dir)?;
            }
        }

        Ok(cat)
    }

    /// Opens an existing `archive.catalog` in strict read-only mode without recovery writes.
    pub fn open_read_only(archive_dir: &Path) -> Result<Self> {
        Self::open_read_only_with_checksum(archive_dir, None)
    }

    /// Opens an existing `archive.catalog` in strict read-only mode with an optional checksum.
    pub fn open_read_only_with_checksum(
        archive_dir: &Path,
        checksum: Option<Arc<dyn Checksum>>,
    ) -> Result<Self> {
        let catalog_path = archive_dir.join(CATALOG_FILE_NAME);
        let mapped = match MappedFile::map_existing(&catalog_path, true) {
            Ok(m) => m,
            Err(aeron_common::error::AeronError::Io(ref io)) if io.kind() == ErrorKind::NotFound => {
                return Err(ArchiveError::Configuration(format!(
                    "archive catalog does not exist at {}",
                    catalog_path.display()
                )));
            }
            Err(e) => return Err(e.into()),
        };
        let meta_len = mapped.len();
        if meta_len < MIN_CATALOG_CAPACITY {
            return Err(ArchiveError::Configuration(format!(
                "archive catalog truncated at {}",
                catalog_path.display()
            )));
        }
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
            read_only: true,
            checksum,
            epoch_clock: Arc::new(aeron_common::clock::SystemEpochClock),
            _not_sync: PhantomData,
        };
        let buf = cat.mapped_buf();
        let mut hdr_bytes = [0u8; CatalogHeader::BLOCK_LENGTH];
        read_atomic_bytes(&buf, 0, &mut hdr_bytes)?;
        let hdr = CatalogHeader::decode(&hdr_bytes)?;
        if semantic_version_major(hdr.version) != ARCHIVE_MARK_MAJOR_VERSION {
            return Err(ArchiveError::Configuration(format!(
                "incompatible catalog version={} (expected major {})",
                semantic_version_to_string(hdr.version),
                ARCHIVE_MARK_MAJOR_VERSION
            )));
        }
        cat.alignment = validate_alignment(hdr.alignment)?;
        cat.next_recording_id = hdr.next_recording_id;
        cat.build_index_and_recover(true)?;
        Ok(cat)
    }

    #[inline]
    fn ensure_writable(&self) -> Result<()> {
        if self.read_only || self.mapped.as_ref().is_none_or(MappedFile::is_read_only) {
            return Err(ArchiveError::Configuration(
                "catalog is opened read-only".into(),
            ));
        }
        Ok(())
    }

    #[inline]
    fn mapped_buf(&self) -> AtomicBuffer {
        unsafe {
            self.mapped
                .as_ref()
                .expect("catalog mapped file present")
                .as_atomic_buffer()
        }
    }

    fn write_catalog_header(&mut self) -> Result<()> {
        self.ensure_writable()?;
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

    fn sync_range_if_configured(&self, up_to_offset: usize) -> Result<()> {
        if self.file_sync_level > 0 {
            if let Some(m) = &self.mapped {
                let sync_len = up_to_offset
                    .saturating_add(PAGE_MIN_SIZE - 1)
                    .checked_div(PAGE_MIN_SIZE)
                    .map(|p| p.saturating_mul(PAGE_MIN_SIZE))
                    .unwrap_or(m.len())
                    .min(m.len());
                if sync_len > 0 {
                    m.sync_range(sync_len)?;
                }
            }
        }
        Ok(())
    }

    fn sync_if_configured(&self) -> Result<()> {
        self.sync_range_if_configured(self.next_descriptor_offset)
    }

    fn grow_catalog(&mut self, needed_bytes: usize) -> Result<()> {
        self.ensure_writable()?;
        let min_new = self
            .next_descriptor_offset
            .checked_add(needed_bytes)
            .ok_or_else(|| ArchiveError::Protocol {
                code: ArchiveErrorCode::StorageSpace,
                correlation_id: -1,
                relevant_id: -1,
                message: "archive catalog size overflow".into(),
            })?;
        let mut new_cap = self.capacity.saturating_mul(2).max(min_new);
        new_cap = new_cap
            .saturating_add(PAGE_MIN_SIZE - 1)
            .checked_div(PAGE_MIN_SIZE)
            .map(|p| p.saturating_mul(PAGE_MIN_SIZE))
            .unwrap_or(CATALOG_MAX_LENGTH)
            .min(CATALOG_MAX_LENGTH);
        if new_cap < min_new {
            return Err(ArchiveError::Protocol {
                code: ArchiveErrorCode::StorageSpace,
                correlation_id: -1,
                relevant_id: -1,
                message: "archive catalog maximum capacity reached".into(),
            });
        }
        let file = open_nofollow_regular(&self.catalog_path, true, true)?;
        let current_len = file.metadata()?.len();
        if current_len < new_cap as u64 {
            preallocate_zeroed_range(&file, current_len, new_cap as u64)?;
            file.sync_all()?;
        }
        let new_mapped = MappedFile::map_file(&file, self.catalog_path.clone(), false)?;
        if new_mapped.len() < new_cap
            || new_mapped.len() > CATALOG_MAX_LENGTH
            || i32::try_from(new_mapped.len()).is_err()
        {
            return Err(ArchiveError::Configuration(format!(
                "grown archive catalog size {} out of bounds (expected >= {new_cap}, <= i32::MAX)",
                new_mapped.len()
            )));
        }
        let actual_cap = new_mapped.len();
        self.mapped = Some(new_mapped);
        self.capacity = actual_cap;
        Ok(())
    }

    fn build_index_and_recover(&mut self, read_only: bool) -> Result<()> {
        let mut off = CatalogHeader::BLOCK_LENGTH;
        let mut unstopped: Vec<i64> = Vec::new();
        let mut max_id_plus_one = self.next_recording_id;

        while off.checked_add(DESCRIPTOR_HEADER_LENGTH).is_some_and(|e| e <= self.capacity) {
            let buf = self.mapped_buf();
            let state_raw = buf.get_int_acquire(off + 4);
            let mut hdr_bytes = [0u8; DESCRIPTOR_HEADER_LENGTH];
            read_atomic_bytes(&buf, off, &mut hdr_bytes)?;
            hdr_bytes[4..8].copy_from_slice(&state_raw.to_le_bytes());
            let dh = RecordingDescriptorHeader::decode(&hdr_bytes)?;
            if dh.length == 0 {
                break;
            }
            if dh.length < 0 {
                return Err(ArchiveError::Codec(format!(
                    "negative catalog descriptor length={} at offset={off}",
                    dh.length
                )));
            }
            let body_len = dh.length as usize;
            let frame_len = checked_frame_len(body_len, self.alignment).ok_or_else(|| {
                ArchiveError::Codec(format!(
                    "catalog frame length overflow for body_len={body_len} at offset={off}"
                ))
            })?;
            let next_off = off.checked_add(frame_len).ok_or_else(|| {
                ArchiveError::Codec(format!(
                    "catalog offset overflow at offset={off} frame_len={frame_len}"
                ))
            })?;
            if next_off > self.capacity {
                return Err(ArchiveError::Codec(format!(
                    "catalog descriptor at offset={off} frame_len={frame_len} exceeds capacity={}",
                    self.capacity
                )));
            }

            if dh.state == RecordingState::Invalid {
                off = next_off;
                continue;
            }

            let mut body_bytes = vec![0u8; body_len];
            read_atomic_bytes(&buf, off + DESCRIPTOR_HEADER_LENGTH, &mut body_bytes)?;

            if dh.state == RecordingState::Deleted {
                if let Ok(desc) = RecordingDescriptor::decode_body(
                    &body_bytes,
                    RecordingDescriptor::BLOCK_LENGTH as usize,
                ) {
                    max_id_plus_one = max_id_plus_one.max(desc.recording_id.saturating_add(1));
                }
                off = next_off;
                continue;
            }

            let desc = RecordingDescriptor::decode_body(
                &body_bytes,
                RecordingDescriptor::BLOCK_LENGTH as usize,
            )?;

            if let Some(cs) = &self.checksum {
                let actual = cs.compute(&body_bytes);
                if dh.checksum != 0 && dh.checksum != actual {
                    return Err(ArchiveError::ChecksumMismatch {
                        position: off as i64,
                        expected: dh.checksum,
                        actual,
                    });
                }
            }

            if let Some(prev_off) = self.index.get(desc.recording_id) {
                if !read_only {
                    self.mapped_buf()
                        .put_int_release(prev_off as usize + 4, RecordingState::Deleted as i32);
                }
            } else {
                self.ordered_ids.push(desc.recording_id);
            }
            self.index.put(desc.recording_id, off as i64);
            max_id_plus_one = max_id_plus_one.max(desc.recording_id.saturating_add(1));
            if desc.stop_position == NULL_POSITION && !read_only {
                unstopped.push(desc.recording_id);
            }
            off = next_off;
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
        self.ensure_writable()?;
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
        let body_len_i32 = i32::try_from(body_len).map_err(|_| {
            ArchiveError::Codec("recording descriptor exceeds i32 length".into())
        })?;
        let frame_len = checked_frame_len(body_len, self.alignment)
            .ok_or_else(|| ArchiveError::Codec("recording descriptor frame overflow".into()))?;

        if self
            .next_descriptor_offset
            .checked_add(frame_len)
            .is_none_or(|end| end > self.capacity)
        {
            self.grow_catalog(frame_len)?;
        }

        let offset = self.next_descriptor_offset;
        let new_end = offset + frame_len;
        let buf = self.mapped_buf();
        buf.set_memory(offset, frame_len, 0);
        buf.put_bytes(offset + DESCRIPTOR_HEADER_LENGTH, &body);

        let cs = self.checksum.as_ref().map(|c| c.compute(&body)).unwrap_or(0);
        let mut hdr_bytes = [0u8; DESCRIPTOR_HEADER_LENGTH];
        RecordingDescriptorHeader {
            length: body_len_i32,
            state: RecordingState::Invalid,
            checksum: cs,
        }
        .encode_into(&mut hdr_bytes);
        buf.put_bytes(offset + 4, &hdr_bytes[4..]);
        buf.put_int_release(offset, body_len_i32);
        self.next_descriptor_offset = new_end;
        self.sync_range_if_configured(new_end)?;
        buf.put_int_release(offset + 4, RecordingState::Valid as i32);

        self.next_recording_id = recording_id + 1;
        self.index.put(recording_id, offset as i64);
        self.ordered_ids.push(recording_id);

        self.write_catalog_header()?;
        self.sync_if_configured()?;

        Ok(recording_id)
    }

    pub fn recording_descriptor(&self, recording_id: i64) -> Result<Option<RecordingDescriptor>> {
        let Some(offset_i64) = self.index.get(recording_id) else {
            return Ok(None);
        };
        let offset = usize::try_from(offset_i64)
            .map_err(|_| ArchiveError::Codec("negative catalog offset".into()))?;
        let buf = self.mapped_buf();
        let state_raw = buf.get_int_acquire(offset + 4);
        let mut hdr_bytes = [0u8; DESCRIPTOR_HEADER_LENGTH];
        read_atomic_bytes(&buf, offset, &mut hdr_bytes)?;
        hdr_bytes[4..8].copy_from_slice(&state_raw.to_le_bytes());
        let dh = RecordingDescriptorHeader::decode(&hdr_bytes)?;
        if dh.state != RecordingState::Valid || dh.length <= 0 {
            return Ok(None);
        }
        let mut body_bytes = vec![0u8; dh.length as usize];
        read_atomic_bytes(&buf, offset + DESCRIPTOR_HEADER_LENGTH, &mut body_bytes)?;
        let desc = RecordingDescriptor::decode_body(
            &body_bytes,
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

    /// Returns `true` if any valid catalog entry records a non-zero descriptor checksum.
    pub fn has_checksums(&self) -> Result<bool> {
        let buf = self.mapped_buf();
        for &id in &self.ordered_ids {
            let Some(offset_i64) = self.index.get(id) else {
                continue;
            };
            let off = usize::try_from(offset_i64)
                .map_err(|_| ArchiveError::Codec("negative catalog offset".into()))?;
            let state_raw = buf.get_int_acquire(off + 4);
            let mut hdr_bytes = [0u8; DESCRIPTOR_HEADER_LENGTH];
            read_atomic_bytes(&buf, off, &mut hdr_bytes)?;
            hdr_bytes[4..8].copy_from_slice(&state_raw.to_le_bytes());
            let dh = RecordingDescriptorHeader::decode(&hdr_bytes)?;
            if dh.state == RecordingState::Valid && dh.checksum != 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn recompute_entry_checksum(&mut self, offset: usize) -> Result<()> {
        self.ensure_writable()?;
        if let Some(cs) = &self.checksum {
            let buf = self.mapped_buf();
            let mut hdr_bytes = [0u8; DESCRIPTOR_HEADER_LENGTH];
            read_atomic_bytes(&buf, offset, &mut hdr_bytes)?;
            let dh = RecordingDescriptorHeader::decode(&hdr_bytes)?;
            if dh.length <= 0 {
                return Err(ArchiveError::Codec(format!(
                    "invalid descriptor length={} at offset={offset}",
                    dh.length
                )));
            }
            let mut body_bytes = vec![0u8; dh.length as usize];
            read_atomic_bytes(&buf, offset + DESCRIPTOR_HEADER_LENGTH, &mut body_bytes)?;
            let sum = cs.compute(&body_bytes);
            buf.put_int_release(offset + 8, sum);
        }
        Ok(())
    }

    pub fn recording_stopped(
        &mut self,
        recording_id: i64,
        stop_position: i64,
        stop_timestamp_ms: i64,
    ) -> Result<()> {
        self.ensure_writable()?;
        let Some(offset_i64) = self.index.get(recording_id) else {
            return Err(unknown_recording_err(recording_id));
        };
        let offset = offset_i64 as usize;
        let buf = self.mapped_buf();
        let body_off = offset + DESCRIPTOR_HEADER_LENGTH;
        buf.put_long_release(body_off + 32, stop_timestamp_ms);
        buf.put_long_release(body_off + 48, stop_position);
        self.recompute_entry_checksum(offset)?;
        self.sync_if_configured()?;
        Ok(())
    }

    pub fn update_stop_position(&mut self, recording_id: i64, stop_position: i64) -> Result<()> {
        self.ensure_writable()?;
        let Some(offset_i64) = self.index.get(recording_id) else {
            return Err(unknown_recording_err(recording_id));
        };
        let offset = offset_i64 as usize;
        let buf = self.mapped_buf();
        buf.put_long_release(offset + DESCRIPTOR_HEADER_LENGTH + 48, stop_position);
        self.recompute_entry_checksum(offset)?;
        self.sync_if_configured()?;
        Ok(())
    }

    pub fn update_start_position(&mut self, recording_id: i64, start_position: i64) -> Result<()> {
        self.ensure_writable()?;
        let Some(offset_i64) = self.index.get(recording_id) else {
            return Err(unknown_recording_err(recording_id));
        };
        let offset = offset_i64 as usize;
        let buf = self.mapped_buf();
        buf.put_long_release(offset + DESCRIPTOR_HEADER_LENGTH + 40, start_position);
        self.recompute_entry_checksum(offset)?;
        self.sync_if_configured()?;
        Ok(())
    }

    pub fn extend_recording(
        &mut self,
        recording_id: i64,
        session_id: i32,
        mtu_length: i32,
    ) -> Result<()> {
        self.ensure_writable()?;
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
        self.sync_if_configured()?;
        Ok(())
    }

    pub fn change_state(&mut self, recording_id: i64, state: RecordingState) -> Result<()> {
        self.ensure_writable()?;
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
        self.sync_if_configured()?;
        Ok(())
    }

    pub fn update_channel(
        &mut self,
        recording_id: i64,
        new_stripped_channel: &str,
        new_original_channel: &str,
    ) -> Result<()> {
        self.ensure_writable()?;
        let Some(offset_i64) = self.index.get(recording_id) else {
            return Err(unknown_recording_err(recording_id));
        };
        let offset = offset_i64 as usize;
        let mut desc = self
            .recording_descriptor(recording_id)?
            .ok_or_else(|| unknown_recording_err(recording_id))?;

        desc.stripped_channel = new_stripped_channel.to_string();
        desc.original_channel = new_original_channel.to_string();
        let mut new_body = Vec::with_capacity(desc.encoded_body_length());
        desc.encode_body_into(&mut new_body);
        let new_body_len = i32::try_from(new_body.len()).map_err(|_| {
            ArchiveError::Codec("updated recording descriptor exceeds i32 length".into())
        })?;
        let new_frame_len = checked_frame_len(new_body.len(), self.alignment)
            .ok_or_else(|| ArchiveError::Codec("updated descriptor frame overflow".into()))?;

        // Crash-safe append-then-tombstone: never mutate/zero the live slot in place.
        if self
            .next_descriptor_offset
            .checked_add(new_frame_len)
            .is_none_or(|end| end > self.capacity)
        {
            self.grow_catalog(new_frame_len)?;
        }
        let new_offset = self.next_descriptor_offset;
        let new_end = new_offset + new_frame_len;
        let buf = self.mapped_buf();
        buf.set_memory(new_offset, new_frame_len, 0);
        buf.put_bytes(new_offset + DESCRIPTOR_HEADER_LENGTH, &new_body);

        let cs = self.checksum.as_ref().map(|c| c.compute(&new_body)).unwrap_or(0);
        let mut hdr_bytes = [0u8; DESCRIPTOR_HEADER_LENGTH];
        RecordingDescriptorHeader {
            length: new_body_len,
            state: RecordingState::Invalid,
            checksum: cs,
        }
        .encode_into(&mut hdr_bytes);
        buf.put_bytes(new_offset + 4, &hdr_bytes[4..]);
        buf.put_int_release(new_offset, new_body_len);
        self.next_descriptor_offset = new_end;
        self.sync_range_if_configured(new_end)?;
        buf.put_int_release(new_offset + 4, RecordingState::Valid as i32);
        self.sync_if_configured()?;

        buf.put_int_release(offset + 4, RecordingState::Deleted as i32);
        self.index.put(recording_id, new_offset as i64);
        self.sync_if_configured()?;
        Ok(())
    }

    /// Rewrites `archive.catalog` to remove deleted/superseded entries, returning reclaimed slot count.
    pub fn compact(&mut self) -> Result<usize> {
        self.ensure_writable()?;
        let mut total_slots = 0usize;
        let mut off = CatalogHeader::BLOCK_LENGTH;
        let buf = self.mapped_buf();
        while off
            .checked_add(DESCRIPTOR_HEADER_LENGTH)
            .is_some_and(|e| e <= self.next_descriptor_offset)
        {
            let mut hdr_bytes = [0u8; DESCRIPTOR_HEADER_LENGTH];
            read_atomic_bytes(&buf, off, &mut hdr_bytes)?;
            let dh = RecordingDescriptorHeader::decode(&hdr_bytes)?;
            if dh.length <= 0 {
                break;
            }
            let Some(frame_len) = checked_frame_len(dh.length as usize, self.alignment) else {
                break;
            };
            let Some(next_off) = off.checked_add(frame_len) else {
                break;
            };
            if next_off > self.capacity {
                break;
            }
            total_slots += 1;
            off = next_off;
        }

        let mut bodies = Vec::with_capacity(self.ordered_ids.len());
        let mut needed = CatalogHeader::BLOCK_LENGTH;
        for &id in &self.ordered_ids {
            if let Some(desc) = self.recording_descriptor(id)? {
                let mut body = Vec::with_capacity(desc.encoded_body_length());
                desc.encode_body_into(&mut body);
                let frame_len = checked_frame_len(body.len(), self.alignment).ok_or_else(|| {
                    ArchiveError::Codec("compact descriptor frame overflow".into())
                })?;
                needed = needed.checked_add(frame_len).ok_or_else(|| {
                    ArchiveError::Protocol {
                        code: ArchiveErrorCode::StorageSpace,
                        correlation_id: -1,
                        relevant_id: id,
                        message: "compacted catalog size overflow".into(),
                    }
                })?;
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
            let frame_len = checked_frame_len(body.len(), self.alignment)
                .ok_or_else(|| ArchiveError::Codec("compact descriptor frame overflow".into()))?;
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

        let tmp_path = self.archive_dir.join(format!(
            ".{CATALOG_FILE_NAME}.tmp.{:016x}{:016x}",
            crypto_random_u64(),
            crypto_random_u64()
        ));
        let tmp_file = create_new_nofollow(&tmp_path, true, true, None)?;
        let write_res: Result<()> = (|| {
            let mut f = &tmp_file;
            f.write_all(&compacted)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            drop(tmp_file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }

        // Drop old mapping before atomic replace; restore if replace/remap fails.
        let old_mapped = self.mapped.take();
        #[cfg(windows)]
        let new_mapped = {
            drop(tmp_file);
            drop(old_mapped);
            if let Err(e) = std::fs::rename(&tmp_path, &self.catalog_path) {
                let _ = std::fs::remove_file(&tmp_path);
                self.mapped = MappedFile::map_existing(&self.catalog_path, false).ok();
                return Err(e.into());
            }
            MappedFile::map_existing(&self.catalog_path, false)?
        };
        #[cfg(not(windows))]
        let new_mapped = {
            let mapped = match MappedFile::map_file(&tmp_file, self.catalog_path.clone(), false) {
                Ok(m) if m.len() >= new_cap && m.len() <= CATALOG_MAX_LENGTH && i32::try_from(m.len()).is_ok() => m,
                Ok(m) => {
                    let bad_len = m.len();
                    drop(m);
                    drop(tmp_file);
                    let _ = std::fs::remove_file(&tmp_path);
                    self.mapped = old_mapped;
                    return Err(ArchiveError::Configuration(format!(
                        "compacted archive catalog size {bad_len} out of bounds (expected >= {new_cap}, <= i32::MAX)",
                    )));
                }
                Err(e) => {
                    drop(tmp_file);
                    let _ = std::fs::remove_file(&tmp_path);
                    self.mapped = old_mapped;
                    return Err(e.into());
                }
            };
            if let Err(e) = std::fs::rename(&tmp_path, &self.catalog_path) {
                drop(mapped);
                drop(tmp_file);
                let _ = std::fs::remove_file(&tmp_path);
                self.mapped = old_mapped;
                return Err(e.into());
            }
            drop(tmp_file);
            drop(old_mapped);
            mapped
        };
        if new_mapped.len() < new_cap {
            return Err(ArchiveError::Configuration(format!(
                "compacted archive catalog shorter than expected ({} < {new_cap})",
                new_mapped.len()
            )));
        }
        self.mapped = Some(new_mapped);
        self.capacity = new_cap;
        self.index.clear();
        self.ordered_ids.clear();
        self.next_descriptor_offset = CatalogHeader::BLOCK_LENGTH;
        self.build_index_and_recover(true)?;
        if self.file_sync_level > 1 {
            sync_dir(&self.archive_dir)?;
        }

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
            let off = usize::try_from(offset_i64)
                .map_err(|_| ArchiveError::Codec("negative catalog offset".into()))?;
            let state_raw = buf.get_int_acquire(off + 4);
            let mut hdr_bytes = [0u8; DESCRIPTOR_HEADER_LENGTH];
            read_atomic_bytes(&buf, off, &mut hdr_bytes)?;
            hdr_bytes[4..8].copy_from_slice(&state_raw.to_le_bytes());
            let dh = RecordingDescriptorHeader::decode(&hdr_bytes)?;
            if dh.length <= 0 {
                return Err(ArchiveError::Codec(format!(
                    "invalid descriptor length={} for recordingId={id}",
                    dh.length
                )));
            }
            let mut body_bytes = vec![0u8; dh.length as usize];
            read_atomic_bytes(&buf, off + DESCRIPTOR_HEADER_LENGTH, &mut body_bytes)?;
            if let Some(cs) = &self.checksum {
                if dh.checksum != 0 {
                    let actual = cs.compute(&body_bytes);
                    if dh.checksum != actual {
                        report.errors.push(format!(
                            "recordingId={id}: catalog checksum mismatch expected={:#x} actual={actual:#x}",
                            dh.checksum
                        ));
                    }
                }
            }
            let desc = RecordingDescriptor::decode_body(
                &body_bytes,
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
                if let Err(err) =
                    verify_segment_file(&desc, seg_base, &seg_path, self.checksum.as_deref())
                {
                    report.errors.push(err);
                }
            }
        }
        Ok(report)
    }

    /// Truncates a stopped recording's segments and catalog `stop_position` offline.
    pub fn truncate_recording_offline(&mut self, recording_id: i64, position: i64) -> Result<i64> {
        self.ensure_writable()?;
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

        let segs = list_segment_files(&self.archive_dir, recording_id)?;
        // Persist catalog truncation boundary BEFORE mutating/deleting segment files.
        self.update_stop_position(recording_id, position)?;

        let mut deleted = 0i64;
        for (seg_base, path) in segs {
            if seg_base > target_seg_base
                || (seg_base == target_seg_base && seg_offset == 0 && position == desc.start_position)
            {
                std::fs::remove_file(&path)?;
                deleted += 1;
            } else if seg_base == target_seg_base && seg_offset < seg_len {
                let mut f = open_nofollow_regular(&path, false, true)?;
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
            sync_dir(&self.archive_dir)?;
        }
        Ok(deleted)
    }

    /// Migrates contiguous closed segments from `src_recording_id` to `dst_recording_id` offline.
    pub fn migrate_segments_offline(
        &mut self,
        src_recording_id: i64,
        dst_recording_id: i64,
    ) -> Result<i64> {
        self.ensure_writable()?;
        let src_desc = self
            .recording_descriptor(src_recording_id)?
            .ok_or_else(|| unknown_recording_err(src_recording_id))?;
        let dst_desc = self
            .recording_descriptor(dst_recording_id)?
            .ok_or_else(|| unknown_recording_err(dst_recording_id))?;

        if src_desc.term_buffer_length <= 0
            || src_desc.segment_file_length <= 0
            || src_desc.term_buffer_length != dst_desc.term_buffer_length
            || src_desc.segment_file_length != dst_desc.segment_file_length
            || src_desc.initial_term_id != dst_desc.initial_term_id
            || src_desc.stop_position == NULL_POSITION
            || dst_desc.stop_position == NULL_POSITION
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

        let term_len = src_desc.term_buffer_length as usize;
        let seg_len = src_desc.segment_file_length as usize;
        if segment_file_base_position(src_desc.start_position, dst_desc.start_position, term_len, seg_len)
            != dst_desc.start_position
        {
            return Err(ArchiveError::Protocol {
                code: ArchiveErrorCode::InvalidExtension,
                correlation_id: -1,
                relevant_id: dst_recording_id,
                message: "src and dst boundary is not aligned to a segment file base position"
                    .into(),
            });
        }

        let src_start_seg_base = segment_file_base_position(
            src_desc.start_position,
            src_desc.start_position,
            term_len,
            seg_len,
        );
        let candidates: Vec<(PathBuf, PathBuf)> =
            list_segment_files(&self.archive_dir, src_recording_id)?
                .into_iter()
                .filter(|(seg_base, _)| {
                    *seg_base >= src_start_seg_base && *seg_base < dst_desc.start_position
                })
                .map(|(seg_base, src_path)| {
                    let dst_path = self
                        .archive_dir
                        .join(segment_file_name(dst_recording_id, seg_base));
                    (src_path, dst_path)
                })
                .collect();

        for (_, dst_path) in &candidates {
            if dst_path.exists() {
                return Err(ArchiveError::Protocol {
                    code: ArchiveErrorCode::InvalidExtension,
                    correlation_id: -1,
                    relevant_id: dst_recording_id,
                    message: format!("destination segment already exists: {}", dst_path.display()),
                });
            }
        }

        let mut migrated = 0i64;
        let mut renamed: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(candidates.len());
        for (src_path, dst_path) in candidates {
            if let Err(e) = std::fs::rename(&src_path, &dst_path) {
                for (s, d) in renamed.into_iter().rev() {
                    let _ = std::fs::rename(&d, &s);
                }
                return Err(ArchiveError::Io(e));
            }
            renamed.push((src_path, dst_path));
            migrated += 1;
        }
        if migrated > 0 && self.file_sync_level > 1 {
            if let Err(e) = sync_dir(&self.archive_dir) {
                for (s, d) in renamed.into_iter().rev() {
                    let _ = std::fs::rename(&d, &s);
                }
                return Err(e);
            }
        }

        if src_desc.start_position < dst_desc.start_position {
            if let Err(e) =
                self.update_start_position(dst_recording_id, src_desc.start_position)
            {
                let _ = self.update_start_position(dst_recording_id, dst_desc.start_position);
                for (s, d) in renamed.into_iter().rev() {
                    let _ = std::fs::rename(&d, &s);
                }
                return Err(e);
            }
        }
        if let Err(e) = self.update_start_position(src_recording_id, src_desc.stop_position) {
            if src_desc.start_position < dst_desc.start_position {
                let _ = self.update_start_position(dst_recording_id, dst_desc.start_position);
            }
            for (s, d) in renamed.into_iter().rev() {
                let _ = std::fs::rename(&d, &s);
            }
            return Err(e);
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

fn validate_alignment(raw: i32) -> Result<usize> {
    if raw < DEFAULT_ALIGNMENT as i32 {
        return Err(ArchiveError::Configuration(format!(
            "invalid catalog alignment={raw}"
        )));
    }
    let align_usize = raw as usize;
    if !align_usize.is_power_of_two() {
        return Err(ArchiveError::Configuration(format!(
            "catalog alignment={raw} must be a power of two"
        )));
    }
    Ok(align_usize)
}

#[inline]
fn checked_frame_len(body_len: usize, alignment: usize) -> Option<usize> {
    let total = DESCRIPTOR_HEADER_LENGTH.checked_add(body_len)?;
    let aligned = total.checked_add(alignment - 1)? & !(alignment - 1);
    (aligned >= total && aligned > 0).then_some(aligned)
}

#[inline]
fn read_atomic_bytes(buf: &AtomicBuffer, offset: usize, dst: &mut [u8]) -> Result<()> {
    if offset
        .checked_add(dst.len())
        .is_none_or(|end| end > buf.len())
    {
        return Err(ArchiveError::Codec(format!(
            "catalog read out of bounds: offset={offset} len={} capacity={}",
            dst.len(),
            buf.len()
        )));
    }
    buf.get_bytes_relaxed(offset, dst);
    Ok(())
}

#[inline]
fn checked_segment_aligned(flen: i32) -> Option<usize> {
    let flen_u = usize::try_from(flen).ok()?;
    if flen_u < DATA_HEADER_LENGTH {
        return None;
    }
    let aligned = flen_u.checked_add(FRAME_ALIGNMENT - 1)? & !(FRAME_ALIGNMENT - 1);
    (aligned >= flen_u).then_some(aligned)
}

pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    let d = std::fs::File::open(dir)?;
    d.sync_all()?;
    Ok(())
}

fn verify_segment_file(
    desc: &RecordingDescriptor,
    seg_base: i64,
    seg_path: &Path,
    checksum: Option<&dyn Checksum>,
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
    let mut hdr = [0u8; DATA_HEADER_LENGTH];
    let mut payload_buf = Vec::new();
    while pos.checked_add(DATA_HEADER_LENGTH).is_some_and(|e| e <= end_limit) {
        read_exact_at(&file, &mut hdr, pos as u64)
            .map_err(|e| format!("recordingId={} read {}@{pos}: {e}", desc.recording_id, seg_path.display()))?;
        let ab = unsafe { AtomicBuffer::from_slice(&hdr) };
        let flen = frame_length(ab, 0);
        if flen == 0 {
            break;
        }
        let Some(aligned) = checked_segment_aligned(flen) else {
            return Err(format!(
                "recordingId={} invalid frame length {flen} in {}@{pos}",
                desc.recording_id,
                seg_path.display()
            ));
        };
        let htype = frame_type(ab, 0);
        if htype != HDR_TYPE_DATA && htype != HDR_TYPE_PAD {
            return Err(format!(
                "recordingId={} invalid frame type {htype} in {}@{pos}",
                desc.recording_id,
                seg_path.display()
            ));
        }
        let Some(frame_end) = pos.checked_add(aligned) else {
            return Err(format!(
                "recordingId={} frame offset overflow len={aligned} in {}@{pos}",
                desc.recording_id,
                seg_path.display()
            ));
        };
        if frame_end > end_limit {
            return Err(format!(
                "recordingId={} truncated frame len={aligned} in {}@{pos} (end={end_limit})",
                desc.recording_id,
                seg_path.display()
            ));
        }
        if htype == HDR_TYPE_DATA {
            if let Some(cs) = checksum {
                let stored = i32::from_le_bytes(
                    hdr[DATA_SESSION_ID_FIELD_OFFSET..DATA_SESSION_ID_FIELD_OFFSET + 4]
                        .try_into()
                        .unwrap(),
                );
                let payload_len = aligned - DATA_HEADER_LENGTH;
                payload_buf.resize(payload_len, 0);
                read_exact_at(
                    &file,
                    &mut payload_buf[..payload_len],
                    (pos + DATA_HEADER_LENGTH) as u64,
                )
                .map_err(|e| {
                    format!(
                        "recordingId={} payload read {}@{pos}: {e}",
                        desc.recording_id,
                        seg_path.display()
                    )
                })?;
                let actual = cs.compute(&payload_buf[..payload_len]);
                if stored != actual {
                    return Err(format!(
                        "recordingId={} segment checksum mismatch {}@{pos}: expected={stored:#x} actual={actual:#x}",
                        desc.recording_id,
                        seg_path.display()
                    ));
                }
            }
        }
        pos = frame_end;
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
    'scan: while pos.checked_add(DATA_HEADER_LENGTH).is_some_and(|e| e <= file_len) {
        let chunk_len = (file_len - pos).min(scan_buf.len());
        read_exact_at(&file, &mut scan_buf[..chunk_len], pos as u64)?;
        let mut local_off = 0usize;
        while local_off + DATA_HEADER_LENGTH <= chunk_len {
            let ab = unsafe {
                AtomicBuffer::from_slice(&scan_buf[local_off..local_off + DATA_HEADER_LENGTH])
            };
            let flen = frame_length(ab, 0);
            let Some(aligned) = checked_segment_aligned(flen) else {
                break 'scan;
            };
            let htype = frame_type(ab, 0);
            if htype != HDR_TYPE_DATA && htype != HDR_TYPE_PAD {
                break 'scan;
            }
            if pos.checked_add(aligned).is_none_or(|end| end > file_len) {
                break 'scan;
            }
            pos += aligned;
            local_off += aligned;
        }
    }

    Ok(*base_pos + pos as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::checksum_by_name;
    use aeron_common::clock::SystemEpochClock;
    use aeron_common::protocol::CURRENT_VERSION;
    use std::fs::OpenOptions;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(name: &str) -> Self {
            let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "aeron_archive_catalog_test_{name}_{}_{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn read_only_catalog_rejects_mutations_and_reports_checksums() {
        let dir = TempDir::new("ro");
        let cs = checksum_by_name("crc32").unwrap();
        let id = {
            let mut cat = Catalog::open(
                &dir.0,
                DEFAULT_CATALOG_CAPACITY,
                0,
                Some(cs.clone()),
                Arc::new(SystemEpochClock),
            )
            .unwrap();
            cat.add_new_recording(
                0,
                128,
                10,
                20,
                1,
                65536,
                65536,
                1408,
                1,
                1001,
                "aeron:ipc",
                "aeron:ipc",
                "local",
            )
            .unwrap()
        };

        let mut ro = Catalog::open_read_only_with_checksum(&dir.0, Some(cs)).unwrap();
        assert!(ro.has_checksums().unwrap());
        assert!(matches!(
            ro.update_stop_position(id, 64),
            Err(ArchiveError::Configuration(_))
        ));
        assert!(matches!(ro.compact(), Err(ArchiveError::Configuration(_))));
        assert_eq!(ro.recording_descriptor(id).unwrap().unwrap().stop_position, 128);
    }

    #[test]
    fn invalid_alignment_and_crashed_invalid_update_channel_are_handled() {
        let dir = TempDir::new("align_recover");
        let id = {
            let mut cat = Catalog::open(
                &dir.0,
                DEFAULT_CATALOG_CAPACITY,
                0,
                None,
                Arc::new(SystemEpochClock),
            )
            .unwrap();
            cat.add_new_recording(
                0,
                256,
                10,
                20,
                1,
                65536,
                65536,
                1408,
                1,
                1001,
                "aeron:udp?endpoint=localhost:1",
                "aeron:udp?endpoint=localhost:1",
                "local",
            )
            .unwrap()
        };

        // Simulate crash mid update_channel after writing an Invalid replacement slot.
        {
            let cat = Catalog::open(
                &dir.0,
                DEFAULT_CATALOG_CAPACITY,
                0,
                None,
                Arc::new(SystemEpochClock),
            )
            .unwrap();
            let off = cat.next_descriptor_offset;
            let mut d = cat.recording_descriptor(id).unwrap().unwrap();
            d.stripped_channel = "aeron:udp?endpoint=localhost:2".to_string();
            let mut body = Vec::new();
            d.encode_body_into(&mut body);
            let mut hdr = [0u8; DESCRIPTOR_HEADER_LENGTH];
            RecordingDescriptorHeader {
                length: body.len() as i32,
                state: RecordingState::Invalid,
                checksum: 0,
            }
            .encode_into(&mut hdr);
            let buf = cat.mapped_buf();
            buf.put_bytes(off, &hdr);
            buf.put_bytes(off + DESCRIPTOR_HEADER_LENGTH, &body);
        }

        let reopened = Catalog::open_read_only(&dir.0).unwrap();
        let desc = reopened.recording_descriptor(id).unwrap().unwrap();
        assert_eq!(desc.stripped_channel, "aeron:udp?endpoint=localhost:1");

        // Corrupt CatalogHeader.alignment in place to non-power-of-two (96) and negative (-64).
        let cat_path = dir.0.join(CATALOG_FILE_NAME);
        for bad_align in [96i32, -64i32] {
            let f = OpenOptions::new().write(true).open(&cat_path).unwrap();
            aeron_common::mapped_file::write_all_at(&f, &bad_align.to_le_bytes(), 16).unwrap();
            f.sync_all().unwrap();
            assert!(matches!(
                Catalog::open_read_only(&dir.0),
                Err(ArchiveError::Configuration(_))
            ));
        }
    }

    #[test]
    fn verify_detects_segment_payload_corruption_and_migration_validates_alignment() {
        let dir = TempDir::new("verify_migrate");
        let cs = checksum_by_name("crc32").unwrap();
        let mut cat = Catalog::open(
            &dir.0,
            DEFAULT_CATALOG_CAPACITY,
            0,
            Some(cs.clone()),
            Arc::new(SystemEpochClock),
        )
        .unwrap();

        let seg_len = 65536i32;
        let term_len = 65536i32;
        let src_id = cat
            .add_new_recording(
                1024,
                seg_len as i64,
                1,
                2,
                1,
                seg_len,
                term_len,
                1408,
                1,
                1001,
                "aeron:ipc",
                "aeron:ipc",
                "local",
            )
            .unwrap();
        let dst_id = cat
            .add_new_recording(
                seg_len as i64,
                (seg_len * 2) as i64,
                1,
                2,
                1,
                seg_len,
                term_len,
                1408,
                1,
                1001,
                "aeron:ipc",
                "aeron:ipc",
                "local",
            )
            .unwrap();

        let payload = b"integrity-check-payload";
        let aligned = align(DATA_HEADER_LENGTH + payload.len(), FRAME_ALIGNMENT);
        let mut frame = vec![0u8; aligned];
        frame[0..4].copy_from_slice(&((DATA_HEADER_LENGTH + payload.len()) as i32).to_le_bytes());
        frame[4] = CURRENT_VERSION as u8;
        frame[6..8].copy_from_slice(&(HDR_TYPE_DATA as u16).to_le_bytes());
        frame[DATA_HEADER_LENGTH..DATA_HEADER_LENGTH + payload.len()].copy_from_slice(payload);
        let sum = cs.compute(&frame[DATA_HEADER_LENGTH..]);
        frame[DATA_SESSION_ID_FIELD_OFFSET..DATA_SESSION_ID_FIELD_OFFSET + 4]
            .copy_from_slice(&sum.to_le_bytes());

        let src_seg = dir.0.join(segment_file_name(src_id, 0));
        std::fs::write(&src_seg, vec![0u8; seg_len as usize]).unwrap();
        let src_file = OpenOptions::new().write(true).open(&src_seg).unwrap();
        aeron_common::mapped_file::write_all_at(&src_file, &frame, 1024).unwrap();

        assert!(cat.verify(Some(src_id)).unwrap().errors.is_empty());

        // Flip a payload byte: verify() must catch the payload CRC mismatch.
        let src_file = OpenOptions::new().write(true).open(&src_seg).unwrap();
        aeron_common::mapped_file::write_all_at(&src_file, b"X", (1024 + DATA_HEADER_LENGTH) as u64)
            .unwrap();
        let bad_report = cat.verify(Some(src_id)).unwrap();
        assert!(
            bad_report
                .errors
                .iter()
                .any(|e| e.contains("segment checksum mismatch")),
            "expected segment checksum error, got {:?}",
            bad_report.errors
        );

        // Migrate mid-segment src [1024..65536] into dst [65536..131072].
        let migrated = cat.migrate_segments_offline(src_id, dst_id).unwrap();
        assert_eq!(migrated, 1);
        assert!(!src_seg.exists());
        assert!(dir.0.join(segment_file_name(dst_id, 0)).exists());
        assert_eq!(cat.recording_descriptor(dst_id).unwrap().unwrap().start_position, 1024);

        // Unaligned boundary must be rejected without overwriting destination segments.
        let unaligned_src = cat
            .add_new_recording(
                0,
                4096,
                1,
                2,
                1,
                seg_len,
                term_len,
                1408,
                1,
                1001,
                "aeron:ipc",
                "aeron:ipc",
                "local",
            )
            .unwrap();
        let unaligned_dst = cat
            .add_new_recording(
                4096,
                8192,
                1,
                2,
                1,
                seg_len,
                term_len,
                1408,
                1,
                1001,
                "aeron:ipc",
                "aeron:ipc",
                "local",
            )
            .unwrap();
        assert!(cat
            .migrate_segments_offline(unaligned_src, unaligned_dst)
            .is_err());
    }
}
