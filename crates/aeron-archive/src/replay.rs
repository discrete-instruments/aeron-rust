use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aeron_client::ExclusivePublication;
use aeron_common::bitutil::align;
use aeron_common::channel_uri::{ChannelUri, EOS_PARAM_NAME};
use aeron_common::clock::{EpochClock, NanoClock};
use aeron_common::concurrent::counters::CountersReader;
use aeron_common::concurrent::{AtomicBuffer, AtomicCounter};
use aeron_common::error::OfferError;
use aeron_common::logbuffer::frame_descriptor::frame_length;
use aeron_common::mapped_file::read_at;
use aeron_common::protocol::{
    frame_type, DATA_HEADER_LENGTH, DATA_SESSION_ID_FIELD_OFFSET, DATA_STREAM_ID_FIELD_OFFSET,
    FRAME_ALIGNMENT, HDR_TYPE_DATA, HDR_TYPE_PAD,
};

use crate::catalog::{segment_file_base_position, segment_file_name};
use crate::checksum::Checksum;
use crate::codecs::RecordingDescriptor;
use crate::error::{ArchiveError, ArchiveErrorCode, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayState {
    Init,
    Replay,
    Inactive,
    Done,
}

/// Streams recorded frames from disk segments into an `ExclusivePublication` via `offer_block`.
pub struct ReplaySession {
    pub replay_session_id: i64,
    pub correlation_id: i64,
    pub control_session_id: i64,
    pub recording_id: i64,
    pub start_position: i64,
    pub replay_position: i64,
    pub stop_position: i64,
    pub replay_limit: i64,
    pub is_live: bool,
    pub is_empty_replay: bool,
    pub rec_pos_counter_id: Option<i32>,
    pub limit_counter_id: Option<i32>,
    pub publication: ExclusivePublication,
    pub state: ReplayState,
    pub ok_sent: bool,
    pub pending_error: Option<(ArchiveErrorCode, String)>,
    pub aborted: bool,

    archive_dir: PathBuf,
    term_length: usize,
    segment_length: usize,
    segment_base_position: i64,
    term_base_segment_offset: usize,
    term_offset: usize,
    file_io_max_length: usize,
    file: Option<File>,
    replay_buf: Vec<u8>,
    counters_reader: CountersReader,
    checksum: Option<Arc<dyn Checksum>>,
    connect_deadline_ms: i64,
    epoch_clock: Arc<dyn EpochClock>,
    nano_clock: Arc<dyn NanoClock>,
    bytes_read_counter: AtomicCounter,
    total_read_time: AtomicCounter,
    max_read_time: AtomicCounter,
    live_recording_stopped: bool,
    signal_eos: bool,
    pending_batch_len: usize,
    pending_padding_len: usize,
}

impl ReplaySession {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        replay_session_id: i64,
        correlation_id: i64,
        control_session_id: i64,
        desc: &RecordingDescriptor,
        replay_position: i64,
        replay_limit: i64,
        current_stop_position: i64,
        is_live: bool,
        rec_pos_counter_id: Option<i32>,
        limit_counter_id: Option<i32>,
        file_io_max_length: usize,
        publication: ExclusivePublication,
        archive_dir: &Path,
        counters_reader: CountersReader,
        checksum: Option<Arc<dyn Checksum>>,
        connect_timeout_ms: i64,
        epoch_clock: Arc<dyn EpochClock>,
        nano_clock: Arc<dyn NanoClock>,
        bytes_read_counter: AtomicCounter,
        total_read_time: AtomicCounter,
        max_read_time: AtomicCounter,
    ) -> Self {
        let term_length = desc.term_buffer_length as usize;
        let segment_length = desc.segment_file_length as usize;
        let segment_base_position = segment_file_base_position(
            desc.start_position,
            replay_position,
            term_length,
            segment_length,
        );
        let term_offset = (replay_position as usize) & (term_length - 1);
        let term_begin_pos = replay_position - term_offset as i64;
        let term_base_segment_offset = (term_begin_pos - segment_base_position) as usize;
        let buf_len = file_io_max_length
            .max(desc.mtu_length.max(4096) as usize)
            .min(term_length.max(4096));
        let signal_eos = ChannelUri::parse(publication.channel())
            .ok()
            .and_then(|u| {
                u.get(EOS_PARAM_NAME)
                    .map(|v| !v.eq_ignore_ascii_case("false"))
            })
            .unwrap_or(true);
        let now_ms = epoch_clock.time();

        Self {
            replay_session_id,
            correlation_id,
            control_session_id,
            recording_id: desc.recording_id,
            start_position: desc.start_position,
            replay_position,
            stop_position: current_stop_position,
            replay_limit,
            is_live,
            is_empty_replay: !is_live && replay_position >= replay_limit,
            rec_pos_counter_id,
            limit_counter_id,
            publication,
            state: ReplayState::Init,
            ok_sent: false,
            pending_error: None,
            aborted: false,
            archive_dir: archive_dir.to_path_buf(),
            term_length,
            segment_length,
            segment_base_position,
            term_base_segment_offset,
            term_offset,
            file_io_max_length: buf_len,
            file: None,
            replay_buf: vec![0u8; buf_len],
            counters_reader,
            checksum,
            connect_deadline_ms: now_ms + connect_timeout_ms,
            epoch_clock,
            nano_clock,
            bytes_read_counter,
            total_read_time,
            max_read_time,
            live_recording_stopped: !is_live,
            signal_eos,
            pending_batch_len: 0,
            pending_padding_len: 0,
        }
    }

    #[inline]
    fn revoke_if_eos(&mut self) {
        if self.signal_eos {
            self.publication.revoke_on_close();
        }
    }

    pub fn notify_recording_stopped(&mut self, final_stop_position: i64) {
        self.stop_position = final_stop_position;
        if self.replay_limit == i64::MAX || self.replay_limit > final_stop_position {
            self.replay_limit = final_stop_position;
        }
        self.live_recording_stopped = true;
    }

    pub fn abort(&mut self) {
        self.aborted = true;
    }

    pub fn do_work(&mut self) -> usize {
        if self.state == ReplayState::Done {
            return 0;
        }
        if self.aborted {
            self.revoke_if_eos();
            self.file.take();
            let _ = self.publication.close();
            self.state = ReplayState::Done;
            return 1;
        }

        let mut work = 0usize;
        match self.state {
            ReplayState::Init => {
                work += self.do_init();
            }
            ReplayState::Replay => {
                work += self.do_replay();
            }
            ReplayState::Inactive => {
                self.file.take();
                if self.aborted || self.pending_error.is_some() {
                    self.revoke_if_eos();
                    let _ = self.publication.close();
                }
                self.state = ReplayState::Done;
                work += 1;
            }
            ReplayState::Done => {}
        }

        if self.state == ReplayState::Inactive {
            self.file.take();
            if self.aborted || self.pending_error.is_some() {
                self.revoke_if_eos();
                let _ = self.publication.close();
            }
            self.state = ReplayState::Done;
            work += 1;
        }

        work
    }

    fn open_current_segment(&mut self) -> Result<()> {
        let path = self.archive_dir.join(segment_file_name(
            self.recording_id,
            self.segment_base_position,
        ));
        let file = File::open(&path).map_err(|e| ArchiveError::Protocol {
            code: ArchiveErrorCode::Generic,
            correlation_id: self.correlation_id,
            relevant_id: self.recording_id,
            message: format!("failed to open segment {}: {e}", path.display()),
        })?;
        self.file = Some(file);
        Ok(())
    }

    fn do_init(&mut self) -> usize {
        if !self.publication.is_connected() || self.publication.available_window() <= 0 {
            if self.epoch_clock.time() >= self.connect_deadline_ms {
                self.pending_error = Some((
                    ArchiveErrorCode::Generic,
                    format!(
                        "replay publication failed to connect for recordingId={}",
                        self.recording_id
                    ),
                ));
                self.state = ReplayState::Inactive;
                return 1;
            }
            return 0;
        }

        if self.is_empty_replay {
            self.state = ReplayState::Inactive;
            return 1;
        }

        if let Err(e) = self.open_current_segment() {
            self.pending_error = Some((ArchiveErrorCode::Generic, e.to_string()));
            self.state = ReplayState::Inactive;
            return 1;
        }

        self.state = ReplayState::Replay;
        1
    }

    fn advance_segment_if_needed(&mut self) -> bool {
        if self.term_offset >= self.term_length {
            self.term_offset = 0;
            self.term_base_segment_offset += self.term_length;
            if self.term_base_segment_offset >= self.segment_length {
                self.term_base_segment_offset = 0;
                self.segment_base_position += self.segment_length as i64;
                self.file.take();
                if let Err(e) = self.open_current_segment() {
                    self.pending_error = Some((ArchiveErrorCode::Generic, e.to_string()));
                    self.state = ReplayState::Inactive;
                    return false;
                }
            }
        }
        true
    }

    fn do_replay(&mut self) -> usize {
        if self.is_live && !self.live_recording_stopped {
            if let Some(cid) = self.rec_pos_counter_id {
                if let Ok(pos) = self.counters_reader.get_counter_value(cid) {
                    if pos > self.stop_position {
                        self.stop_position = pos;
                    }
                }
            }
        }

        let mut cap = self.stop_position.min(self.replay_limit);
        if let Some(lim_id) = self.limit_counter_id {
            match self.counters_reader.get_counter_value(lim_id) {
                Ok(lim) => cap = cap.min(lim),
                Err(_) => {
                    self.pending_error = Some((
                        ArchiveErrorCode::Generic,
                        format!("replay limit counter {lim_id} is no longer readable"),
                    ));
                    self.state = ReplayState::Inactive;
                    return 1;
                }
            }
        }

        if self.replay_position >= cap {
            let static_done = !self.is_live || self.live_recording_stopped;
            if self.limit_counter_id.is_some() {
                if self.replay_position >= self.replay_limit
                    || (static_done && self.replay_position >= self.stop_position)
                {
                    self.state = ReplayState::Inactive;
                    return 1;
                }
                if !self.publication.is_connected() || self.publication.is_closed() {
                    self.revoke_if_eos();
                    self.state = ReplayState::Inactive;
                    return 1;
                }
                return 0;
            }
            if static_done || self.replay_position >= self.replay_limit {
                self.state = ReplayState::Inactive;
                return 1;
            }
            if !self.publication.is_connected() || self.publication.is_closed() {
                self.revoke_if_eos();
                self.state = ReplayState::Inactive;
                return 1;
            }
            return 0;
        }

        if !self.advance_segment_if_needed() {
            return 1;
        }

        let avail = self.publication.available_window();
        if avail <= 0 {
            if !self.publication.is_connected() || self.publication.is_closed() {
                self.revoke_if_eos();
                self.state = ReplayState::Inactive;
                return 1;
            }
            return 0;
        }

        if self.pending_batch_len > 0 || self.pending_padding_len > 0 {
            let mut work = 0usize;
            if self.pending_batch_len > 0 {
                let batch_len = self.pending_batch_len;
                match self.publication.offer_block(&self.replay_buf[..batch_len]) {
                    Ok(_) => {
                        self.term_offset += batch_len;
                        self.replay_position += batch_len as i64;
                        self.pending_batch_len = 0;
                        work += 1;
                    }
                    Err(OfferError::BackPressured) | Err(OfferError::AdminAction) => return 0,
                    Err(_) => {
                        self.revoke_if_eos();
                        self.state = ReplayState::Inactive;
                        return 1;
                    }
                }
            }
            if self.pending_padding_len >= DATA_HEADER_LENGTH {
                let pad_payload = self.pending_padding_len - DATA_HEADER_LENGTH;
                match self.publication.append_padding(pad_payload) {
                    Ok(_) => {
                        let aligned_pad = align(self.pending_padding_len, FRAME_ALIGNMENT);
                        self.term_offset += aligned_pad;
                        self.replay_position += aligned_pad as i64;
                        self.pending_padding_len = 0;
                        work += 1;
                    }
                    Err(OfferError::BackPressured) | Err(OfferError::AdminAction) => return work,
                    Err(_) => {
                        self.revoke_if_eos();
                        self.state = ReplayState::Inactive;
                        return 1;
                    }
                }
            }
            if self.replay_position >= self.replay_limit {
                self.state = ReplayState::Inactive;
            }
            return work;
        }

        let permanent_cap = if !self.is_live || self.live_recording_stopped {
            self.stop_position.min(self.replay_limit)
        } else {
            self.replay_limit
        };
        let permanent_rem = permanent_cap.saturating_sub(self.replay_position);
        let remaining_in_term = self.term_length - self.term_offset;
        if permanent_rem < DATA_HEADER_LENGTH as i64 || remaining_in_term < DATA_HEADER_LENGTH {
            self.revoke_if_eos();
            self.pending_error = Some((
                ArchiveErrorCode::Generic,
                format!(
                    "truncated replay tail at position={} (permanent_rem={}, term_rem={})",
                    self.replay_position, permanent_rem, remaining_in_term
                ),
            ));
            self.state = ReplayState::Inactive;
            return 1;
        }

        let to_read = (cap - self.replay_position)
            .min(avail)
            .min(remaining_in_term as i64)
            .min(self.file_io_max_length as i64)
            .min(self.replay_buf.len() as i64) as usize;
        if to_read < DATA_HEADER_LENGTH {
            if !self.publication.is_connected() || self.publication.is_closed() {
                self.revoke_if_eos();
                self.state = ReplayState::Inactive;
                return 1;
            }
            return 0;
        }

        let start_ns = self.nano_clock.nano_time();
        let file_offset = (self.term_base_segment_offset + self.term_offset) as u64;
        let Some(file) = &self.file else {
            self.state = ReplayState::Inactive;
            return 1;
        };

        let bytes_read = match read_at(file, &mut self.replay_buf[..to_read], file_offset) {
            Ok(n) => n,
            Err(e) => {
                self.pending_error = Some((ArchiveErrorCode::Generic, format!("read_at failed: {e}")));
                self.state = ReplayState::Inactive;
                return 1;
            }
        };

        if bytes_read < DATA_HEADER_LENGTH {
            self.revoke_if_eos();
            self.pending_error = Some((
                ArchiveErrorCode::Generic,
                format!(
                    "unexpected EOF in segment at position={} (read={bytes_read})",
                    self.replay_position
                ),
            ));
            self.state = ReplayState::Inactive;
            return 1;
        }

        let elapsed = self.nano_clock.nano_time().saturating_sub(start_ns);
        self.bytes_read_counter.get_and_add_ordered(bytes_read as i64);
        self.total_read_time.get_and_add_ordered(elapsed);
        self.max_read_time.propose_max_ordered(elapsed);

        let pub_session_id = self.publication.session_id();
        let pub_stream_id = self.publication.stream_id();
        let mut batch_off = 0usize;
        let mut padding_frame_len = 0usize;

        while batch_off + DATA_HEADER_LENGTH <= bytes_read {
            let ab = unsafe { AtomicBuffer::from_slice(&self.replay_buf[..bytes_read]) };
            let flen = frame_length(ab, batch_off);
            if flen <= 0 {
                self.pending_error = Some((
                    ArchiveErrorCode::Generic,
                    format!("unexpected end of recording at position={}", self.replay_position + batch_off as i64),
                ));
                self.state = ReplayState::Inactive;
                return 1;
            }
            let flen_u = flen as usize;
            if flen_u < DATA_HEADER_LENGTH {
                self.pending_error = Some((
                    ArchiveErrorCode::Generic,
                    format!(
                        "invalid frame length={flen_u} at position={}",
                        self.replay_position + batch_off as i64
                    ),
                ));
                self.state = ReplayState::Inactive;
                return 1;
            }
            let Some(aligned) = flen_u
                .checked_add(FRAME_ALIGNMENT - 1)
                .map(|v| v & !(FRAME_ALIGNMENT - 1))
                .filter(|&a| a >= flen_u)
            else {
                self.revoke_if_eos();
                self.pending_error = Some((
                    ArchiveErrorCode::Generic,
                    format!(
                        "frame alignment overflow length={flen_u} at position={}",
                        self.replay_position + batch_off as i64
                    ),
                ));
                self.state = ReplayState::Inactive;
                return 1;
            };
            let htype = frame_type(ab, batch_off);

            if htype == HDR_TYPE_DATA {
                if batch_off + aligned > bytes_read {
                    if batch_off == 0
                        && (aligned > self.replay_buf.len()
                            || aligned > remaining_in_term
                            || (aligned as i64) > permanent_rem
                            || bytes_read < to_read)
                    {
                        self.revoke_if_eos();
                        self.pending_error = Some((
                            ArchiveErrorCode::Generic,
                            format!(
                                "invalid or truncated frame length={flen_u} at position={}",
                                self.replay_position
                            ),
                        ));
                        self.state = ReplayState::Inactive;
                        return 1;
                    }
                    break;
                }
                if let Some(cs) = &self.checksum {
                    let stored = i32::from_le_bytes(
                        self.replay_buf[batch_off + DATA_SESSION_ID_FIELD_OFFSET
                            ..batch_off + DATA_SESSION_ID_FIELD_OFFSET + 4]
                            .try_into()
                            .unwrap(),
                    );
                    let computed = cs.compute(
                        &self.replay_buf[batch_off + DATA_HEADER_LENGTH..batch_off + aligned],
                    );
                    if stored != computed {
                        self.revoke_if_eos();
                        self.pending_error = Some((
                            ArchiveErrorCode::Generic,
                            format!(
                                "checksum mismatch at position={}: expected={stored:#x} actual={computed:#x}",
                                self.replay_position + batch_off as i64
                            ),
                        ));
                        self.state = ReplayState::Inactive;
                        return 1;
                    }
                }
                self.replay_buf[batch_off + DATA_SESSION_ID_FIELD_OFFSET
                    ..batch_off + DATA_SESSION_ID_FIELD_OFFSET + 4]
                    .copy_from_slice(&pub_session_id.to_le_bytes());
                self.replay_buf[batch_off + DATA_STREAM_ID_FIELD_OFFSET
                    ..batch_off + DATA_STREAM_ID_FIELD_OFFSET + 4]
                    .copy_from_slice(&pub_stream_id.to_le_bytes());
                batch_off += aligned;
            } else if htype == HDR_TYPE_PAD {
                if batch_off + aligned > remaining_in_term {
                    self.pending_error = Some((
                        ArchiveErrorCode::Generic,
                        format!(
                            "invalid padding frame length={flen_u} at position={}",
                            self.replay_position + batch_off as i64
                        ),
                    ));
                    self.state = ReplayState::Inactive;
                    return 1;
                }
                if (batch_off as i64) + (aligned as i64) > permanent_rem {
                    if batch_off == 0 {
                        self.revoke_if_eos();
                        self.pending_error = Some((
                            ArchiveErrorCode::Generic,
                            format!(
                                "padding frame length={flen_u} exceeds replay cap at position={}",
                                self.replay_position
                            ),
                        ));
                        self.state = ReplayState::Inactive;
                        return 1;
                    }
                    break;
                }
                if batch_off + aligned > (cap - self.replay_position) as usize {
                    break;
                }
                padding_frame_len = flen_u;
                break;
            } else {
                self.pending_error = Some((
                    ArchiveErrorCode::Generic,
                    format!("unexpected frame type {htype} at position={}", self.replay_position),
                ));
                self.state = ReplayState::Inactive;
                return 1;
            }
        }

        if batch_off == 0
            && padding_frame_len == 0
            && (!self.publication.is_connected() || self.publication.is_closed())
        {
            self.revoke_if_eos();
            self.state = ReplayState::Inactive;
            return 1;
        }

        let mut work = 0usize;
        if batch_off > 0 {
            if let Err(e) = self.publication.validate_block(&self.replay_buf[..batch_off]) {
                self.pending_error = Some((ArchiveErrorCode::Generic, e.to_string()));
                self.state = ReplayState::Inactive;
                return 1;
            }
            match self.publication.offer_block(&self.replay_buf[..batch_off]) {
                Ok(_) => {
                    self.term_offset += batch_off;
                    self.replay_position += batch_off as i64;
                    work += 1;
                }
                Err(OfferError::BackPressured) | Err(OfferError::AdminAction) => {
                    self.pending_batch_len = batch_off;
                    self.pending_padding_len = padding_frame_len;
                    return 0;
                }
                Err(_) => {
                    self.revoke_if_eos();
                    self.state = ReplayState::Inactive;
                    return 1;
                }
            }
        }

        if padding_frame_len >= DATA_HEADER_LENGTH {
            let pad_payload = padding_frame_len - DATA_HEADER_LENGTH;
            match self.publication.append_padding(pad_payload) {
                Ok(_) => {
                    let aligned_pad = align(padding_frame_len, FRAME_ALIGNMENT);
                    self.term_offset += aligned_pad;
                    self.replay_position += aligned_pad as i64;
                    work += 1;
                }
                Err(OfferError::BackPressured) | Err(OfferError::AdminAction) => {
                    self.pending_padding_len = padding_frame_len;
                }
                Err(_) => {
                    self.revoke_if_eos();
                    self.state = ReplayState::Inactive;
                    return 1;
                }
            }
        }

        if self.replay_position >= self.replay_limit {
            self.state = ReplayState::Inactive;
        }

        work
    }
}
