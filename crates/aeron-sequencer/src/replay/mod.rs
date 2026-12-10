use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use aeron_client::{ExclusivePublication, Subscription};
use aeron_cluster::codecs::SessionAssembler;
use aeron_common::error::OfferError;

use crate::codecs::SequenceEntry;
use crate::counters::ReplayServiceCounters;
use crate::{Result, SequencerError};

/// Lifecycle state reported by `543 SEQUENCER_REPLAY_SERVICE_STATE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i64)]
pub enum ReplayServiceState {
    Initializing = 0,
    Active = 1,
    Closing = 2,
    Closed = 3,
}

/// Single entry indexed by sequence index and cluster log position in [`ReplayService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayEntry {
    pub sequence_index: i64,
    pub log_position: i64,
    pub leadership_term_id: i64,
    pub payload: Vec<u8>,
}

/// Term metadata cached by [`ReplayService`] (`535` indexed vs `536` total).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TermIndexEntry {
    pub leadership_term_id: i64,
    pub base_log_position: i64,
    pub first_sequence_index: i64,
    pub indexed: bool,
}

/// Replay session delivering committed sequenced entries starting from an `initial` index and
/// bounded below by `minimum` (`08` §9).
#[derive(Debug)]
pub struct ReplaySession {
    pub job_id: i64,
    pub start_sequence_index: i64,
    pub end_sequence_index: i64,
    pub cursor: i64,
    exhausted: bool,
}

/// Sequencer Replay Service managing term-indexed log ranges (`08` §9).
pub struct ReplayService {
    counters: Arc<ReplayServiceCounters>,
    entries: BTreeMap<i64, ReplayEntry>,
    raw_frames: BTreeMap<i64, Vec<u8>>,
    terms: BTreeMap<i64, TermIndexEntry>,
    active_sessions: HashSet<i64>,
    next_job_id: i64,
    min_sequence_index: Option<i64>,
    min_log_position: i64,
    max_sequence_index: Option<i64>,
    max_log_position: i64,
    initial_sequence_index: Option<i64>,
    initial_log_position: i64,
    max_entries: Option<usize>,
    closed: bool,
    assembler: SessionAssembler,
    cycle_threshold_ns: i64,
}

impl Default for ReplayService {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayService {
    pub fn new() -> Self {
        let counters = Arc::new(ReplayServiceCounters::new());
        counters
            .service_state
            .set(ReplayServiceState::Active as i64);
        Self {
            counters,
            entries: BTreeMap::new(),
            raw_frames: BTreeMap::new(),
            terms: BTreeMap::new(),
            active_sessions: HashSet::new(),
            next_job_id: 1,
            min_sequence_index: None,
            min_log_position: 0,
            max_sequence_index: None,
            max_log_position: 0,
            initial_sequence_index: None,
            initial_log_position: 0,
            max_entries: Some(65_536),
            closed: false,
            assembler: SessionAssembler::new(),
            cycle_threshold_ns: 50_000_000,
        }
    }

    pub fn with_counters(counters: Arc<ReplayServiceCounters>) -> Self {
        let mut s = Self::new();
        counters
            .service_state
            .set(ReplayServiceState::Active as i64);
        s.counters = counters;
        s
    }

    pub fn with_max_entries(mut self, max_entries: usize) -> Result<Self> {
        if max_entries == 0 {
            return Err(SequencerError::Configuration(
                "max_entries must be > 0".into(),
            ));
        }
        self.max_entries = Some(max_entries);
        Ok(self)
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    #[inline]
    pub fn active_session_count(&self) -> usize {
        self.active_sessions.len()
    }

    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.counters
            .service_state
            .set(ReplayServiceState::Closing as i64);
        self.active_sessions.clear();
        self.counters.active_sessions.set(0);
        self.closed = true;
        self.counters
            .service_state
            .set(ReplayServiceState::Closed as i64);
    }

    #[inline]
    pub fn raw_frame(&self, sequence_index: i64) -> Option<&[u8]> {
        self.raw_frames.get(&sequence_index).map(Vec::as_slice)
    }

    #[inline]
    pub fn counters(&self) -> &ReplayServiceCounters {
        &self.counters
    }

    pub fn set_cycle_threshold_ns(&mut self, ns: i64) {
        self.cycle_threshold_ns = ns;
    }

    pub fn set_service_state(&self, state: i64) {
        self.counters.service_state.set(state);
    }

    /// Registers a term header known to the cache (`536`). Call [`Self::index_term`] to mark
    /// it indexed (`535`).
    pub fn register_term(
        &mut self,
        leadership_term_id: i64,
        base_log_position: i64,
        first_sequence_index: i64,
    ) {
        self.terms.entry(leadership_term_id).or_insert(TermIndexEntry {
            leadership_term_id,
            base_log_position,
            first_sequence_index,
            indexed: false,
        });
        self.refresh_term_counters();
    }

    /// Marks an existing term as indexed (`535`).
    pub fn index_term(&mut self, leadership_term_id: i64) -> Result<()> {
        let Some(term) = self.terms.get_mut(&leadership_term_id) else {
            return Err(SequencerError::NotFound(format!(
                "term {leadership_term_id} not registered"
            )));
        };
        term.indexed = true;
        self.refresh_term_counters();
        Ok(())
    }

    #[inline]
    pub fn indexing_backlog(&self) -> i64 {
        self.counters.total_term_count.get() - self.counters.indexed_term_count.get()
    }

    fn refresh_term_counters(&self) {
        let total = self.terms.len() as i64;
        let indexed = self.terms.values().filter(|t| t.indexed).count() as i64;
        self.counters.total_term_count.set(total);
        self.counters.indexed_term_count.set(indexed);
    }

    /// Sets the `initial` replay point (`524`/`525`) without lowering the `minimum` trim floor.
    pub fn set_initial_point(&mut self, sequence_index: i64, log_position: i64) -> Result<()> {
        if let Some(min_seq) = self.min_sequence_index {
            if sequence_index < min_seq {
                return Err(SequencerError::OutOfBounds(format!(
                    "initial sequence index {sequence_index} < minimum {min_seq}"
                )));
            }
        }
        self.initial_sequence_index = Some(sequence_index);
        self.initial_log_position = log_position;
        self.counters.initial_sequence_index.set(sequence_index);
        self.counters.initial_log_position.set(log_position);
        Ok(())
    }

    /// Appends a committed entry to the cache and advances min/initial/max bounds.
    pub fn record_entry(&mut self, entry: ReplayEntry) {
        let seq = entry.sequence_index;
        let pos = entry.log_position;
        let term = entry.leadership_term_id;
        self.terms
            .entry(term)
            .and_modify(|t| t.indexed = true)
            .or_insert(TermIndexEntry {
                leadership_term_id: term,
                base_log_position: pos,
                first_sequence_index: seq,
                indexed: true,
            });
        if self.min_sequence_index.is_none() || seq < self.min_sequence_index.unwrap() {
            self.min_sequence_index = Some(seq);
            self.min_log_position = pos;
            self.counters.min_sequence_index.set(seq);
            self.counters.min_log_position.set(pos);
        }
        if self.initial_sequence_index.is_none() {
            self.initial_sequence_index = Some(seq);
            self.initial_log_position = pos;
            self.counters.initial_sequence_index.set(seq);
            self.counters.initial_log_position.set(pos);
        }
        if self.max_sequence_index.is_none() || seq > self.max_sequence_index.unwrap() {
            self.max_sequence_index = Some(seq);
            self.max_log_position = pos;
            self.counters.max_sequence_index.set(seq);
            self.counters.max_log_position.set(pos);
        }
        self.entries.insert(seq, entry);
        if let Some(cap) = self.max_entries {
            if self.entries.len() > cap {
                let excess = self.entries.len() - cap;
                if let Some(&new_min) = self.entries.keys().nth(excess) {
                    self.trim_before(new_min);
                    return;
                }
            }
        }
        self.refresh_term_counters();
    }

    pub fn record_entry_with_frame(&mut self, entry: ReplayEntry, raw_frame: Vec<u8>) {
        let seq = entry.sequence_index;
        self.raw_frames.insert(seq, raw_frame);
        self.record_entry(entry);
    }

    pub fn record_sequence_entry(&mut self, entry: &SequenceEntry, log_position: i64) {
        let mut frame = Vec::with_capacity(72 + entry.payload.len());
        entry.encode(&mut frame);
        self.record_entry_with_frame(
            ReplayEntry {
                sequence_index: entry.sequence_index,
                log_position,
                leadership_term_id: entry.leadership_term_id,
                payload: entry.payload.clone(),
            },
            frame,
        );
    }

    /// Trims entries strictly below `new_min_sequence_index`, advancing `520`/`521` and pushing
    /// `initial` up if it fell below the trimmed minimum.
    pub fn trim_before(&mut self, new_min_sequence_index: i64) {
        self.entries = self.entries.split_off(&new_min_sequence_index);
        self.raw_frames = self.raw_frames.split_off(&new_min_sequence_index);
        if let Some((&min_k, entry)) = self.entries.iter().next() {
            let min_term = entry.leadership_term_id;
            self.terms.retain(|&term_id, _| term_id >= min_term);
            self.min_sequence_index = Some(min_k);
            self.min_log_position = entry.log_position;
            self.counters.min_sequence_index.set(min_k);
            self.counters.min_log_position.set(entry.log_position);
            if self.initial_sequence_index.unwrap_or(min_k) < min_k {
                self.initial_sequence_index = Some(min_k);
                self.initial_log_position = entry.log_position;
                self.counters.initial_sequence_index.set(min_k);
                self.counters.initial_log_position.set(entry.log_position);
            }
        } else {
            self.terms
                .retain(|_, term| term.first_sequence_index >= new_min_sequence_index);
            self.min_sequence_index = None;
            self.min_log_position = 0;
            self.max_sequence_index = None;
            self.max_log_position = 0;
            self.initial_sequence_index = None;
            self.initial_log_position = 0;
            self.counters.min_sequence_index.set(0);
            self.counters.min_log_position.set(0);
            self.counters.max_sequence_index.set(0);
            self.counters.max_log_position.set(0);
            self.counters.initial_sequence_index.set(0);
            self.counters.initial_log_position.set(0);
        }
        self.refresh_term_counters();
    }

    /// Starts a replay session. If `requested_start` is `None`, starts at `initial` (`524`); if
    /// `Some(start)` is below `minimum` (`520`), rejects with [`SequencerError::OutOfBounds`].
    pub fn start_replay(
        &mut self,
        requested_start: Option<i64>,
        end_sequence_index: Option<i64>,
    ) -> Result<ReplaySession> {
        if self.closed {
            return Err(SequencerError::InvalidState(
                "replay service is closed".into(),
            ));
        }
        let min_seq = self
            .min_sequence_index
            .ok_or_else(|| SequencerError::NotFound("replay index is empty".into()))?;
        let max_seq = self.max_sequence_index.unwrap_or(min_seq);
        let start = match requested_start {
            Some(s) if s < 0 => {
                return Err(SequencerError::OutOfBounds(format!(
                    "requested start {s} must be non-negative"
                )));
            }
            Some(s) if s < min_seq => {
                return Err(SequencerError::OutOfBounds(format!(
                    "requested start {s} < minimum {min_seq}"
                )));
            }
            Some(s) => s,
            None => self.initial_sequence_index.unwrap_or(min_seq),
        };
        let end = match end_sequence_index {
            Some(e) if e < 0 => {
                return Err(SequencerError::OutOfBounds(format!(
                    "requested end {e} must be non-negative"
                )));
            }
            Some(e) if e < min_seq => {
                return Err(SequencerError::OutOfBounds(format!(
                    "requested end {e} < minimum {min_seq}"
                )));
            }
            Some(e) if e < start => {
                return Err(SequencerError::OutOfBounds(format!(
                    "requested end {e} < start {start}"
                )));
            }
            Some(e) => e,
            None => max_seq,
        };
        if self.active_sessions.len() >= 16_384 {
            return Err(SequencerError::OutOfBounds(
                "too many active replay sessions".into(),
            ));
        }
        let job_id = self.next_job_id;
        self.next_job_id = job_id
            .checked_add(1)
            .ok_or_else(|| SequencerError::OutOfBounds("replay job_id overflow".into()))?;
        self.active_sessions.insert(job_id);
        self.counters.replay_job_id.set(job_id);
        self.counters
            .active_sessions
            .set(self.active_sessions.len() as i64);

        Ok(ReplaySession {
            job_id,
            start_sequence_index: start,
            end_sequence_index: end,
            cursor: start,
            exhausted: end < start,
        })
    }

    pub fn poll_subscription(&mut self, subscription: &Subscription, fragment_limit: usize) -> usize {
        if self.closed {
            return 0;
        }
        let mut recorded = Vec::new();
        self.assembler.poll(subscription, fragment_limit, |data, header| {
            if let Ok(entry) = SequenceEntry::decode(data) {
                recorded.push((entry, header.position(), data.to_vec()));
            }
        });
        let n = recorded.len();
        for (entry, pos, frame) in recorded {
            self.record_entry_with_frame(
                ReplayEntry {
                    sequence_index: entry.sequence_index,
                    log_position: pos,
                    leadership_term_id: entry.leadership_term_id,
                    payload: entry.payload,
                },
                frame,
            );
        }
        n
    }

    pub fn serve_to_publication(
        &self,
        session: &mut ReplaySession,
        publication: &mut ExclusivePublication,
        limit: usize,
    ) -> Result<usize> {
        if self.closed {
            return Err(SequencerError::InvalidState(
                "replay service is closed".into(),
            ));
        }
        if session.exhausted || session.cursor > session.end_sequence_index || self.entries.is_empty()
        {
            return Ok(0);
        }
        let mut sent = 0usize;
        let mut scratch = Vec::new();
        for (_, entry) in self
            .entries
            .range(session.cursor..=session.end_sequence_index)
        {
            if sent >= limit {
                break;
            }
            let frame: &[u8] = if let Some(raw) = self.raw_frames.get(&entry.sequence_index) {
                raw.as_slice()
            } else {
                scratch.clear();
                SequenceEntry::encode_fields(
                    &mut scratch,
                    entry.sequence_index,
                    entry.leadership_term_id,
                    0,
                    0,
                    0,
                    entry.sequence_index,
                    0,
                    0,
                    &entry.payload,
                );
                &scratch
            };
            match publication.offer(frame) {
                Ok(_) => {
                    self.counters
                        .client_read_sequence_index
                        .set(entry.sequence_index);
                    match entry.sequence_index.checked_add(1) {
                        Some(next) => session.cursor = next,
                        None => session.exhausted = true,
                    }
                    sent += 1;
                }
                Err(OfferError::BackPressured)
                | Err(OfferError::AdminAction)
                | Err(OfferError::NotConnected) => break,
                Err(OfferError::Closed) => {
                    return Err(SequencerError::Aeron("replay publication closed".into()));
                }
                Err(OfferError::MaxPositionExceeded) => {
                    return Err(SequencerError::Aeron(
                        "replay publication max position exceeded".into(),
                    ));
                }
            }
        }
        Ok(sent)
    }

    pub fn poll_replay<F>(
        &self,
        session: &mut ReplaySession,
        limit: usize,
        mut handler: F,
    ) -> usize
    where
        F: FnMut(&ReplayEntry),
    {
        if session.exhausted || session.cursor > session.end_sequence_index || self.entries.is_empty()
        {
            return 0;
        }
        let start_t = std::time::Instant::now();
        let mut count = 0usize;
        if session.cursor <= session.end_sequence_index {
            for (_, entry) in self
                .entries
                .range(session.cursor..=session.end_sequence_index)
            {
                if count >= limit {
                    break;
                }
                handler(entry);
                self.counters
                    .client_read_sequence_index
                    .set(entry.sequence_index);
                match entry.sequence_index.checked_add(1) {
                    Some(next) => session.cursor = next,
                    None => session.exhausted = true,
                }
                count += 1;
            }
        }
        let elapsed_ns = start_t.elapsed().as_nanos().min(i64::MAX as u128) as i64;
        self.counters.max_cycle_time.update_max(elapsed_ns);
        if self.cycle_threshold_ns > 0 && elapsed_ns > self.cycle_threshold_ns {
            self.counters.cycle_time_threshold_exceeded.increment();
        }
        count
    }

    pub fn stop_replay(&mut self, session: ReplaySession) {
        self.active_sessions.remove(&session.job_id);
        self.counters
            .active_sessions
            .set(self.active_sessions.len() as i64);
    }

    /// Decodes a sequencer log frame and records it if it is a `SequenceEntry` (`templateId=3`).
    pub fn ingest_log_fragment(&mut self, data: &[u8], log_position: i64) -> bool {
        let Ok(entry) = crate::codecs::SequenceEntry::decode(data) else {
            return false;
        };
        self.record_entry_with_frame(
            ReplayEntry {
                sequence_index: entry.sequence_index,
                log_position,
                leadership_term_id: entry.leadership_term_id,
                payload: entry.payload,
            },
            data.to_vec(),
        );
        true
    }

    /// Replays a committed sequencer log recording from `archive` and indexes all
    /// [`crate::codecs::SequenceEntry`] fragments into [`Self`].
    #[allow(clippy::too_many_arguments)]
    pub fn load_from_archive(
        &mut self,
        archive: &mut aeron_archive::AeronArchive,
        recording_id: i64,
        from_position: i64,
        length: i64,
        replay_channel: &str,
        replay_stream_id: i32,
        timeout: std::time::Duration,
    ) -> Result<usize> {
        let (replay_sid, sub) = archive
            .replay(
                recording_id,
                from_position,
                length,
                replay_channel,
                replay_stream_id,
            )
            .map_err(|e| SequencerError::Aeron(e.to_string()))?;

        let deadline = std::time::Instant::now() + timeout;
        let image = loop {
            if let Some(img) = sub.image_by_session_id(replay_sid as i32) {
                break img;
            }
            if std::time::Instant::now() >= deadline {
                let _ = archive.stop_replay(replay_sid);
                let _ = sub.close();
                return Err(SequencerError::Aeron(format!(
                    "timed out waiting for replay image (recording_id={recording_id})"
                )));
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
        };

        let target_end = (length >= 0 && length != i64::MAX)
            .then(|| image.join_position().saturating_add(length));
        let mut loaded = 0usize;
        let batch = std::cell::RefCell::new(Vec::<(i64, crate::codecs::SequenceEntry)>::new());
        let mut assembler = aeron_client::ImageControlledFragmentAssembler::with_max_message_length(
            |data, header| {
                if let Ok(entry) = crate::codecs::SequenceEntry::decode(data) {
                    batch.borrow_mut().push((header.position(), entry));
                }
                aeron_client::ControlledAction::Continue
            },
            0,
            aeron_cluster::codecs::DEFAULT_MAX_MESSAGE_LENGTH,
        );
        loop {
            let n = image.controlled_poll(
                |data, header| assembler.on_fragment(data, header),
                64,
            );
            for (pos, entry) in batch.borrow_mut().drain(..) {
                self.record_sequence_entry(&entry, pos);
                loaded += 1;
            }
            if target_end.is_some_and(|end| image.position() >= end) {
                break;
            }
            if n == 0 {
                if image.is_end_of_stream() || image.is_closed() {
                    if let Some(end) = target_end {
                        let pos = image.position();
                        if pos < end {
                            let _ = archive.stop_replay(replay_sid);
                            let _ = sub.close();
                            return Err(SequencerError::Aeron(format!(
                                "replay stream ended prematurely at {pos} < {end} (recording_id={recording_id})"
                            )));
                        }
                    }
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    let _ = archive.stop_replay(replay_sid);
                    let _ = sub.close();
                    return Err(SequencerError::Aeron(format!(
                        "timed out polling archive replay (recording_id={recording_id})"
                    )));
                }
                std::thread::sleep(std::time::Duration::from_micros(200));
            }
        }
        drop(image);
        let _ = archive.stop_replay(replay_sid);
        let _ = sub.close();
        Ok(loaded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codecs::SequenceEntry;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    static SEQ: AtomicUsize = AtomicUsize::new(1);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(name: &str) -> Self {
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "aeron_seq_replay_{name}_{}_{id}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn ingest_log_fragment_filters_non_sequencer_frames() {
        let mut svc = ReplayService::new();
        assert!(!svc.ingest_log_fragment(&[1, 2, 3, 4], 64));
        assert!(svc.entries.is_empty());

        let mut buf = Vec::new();
        SequenceEntry {
            sequence_index: 10,
            leadership_term_id: 2,
            cluster_session_id: 7,
            client_id: 99,
            correlation_id: 1,
            message_id: 1,
            group_id: 0,
            timestamp: 500,
            payload: b"hello-seq".to_vec(),
        }
        .encode(&mut buf);
        assert!(svc.ingest_log_fragment(&buf, 256));
        assert_eq!(svc.entries.len(), 1);
        let entry = svc.entries.get(&10).expect("entry 10 recorded");
        assert_eq!(entry.log_position, 256);
        assert_eq!(entry.leadership_term_id, 2);
        assert_eq!(entry.payload, b"hello-seq");
    }

    #[test]
    fn load_from_archive_replays_sequence_entries_over_ipc() {
        let dir = TempDir::new("load_archive");
        let aeron_dir = dir.0.join("aeron");
        let archive_dir = dir.0.join("archive");

        let d_ctx = aeron_driver::Context::new()
            .set_aeron_dir(&aeron_dir)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true)
            .set_threading_mode(aeron_driver::ThreadingMode::Shared)
            .set_ipc_term_buffer_length(64 * 1024);
        let aeron_dir_str = aeron_dir.to_string_lossy().into_owned();
        let a_ctx = aeron_archive::ArchiveContext::new()
            .aeron_directory_name(&aeron_dir_str)
            .archive_dir(&archive_dir)
            .delete_archive_on_start(true)
            .recording_events_enabled(false)
            .control_channel_enabled(false)
            .threading_mode(aeron_archive::ArchiveThreadingMode::Shared)
            .segment_file_length(128 * 1024);
        let _amd = aeron_archive::ArchivingMediaDriver::launch(d_ctx, a_ctx).unwrap();

        let aeron = aeron_client::Aeron::connect(
            aeron_client::Context::new().set_aeron_dir(&aeron_dir),
        )
        .unwrap();
        let mut archive = aeron_archive::AeronArchive::connect(
            aeron_archive::AeronArchiveContext::new()
                .aeron_directory_name(&aeron_dir_str)
                .control_request_channel(aeron_common::channel_uri::IPC_CHANNEL)
                .control_response_channel(aeron_common::channel_uri::IPC_CHANNEL),
        )
        .unwrap();

        let _sub_id = archive
            .start_recording("aeron:ipc", 1001, aeron_archive::SourceLocation::Local)
            .unwrap();
        let mut pub_ = aeron.add_exclusive_publication("aeron:ipc", 1001).unwrap();
        let dl = Instant::now() + Duration::from_secs(5);
        let counters = aeron.counters_reader();
        let archive_id = archive.get_archive_id().unwrap();
        let rec_cid = loop {
            if pub_.is_connected() {
                let cid = aeron_archive::RecordingPos::find_counter_id_by_session(
                    &counters,
                    pub_.session_id(),
                    archive_id,
                );
                if cid != aeron_archive::NULL_COUNTER_ID {
                    break cid;
                }
            }
            assert!(Instant::now() < dl, "timed out waiting for recording start");
            std::thread::sleep(Duration::from_millis(5));
        };
        let rec_id = aeron_archive::RecordingPos::get_recording_id(&counters, rec_cid);

        // Offer 1 non-sequencer frame and 3 SequenceEntry frames.
        while pub_.offer(b"non-seq-noise").is_err() {
            std::thread::sleep(Duration::from_micros(200));
        }
        let mut frame = Vec::new();
        for seq in 0i64..3 {
            frame.clear();
            SequenceEntry {
                sequence_index: seq,
                leadership_term_id: 1,
                cluster_session_id: 10,
                client_id: 1,
                correlation_id: seq + 100,
                message_id: seq + 1,
                group_id: 0,
                timestamp: 1000 + seq,
                payload: format!("payload-{seq}").into_bytes(),
            }
            .encode(&mut frame);
            while pub_.offer(&frame).is_err() {
                std::thread::sleep(Duration::from_micros(200));
            }
        }
        let target_pos = pub_.position();
        let wait_dl = Instant::now() + Duration::from_secs(5);
        while counters.get_counter_value(rec_cid).unwrap_or(0) < target_pos {
            assert!(Instant::now() < wait_dl, "timed out waiting for flush");
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(pub_);

        let mut replay = ReplayService::new();
        let loaded = replay
            .load_from_archive(
                &mut archive,
                rec_id,
                0,
                target_pos,
                "aeron:ipc",
                1002,
                Duration::from_secs(5),
            )
            .expect("load_from_archive succeeds");
        assert_eq!(loaded, 3);
        assert_eq!(replay.entries.len(), 3);
        assert_eq!(replay.entries.get(&2).unwrap().payload, b"payload-2");
        assert!(replay.raw_frame(2).is_some());
    }

    #[test]
    fn replay_term_pruning_max_entries_and_close() {
        let mut svc = ReplayService::new().with_max_entries(3).unwrap();
        assert_eq!(
            svc.counters().service_state.get(),
            ReplayServiceState::Active as i64
        );

        for seq in 0..4i64 {
            svc.record_sequence_entry(
                &SequenceEntry {
                    sequence_index: seq,
                    leadership_term_id: if seq < 2 { 1 } else { 2 },
                    cluster_session_id: 5,
                    client_id: 9,
                    correlation_id: seq,
                    message_id: seq,
                    group_id: 1,
                    timestamp: 100 + seq,
                    payload: vec![seq as u8],
                },
                (seq + 1) * 64,
            );
        }
        // max_entries(3) trimmed seq 0; trimming below 2 must prune term 1 completely.
        assert_eq!(svc.entries.len(), 3);
        assert!(svc.raw_frame(3).is_some());
        svc.trim_before(2);
        assert_eq!(svc.counters().total_term_count.get(), 1);
        assert_eq!(svc.counters().indexed_term_count.get(), 1);

        assert!(svc.start_replay(Some(-1), None).is_err());
        assert!(svc.start_replay(Some(2), Some(1)).is_err());
        svc.close();
        assert!(svc.is_closed());
        assert_eq!(
            svc.counters().service_state.get(),
            ReplayServiceState::Closed as i64
        );
        assert!(svc.start_replay(None, None).is_err());
    }
}
