use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use crate::counters::ReplayServiceCounters;
use crate::{Result, SequencerError};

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
}

/// Sequencer Replay Service managing term-indexed log ranges (`08` §9).
pub struct ReplayService {
    counters: Arc<ReplayServiceCounters>,
    entries: BTreeMap<i64, ReplayEntry>,
    terms: BTreeMap<i64, TermIndexEntry>,
    active_sessions: HashSet<i64>,
    next_job_id: i64,
    min_sequence_index: Option<i64>,
    min_log_position: i64,
    max_sequence_index: Option<i64>,
    max_log_position: i64,
    initial_sequence_index: Option<i64>,
    initial_log_position: i64,
    cycle_threshold_ns: i64,
}

impl Default for ReplayService {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayService {
    pub fn new() -> Self {
        Self {
            counters: Arc::new(ReplayServiceCounters::new()),
            entries: BTreeMap::new(),
            terms: BTreeMap::new(),
            active_sessions: HashSet::new(),
            next_job_id: 1,
            min_sequence_index: None,
            min_log_position: 0,
            max_sequence_index: None,
            max_log_position: 0,
            initial_sequence_index: None,
            initial_log_position: 0,
            cycle_threshold_ns: 50_000_000,
        }
    }

    pub fn with_counters(counters: Arc<ReplayServiceCounters>) -> Self {
        let mut s = Self::new();
        s.counters = counters;
        s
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
        self.refresh_term_counters();
    }

    /// Trims entries strictly below `new_min_sequence_index`, advancing `520`/`521` and pushing
    /// `initial` up if it fell below the trimmed minimum.
    pub fn trim_before(&mut self, new_min_sequence_index: i64) {
        self.entries = self.entries.split_off(&new_min_sequence_index);
        if let Some((&min_k, entry)) = self.entries.iter().next() {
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
    }

    /// Starts a replay session. If `requested_start` is `None`, starts at `initial` (`524`); if
    /// `Some(start)` is below `minimum` (`520`), rejects with [`SequencerError::OutOfBounds`].
    pub fn start_replay(
        &mut self,
        requested_start: Option<i64>,
        end_sequence_index: Option<i64>,
    ) -> Result<ReplaySession> {
        let min_seq = self
            .min_sequence_index
            .ok_or_else(|| SequencerError::NotFound("replay index is empty".into()))?;
        let max_seq = self.max_sequence_index.unwrap_or(min_seq);
        let start = match requested_start {
            Some(s) if s < min_seq => {
                return Err(SequencerError::OutOfBounds(format!(
                    "requested start {s} < minimum {min_seq}"
                )));
            }
            Some(s) => s,
            None => self.initial_sequence_index.unwrap_or(min_seq),
        };
        let end = end_sequence_index.unwrap_or(max_seq).max(start - 1);
        let job_id = self.next_job_id;
        self.next_job_id += 1;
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
        })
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
        if session.cursor > session.end_sequence_index || self.entries.is_empty() {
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
                session.cursor = entry.sequence_index + 1;
                count += 1;
            }
        }
        let elapsed_ns = start_t.elapsed().as_nanos() as i64;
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
}
