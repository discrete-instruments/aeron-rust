use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aeron_archive::{
    AeronArchive, RecordingSignal, ReplicationParams, NULL_COUNTER_ID, NULL_RECORDING_ID,
};
use aeron_client::{Aeron, Context as ClientContext, ExclusivePublication, Subscription};
use aeron_common::bitutil::{randomised_int32, NULL_VALUE, NULL_VALUE_I64};
use aeron_common::channel_uri::ChannelUri;
use aeron_common::concurrent::{Agent, AgentRunner, YieldingIdleStrategy};
use aeron_common::error::OfferError;

use crate::codecs::{
    BackupQuery, BackupResponse, BackupSnapshotEntry, Challenge, ChallengeResponse,
    ClusterAction, ClusterActionRequest, ClusterComponentType, EventCode, NewLeadershipTermEvent,
    SbeMessageHeader, SessionAssembler, SessionEvent, StandbySnapshot, StandbySnapshotEntry,
    CLIENT_PROTOCOL_SEMANTIC_VERSION, CLUSTER_ACTION_FLAGS_STANDBY_SNAPSHOT, CLUSTER_SCHEMA_ID,
    CONSENSUS_MODULE_SERVICE_ID, TEMPLATE_BACKUP_QUERY, TEMPLATE_BACKUP_RESPONSE,
    TEMPLATE_CHALLENGE, TEMPLATE_CLUSTER_ACTION_REQUEST, TEMPLATE_NEW_LEADERSHIP_TERM_EVENT,
    TEMPLATE_SESSION_EVENT,
};
use crate::counters::{StandbyCounters, ToggleState};
use crate::error::{ClusterError, Result};
use crate::member::ClusterMember;
use crate::state_files::{ClusterMarkFile, RecordingLog, ENTRY_TYPE_SNAPSHOT};

use super::context::ClusterStandbyContext;

const MAX_REPLAY_POLL_WORK: usize = 32;

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterStandbyState {
    SetupLog = 0,
    Standby = 1,
    CoolDown = 2,
    Transitioning = 3,
    Consensus = 4,
    Closed = 5,
}

/// Optional callback surface driven by [`ClusterStandbyAgent`] for offloaded queries or standby snapshots.
pub trait StandbyLogHandler: Send {
    fn on_log_fragment(&mut self, _template_id: u16, _payload: &[u8]) {}
    fn on_standby_snapshot_taken(&mut self, _log_position: i64) -> Result<Vec<StandbySnapshotEntry>> {
        Ok(Vec::new())
    }
    fn on_close_sessions(&mut self) {}
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoOpStandbyLogHandler;
impl StandbyLogHandler for NoOpStandbyLogHandler {}

/// Pure standby agent replicating cluster log + snapshots without voting or backpressuring the cluster.
pub struct ClusterStandbyAgent {
    ctx: ClusterStandbyContext,
    aeron: Aeron,
    archive: AeronArchive,
    counters: StandbyCounters,
    mark_file: ClusterMarkFile,
    recording_log: RecordingLog,
    handler: Box<dyn StandbyLogHandler>,

    state: ClusterStandbyState,
    cool_down_until_ns: i64,
    next_query_deadline_ns: i64,
    last_progress_ns: i64,
    endpoint_index: usize,
    excluded_endpoints: HashSet<String>,

    response_sub: Subscription,
    response_assembler: SessionAssembler,
    daisy_sub: Option<Subscription>,
    daisy_assembler: SessionAssembler,

    cluster_members: Vec<ClusterMember>,
    leader_member_id: i32,
    source_member_id: i32,
    remote_log_recording_id: i64,
    local_log_recording_id: i64,
    replication_id: i64,
    replay_session_id: i32,
    log_position: i64,
    leadership_term_id: i64,
    term_base_log_position: i64,

    snapshot_map: HashMap<(i32, i64, i64), i64>,
    replay_sub: Option<Subscription>,
    replay_assembler: SessionAssembler,
    replay_active_session_id: i64,
    last_standby_snapshot_pos: i64,

    pending_query_corr_id: Option<i64>,
    query_sent_ns: i64,
    query_pub: Option<ExclusivePublication>,
    pending_challenge: Option<Challenge>,
    last_error: Option<String>,
    mark_update_deadline_ns: i64,
}

impl ClusterStandbyAgent {
    pub fn start(
        mut ctx: ClusterStandbyContext,
        handler: Box<dyn StandbyLogHandler>,
    ) -> Result<Self> {
        ctx.conclude()?;

        let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(&ctx.aeron_dir))?;
        let mut archive = AeronArchive::connect(ctx.archive_context())?;

        let mark_path = ctx.standby_dir.join("cluster-mark.dat");
        let mark_file = ClusterMarkFile::create(
            &mark_path,
            ClusterComponentType::Standby,
            ctx.error_buffer_length,
            ctx.liveness_timeout_ms,
            ctx.epoch_clock.clone(),
            ctx.archive_control_request_stream_id,
            ctx.snapshot_stream_id,
            ctx.consensus_stream_id,
            0,
            ctx.cluster_member_id,
            NULL_VALUE,
            ctx.cluster_id,
            &ctx.aeron_dir.to_string_lossy(),
            ctx.resolved_consensus_response_endpoint(),
            "",
            "standby",
        )?;

        let counters = StandbyCounters::allocate(&aeron, ctx.cluster_id, ctx.cluster_member_id)?;
        let recording_log = RecordingLog::open(&ctx.standby_dir, true, 0)?;

        // Spec §6: if recordingId is already known at startup, stop the stale recording first
        // so standby restarts against a live local archive do not accumulate recordings.
        let mut local_log_recording_id = NULL_RECORDING_ID;
        let mut leadership_term_id = NULL_VALUE_I64;
        let mut term_base_log_position = 0i64;
        if let Some(last_term) = recording_log.find_last_term() {
            local_log_recording_id = last_term.recording_id;
            leadership_term_id = last_term.leadership_term_id;
            term_base_log_position = last_term.term_base_log_position;
            let _ = archive.stop_recording_by_identity(local_log_recording_id);
        }

        let mut snapshot_map = HashMap::new();
        for e in recording_log.entries() {
            if e.is_valid
                && (e.entry_type == ENTRY_TYPE_SNAPSHOT
                    || e.entry_type == crate::state_files::ENTRY_TYPE_STANDBY_SNAPSHOT)
            {
                snapshot_map.insert(
                    (e.service_id, e.leadership_term_id, e.log_position),
                    e.recording_id,
                );
            }
        }

        let cons_resp_ep = ctx.resolved_consensus_response_endpoint();
        let resp_ch = format!("aeron:udp?endpoint={cons_resp_ep}");
        let response_sub = aeron.add_subscription(&resp_ch, ctx.consensus_stream_id)?;

        let daisy_sub = if let Some(daisy_ep) = ctx.standby_consensus_endpoint.as_deref() {
            let ep = daisy_ep.trim();
            if ep.is_empty() {
                None
            } else {
                let ch = format!("aeron:udp?endpoint={ep}");
                Some(aeron.add_subscription(&ch, ctx.consensus_stream_id)?)
            }
        } else {
            None
        };

        let now_ns = ctx.nano_clock.nano_time();
        mark_file.signal_ready(ctx.epoch_clock.time());
        counters
            .standby_state
            .atomic()
            .set_ordered(ClusterStandbyState::SetupLog as i64);
        counters
            .source_member_id
            .atomic()
            .set_ordered(NULL_VALUE as i64);

        Ok(Self {
            ctx,
            aeron,
            archive,
            counters,
            mark_file,
            recording_log,
            handler,
            state: ClusterStandbyState::SetupLog,
            cool_down_until_ns: 0,
            next_query_deadline_ns: now_ns,
            last_progress_ns: now_ns,
            endpoint_index: 0,
            excluded_endpoints: HashSet::new(),
            response_sub,
            response_assembler: SessionAssembler::new(),
            daisy_sub,
            daisy_assembler: SessionAssembler::new(),
            cluster_members: Vec::new(),
            leader_member_id: NULL_VALUE,
            source_member_id: NULL_VALUE,
            remote_log_recording_id: NULL_RECORDING_ID,
            local_log_recording_id,
            replication_id: NULL_VALUE_I64,
            replay_session_id: randomised_int32(),
            log_position: 0,
            leadership_term_id,
            term_base_log_position,
            snapshot_map,
            replay_sub: None,
            replay_assembler: SessionAssembler::new(),
            replay_active_session_id: NULL_VALUE_I64,
            last_standby_snapshot_pos: NULL_VALUE_I64,
            pending_query_corr_id: None,
            query_sent_ns: 0,
            query_pub: None,
            pending_challenge: None,
            last_error: None,
            mark_update_deadline_ns: 0,
        })
    }

    #[inline]
    pub fn state(&self) -> ClusterStandbyState {
        self.state
    }

    #[inline]
    pub fn recording_log(&self) -> &RecordingLog {
        &self.recording_log
    }

    #[inline]
    pub fn log_position(&self) -> i64 {
        self.log_position
    }

    #[inline]
    pub fn local_log_recording_id(&self) -> i64 {
        self.local_log_recording_id
    }

    #[inline]
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    pub fn close_sessions_for_transition(&mut self) {
        self.handler.on_close_sessions();
    }

    pub fn set_state(&mut self, next: ClusterStandbyState) {
        self.state = next;
        self.counters
            .standby_state
            .atomic()
            .set_ordered(next as i64);
    }

    fn enter_cool_down(&mut self, now_ns: i64, reason: &str) {
        self.last_error = Some(reason.to_string());
        self.mark_file.error_log().record(-1, reason);
        self.counters.error_count.atomic().increment_ordered();
        self.pending_query_corr_id = None;
        self.pending_challenge = None;
        if let Some(mut p) = self.query_pub.take() {
            let _ = p.close();
        }
        self.cool_down_until_ns = now_ns + self.ctx.cool_down_interval_ns;
        self.set_state(ClusterStandbyState::CoolDown);
    }

    fn resolve_bound_response_channel(&self) -> String {
        let ep = self.ctx.resolved_consensus_response_endpoint();
        let raw = format!("aeron:udp?endpoint={ep}");
        if !ep.ends_with(":0") {
            return raw;
        }
        let cid = self.response_sub.channel_status_id();
        if cid < 0 {
            return raw;
        }
        let reader = self.aeron.counters_reader();
        let dl = Instant::now() + Duration::from_millis(250);
        while Instant::now() < dl {
            let resolved = aeron_common::counters::resolve_wildcard_channel(&reader, cid, &raw);
            if !resolved.contains(":0") {
                return resolved;
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        raw
    }

    fn send_next_backup_query(&mut self, now_ns: i64) -> Result<usize> {
        let endpoints = self.ctx.parsed_consensus_endpoints();
        if endpoints.is_empty() {
            return Err(ClusterError::Configuration(
                "no consensus endpoints configured".into(),
            ));
        }

        let mut selected: Option<String> = None;
        for step in 0..endpoints.len() {
            let idx = (self.endpoint_index + step) % endpoints.len();
            let ep = &endpoints[idx];
            if !self.excluded_endpoints.contains(ep) {
                self.endpoint_index = (idx + 1) % endpoints.len();
                selected = Some(ep.clone());
                break;
            }
        }
        let target_ep = match selected {
            Some(ep) => ep,
            None => {
                self.excluded_endpoints.clear();
                endpoints[0].clone()
            }
        };

        let pub_ch = format!("aeron:udp?endpoint={target_ep}");
        let mut pub_ = self
            .aeron
            .add_exclusive_publication(&pub_ch, self.ctx.consensus_stream_id)
            .map_err(|e| {
                ClusterError::InvalidState(format!(
                    "failed to resolve/open standby publication to '{target_ep}': {e}"
                ))
            })?;

        let corr_id = self.aeron.next_correlation_id();
        let resp_ch = self.resolve_bound_response_channel();
        let mut buf = Vec::with_capacity(128);
        BackupQuery {
            correlation_id: corr_id,
            response_stream_id: self.ctx.consensus_stream_id,
            version: CLIENT_PROTOCOL_SEMANTIC_VERSION,
            log_position: i64::MAX,
            response_channel: resp_ch,
            encoded_credentials: self.ctx.credentials_supplier.encoded_credentials(),
        }
        .encode(&mut buf);

        let dl = Instant::now() + Duration::from_millis(250);
        while !pub_.is_connected() && Instant::now() < dl {
            std::thread::sleep(Duration::from_micros(200));
        }
        if pub_.offer(&buf).is_err() {
            self.excluded_endpoints.insert(target_ep);
            let _ = pub_.close();
            return Ok(0);
        }

        self.query_pub = Some(pub_);
        self.pending_query_corr_id = Some(corr_id);
        self.query_sent_ns = now_ns;
        Ok(1)
    }

    fn poll_response_channel(&mut self, now_ns: i64) -> Result<usize> {
        let mut packets = Vec::new();
        let n = self.response_assembler.poll(&self.response_sub, 16, |data, _| {
            packets.push(data.to_vec());
        });

        for data in packets {
            let Ok(sh) = SbeMessageHeader::decode(&data) else {
                continue;
            };
            if sh.schema_id != CLUSTER_SCHEMA_ID {
                continue;
            }
            match sh.template_id {
                TEMPLATE_CHALLENGE => {
                    if let Ok(ch) = Challenge::decode(&data) {
                        if Some(ch.correlation_id) == self.pending_query_corr_id {
                            self.pending_challenge = Some(ch);
                        }
                    }
                }
                TEMPLATE_SESSION_EVENT => {
                    if let Ok(ev) = SessionEvent::decode(&data) {
                        if Some(ev.correlation_id) != self.pending_query_corr_id {
                            continue;
                        }
                        match ev.code {
                            EventCode::AuthenticationRejected | EventCode::Error => {
                                return Err(ClusterError::InvalidState(format!(
                                    "standby authentication rejected: {}",
                                    ev.detail
                                )));
                            }
                            EventCode::Redirect => {
                                self.pending_query_corr_id = None;
                                if let Some(mut p) = self.query_pub.take() {
                                    let _ = p.close();
                                }
                            }
                            _ => {}
                        }
                    }
                }
                TEMPLATE_BACKUP_RESPONSE => {
                    if let Ok(resp) = BackupResponse::decode(&data) {
                        if Some(resp.correlation_id) == self.pending_query_corr_id {
                            self.pending_query_corr_id = None;
                            if let Some(mut p) = self.query_pub.take() {
                                let _ = p.close();
                            }
                            self.on_backup_response(resp, now_ns)?;
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some(ch) = self.pending_challenge.take() {
            if let Some(pub_) = self.query_pub.as_mut() {
                let mut buf = Vec::with_capacity(128);
                ChallengeResponse {
                    correlation_id: ch.correlation_id,
                    cluster_session_id: ch.cluster_session_id,
                    encoded_credentials: self
                        .ctx
                        .credentials_supplier
                        .on_challenge(&ch.encoded_challenge),
                }
                .encode(&mut buf);
                let _ = pub_.offer(&buf);
            }
        }

        Ok(n)
    }

    fn on_backup_response(&mut self, resp: BackupResponse, now_ns: i64) -> Result<()> {
        // Spec §5.2 & §13: responder with memberId == NULL_VALUE is rejected and retried against next peer.
        if resp.member_id == NULL_VALUE {
            self.next_query_deadline_ns = now_ns;
            return Ok(());
        }

        self.leader_member_id = resp.leader_member_id;
        self.source_member_id = resp.member_id;
        self.counters
            .source_member_id
            .atomic()
            .set_ordered(resp.member_id as i64);
        self.counters.heartbeat_responses.atomic().increment_ordered();
        self.last_progress_ns = now_ns;

        if !resp.cluster_members.is_empty() {
            if let Ok(parsed) = ClusterMember::parse(&resp.cluster_members) {
                self.cluster_members = parsed;
            }
        }

        let src_archive_ep = self
            .cluster_members
            .iter()
            .find(|m| m.id == resp.member_id)
            .or_else(|| self.cluster_members.iter().find(|m| m.id == resp.leader_member_id))
            .map(|m| m.archive_endpoint.clone())
            .filter(|s| !s.is_empty());

        let Some(archive_ep) = src_archive_ep else {
            return Ok(());
        };
        let mut src_ch = ChannelUri::parse("aeron:udp")?;
        src_ch.put(aeron_common::channel_uri::ENDPOINT_PARAM_NAME, &archive_ep);
        let src_control_ch = src_ch.to_string();

        // Replicate missing snapshots; skip snapshots already present locally at same (serviceId, termId, logPosition) (§5.2).
        for snap in &resp.snapshots {
            if self.snapshot_map.contains_key(&(
                snap.service_id,
                snap.leadership_term_id,
                snap.log_position,
            )) {
                continue;
            }
            let local_rec_id = self.replicate_snapshot_from(snap, &src_control_ch)?;
            self.recording_log.append_snapshot(
                local_rec_id,
                snap.leadership_term_id,
                snap.term_base_log_position,
                snap.log_position,
                snap.timestamp,
                snap.service_id,
            )?;
            self.snapshot_map.insert(
                (snap.service_id, snap.leadership_term_id, snap.log_position),
                local_rec_id,
            );
        }

        // Start log replication / live follow if remote log exists.
        if resp.log_recording_id != NULL_RECORDING_ID && self.replication_id == NULL_VALUE_I64 {
            let rep_ep = self.ctx.resolved_catchup_endpoint();
            let rep_ch = format!("aeron:udp?endpoint={rep_ep}");
            let arch_resp_ep = self.ctx.resolved_archive_response_endpoint();
            let mut params = ReplicationParams::new()
                .dst_recording_id(self.local_log_recording_id)
                .replication_channel(&rep_ch);
            if !arch_resp_ep.is_empty() {
                params = params.src_response_channel(format!("aeron:udp?endpoint={arch_resp_ep}"));
            }
            self.remote_log_recording_id = resp.log_recording_id;
            self.leadership_term_id = resp.log_leadership_term_id;
            self.term_base_log_position = resp.log_term_base_log_position;
            self.replication_id = self.archive.replicate(
                resp.log_recording_id,
                self.ctx.remote_archive_control_stream_id,
                &src_control_ch,
                &params,
            )?;
        }

        Ok(())
    }

    fn replicate_snapshot_from(
        &mut self,
        snap: &BackupSnapshotEntry,
        src_control_ch: &str,
    ) -> Result<i64> {
        let rep_ch = format!("aeron:udp?endpoint={}", self.ctx.resolved_catchup_endpoint());
        let mut params = ReplicationParams::new()
            .replication_channel(&rep_ch)
            .live_destination("");
        let arch_resp = self.ctx.resolved_archive_response_endpoint();
        if !arch_resp.is_empty() {
            params = params.src_response_channel(format!("aeron:udp?endpoint={arch_resp}"));
        }
        let rep_id = self.archive.replicate(
            snap.recording_id,
            self.ctx.remote_archive_control_stream_id,
            src_control_ch,
            &params,
        )?;
        let dl = Instant::now() + Duration::from_secs(10);
        let mut rec_id = NULL_RECORDING_ID;
        let mut stopped = false;
        while !stopped {
            for sig in self.archive.poll_for_recording_signals() {
                if rec_id == NULL_RECORDING_ID && sig.recording_id >= 0 {
                    rec_id = sig.recording_id;
                }
                if sig.signal == RecordingSignal::Stop && sig.recording_id == rec_id {
                    stopped = true;
                    break;
                }
            }
            if stopped {
                break;
            }
            if Instant::now() >= dl {
                let _ = self.archive.stop_replication(rep_id);
                return Err(ClusterError::InvalidState(format!(
                    "failed to replicate cluster-named snapshot recordingId={}",
                    snap.recording_id
                )));
            }
            std::thread::sleep(Duration::from_micros(250));
        }
        let _ = self.archive.stop_replication(rep_id);
        Ok(rec_id)
    }

    fn poll_log_setup_and_replay(&mut self, now_ns: i64) -> Result<usize> {
        let mut work = 0usize;
        if self.local_log_recording_id == NULL_RECORDING_ID && self.replication_id != NULL_VALUE_I64 {
            for sig in self.archive.poll_for_recording_signals() {
                if sig.recording_id >= 0 {
                    self.local_log_recording_id = sig.recording_id;
                    let _ = self.recording_log.append_term(
                        self.local_log_recording_id,
                        self.leadership_term_id.max(0),
                        self.term_base_log_position.max(0),
                        self.ctx.epoch_clock.time(),
                    );
                    self.last_progress_ns = now_ns;
                    work += 1;
                    break;
                } else if matches!(
                    sig.signal,
                    RecordingSignal::ReplicateEnd | RecordingSignal::Stop
                ) {
                    // Empty source log (0 bytes at current term): transition into Standby cleanly.
                    self.replication_id = NULL_VALUE_I64;
                    self.log_position = self.log_position.max(sig.position.max(0));
                    self.last_progress_ns = now_ns;
                    if self.state == ClusterStandbyState::SetupLog {
                        self.set_state(ClusterStandbyState::Standby);
                    }
                    work += 1;
                    break;
                }
            }
        }

        if self.state == ClusterStandbyState::SetupLog && self.local_log_recording_id != NULL_RECORDING_ID
        {
            if let Ok(rec_pos) = self
                .archive
                .get_max_recorded_position(self.local_log_recording_id)
            {
                if rec_pos >= 0 {
                    // Start local replay from `self.log_position` to drive standby state without backpressure.
                    let replay_ch = ChannelUri::add_session_id(
                        &self.ctx.replay_channel,
                        self.replay_session_id,
                    )?;
                    let sub = self
                        .aeron
                        .add_subscription(&replay_ch, self.ctx.replay_stream_id)?;
                    let replay_sid = self.archive.start_replay(
                        self.local_log_recording_id,
                        self.log_position,
                        i64::MAX,
                        &replay_ch,
                        self.ctx.replay_stream_id,
                    )?;
                    self.replay_sub = Some(sub);
                    self.replay_active_session_id = replay_sid;
                    self.last_progress_ns = now_ns;
                    self.set_state(ClusterStandbyState::Standby);
                    work += 1;
                }
            }
        }

        if self.state == ClusterStandbyState::Standby {
            let mut frames = Vec::new();
            if let Some(sub) = self.replay_sub.as_ref() {
                let n = self.replay_assembler.poll(sub, MAX_REPLAY_POLL_WORK, |data, hdr| {
                    frames.push((hdr.position(), data.to_vec()));
                });
                work += n;
            }
            for (end_pos, data) in frames {
                self.last_progress_ns = now_ns;
                self.log_position = self.log_position.max(end_pos);
                if let Ok(sh) = SbeMessageHeader::decode(&data) {
                    if sh.schema_id == CLUSTER_SCHEMA_ID
                        && sh.template_id == TEMPLATE_CLUSTER_ACTION_REQUEST
                    {
                        if let Ok(act) = ClusterActionRequest::decode(&data) {
                            if act.action == ClusterAction::Snapshot
                                && (act.flags & CLUSTER_ACTION_FLAGS_STANDBY_SNAPSHOT != 0
                                    || act.flags == 0)
                                && self.ctx.standby_snapshots_enabled
                                && end_pos > self.last_standby_snapshot_pos
                            {
                                self.take_and_notify_standby_snapshot(end_pos)?;
                                self.last_standby_snapshot_pos = end_pos;
                                work += 1;
                            }
                        }
                    } else if sh.schema_id == CLUSTER_SCHEMA_ID
                        && sh.template_id == TEMPLATE_NEW_LEADERSHIP_TERM_EVENT
                    {
                        if let Ok(ev) = NewLeadershipTermEvent::decode(&data) {
                            self.leadership_term_id = ev.leadership_term_id;
                            self.term_base_log_position = ev.term_base_log_position;
                            if self.local_log_recording_id != NULL_RECORDING_ID
                                && ev.leadership_term_id >= 0
                                && self
                                    .recording_log
                                    .find_last_term()
                                    .is_none_or(|last| {
                                        ev.leadership_term_id > last.leadership_term_id
                                    })
                            {
                                if let Some(last) = self.recording_log.find_last_term() {
                                    if ev.term_base_log_position > last.log_position {
                                        let prev_term = last.leadership_term_id;
                                        self.recording_log.commit_log_position(
                                            prev_term,
                                            ev.term_base_log_position,
                                        )?;
                                    }
                                }
                                self.recording_log.append_term(
                                    self.local_log_recording_id,
                                    ev.leadership_term_id,
                                    ev.term_base_log_position,
                                    ev.timestamp,
                                )?;
                            }
                        }
                        self.handler.on_log_fragment(sh.template_id, &data);
                    } else {
                        self.handler.on_log_fragment(sh.template_id, &data);
                    }
                }
            }
        }

        Ok(work)
    }

    pub fn take_and_notify_standby_snapshot(&mut self, log_position: i64) -> Result<()> {
        let mut entries = self.handler.on_standby_snapshot_taken(log_position)?;
        if entries.is_empty() {
            // Ensure standby recording exists on standby's own archive if handler returned none.
            let local_ep = self
                .ctx
                .standby_archive_endpoint
                .clone()
                .unwrap_or_else(|| "localhost:8010".to_string());
            entries.push(StandbySnapshotEntry {
                recording_id: self.local_log_recording_id.max(0),
                leadership_term_id: self.leadership_term_id.max(0),
                term_base_log_position: self.term_base_log_position.max(0),
                log_position,
                timestamp: self.ctx.cluster_clock.time(),
                service_id: CONSENSUS_MODULE_SERVICE_ID,
                archive_endpoint: local_ep,
            });
        }
        for e in &entries {
            self.recording_log.append_standby_snapshot(
                e.recording_id,
                e.leadership_term_id,
                e.term_base_log_position,
                e.log_position,
                e.timestamp,
                e.service_id,
                &e.archive_endpoint,
            )?;
            self.snapshot_map.insert(
                (e.service_id, e.leadership_term_id, e.log_position),
                e.recording_id,
            );
        }

        if self.ctx.standby_snapshot_notifications_enabled {
            self.notify_cluster_members_standby_snapshot(entries);
        }
        Ok(())
    }

    /// Fans out `StandbySnapshot` (`81`) to each cluster member using a **per-member** timeout (§7).
    pub fn notify_cluster_members_standby_snapshot(&mut self, entries: Vec<StandbySnapshotEntry>) {
        if entries.is_empty() {
            return;
        }
        let mut buf = Vec::with_capacity(256);
        StandbySnapshot {
            correlation_id: self.aeron.next_correlation_id(),
            version: crate::codecs::CLUSTER_SCHEMA_VERSION as i32,
            response_stream_id: self.ctx.consensus_stream_id,
            snapshots: entries,
            response_channel: self.resolve_bound_response_channel(),
            encoded_credentials: self.ctx.credentials_supplier.encoded_credentials(),
        }
        .encode(&mut buf);

        let per_member_timeout = Duration::from_nanos(
            self.ctx.standby_snapshot_notification_timeout_ns.max(1_000_000) as u64,
        );
        for ep in self.ctx.parsed_consensus_endpoints() {
            let ch = format!("aeron:udp?endpoint={ep}");
            let Ok(mut pub_) = self
                .aeron
                .add_exclusive_publication(&ch, self.ctx.consensus_stream_id)
            else {
                // Spec §7 & §11: unresolvable/unreachable endpoint skipped per member.
                continue;
            };
            let dl = Instant::now() + per_member_timeout;
            while Instant::now() < dl {
                if pub_.is_connected() {
                    match pub_.offer(&buf) {
                        Ok(_) => break,
                        Err(
                            OfferError::BackPressured
                            | OfferError::AdminAction
                            | OfferError::NotConnected,
                        ) => {}
                        Err(_) => break,
                    }
                }
                std::thread::sleep(Duration::from_micros(250));
            }
            let _ = pub_.close();
        }
    }

    /// Serves downstream daisy-chained standbys querying channel `d` (spec §3 & §6).
    fn poll_daisy_chain(&mut self) -> Result<usize> {
        let Some(sub) = self.daisy_sub.as_ref() else {
            return Ok(0);
        };
        let mut queries = Vec::new();
        let n = self.daisy_assembler.poll(sub, 8, |data, _| {
            if let Ok(sh) = SbeMessageHeader::decode(data) {
                if sh.schema_id == CLUSTER_SCHEMA_ID && sh.template_id == TEMPLATE_BACKUP_QUERY {
                    if let Ok(q) = BackupQuery::decode(data) {
                        queries.push(q);
                    }
                }
            }
        });
        if queries.is_empty() {
            return Ok(n);
        }

        let snapshots: Vec<BackupSnapshotEntry> = self
            .recording_log
            .entries()
            .iter()
            .filter(|e| {
                e.is_valid
                    && (e.entry_type == ENTRY_TYPE_SNAPSHOT
                        || e.entry_type == crate::state_files::ENTRY_TYPE_STANDBY_SNAPSHOT)
            })
            .map(|e| BackupSnapshotEntry {
                recording_id: e.recording_id,
                leadership_term_id: e.leadership_term_id,
                term_base_log_position: e.term_base_log_position,
                log_position: e.log_position,
                timestamp: e.timestamp,
                service_id: e.service_id,
            })
            .collect();

        let self_ep = self
            .ctx
            .standby_consensus_endpoint
            .clone()
            .unwrap_or_default();
        let self_arch = self
            .ctx
            .standby_archive_endpoint
            .clone()
            .unwrap_or_default();
        let member_str = format!(
            "{},{self_ep},{self_ep},{self_ep},{self_ep},{self_arch}",
            self.ctx.cluster_member_id
        );

        let mut buf = Vec::with_capacity(256);
        for q in queries {
            buf.clear();
            BackupResponse {
                correlation_id: q.correlation_id,
                log_recording_id: self.local_log_recording_id,
                log_leadership_term_id: self.leadership_term_id.max(0),
                log_term_base_log_position: self.term_base_log_position.max(0),
                last_leadership_term_id: self.leadership_term_id.max(0),
                last_term_base_log_position: self.term_base_log_position.max(0),
                commit_position_counter_id: NULL_COUNTER_ID,
                leader_member_id: self.ctx.cluster_member_id,
                member_id: self.ctx.cluster_member_id,
                snapshots: snapshots.clone(),
                cluster_members: member_str.clone(),
            }
            .encode(&mut buf);

            if let Ok(mut pub_) = self
                .aeron
                .add_exclusive_publication(&q.response_channel, q.response_stream_id)
            {
                let dl = Instant::now() + Duration::from_millis(250);
                while !pub_.is_connected() && Instant::now() < dl {
                    std::thread::sleep(Duration::from_micros(200));
                }
                let _ = pub_.offer(&buf);
                let _ = pub_.close();
            }
        }
        Ok(n)
    }
}

impl Agent for ClusterStandbyAgent {
    fn do_work(&mut self) -> aeron_common::error::Result<usize> {
        let cycle_start = self.ctx.nano_clock.nano_time();
        if cycle_start >= self.mark_update_deadline_ns {
            self.mark_update_deadline_ns = cycle_start + 1_000_000_000;
            self.mark_file
                .update_activity_timestamp(self.ctx.epoch_clock.time());
            let _ = self.archive.ping();
        }

        let mut work = 0usize;
        let step_res: Result<usize> = (|| {
            if self.state == ClusterStandbyState::CoolDown {
                if cycle_start < self.cool_down_until_ns {
                    return Ok(0);
                }
                self.last_progress_ns = cycle_start;
                self.set_state(ClusterStandbyState::SetupLog);
            }

            work += self.poll_response_channel(cycle_start)?;
            work += self.poll_daisy_chain()?;

            if let Some(_corr) = self.pending_query_corr_id {
                if cycle_start.saturating_sub(self.query_sent_ns)
                    >= self.ctx.backup_response_timeout_ns
                {
                    self.pending_query_corr_id = None;
                    if let Some(mut p) = self.query_pub.take() {
                        let _ = p.close();
                    }
                    self.next_query_deadline_ns = cycle_start;
                }
            } else if cycle_start >= self.next_query_deadline_ns {
                work += self.send_next_backup_query(cycle_start)?;
                if self.pending_query_corr_id.is_some() {
                    self.next_query_deadline_ns = cycle_start + self.ctx.backup_interval_ns;
                } else {
                    self.next_query_deadline_ns = cycle_start;
                }
            }

            work += self.poll_log_setup_and_replay(cycle_start)?;

            if ToggleState::from_i64(self.counters.control_toggle.get()) == ToggleState::Snapshot {
                ToggleState::reset(&self.counters.control_toggle.atomic());
                if self.ctx.standby_snapshots_enabled {
                    self.take_and_notify_standby_snapshot(self.log_position)?;
                }
            }

            if self.state == ClusterStandbyState::Standby
                && self.ctx.backup_progress_timeout_ns > 0
                && cycle_start.saturating_sub(self.last_progress_ns)
                    >= self.ctx.backup_progress_timeout_ns
            {
                return Err(ClusterError::Timeout("progress has stalled".into()));
            }
            Ok(work)
        })();

        if let Err(err) = step_res {
            let msg = err.to_string();
            if msg.contains("authentication rejected")
                || msg.contains("failed to replicate cluster-named snapshot")
            {
                return Err(aeron_common::AeronError::IllegalState(msg));
            }
            self.enter_cool_down(cycle_start, &msg);
        }

        let elapsed = self.ctx.nano_clock.nano_time().saturating_sub(cycle_start);
        let max_c = self.counters.max_cycle_time.atomic();
        if elapsed > max_c.get() {
            max_c.set_ordered(elapsed);
        }
        if self.ctx.standby_cycle_threshold_ns > 0 && elapsed > self.ctx.standby_cycle_threshold_ns {
            self.counters.cycle_time_exceeded.atomic().increment_ordered();
        }
        Ok(work)
    }

    fn on_close(&mut self) {
        self.set_state(ClusterStandbyState::Closed);
        if self.replay_active_session_id != NULL_VALUE_I64 {
            let _ = self.archive.stop_replay(self.replay_active_session_id);
        }
        if self.replication_id != NULL_VALUE_I64 {
            let _ = self.archive.stop_replication(self.replication_id);
        }
        if let Some(mut p) = self.query_pub.take() {
            let _ = p.close();
        }
        self.handler.on_close_sessions();
        self.mark_file.close();
    }

    fn role_name(&self) -> &str {
        "cluster-standby"
    }
}

/// Handle owning a running [`ClusterStandbyAgent`] thread.
pub struct ClusterStandby {
    _runner: AgentRunner,
}

impl ClusterStandby {
    pub fn launch(
        ctx: ClusterStandbyContext,
        handler: Box<dyn StandbyLogHandler>,
    ) -> Result<Self> {
        let agent = ClusterStandbyAgent::start(ctx, handler)?;
        let runner = AgentRunner::start(
            agent,
            Box::new(YieldingIdleStrategy),
            Arc::new(|err| eprintln!("ClusterStandby error: {err}")),
        )?;
        Ok(Self { _runner: runner })
    }

    pub fn close(self) {
        drop(self._runner);
    }
}
