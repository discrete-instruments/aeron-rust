use std::cmp::Ordering;

use aeron_archive::codecs::CONTROL_STREAM_ID_DEFAULT;
use aeron_archive::{AeronArchive, ReplicationParams, NULL_RECORDING_ID};
use aeron_client::{Aeron, ExclusivePublication, Subscription};
use aeron_common::bitutil::{NULL_VALUE, NULL_VALUE_I64};
use aeron_common::channel_uri::{ChannelUri, IPC_CHANNEL};

use crate::codecs::{
    AppendPosition, CanvassPosition, ClusterTimeUnit, NewLeadershipTerm, RequestVote,
    SbeMessageHeader, Vote, CLUSTER_SCHEMA_ID, CONSENSUS_PROTOCOL_SEMANTIC_VERSION,
    TEMPLATE_APPEND_POSITION, TEMPLATE_BACKUP_QUERY, TEMPLATE_CANVASS_POSITION,
    TEMPLATE_CHALLENGE_RESPONSE, TEMPLATE_HEARTBEAT_REQUEST, TEMPLATE_NEW_LEADERSHIP_TERM,
    TEMPLATE_REQUEST_VOTE, TEMPLATE_STANDBY_SNAPSHOT, TEMPLATE_VOTE,
};
use crate::counters::{ClusterCounters, ClusterRole, ElectionState};
use crate::error::Result;
use crate::member::{compare_log, has_majority_rejections, has_quorum_votes, ClusterMember};
use crate::state_files::{ClusterMarkFile, NodeStateFile, RecordingLog, RecoveryPlan};

const STATUS_INTERVAL_NS: i64 = 100_000_000; // 100ms

#[inline]
fn is_ipc_channel(ch: &str) -> bool {
    ch.starts_with(IPC_CHANNEL)
}

/// Output produced by a completed [`Election`] when entering [`ElectionState::Closed`].
pub struct ElectionOutcome {
    pub role: ClusterRole,
    pub leadership_term_id: i64,
    pub term_base_log_position: i64,
    pub appended_position: i64,
    pub committed_position: i64,
    pub leader_member_id: i32,
    pub log_session_id: i32,
    pub log_recording_id: i64,
    pub log_recording_subscription_id: i64,
    pub is_extended_recording: bool,
    pub leader_publication: Option<ExclusivePublication>,
    pub follower_subscription: Option<Subscription>,
    pub cluster_members: Vec<ClusterMember>,
}

/// Callback interface through which [`Election`] coordinates log/archive/service setup
/// with [`ConsensusModuleAgent`].
pub trait ElectionHost {
    fn aeron(&self) -> &Aeron;
    fn counters(&self) -> &ClusterCounters;
    fn archive(&mut self) -> &mut AeronArchive;
    fn recording_log(&mut self) -> &mut RecordingLog;
    fn node_state(&mut self) -> &mut NodeStateFile;
    fn mark_file(&mut self) -> &mut ClusterMarkFile;
    fn consensus_channel(&self) -> &str;
    fn consensus_stream_id(&self) -> i32;
    fn log_channel(&self) -> &str;
    fn log_stream_id(&self) -> i32;
    fn replication_channel(&self) -> &str;
    fn src_response_channel(&self) -> &str;
    fn time_unit(&self) -> ClusterTimeUnit;
    fn app_version(&self) -> i32;
    fn startup_canvass_timeout_ns(&self) -> i64;
    fn election_timeout_ns(&self) -> i64;
    fn leader_heartbeat_interval_ns(&self) -> i64;
    fn epoch_ms(&self) -> i64;
    fn are_services_ready(&self) -> bool;
    fn create_recovery_plan(&mut self) -> Result<RecoveryPlan>;

    /// Publishes the `NewLeadershipTermEvent` / log creation on Leader startup.
    fn become_leader_init(
        &mut self,
        leadership_term_id: i64,
        term_base_log_position: i64,
        prev_log_recording_id: i64,
        recovery_plan: &RecoveryPlan,
    ) -> Result<(ExclusivePublication, i32, i64, i64, bool, String)>;

    /// Notifies local services via `JoinLog` for the active log stream.
    fn notify_services_join_log(
        &mut self,
        log_position: i64,
        max_log_position: i64,
        log_session_id: i32,
        role: ClusterRole,
        log_channel: &str,
    ) -> Result<()>;

    /// Sends `RequestServiceAck` / snapshot barrier checks during replay if needed.
    fn replay_local_log(
        &mut self,
        recording_id: i64,
        start_position: i64,
        stop_position: i64,
        leadership_term_id: i64,
        role: ClusterRole,
    ) -> Result<()>;

    /// Handles auxiliary consensus-channel messages (e.g. `BackupQuery`, `HeartbeatRequest`,
    /// `StandbySnapshot`, `ChallengeResponse`) arriving while an election is in progress.
    fn on_auxiliary_consensus_message(
        &mut self,
        _template_id: u16,
        _img_corr_id: i64,
        _data: &[u8],
        _now_ns: i64,
    ) {
    }
}

/// 18-state Raft cluster election state machine mirroring `io.aeron.cluster.Election`.
pub struct Election {
    is_node_startup: bool,
    self_member_id: i32,
    appointed_leader_id: i32,
    cluster_members: Vec<ClusterMember>,

    state: ElectionState,
    role: ClusterRole,
    candidate_term_id: i64,
    voted_for_member_id: i32,
    leadership_term_id: i64,
    term_base_log_position: i64,
    log_leadership_term_id: i64,
    log_position: i64,
    appended_position: i64,
    committed_position: i64,
    leader_member_id: i32,
    leader_recording_id: i64,
    leader_log_leadership_term_id: i64,
    leader_commit_position: i64,
    log_session_id: i32,
    log_recording_id: i64,
    log_recording_subscription_id: i64,
    is_extended_recording: bool,
    applied_position: i64,

    time_of_update_ns: i64,
    nomination_deadline_ns: i64,
    status_send_deadline_ns: i64,

    replication_id: Option<i64>,
    pre_catchup_position: i64,
    catchup_target_position: i64,
    catchup_last_progress_pos: i64,
    leader_publication: Option<ExclusivePublication>,
    follower_subscription: Option<Subscription>,
    follower_log_channel: String,
    follower_join_position: i64,
    follower_recording_pending: bool,
    recovery_plan: Option<RecoveryPlan>,
    encode_buf: Vec<u8>,
}

impl Election {
    pub fn new(
        is_node_startup: bool,
        self_member_id: i32,
        appointed_leader_id: i32,
        _cluster_id: i32,
        cluster_members: Vec<ClusterMember>,
        committed_position: i64,
        applied_position: i64,
    ) -> Self {
        let initial_committed = committed_position.max(0);
        Self {
            is_node_startup,
            self_member_id,
            appointed_leader_id,
            cluster_members,
            state: ElectionState::Init,
            role: ClusterRole::Follower,
            candidate_term_id: NULL_VALUE_I64,
            voted_for_member_id: NULL_VALUE,
            leadership_term_id: NULL_VALUE_I64,
            term_base_log_position: 0,
            log_leadership_term_id: NULL_VALUE_I64,
            log_position: 0,
            appended_position: 0,
            committed_position: initial_committed,
            leader_member_id: NULL_VALUE,
            leader_recording_id: NULL_VALUE_I64,
            leader_log_leadership_term_id: NULL_VALUE_I64,
            leader_commit_position: NULL_VALUE_I64,
            log_session_id: NULL_VALUE,
            log_recording_id: NULL_VALUE_I64,
            log_recording_subscription_id: NULL_VALUE_I64,
            is_extended_recording: false,
            applied_position: applied_position.max(0),
            time_of_update_ns: 0,
            nomination_deadline_ns: 0,
            status_send_deadline_ns: 0,
            replication_id: None,
            pre_catchup_position: 0,
            catchup_target_position: 0,
            catchup_last_progress_pos: -1,
            leader_publication: None,
            follower_subscription: None,
            follower_log_channel: String::new(),
            follower_join_position: 0,
            follower_recording_pending: false,
            recovery_plan: None,
            encode_buf: Vec::with_capacity(256),
        }
    }

    #[inline]
    pub fn state(&self) -> ElectionState {
        self.state
    }

    #[inline]
    pub fn role(&self) -> ClusterRole {
        self.role
    }

    #[inline]
    pub fn members(&self) -> &[ClusterMember] {
        &self.cluster_members
    }

    #[inline]
    pub fn members_mut(&mut self) -> &mut Vec<ClusterMember> {
        &mut self.cluster_members
    }

    fn stop_active_log_recording(&mut self, host: &mut dyn ElectionHost) {
        if self.log_recording_subscription_id != NULL_VALUE_I64 {
            let _ = host
                .archive()
                .stop_recording_subscription(self.log_recording_subscription_id);
            self.log_recording_subscription_id = NULL_VALUE_I64;
        }
        if self.log_recording_id != NULL_VALUE_I64 {
            let _ = host
                .archive()
                .stop_recording_by_identity(self.log_recording_id);
        }
    }

    fn set_state(&mut self, next: ElectionState, now_ns: i64, host: &dyn ElectionHost) {
        self.state = next;
        self.time_of_update_ns = now_ns;
        // Defer publishing ElectionState::Closed until ConsensusModule finishes applying the
        // outcome (control toggle, leadership term event, and extension callbacks).
        if next != ElectionState::Closed {
            host.counters()
                .election_state
                .atomic()
                .set_ordered(next as i64);
        }
    }

    /// Executes one non-blocking step of the Raft election state machine.
    /// Returns `Ok(Some(outcome))` once the election reaches [`ElectionState::Closed`].
    pub fn do_work(
        &mut self,
        now_ns: i64,
        host: &mut dyn ElectionHost,
        consensus_sub: &Subscription,
        assembler: &mut crate::codecs::SessionAssembler,
    ) -> Result<Option<ElectionOutcome>> {
        if self.state != ElectionState::Init {
            self.poll_consensus(now_ns, host, consensus_sub, assembler)?;
        }

        match self.state {
            ElectionState::Init => self.on_init(now_ns, host)?,
            ElectionState::Canvass => self.on_canvass(now_ns, host)?,
            ElectionState::Nominate => self.on_nominate(now_ns, host)?,
            ElectionState::CandidateBallot => self.on_candidate_ballot(now_ns, host)?,
            ElectionState::FollowerBallot => self.on_follower_ballot(now_ns, host)?,
            ElectionState::LeaderLogReplication => self.on_leader_log_replication(now_ns, host)?,
            ElectionState::LeaderReplay => self.on_leader_replay(now_ns, host)?,
            ElectionState::LeaderInit => self.on_leader_init(now_ns, host)?,
            ElectionState::LeaderReady => self.on_leader_ready(now_ns, host)?,
            ElectionState::FollowerLogReplication => {
                self.on_follower_log_replication(now_ns, host)?
            }
            ElectionState::FollowerReplay => self.on_follower_replay(now_ns, host)?,
            ElectionState::FollowerCatchupInit => self.on_follower_catchup_init(now_ns, host)?,
            ElectionState::FollowerCatchupAwait => self.on_follower_catchup_await(now_ns, host)?,
            ElectionState::FollowerCatchup => self.on_follower_catchup(now_ns, host)?,
            ElectionState::FollowerLogInit => self.on_follower_log_init(now_ns, host)?,
            ElectionState::FollowerLogAwait => self.on_follower_log_await(now_ns, host)?,
            ElectionState::FollowerReady => self.on_follower_ready(now_ns, host)?,
            ElectionState::Closed => {
                return Ok(Some(ElectionOutcome {
                    role: self.role,
                    leadership_term_id: self.leadership_term_id,
                    term_base_log_position: self.term_base_log_position,
                    appended_position: self.appended_position,
                    committed_position: self.committed_position,
                    leader_member_id: self.leader_member_id,
                    log_session_id: self.log_session_id,
                    log_recording_id: self.log_recording_id,
                    log_recording_subscription_id: self.log_recording_subscription_id,
                    is_extended_recording: self.is_extended_recording,
                    leader_publication: self.leader_publication.take(),
                    follower_subscription: self.follower_subscription.take(),
                    cluster_members: std::mem::take(&mut self.cluster_members),
                }));
            }
        }

        if self.state == ElectionState::Closed {
            return Ok(Some(ElectionOutcome {
                role: self.role,
                leadership_term_id: self.leadership_term_id,
                term_base_log_position: self.term_base_log_position,
                appended_position: self.appended_position,
                committed_position: self.committed_position,
                leader_member_id: self.leader_member_id,
                log_session_id: self.log_session_id,
                log_recording_id: self.log_recording_id,
                log_recording_subscription_id: self.log_recording_subscription_id,
                is_extended_recording: self.is_extended_recording,
                leader_publication: self.leader_publication.take(),
                follower_subscription: self.follower_subscription.take(),
                cluster_members: std::mem::take(&mut self.cluster_members),
            }));
        }

        Ok(None)
    }

    fn on_init(&mut self, now_ns: i64, host: &mut dyn ElectionHost) -> Result<()> {
        let recovery_plan = host.create_recovery_plan()?;

        let last_term_entry = host.recording_log().find_last_term().cloned();
        let node_candidate_term = host.node_state().candidate_term_id();

        let snap_pos = recovery_plan
            .snapshots
            .first()
            .map(|s| s.log_position.max(0))
            .unwrap_or(0);
        let snap_term = recovery_plan
            .snapshots
            .first()
            .map(|s| s.leadership_term_id)
            .unwrap_or(NULL_VALUE_I64);

        if let Some(ref log) = recovery_plan.log {
            let log_end = log.stop_position.max(log.start_position);
            if log_end >= snap_pos && log.leadership_term_id >= snap_term {
                self.log_leadership_term_id = log.leadership_term_id;
                self.log_position = log_end;
                self.appended_position = self.log_position;
                self.committed_position =
                    recovery_plan.committed_log_position.min(self.log_position);
                self.log_recording_id = log.recording_id;
            } else {
                // Replicated snapshot is ahead of the local term recording; resume from the snapshot.
                self.log_leadership_term_id = recovery_plan.last_leadership_term_id;
                self.log_position = snap_pos;
                self.appended_position = snap_pos;
                self.committed_position = snap_pos;
                self.log_recording_id = NULL_VALUE_I64;
            }
        } else if !recovery_plan.snapshots.is_empty() {
            self.log_leadership_term_id = recovery_plan.last_leadership_term_id;
            self.log_position = recovery_plan.appended_log_position.max(0);
            self.appended_position = self.log_position;
            self.committed_position = recovery_plan.committed_log_position.max(0);
            self.log_recording_id = NULL_VALUE_I64;
        } else if let Some(ref term) = last_term_entry {
            self.log_leadership_term_id = term.leadership_term_id;
            self.log_position = term.log_position.max(term.term_base_log_position);
            self.appended_position = self.log_position;
            self.committed_position = self.log_position;
            self.log_recording_id = NULL_VALUE_I64;
        } else {
            self.log_leadership_term_id = NULL_VALUE_I64;
            self.log_position = 0;
            self.appended_position = 0;
            self.committed_position = 0;
            self.log_recording_id = NULL_VALUE_I64;
        }

        self.candidate_term_id = node_candidate_term.max(self.log_leadership_term_id);
        self.leadership_term_id = self.candidate_term_id;
        if self.is_node_startup {
            self.applied_position = recovery_plan
                .snapshots
                .first()
                .map(|s| s.log_position)
                .unwrap_or(0)
                .max(0);
        } else {
            self.applied_position = self.applied_position.min(self.log_position);
            self.committed_position = self
                .committed_position
                .max(self.applied_position)
                .min(self.log_position);
        }
        self.recovery_plan = Some(recovery_plan);

        // Single-node cluster skips peer canvass and immediately becomes Leader.
        if self.cluster_members.len() <= 1 {
            if self.candidate_term_id < 0 {
                self.candidate_term_id = 0;
            } else {
                self.candidate_term_id += 1;
            }
            self.leadership_term_id = self.candidate_term_id;
            self.term_base_log_position = self.appended_position;
            self.leader_member_id = self.self_member_id;
            let now_ms = host.epoch_ms();
            host.node_state().propose_max_candidate_term_id(
                self.candidate_term_id,
                self.term_base_log_position,
                now_ms,
            )?;
            host.mark_file()
                .update_candidate_term_id(self.candidate_term_id);
            self.set_state(ElectionState::LeaderReplay, now_ns, host);
            return Ok(());
        }

        // Ensure outbound consensus publications exist for peers.
        let consensus_stream = host.consensus_stream_id();
        for member in &mut self.cluster_members {
            if member.id != self.self_member_id {
                member.ensure_consensus_publication(
                    host.aeron(),
                    consensus_stream,
                    self.self_member_id,
                );
            } else {
                member.is_leader = false;
                member.leadership_term_id = self.log_leadership_term_id;
                member.log_position = self.log_position;
            }
        }

        let jitter_ns = ((self.self_member_id as i64).abs() * 140_000_000) + 40_000_000;
        let startup_wait = if self.is_node_startup {
            host.startup_canvass_timeout_ns().max(350_000_000)
        } else {
            (host.election_timeout_ns() / 2).max(200_000_000)
        };
        self.nomination_deadline_ns = now_ns + startup_wait + jitter_ns;
        self.status_send_deadline_ns = now_ns;
        self.set_state(ElectionState::Canvass, now_ns, host);
        Ok(())
    }

    fn on_canvass(&mut self, now_ns: i64, host: &mut dyn ElectionHost) -> Result<()> {
        self.ensure_peer_publications(host);

        if now_ns >= self.status_send_deadline_ns {
            self.status_send_deadline_ns = now_ns + STATUS_INTERVAL_NS;
            let msg = CanvassPosition {
                log_leadership_term_id: self.log_leadership_term_id,
                log_position: self.log_position,
                leadership_term_id: self.candidate_term_id,
                follower_member_id: self.self_member_id,
                protocol_version: CONSENSUS_PROTOCOL_SEMANTIC_VERSION,
            };
            self.broadcast_canvass(&msg);
        }

        let can_nominate = self.appointed_leader_id == NULL_VALUE
            || self.appointed_leader_id == self.self_member_id;
        if !can_nominate {
            return Ok(());
        }

        // Fast-path when an active quorum of peers has responded and none has a higher log.
        let election_timeout = host.election_timeout_ns();
        let mut active_count = 1usize;
        let mut up_to_date_quorum = true;
        for m in &self.cluster_members {
            if m.id == self.self_member_id || !m.is_active(now_ns, election_timeout) {
                continue;
            }
            active_count += 1;
            if compare_log(
                self.log_leadership_term_id,
                self.log_position,
                m.leadership_term_id,
                m.log_position,
            ) == Ordering::Less
            {
                up_to_date_quorum = false;
                break;
            }
        }

        let has_active_quorum =
            active_count >= crate::member::quorum_threshold(self.cluster_members.len());
        if now_ns >= self.nomination_deadline_ns && has_active_quorum && up_to_date_quorum {
            self.set_state(ElectionState::Nominate, now_ns, host);
        }

        Ok(())
    }

    fn on_nominate(&mut self, now_ns: i64, host: &mut dyn ElectionHost) -> Result<()> {
        let next_term = self
            .candidate_term_id
            .max(self.log_leadership_term_id)
            .max(-1)
            + 1;
        self.candidate_term_id = next_term;
        self.voted_for_member_id = self.self_member_id;
        let now_ms = host.epoch_ms();
        host.node_state().propose_max_candidate_term_id(
            self.candidate_term_id,
            self.log_position,
            now_ms,
        )?;
        host.mark_file()
            .update_candidate_term_id(self.candidate_term_id);

        for m in &mut self.cluster_members {
            m.candidate_term_id = self.candidate_term_id;
            m.vote = if m.id == self.self_member_id {
                Some(true)
            } else {
                None
            };
        }

        let jitter = ((self.self_member_id as i64).abs() * 50_000_000) + 150_000_000;
        self.nomination_deadline_ns = now_ns + host.election_timeout_ns().max(400_000_000) + jitter;
        self.status_send_deadline_ns = now_ns;
        self.broadcast_request_vote();
        self.set_state(ElectionState::CandidateBallot, now_ns, host);
        Ok(())
    }

    fn on_candidate_ballot(&mut self, now_ns: i64, host: &mut dyn ElectionHost) -> Result<()> {
        self.ensure_peer_publications(host);

        if has_quorum_votes(
            &self.cluster_members,
            self.self_member_id,
            self.candidate_term_id,
        ) {
            self.role = ClusterRole::Leader;
            self.leader_member_id = self.self_member_id;
            self.leadership_term_id = self.candidate_term_id;
            self.term_base_log_position = self.appended_position;
            host.counters()
                .node_role
                .atomic()
                .set_ordered(ClusterRole::Leader as i64);
            self.set_state(ElectionState::LeaderLogReplication, now_ns, host);
            return Ok(());
        }

        if has_majority_rejections(&self.cluster_members, self.candidate_term_id)
            || now_ns >= self.nomination_deadline_ns
        {
            let jitter = (now_ns.abs() % 97) * 2_000_000;
            let backoff =
                ((self.self_member_id as i64).abs() * 160_000_000) + 120_000_000 + jitter;
            self.nomination_deadline_ns = now_ns + backoff;
            self.set_state(ElectionState::Canvass, now_ns, host);
            return Ok(());
        }

        if now_ns >= self.status_send_deadline_ns {
            self.status_send_deadline_ns = now_ns + STATUS_INTERVAL_NS;
            self.broadcast_request_vote();
        }
        Ok(())
    }

    fn on_follower_ballot(&mut self, now_ns: i64, host: &mut dyn ElectionHost) -> Result<()> {
        self.ensure_peer_publications(host);
        if now_ns >= self.nomination_deadline_ns {
            self.nomination_deadline_ns =
                now_ns + ((self.self_member_id as i64).abs() * 40_000_000) + 150_000_000;
            self.set_state(ElectionState::Canvass, now_ns, host);
        }
        Ok(())
    }

    fn on_leader_log_replication(&mut self, now_ns: i64, host: &mut dyn ElectionHost) -> Result<()> {
        self.term_base_log_position = self.appended_position;
        self.set_state(ElectionState::LeaderReplay, now_ns, host);
        Ok(())
    }

    fn on_leader_replay(&mut self, now_ns: i64, host: &mut dyn ElectionHost) -> Result<()> {
        if !host.are_services_ready() {
            return Ok(());
        }
        let replay_start = self.applied_position;
        if self.log_recording_id != NULL_VALUE_I64 {
            let replay_stop = self.appended_position.max(replay_start);
            if replay_stop > replay_start {
                host.replay_local_log(
                    self.log_recording_id,
                    replay_start,
                    replay_stop,
                    self.log_leadership_term_id.max(0),
                    ClusterRole::Follower,
                )?;
                self.applied_position = replay_stop;
            }
        }
        self.set_state(ElectionState::LeaderInit, now_ns, host);
        Ok(())
    }

    fn on_leader_init(&mut self, now_ns: i64, host: &mut dyn ElectionHost) -> Result<()> {
        let plan = self.recovery_plan.clone().unwrap_or_default();
        let (log_pub, log_session_id, log_rec_id, rec_sub_id, is_extended, base_log_ch) = host
            .become_leader_init(
                self.leadership_term_id,
                self.term_base_log_position,
                self.log_recording_id,
                &plan,
            )?;

        for member in &mut self.cluster_members {
            member.leadership_term_id = NULL_VALUE_I64;
            member.log_position = aeron_archive::NULL_POSITION;
            if member.id == self.self_member_id {
                member.is_leader = true;
                member.leadership_term_id = self.leadership_term_id;
                member.log_position = self.appended_position;
                member.time_of_last_append_ns = now_ns;
            } else {
                member.is_leader = false;
                member.time_of_last_append_ns = NULL_VALUE_I64;
                if !member.log_endpoint.is_empty() && !is_ipc_channel(&base_log_ch) {
                    let dest = format!("aeron:udp?endpoint={}", member.log_endpoint);
                    let _ = log_pub.add_destination(&dest);
                }
            }
        }

        self.log_session_id = log_session_id;
        self.log_recording_id = log_rec_id;
        self.log_recording_subscription_id = rec_sub_id;
        self.is_extended_recording = is_extended;
        self.leader_publication = Some(log_pub);
        self.role = ClusterRole::Leader;
        self.leader_member_id = self.self_member_id;

        let service_log_ch = if is_ipc_channel(&base_log_ch) {
            IPC_CHANNEL.to_string()
        } else {
            format!("aeron-spy:{base_log_ch}")
        };
        host.notify_services_join_log(
            self.term_base_log_position,
            self.term_base_log_position,
            log_session_id,
            ClusterRole::Leader,
            &service_log_ch,
        )?;

        self.status_send_deadline_ns = now_ns;
        self.broadcast_new_leadership_term(host.app_version());
        self.set_state(ElectionState::LeaderReady, now_ns, host);
        Ok(())
    }

    fn commit_prior_term(&self, host: &mut dyn ElectionHost) -> Result<()> {
        if self.log_leadership_term_id >= 0
            && host
                .recording_log()
                .find_term_entry(self.log_leadership_term_id)
                .is_some()
        {
            host.recording_log()
                .commit_log_position(self.log_leadership_term_id, self.term_base_log_position)?;
        }
        Ok(())
    }

    fn on_leader_ready(&mut self, now_ns: i64, host: &mut dyn ElectionHost) -> Result<()> {
        if self.cluster_members.len() <= 1 {
            self.commit_prior_term(host)?;
            self.committed_position = self.term_base_log_position;
            self.set_state(ElectionState::Closed, now_ns, host);
            return Ok(());
        }

        let heartbeat_interval = host
            .leader_heartbeat_interval_ns()
            .clamp(10_000_000, STATUS_INTERVAL_NS);
        if now_ns >= self.status_send_deadline_ns {
            self.status_send_deadline_ns = now_ns + heartbeat_interval;
            self.broadcast_new_leadership_term(host.app_version());
        }

        let threshold = crate::member::quorum_threshold(self.cluster_members.len());
        let mut ready_count = 0usize;
        for m in &self.cluster_members {
            if m.id == self.self_member_id
                || (m.leadership_term_id == self.leadership_term_id
                    && m.log_position >= self.term_base_log_position)
            {
                ready_count += 1;
            }
        }

        if ready_count >= threshold {
            self.commit_prior_term(host)?;
            self.committed_position = self.term_base_log_position;
            self.set_state(ElectionState::Closed, now_ns, host);
        } else if now_ns.saturating_sub(self.time_of_update_ns)
            >= host.election_timeout_ns().max(2_000_000_000)
        {
            self.reset_to_canvass(now_ns, host);
        }
        Ok(())
    }

    fn reset_to_canvass(&mut self, now_ns: i64, host: &mut dyn ElectionHost) {
        self.leader_member_id = NULL_VALUE;
        self.nomination_deadline_ns =
            now_ns + ((self.self_member_id as i64).abs() * 140_000_000) + 100_000_000;
        self.set_state(ElectionState::Canvass, now_ns, host);
    }

    fn on_follower_log_replication(
        &mut self,
        now_ns: i64,
        host: &mut dyn ElectionHost,
    ) -> Result<()> {
        let sync_target = self.catchup_target_position.max(self.term_base_log_position);
        if sync_target < self.committed_position {
            self.reset_to_canvass(now_ns, host);
            return Ok(());
        }
        let divergent_term = self.log_leadership_term_id != self.leader_log_leadership_term_id
            && self.appended_position > self.committed_position;
        let truncate_pos = if divergent_term {
            self.committed_position
        } else {
            sync_target
        };
        if (divergent_term || self.appended_position > sync_target)
            && self.log_recording_id != NULL_VALUE_I64
            && self.appended_position > truncate_pos
        {
            host.archive()
                .truncate_recording(self.log_recording_id, truncate_pos)?;
            self.appended_position = truncate_pos;
            self.log_position = truncate_pos;
        }

        if self.appended_position < sync_target && self.leader_recording_id != NULL_VALUE_I64 {
            self.pre_catchup_position = self.appended_position;
            self.catchup_target_position = sync_target;
            self.set_state(ElectionState::FollowerCatchupInit, now_ns, host);
        } else {
            self.pre_catchup_position = self.appended_position;
            self.set_state(ElectionState::FollowerReplay, now_ns, host);
        }
        Ok(())
    }

    fn on_follower_catchup_init(
        &mut self,
        now_ns: i64,
        host: &mut dyn ElectionHost,
    ) -> Result<()> {
        let leader_archive_ep = self
            .cluster_members
            .iter()
            .find(|m| m.id == self.leader_member_id)
            .map(|m| m.archive_endpoint.clone())
            .unwrap_or_default();

        if leader_archive_ep.is_empty() || self.leader_recording_id == NULL_VALUE_I64 {
            self.set_state(ElectionState::FollowerReplay, now_ns, host);
            return Ok(());
        }

        let src_control_ch = format!("aeron:udp?endpoint={leader_archive_ep}");
        let dst_rec_id = if self.log_recording_id != NULL_VALUE_I64 {
            self.log_recording_id
        } else {
            NULL_RECORDING_ID
        };

        let mut params = ReplicationParams::new()
            .stop_position(self.catchup_target_position)
            .dst_recording_id(dst_rec_id);
        let repl_ch = host.replication_channel().to_string();
        if !repl_ch.is_empty() {
            params = params.replication_channel(repl_ch);
        }
        let src_resp = host.src_response_channel().to_string();
        if !src_resp.is_empty() {
            params = params.src_response_channel(src_resp);
        }

        self.catchup_last_progress_pos = -1;
        let rep_id = host.archive().replicate(
            self.leader_recording_id,
            CONTROL_STREAM_ID_DEFAULT,
            &src_control_ch,
            &params,
        )?;
        self.replication_id = Some(rep_id);
        self.set_state(ElectionState::FollowerCatchupAwait, now_ns, host);
        Ok(())
    }

    fn on_follower_catchup_await(
        &mut self,
        now_ns: i64,
        host: &mut dyn ElectionHost,
    ) -> Result<()> {
        if let Ok(Some(_err)) = host.archive().check_for_error_response() {
            if let Some(rep_id) = self.replication_id.take() {
                let _ = host.archive().stop_replication(rep_id);
            }
            self.reset_to_canvass(now_ns, host);
            return Ok(());
        }
        let signals = host.archive().poll_for_recording_signals();
        for sig in signals {
            if self.log_recording_id == NULL_VALUE_I64 && sig.recording_id >= 0 {
                self.log_recording_id = sig.recording_id;
            }
        }
        if self.log_recording_id != NULL_VALUE_I64 {
            self.set_state(ElectionState::FollowerCatchup, now_ns, host);
        } else if now_ns.saturating_sub(self.time_of_update_ns)
            >= host.election_timeout_ns().max(2_000_000_000)
        {
            if let Some(rep_id) = self.replication_id.take() {
                let _ = host.archive().stop_replication(rep_id);
            }
            self.reset_to_canvass(now_ns, host);
        }
        Ok(())
    }

    fn on_follower_catchup(&mut self, now_ns: i64, host: &mut dyn ElectionHost) -> Result<()> {
        if let Ok(Some(_err)) = host.archive().check_for_error_response() {
            if let Some(rep_id) = self.replication_id.take() {
                let _ = host.archive().stop_replication(rep_id);
            }
            self.reset_to_canvass(now_ns, host);
            return Ok(());
        }
        let signals = host.archive().poll_for_recording_signals();
        for sig in signals {
            if self.log_recording_id == NULL_VALUE_I64 && sig.recording_id >= 0 {
                self.log_recording_id = sig.recording_id;
            }
        }

        if self.log_recording_id != NULL_VALUE_I64 {
            let max_pos = host
                .archive()
                .get_recording_position(self.log_recording_id)
                .ok()
                .filter(|&p| p >= 0)
                .or_else(|| {
                    host.archive()
                        .get_stop_position(self.log_recording_id)
                        .ok()
                        .filter(|&p| p >= 0)
                })
                .unwrap_or(0);

            if max_pos > self.catchup_last_progress_pos {
                self.catchup_last_progress_pos = max_pos;
                self.time_of_update_ns = now_ns;
            }

            if max_pos >= self.catchup_target_position {
                if let Some(rep_id) = self.replication_id.take() {
                    let _ = host.archive().stop_replication(rep_id);
                }
                if let Ok(stop_pos) = host.archive().get_stop_position(self.log_recording_id) {
                    if stop_pos >= self.catchup_target_position {
                        self.appended_position = stop_pos;
                        self.log_position = stop_pos;
                        if self.leader_log_leadership_term_id >= 0 {
                            self.log_leadership_term_id = self.leader_log_leadership_term_id;
                        }
                        self.set_state(ElectionState::FollowerReplay, now_ns, host);
                    }
                }
            } else if now_ns.saturating_sub(self.time_of_update_ns)
                >= host.election_timeout_ns().max(2_000_000_000)
            {
                if let Some(rep_id) = self.replication_id.take() {
                    let _ = host.archive().stop_replication(rep_id);
                }
                self.reset_to_canvass(now_ns, host);
            }
        }
        Ok(())
    }

    fn on_follower_replay(&mut self, now_ns: i64, host: &mut dyn ElectionHost) -> Result<()> {
        if !host.are_services_ready() {
            return Ok(());
        }
        let replay_start = self.applied_position;
        let replay_stop = self.appended_position.max(replay_start);
        if self.log_recording_id != NULL_VALUE_I64 && replay_stop > replay_start {
            host.replay_local_log(
                self.log_recording_id,
                replay_start,
                replay_stop,
                self.log_leadership_term_id.max(0),
                ClusterRole::Follower,
            )?;
            self.applied_position = replay_stop;
        }
        self.set_state(ElectionState::FollowerLogInit, now_ns, host);
        Ok(())
    }

    fn on_follower_log_init(&mut self, now_ns: i64, host: &mut dyn ElectionHost) -> Result<()> {
        let self_log_ep = self
            .cluster_members
            .iter()
            .find(|m| m.id == self.self_member_id)
            .map(|m| m.log_endpoint.clone())
            .unwrap_or_default();

        let sub_ch = if is_ipc_channel(host.log_channel()) || self_log_ep.is_empty() {
            ChannelUri::add_session_id(host.log_channel(), self.log_session_id)?
        } else {
            format!(
                "aeron:udp?endpoint={self_log_ep}|session-id={}",
                self.log_session_id
            )
        };

        let join_pos = self
            .appended_position
            .max(self.catchup_target_position)
            .max(self.term_base_log_position);

        let log_stream_id = host.log_stream_id();
        if self.log_recording_subscription_id != NULL_VALUE_I64 {
            let _ = host
                .archive()
                .stop_recording_subscription(self.log_recording_subscription_id);
            self.log_recording_subscription_id = NULL_VALUE_I64;
        }
        let sub = host.aeron().add_subscription(&sub_ch, log_stream_id)?;

        // Start/extend recording non-blockingly and resolve RecordingPos in FollowerLogAwait.
        let mut recording_pending = false;
        if join_pos > 0 && self.appended_position < join_pos {
            let _ = sub.close();
            self.follower_recording_pending = false;
            self.leader_member_id = NULL_VALUE;
            self.nomination_deadline_ns =
                now_ns + ((self.self_member_id as i64).abs() * 140_000_000) + 100_000_000;
            self.set_state(ElectionState::Canvass, now_ns, host);
            return Ok(());
        }
        if join_pos > 0 && self.log_recording_id != NULL_VALUE_I64 {
            self.is_extended_recording = true;
            match host.archive().extend_recording2(
                self.log_recording_id,
                &sub_ch,
                log_stream_id,
                aeron_archive::SourceLocation::Remote,
                false,
            ) {
                Ok(sub_id) => {
                    self.log_recording_subscription_id = sub_id;
                }
                Err(_) => {
                    self.is_extended_recording = false;
                    let _ = sub.close();
                    self.follower_recording_pending = false;
                    self.leader_member_id = NULL_VALUE;
                    self.nomination_deadline_ns =
                        now_ns + ((self.self_member_id as i64).abs() * 140_000_000) + 100_000_000;
                    self.set_state(ElectionState::Canvass, now_ns, host);
                    return Ok(());
                }
            }
        } else {
            self.is_extended_recording = false;
            self.log_recording_id = NULL_VALUE_I64;
            self.log_recording_subscription_id = host.archive().start_recording2(
                &sub_ch,
                log_stream_id,
                aeron_archive::SourceLocation::Remote,
                false,
            )?;
            recording_pending = true;
        }

        self.follower_subscription = Some(sub);
        self.follower_log_channel = sub_ch;
        self.follower_join_position = join_pos;
        self.follower_recording_pending = recording_pending;
        self.nomination_deadline_ns = now_ns + host.election_timeout_ns().max(2_000_000_000);
        self.status_send_deadline_ns = now_ns;
        self.set_state(ElectionState::FollowerLogAwait, now_ns, host);
        Ok(())
    }

    fn wait_recording_stopped(&self, host: &mut dyn ElectionHost, recording_id: i64) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
        while std::time::Instant::now() < deadline {
            if matches!(host.archive().get_stop_position(recording_id), Ok(pos) if pos >= 0) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
    }

    fn discard_or_stop_partial_follower_recording(&mut self, host: &mut dyn ElectionHost) {
        if self.log_recording_id == NULL_VALUE_I64 {
            let counters = host.aeron().counters_reader();
            let cid = aeron_archive::RecordingPos::find_counter_id_by_session(
                &counters,
                self.log_session_id,
                host.archive().archive_id(),
            );
            if cid != aeron_archive::NULL_COUNTER_ID {
                self.log_recording_id = aeron_archive::RecordingPos::get_recording_id(&counters, cid);
            }
        }
        if let Some(sub) = self.follower_subscription.take() {
            let _ = sub.close();
        }
        if self.log_recording_subscription_id != NULL_VALUE_I64 {
            let _ = host
                .archive()
                .stop_recording_subscription(self.log_recording_subscription_id);
            self.log_recording_subscription_id = NULL_VALUE_I64;
        }
        if self.log_recording_id != NULL_VALUE_I64 {
            let rec_id = self.log_recording_id;
            let _ = host.archive().stop_recording_by_identity(rec_id);
            self.wait_recording_stopped(host, rec_id);
            if !self.is_extended_recording {
                let _ = host.archive().purge_recording(rec_id);
                self.log_recording_id = NULL_VALUE_I64;
            }
        }
        self.follower_recording_pending = false;
    }

    fn abort_gapped_follower_log_join(
        &mut self,
        now_ns: i64,
        host: &mut dyn ElectionHost,
        observed_pos: i64,
    ) {
        self.discard_or_stop_partial_follower_recording(host);
        if self.leader_recording_id != NULL_VALUE_I64 && observed_pos > self.appended_position {
            self.catchup_target_position = self.catchup_target_position.max(observed_pos);
            self.set_state(ElectionState::FollowerCatchupInit, now_ns, host);
        } else {
            self.reset_to_canvass(now_ns, host);
        }
    }

    fn on_follower_log_await(&mut self, now_ns: i64, host: &mut dyn ElectionHost) -> Result<()> {
        let counters = host.aeron().counters_reader();
        let archive_id = host.archive().archive_id();
        let cid = aeron_archive::RecordingPos::find_counter_id_by_session(
            &counters,
            self.log_session_id,
            archive_id,
        );
        if cid != aeron_archive::NULL_COUNTER_ID {
            let rec_id = aeron_archive::RecordingPos::get_recording_id(&counters, cid);
            if self.follower_recording_pending && self.log_recording_id == NULL_VALUE_I64 {
                self.log_recording_id = rec_id;
                self.follower_recording_pending = false;
            }
        }

        let img = self
            .follower_subscription
            .as_ref()
            .and_then(|s| s.image_by_session_id(self.log_session_id));
        let rec_val = if cid != aeron_archive::NULL_COUNTER_ID
            && self.log_recording_id != NULL_VALUE_I64
            && aeron_archive::RecordingPos::get_recording_id(&counters, cid)
                == self.log_recording_id
        {
            counters.get_counter_value(cid).ok()
        } else {
            None
        };
        let required_rec_pos = self.follower_join_position;

        if let Some(ref image) = img {
            if image.join_position() > required_rec_pos
                && !image.has_available_data_at(required_rec_pos)
            {
                let observed = image.join_position().max(rec_val.unwrap_or(0));
                self.abort_gapped_follower_log_join(now_ns, host, observed);
                return Ok(());
            }
        }

        if img.is_some()
            && self.log_recording_id != NULL_VALUE_I64
            && rec_val.is_some_and(|v| v >= required_rec_pos)
        {
            if !self.is_extended_recording {
                let rec_start = host.archive().get_start_position(self.log_recording_id)?;
                if rec_start > required_rec_pos {
                    let observed = rec_val.unwrap_or(rec_start).max(rec_start);
                    self.abort_gapped_follower_log_join(now_ns, host, observed);
                    return Ok(());
                }
            }
            let confirmed_pos = rec_val.unwrap_or(0).max(self.appended_position);
            self.appended_position = confirmed_pos;
            self.log_position = confirmed_pos;
            if confirmed_pos > self.term_base_log_position {
                self.log_leadership_term_id = self.leadership_term_id;
            }
            if self.leader_commit_position >= 0 {
                self.committed_position = self
                    .committed_position
                    .max(self.leader_commit_position.min(confirmed_pos));
            }
            let now_ms = host.epoch_ms();
            if host
                .recording_log()
                .find_term_entry(self.leadership_term_id)
                .is_none()
            {
                host.recording_log().append_term(
                    self.log_recording_id,
                    self.leadership_term_id,
                    self.term_base_log_position,
                    now_ms,
                )?;
            }
            let sub_ch = self.follower_log_channel.clone();
            host.notify_services_join_log(
                self.follower_join_position,
                self.committed_position,
                self.log_session_id,
                ClusterRole::Follower,
                &sub_ch,
            )?;
            self.send_append_position(self.appended_position);
            self.set_state(ElectionState::FollowerReady, now_ns, host);
            return Ok(());
        }

        if now_ns >= self.nomination_deadline_ns {
            self.discard_or_stop_partial_follower_recording(host);
            self.leader_member_id = NULL_VALUE;
            self.nomination_deadline_ns =
                now_ns + ((self.self_member_id as i64).abs() * 140_000_000) + 100_000_000;
            self.set_state(ElectionState::Canvass, now_ns, host);
        }
        Ok(())
    }

    fn on_follower_ready(&mut self, now_ns: i64, host: &mut dyn ElectionHost) -> Result<()> {
        self.role = ClusterRole::Follower;
        host.counters()
            .node_role
            .atomic()
            .set_ordered(ClusterRole::Follower as i64);
        self.send_append_position(self.appended_position);
        self.set_state(ElectionState::Closed, now_ns, host);
        Ok(())
    }

    fn ensure_peer_publications(&mut self, host: &dyn ElectionHost) {
        let consensus_stream = host.consensus_stream_id();
        for member in &mut self.cluster_members {
            if member.id != self.self_member_id {
                member.ensure_consensus_publication(
                    host.aeron(),
                    consensus_stream,
                    self.self_member_id,
                );
            }
        }
    }

    fn broadcast_canvass(&mut self, msg: &CanvassPosition) {
        self.encode_buf.clear();
        msg.encode(&mut self.encode_buf);
        for member in &mut self.cluster_members {
            if member.id != self.self_member_id {
                if let Some(pub_) = member.publication.as_mut() {
                    let _ = pub_.offer(&self.encode_buf);
                }
            }
        }
    }

    fn broadcast_request_vote(&mut self) {
        self.encode_buf.clear();
        RequestVote {
            log_leadership_term_id: self.log_leadership_term_id,
            log_position: self.log_position,
            candidate_term_id: self.candidate_term_id,
            candidate_member_id: self.self_member_id,
            protocol_version: CONSENSUS_PROTOCOL_SEMANTIC_VERSION,
        }
        .encode(&mut self.encode_buf);

        for member in &mut self.cluster_members {
            if member.id != self.self_member_id {
                if let Some(pub_) = member.publication.as_mut() {
                    let _ = pub_.offer(&self.encode_buf);
                }
            }
        }
    }

    fn broadcast_new_leadership_term(&mut self, app_version: i32) {
        self.encode_buf.clear();
        NewLeadershipTerm {
            log_leadership_term_id: self.log_leadership_term_id,
            next_leadership_term_id: NULL_VALUE_I64,
            next_term_base_log_position: NULL_VALUE_I64,
            next_log_position: NULL_VALUE_I64,
            leadership_term_id: self.leadership_term_id,
            term_base_log_position: self.term_base_log_position,
            log_position: self.appended_position,
            leader_recording_id: self.log_recording_id,
            timestamp: 0,
            leader_member_id: self.self_member_id,
            log_session_id: self.log_session_id,
            app_version,
            is_startup: self.is_node_startup,
            commit_position: self.committed_position,
        }
        .encode(&mut self.encode_buf);

        for member in &mut self.cluster_members {
            if member.id != self.self_member_id {
                if let Some(pub_) = member.publication.as_mut() {
                    let _ = pub_.offer(&self.encode_buf);
                }
            }
        }
    }

    fn send_append_position(&mut self, position: i64) {
        self.encode_buf.clear();
        AppendPosition {
            leadership_term_id: self.leadership_term_id,
            log_position: position,
            follower_member_id: self.self_member_id,
            flags: 0,
        }
        .encode(&mut self.encode_buf);

        if let Some(leader) = self
            .cluster_members
            .iter_mut()
            .find(|m| m.id == self.leader_member_id)
        {
            if let Some(pub_) = leader.publication.as_mut() {
                let _ = pub_.offer(&self.encode_buf);
            }
        }
    }

    fn send_vote(
        &mut self,
        candidate_member_id: i32,
        candidate_term_id: i64,
        vote: bool,
    ) {
        self.encode_buf.clear();
        Vote {
            candidate_term_id,
            log_leadership_term_id: self.log_leadership_term_id,
            log_position: self.log_position,
            candidate_member_id,
            follower_member_id: self.self_member_id,
            vote,
        }
        .encode(&mut self.encode_buf);

        if let Some(candidate) = self
            .cluster_members
            .iter_mut()
            .find(|m| m.id == candidate_member_id)
        {
            if let Some(pub_) = candidate.publication.as_mut() {
                let _ = pub_.offer(&self.encode_buf);
            }
        }
    }

    fn poll_consensus(
        &mut self,
        now_ns: i64,
        host: &mut dyn ElectionHost,
        consensus_sub: &Subscription,
        assembler: &mut crate::codecs::SessionAssembler,
    ) -> Result<()> {
        let mut msgs: Vec<(i64, Vec<u8>)> = Vec::new();
        assembler.poll_with_image(consensus_sub, 32, |data, _header, img_corr_id| {
            msgs.push((img_corr_id, data.to_vec()));
        });

        for (img_corr_id, data) in msgs {
            let Ok(sh) = SbeMessageHeader::decode(&data) else {
                continue;
            };
            if sh.schema_id != CLUSTER_SCHEMA_ID {
                continue;
            }
            match sh.template_id {
                TEMPLATE_CANVASS_POSITION => {
                    if let Ok(msg) = CanvassPosition::decode(&data) {
                        if let Some(m) = self
                            .cluster_members
                            .iter_mut()
                            .find(|m| m.id == msg.follower_member_id)
                        {
                            m.leadership_term_id = msg.log_leadership_term_id;
                            m.log_position = msg.log_position;
                            m.time_of_last_append_ns = now_ns;
                        }
                    }
                }
                TEMPLATE_REQUEST_VOTE => {
                    if let Ok(msg) = RequestVote::decode(&data) {
                        if !self
                            .cluster_members
                            .iter()
                            .any(|m| m.id == msg.candidate_member_id)
                        {
                            continue;
                        }
                        self.ensure_peer_publications(host);
                        let log_ok = compare_log(
                            msg.log_leadership_term_id,
                            msg.log_position,
                            self.log_leadership_term_id,
                            self.log_position,
                        ) != Ordering::Less;

                        let term_higher = msg.candidate_term_id > self.candidate_term_id;
                        let same_term_same_candidate = msg.candidate_term_id
                            == self.candidate_term_id
                            && self.voted_for_member_id == msg.candidate_member_id;
                        let vote = if term_higher && log_ok {
                            self.candidate_term_id = msg.candidate_term_id;
                            self.voted_for_member_id = msg.candidate_member_id;
                            let now_ms = host.epoch_ms();
                            host.node_state().propose_max_candidate_term_id(
                                self.candidate_term_id,
                                self.log_position,
                                now_ms,
                            )?;
                            host.mark_file()
                                .update_candidate_term_id(self.candidate_term_id);
                            self.nomination_deadline_ns =
                                now_ns + host.election_timeout_ns().max(400_000_000);
                            if let Some(mut lp) = self.leader_publication.take() {
                                let _ = lp.close();
                            }
                            if let Some(rep_id) = self.replication_id.take() {
                                let _ = host.archive().stop_replication(rep_id);
                            }
                            if matches!(
                                self.state,
                                ElectionState::FollowerLogInit | ElectionState::FollowerLogAwait
                            ) {
                                self.discard_or_stop_partial_follower_recording(host);
                            } else {
                                if let Some(fs) = self.follower_subscription.take() {
                                    let _ = fs.close();
                                }
                                self.stop_active_log_recording(host);
                                self.follower_recording_pending = false;
                            }
                            self.role = ClusterRole::Follower;
                            self.set_state(ElectionState::FollowerBallot, now_ns, host);
                            true
                        } else {
                            same_term_same_candidate && log_ok
                        };
                        self.send_vote(msg.candidate_member_id, msg.candidate_term_id, vote);
                    }
                }
                TEMPLATE_VOTE => {
                    if let Ok(msg) = Vote::decode(&data) {
                        if msg.candidate_member_id == self.self_member_id
                            && msg.candidate_term_id == self.candidate_term_id
                        {
                            if let Some(m) = self
                                .cluster_members
                                .iter_mut()
                                .find(|m| m.id == msg.follower_member_id)
                            {
                                if m.candidate_term_id != msg.candidate_term_id
                                    || m.vote != Some(true)
                                {
                                    m.vote = Some(msg.vote);
                                }
                                m.candidate_term_id = msg.candidate_term_id;
                                m.leadership_term_id = msg.log_leadership_term_id;
                                m.log_position = msg.log_position;
                                m.time_of_last_append_ns = now_ns;
                            }
                        }
                    }
                }
                TEMPLATE_NEW_LEADERSHIP_TERM => {
                    if let Ok(msg) = NewLeadershipTerm::decode(&data) {
                        if msg.leader_member_id != self.self_member_id
                            && self
                                .cluster_members
                                .iter()
                                .any(|m| m.id == msg.leader_member_id)
                        {
                            let accept_ahead_quorum_leader = matches!(
                                self.state,
                                ElectionState::Canvass
                                    | ElectionState::CandidateBallot
                                    | ElectionState::FollowerBallot
                            ) && msg.leadership_term_id >= self.log_leadership_term_id
                                && compare_log(
                                    msg.log_leadership_term_id,
                                    msg.log_position,
                                    self.log_leadership_term_id,
                                    self.log_position,
                                ) == Ordering::Greater;
                            let accept_by_term = msg.leadership_term_id >= self.candidate_term_id
                                || accept_ahead_quorum_leader;
                            if accept_by_term {
                                let already_following_same = self.leader_member_id == msg.leader_member_id
                                    && self.leadership_term_id == msg.leadership_term_id
                                    && matches!(
                                        self.state,
                                        ElectionState::FollowerLogReplication
                                            | ElectionState::FollowerCatchupInit
                                            | ElectionState::FollowerCatchupAwait
                                            | ElectionState::FollowerCatchup
                                            | ElectionState::FollowerReplay
                                            | ElectionState::FollowerLogInit
                                            | ElectionState::FollowerLogAwait
                                            | ElectionState::FollowerReady
                                            | ElectionState::Closed
                                    );
                                if !already_following_same {
                                    if let Some(mut lp) = self.leader_publication.take() {
                                        let _ = lp.close();
                                    }
                                    if let Some(rep_id) = self.replication_id.take() {
                                        let _ = host.archive().stop_replication(rep_id);
                                    }
                                    if matches!(
                                        self.state,
                                        ElectionState::FollowerLogInit | ElectionState::FollowerLogAwait
                                    ) {
                                        self.discard_or_stop_partial_follower_recording(host);
                                    } else {
                                        if let Some(fs) = self.follower_subscription.take() {
                                            let _ = fs.close();
                                        }
                                        self.stop_active_log_recording(host);
                                        self.follower_recording_pending = false;
                                    }
                                    self.voted_for_member_id = NULL_VALUE;
                                    self.candidate_term_id =
                                        self.candidate_term_id.max(msg.leadership_term_id);
                                    self.leadership_term_id = msg.leadership_term_id;
                                    self.term_base_log_position = msg.term_base_log_position;
                                    self.catchup_target_position =
                                        msg.log_position.max(msg.term_base_log_position);
                                    self.leader_member_id = msg.leader_member_id;
                                    self.leader_recording_id = msg.leader_recording_id;
                                    self.leader_log_leadership_term_id = msg.log_leadership_term_id;
                                    self.leader_commit_position = msg.commit_position;
                                    self.log_session_id = msg.log_session_id;
                                    self.role = ClusterRole::Follower;
                                    let now_ms = host.epoch_ms();
                                    host.node_state().propose_max_candidate_term_id(
                                        self.candidate_term_id,
                                        msg.term_base_log_position,
                                        now_ms,
                                    )?;
                                    for m in &mut self.cluster_members {
                                        m.is_leader = m.id == msg.leader_member_id;
                                    }
                                    self.set_state(
                                        ElectionState::FollowerLogReplication,
                                        now_ns,
                                        host,
                                    );
                                }
                            }
                        }
                    }
                }
                TEMPLATE_APPEND_POSITION => {
                    if let Ok(msg) = AppendPosition::decode(&data) {
                        if msg.leadership_term_id == self.leadership_term_id {
                            if let Some(m) = self
                                .cluster_members
                                .iter_mut()
                                .find(|m| m.id == msg.follower_member_id)
                            {
                                m.leadership_term_id = msg.leadership_term_id;
                                m.log_position = m.log_position.max(msg.log_position);
                                m.time_of_last_append_ns = now_ns;
                            }
                        }
                    }
                }
                TEMPLATE_BACKUP_QUERY
                | TEMPLATE_HEARTBEAT_REQUEST
                | TEMPLATE_STANDBY_SNAPSHOT
                | TEMPLATE_CHALLENGE_RESPONSE => {
                    host.on_auxiliary_consensus_message(
                        sh.template_id,
                        img_corr_id,
                        &data,
                        now_ns,
                    );
                }
                _ => {}
            }
        }
        Ok(())
    }
}
