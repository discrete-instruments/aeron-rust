use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aeron_archive::codecs::{
    CONTROL_RESPONSE_STREAM_ID_DEFAULT, CONTROL_STREAM_ID_DEFAULT, LOCAL_CONTROL_STREAM_ID_DEFAULT,
};
use aeron_archive::{
    AeronArchive, AeronArchiveContext, CredentialsSupplier, NullCredentialsSupplier,
    ReplicationParams, NULL_RECORDING_ID,
};
use aeron_client::{Aeron, Context as ClientContext};
use aeron_common::bitutil::{randomised_int32, NULL_VALUE, NULL_VALUE_I64};
use aeron_common::channel_uri::{ChannelUri, ENDPOINT_PARAM_NAME, IPC_CHANNEL};
use aeron_common::clock::{EpochClock, SystemEpochClock};
use aeron_common::error::OfferError;

use crate::codecs::{
    BackupQuery, BackupResponse, Challenge, ChallengeResponse, EventCode, SbeMessageHeader,
    SessionAssembler, SessionEvent, CLUSTER_SCHEMA_ID, CONSENSUS_PROTOCOL_SEMANTIC_VERSION,
    INGRESS_STREAM_ID_DEFAULT, TEMPLATE_BACKUP_RESPONSE, TEMPLATE_CHALLENGE,
    TEMPLATE_SESSION_EVENT,
};
use crate::consensus::{replicate_recording_to_completion, DEFAULT_SNAPSHOT_REPLICATION_TIMEOUT_NS};
use crate::error::{ClusterError, Result};
use crate::member::ClusterMember;
use crate::state_files::{RecordingLog, ENTRY_TYPE_SNAPSHOT, ENTRY_TYPE_TERM};

/// Configuration for [`ClusterBackup`].
#[derive(Clone)]
pub struct ClusterBackupContext {
    pub aeron_dir: PathBuf,
    pub cluster_dir: PathBuf,
    pub cluster_members: String,
    pub catchup_channel: String,
    pub consensus_channel: String,
    pub consensus_stream_id: i32,
    pub archive_control_request_channel: String,
    pub archive_control_request_stream_id: i32,
    pub archive_control_response_channel: String,
    pub archive_control_response_stream_id: i32,
    pub replication_channel: String,
    pub src_response_channel: String,
    pub query_timeout_ns: u64,
    pub replication_timeout_ns: i64,
    pub credentials_supplier: Arc<dyn CredentialsSupplier>,
}

impl Default for ClusterBackupContext {
    fn default() -> Self {
        Self::new()
    }
}

impl ClusterBackupContext {
    pub fn new() -> Self {
        Self {
            aeron_dir: aeron_common::channel_uri::default_aeron_dir(),
            cluster_dir: PathBuf::from("aeron-cluster-backup"),
            cluster_members: String::new(),
            catchup_channel: IPC_CHANNEL.to_string(),
            consensus_channel: "aeron:udp".to_string(),
            consensus_stream_id: crate::codecs::CONSENSUS_STREAM_ID_DEFAULT,
            archive_control_request_channel: IPC_CHANNEL.to_string(),
            archive_control_request_stream_id: LOCAL_CONTROL_STREAM_ID_DEFAULT,
            archive_control_response_channel: IPC_CHANNEL.to_string(),
            archive_control_response_stream_id: CONTROL_RESPONSE_STREAM_ID_DEFAULT + 40,
            replication_channel: String::new(),
            src_response_channel: String::new(),
            query_timeout_ns: 10_000_000_000,
            replication_timeout_ns: DEFAULT_SNAPSHOT_REPLICATION_TIMEOUT_NS,
            credentials_supplier: Arc::new(NullCredentialsSupplier),
        }
    }

    pub fn aeron_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.aeron_dir = dir.into();
        self
    }

    pub fn cluster_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cluster_dir = dir.into();
        self
    }

    pub fn cluster_members(mut self, members: impl Into<String>) -> Self {
        self.cluster_members = members.into();
        self
    }

    pub fn catchup_channel(mut self, ch: impl Into<String>) -> Self {
        self.catchup_channel = ch.into();
        self
    }

    pub fn consensus_channel(mut self, ch: impl Into<String>) -> Self {
        self.consensus_channel = ch.into();
        self
    }

    pub fn consensus_stream_id(mut self, stream_id: i32) -> Self {
        self.consensus_stream_id = stream_id;
        self
    }

    pub fn replication_channel(mut self, ch: impl Into<String>) -> Self {
        self.replication_channel = ch.into();
        self
    }

    pub fn src_response_channel(mut self, ch: impl Into<String>) -> Self {
        self.src_response_channel = ch.into();
        self
    }

    pub fn query_timeout_ns(mut self, timeout_ns: u64) -> Self {
        self.query_timeout_ns = timeout_ns;
        self
    }

    pub fn replication_timeout_ns(mut self, timeout_ns: i64) -> Self {
        self.replication_timeout_ns = timeout_ns;
        self
    }

    pub fn credentials_supplier(mut self, sup: Arc<dyn CredentialsSupplier>) -> Self {
        self.credentials_supplier = sup;
        self
    }
}

/// Result summary of a cluster backup synchronization cycle.
#[derive(Debug, Clone)]
pub struct BackupSyncResult {
    pub log_recording_id: i64,
    pub leadership_term_id: i64,
    pub commit_position: i64,
    pub snapshots_replicated: usize,
}

/// Hot-standby backup agent that queries cluster members via [`BackupQuery`] and replicates
/// snapshots + cluster log recordings via [`AeronArchive::replicate`], writing an identical
/// [`RecordingLog`] into its local `cluster_dir`.
pub struct ClusterBackup {
    ctx: ClusterBackupContext,
    aeron: Arc<Aeron>,
    archive: AeronArchive,
    recording_log: RecordingLog,
    local_log_recording_id: i64,
    snapshot_map: HashMap<(i32, i64, i64), i64>,
}

impl ClusterBackup {
    pub fn start(ctx: ClusterBackupContext) -> Result<Self> {
        std::fs::create_dir_all(&ctx.cluster_dir)?;
        let aeron = Arc::new(Aeron::connect(
            ClientContext::new().set_aeron_dir(&ctx.aeron_dir),
        )?);
        let archive_ctx = AeronArchiveContext::new()
            .aeron_directory_name(ctx.aeron_dir.to_string_lossy().as_ref())
            .control_request_channel(&ctx.archive_control_request_channel)
            .control_request_stream_id(ctx.archive_control_request_stream_id)
            .control_response_channel(&ctx.archive_control_response_channel)
            .control_response_stream_id(ctx.archive_control_response_stream_id)
            .credentials_supplier(ctx.credentials_supplier.clone());
        let archive = AeronArchive::connect(archive_ctx)?;
        let recording_log = RecordingLog::open(&ctx.cluster_dir, true, 0)?;

        let local_log_recording_id = recording_log
            .find_last_term()
            .map(|t| t.recording_id)
            .unwrap_or(NULL_VALUE_I64);

        let mut snapshot_map = HashMap::new();
        for e in recording_log.entries() {
            if e.is_valid && e.entry_type == ENTRY_TYPE_SNAPSHOT {
                snapshot_map.insert(
                    (e.service_id, e.leadership_term_id, e.log_position),
                    e.recording_id,
                );
            }
        }

        Ok(Self {
            ctx,
            aeron,
            archive,
            recording_log,
            local_log_recording_id,
            snapshot_map,
        })
    }

    #[inline]
    pub fn recording_log(&self) -> &RecordingLog {
        &self.recording_log
    }

    /// Executes one full backup sync cycle against the configured cluster members.
    pub fn sync_once(&mut self) -> Result<BackupSyncResult> {
        let members = ClusterMember::parse(&self.ctx.cluster_members)?;
        if members.is_empty() {
            return Err(ClusterError::Configuration(
                "ClusterBackup requires non-empty cluster_members".into(),
            ));
        }

        let resp_stream_id = CONTROL_RESPONSE_STREAM_ID_DEFAULT + 41;
        let sub = self
            .aeron
            .add_subscription(&self.ctx.catchup_channel, resp_stream_id)?;
        let resolved_catchup_ch =
            Self::resolve_response_channel(&self.aeron, &sub, &self.ctx.catchup_channel);
        let overall_deadline = Instant::now() + Duration::from_nanos(self.ctx.query_timeout_ns);
        let mut assembler = SessionAssembler::new();
        let mut query_buf = Vec::with_capacity(128);
        let mut response: Option<BackupResponse> = None;

        'member: for m in &members {
            if Instant::now() >= overall_deadline {
                break;
            }
            let (base_ch, endpoint, stream) = if !m.ingress_endpoint.is_empty() {
                ("aeron:udp", &m.ingress_endpoint, INGRESS_STREAM_ID_DEFAULT)
            } else {
                (
                    self.ctx.consensus_channel.as_str(),
                    &m.consensus_endpoint,
                    self.ctx.consensus_stream_id,
                )
            };
            let mut target_uri = ChannelUri::parse(base_ch)?;
            target_uri.put(ENDPOINT_PARAM_NAME, endpoint)?;
            let target_ch = target_uri.to_string();

            let Ok(mut pub_) = self.aeron.add_exclusive_publication(&target_ch, stream) else {
                continue;
            };
            let corr_id = aeron_common::bitutil::crypto_random_i64();
            query_buf.clear();
            BackupQuery {
                correlation_id: corr_id,
                response_stream_id: resp_stream_id,
                version: CONSENSUS_PROTOCOL_SEMANTIC_VERSION,
                log_position: i64::MAX,
                response_channel: resolved_catchup_ch.clone(),
                encoded_credentials: self.ctx.credentials_supplier.encoded_credentials(),
            }
            .encode(&mut query_buf);

            let per_member_deadline = overall_deadline.min(Instant::now() + Duration::from_secs(2));
            while !pub_.is_connected() {
                if Instant::now() >= per_member_deadline {
                    let _ = pub_.close();
                    continue 'member;
                }
                std::thread::sleep(Duration::from_micros(200));
            }
            while pub_.offer(&query_buf).is_err() {
                if Instant::now() >= per_member_deadline {
                    let _ = pub_.close();
                    continue 'member;
                }
                std::thread::sleep(Duration::from_micros(200));
            }

            let mut pending_challenge: Option<Challenge> = None;
            let mut redirect_or_retry = false;
            let mut reject_err: Option<ClusterError> = None;

            while response.is_none() && !redirect_or_retry && reject_err.is_none() {
                assembler.poll(&sub, 8, |data, _| {
                    let Ok(sh) = SbeMessageHeader::decode(data) else {
                        return;
                    };
                    // Skip foreign schemas (e.g. Sequencer schema frames alongside cluster log).
                    if sh.schema_id != CLUSTER_SCHEMA_ID {
                        return;
                    }
                    match sh.template_id {
                        TEMPLATE_BACKUP_RESPONSE => {
                            if let Ok(r) = BackupResponse::decode(data) {
                                if r.correlation_id == corr_id {
                                    response = Some(r);
                                }
                            }
                        }
                        TEMPLATE_CHALLENGE => {
                            if let Ok(ch) = Challenge::decode(data) {
                                if ch.correlation_id == corr_id {
                                    pending_challenge = Some(ch);
                                }
                            }
                        }
                        TEMPLATE_SESSION_EVENT => {
                            if let Ok(ev) = SessionEvent::decode(data) {
                                if ev.correlation_id == corr_id {
                                    match ev.code {
                                        EventCode::AuthenticationRejected => {
                                            reject_err = Some(
                                                ClusterError::AuthenticationRejected(ev.detail),
                                            );
                                        }
                                        EventCode::Error => {
                                            reject_err = Some(ClusterError::InvalidState(format!(
                                                "backup request rejected: {}",
                                                ev.detail
                                            )));
                                        }
                                        EventCode::Redirect => redirect_or_retry = true,
                                        _ => {}
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                });

                if let Some(ch) = pending_challenge.take() {
                    let mut ch_buf = Vec::with_capacity(128);
                    ChallengeResponse {
                        correlation_id: ch.correlation_id,
                        cluster_session_id: ch.cluster_session_id,
                        encoded_credentials: self
                            .ctx
                            .credentials_supplier
                            .on_challenge(&ch.encoded_challenge),
                    }
                    .encode(&mut ch_buf);
                    match pub_.offer(&ch_buf) {
                        Ok(_) => {}
                        Err(
                            OfferError::BackPressured
                            | OfferError::AdminAction
                            | OfferError::NotConnected,
                        ) => {
                            pending_challenge = Some(ch);
                        }
                        Err(e) => {
                            let _ = pub_.close();
                            let _ = sub.close();
                            return Err(ClusterError::InvalidState(format!(
                                "failed offering backup ChallengeResponse: {e}"
                            )));
                        }
                    }
                }

                if response.is_some() || redirect_or_retry || reject_err.is_some() {
                    break;
                }
                if Instant::now() >= per_member_deadline {
                    break;
                }
                std::thread::sleep(Duration::from_micros(200));
            }

            let _ = pub_.close();
            if let Some(err) = reject_err {
                let _ = sub.close();
                return Err(err);
            }
            if let Some(ref resp) = response {
                if resp.member_id == NULL_VALUE {
                    response = None;
                    continue;
                }
                break;
            }
        }
        let _ = sub.close();
        let Some(resp) = response else {
            return Err(ClusterError::Timeout(
                "unable to obtain valid BackupResponse from any cluster member".into(),
            ));
        };
        let last_term_id = self
            .recording_log
            .find_last_term()
            .map(|t| t.leadership_term_id);
        if resp.log_leadership_term_id < 0
            || last_term_id.is_some_and(|last| resp.log_leadership_term_id < last)
        {
            return Err(ClusterError::InvalidState(format!(
                "stale backup leadership_term_id={}",
                resp.log_leadership_term_id
            )));
        }
        let configured_source = members
            .iter()
            .find(|m| m.id == resp.member_id)
            .filter(|_| resp.member_id != aeron_common::bitutil::NULL_VALUE)
            .or_else(|| {
                members
                    .iter()
                    .find(|m| m.id == resp.leader_member_id)
                    .filter(|_| resp.leader_member_id != aeron_common::bitutil::NULL_VALUE)
            });
        let source_ep = configured_source
            .map(|m| m.archive_endpoint.trim().to_string())
            .filter(|s| crate::consensus::parse_strict_unicast_endpoint(s).is_some())
            .ok_or_else(|| {
                ClusterError::InvalidState(format!(
                    "untrusted or unknown backup source member_id={} leader_member_id={}",
                    resp.member_id, resp.leader_member_id
                ))
            })?;
        let mut src_ch = ChannelUri::parse("aeron:udp")?;
        src_ch.put(ENDPOINT_PARAM_NAME, &source_ep)?;
        let src_archive_ch = src_ch.to_string();

        // Replicate missing snapshots.
        let mut snapshots_replicated = 0usize;
        for snap in &resp.snapshots {
            if snap.recording_id < 0 || snap.log_position < 0 || snap.term_base_log_position < 0 {
                return Err(ClusterError::InvalidState(
                    "invalid negative snapshot metadata in BackupResponse".into(),
                ));
            }
            if self.snapshot_map.contains_key(&(
                snap.service_id,
                snap.leadership_term_id,
                snap.log_position,
            )) {
                continue;
            }
            let local_rec = self.replicate_recording(
                snap.recording_id,
                NULL_RECORDING_ID,
                aeron_archive::NULL_POSITION,
                &src_archive_ch,
            )?;
            self.recording_log.append_snapshot(
                local_rec,
                snap.leadership_term_id,
                snap.term_base_log_position,
                snap.log_position,
                snap.timestamp,
                snap.service_id,
            )?;
            self.snapshot_map.insert(
                (snap.service_id, snap.leadership_term_id, snap.log_position),
                local_rec,
            );
            snapshots_replicated += 1;
        }

        // Replicate log recording up to source archive recorded position.
        let mut synced_commit_pos = 0i64;
        if resp.log_recording_id != NULL_VALUE_I64 {
            let mut src_ctx = AeronArchiveContext::new()
                .aeron_directory_name(self.ctx.aeron_dir.to_string_lossy().as_ref())
                .control_request_channel(&src_archive_ch)
                .control_request_stream_id(CONTROL_STREAM_ID_DEFAULT)
                .control_response_stream_id(CONTROL_RESPONSE_STREAM_ID_DEFAULT + 42)
                .credentials_supplier(self.ctx.credentials_supplier.clone());
            if !self.ctx.src_response_channel.is_empty() {
                src_ctx = src_ctx.control_response_channel(&self.ctx.src_response_channel);
            }
            let target_stop_pos = if let Ok(mut src_arch) = AeronArchive::connect(src_ctx) {
                let p = src_arch
                    .get_recording_position(resp.log_recording_id)
                    .ok()
                    .filter(|&v| v > 0)
                    .or_else(|| src_arch.get_stop_position(resp.log_recording_id).ok())
                    .unwrap_or(aeron_archive::NULL_POSITION);
                src_arch.close();
                p
            } else {
                aeron_archive::NULL_POSITION
            };

            let bounded_stop_pos = target_stop_pos;

            if bounded_stop_pos > 0 || bounded_stop_pos == aeron_archive::NULL_POSITION {
                let local_rec = self.replicate_recording(
                    resp.log_recording_id,
                    if self.local_log_recording_id != NULL_VALUE_I64 {
                        self.local_log_recording_id
                    } else {
                        NULL_RECORDING_ID
                    },
                    bounded_stop_pos,
                    &src_archive_ch,
                )?;
                if self
                    .recording_log
                    .find_last_term()
                    .is_none_or(|last| resp.log_leadership_term_id > last.leadership_term_id)
                {
                    if let Some(last) = self.recording_log.find_last_term() {
                        if resp.log_term_base_log_position > last.log_position {
                            let prev_term = last.leadership_term_id;
                            self.recording_log
                                .commit_log_position(prev_term, resp.log_term_base_log_position)?;
                        }
                    }
                    let term_ts = SystemEpochClock.time();
                    self.recording_log.append_term(
                        local_rec,
                        resp.log_leadership_term_id,
                        resp.log_term_base_log_position,
                        term_ts,
                    )?;
                }
                let final_pos = self
                    .archive
                    .get_recording_position(local_rec)
                    .ok()
                    .filter(|&v| v > 0)
                    .or_else(|| self.archive.get_stop_position(local_rec).ok())
                    .unwrap_or(0);
                synced_commit_pos = final_pos;
                if final_pos > 0
                    && (bounded_stop_pos == aeron_archive::NULL_POSITION
                        || final_pos >= bounded_stop_pos)
                {
                    self.recording_log
                        .commit_log_position(resp.log_leadership_term_id, final_pos)?;
                }
                self.local_log_recording_id = local_rec;
            }
        } else if !self
            .recording_log
            .entries()
            .iter()
            .any(|e| e.entry_type == ENTRY_TYPE_TERM)
            && self.local_log_recording_id != NULL_VALUE_I64
        {
            let term_ts = SystemEpochClock.time();
            self.recording_log.append_term(
                self.local_log_recording_id,
                resp.log_leadership_term_id,
                resp.log_term_base_log_position,
                term_ts,
            )?;
        }

        Ok(BackupSyncResult {
            log_recording_id: self.local_log_recording_id,
            leadership_term_id: resp.log_leadership_term_id,
            commit_position: synced_commit_pos,
            snapshots_replicated,
        })
    }

    fn replicate_recording(
        &mut self,
        src_recording_id: i64,
        dst_recording_id: i64,
        stop_position: i64,
        src_control_channel: &str,
    ) -> Result<i64> {
        let mut params = ReplicationParams::new()
            .dst_recording_id(dst_recording_id)
            .stop_position(stop_position)
            .replication_session_id(randomised_int32());
        if !self.ctx.replication_channel.is_empty() {
            params = params.replication_channel(&self.ctx.replication_channel);
        }
        if !self.ctx.src_response_channel.is_empty() {
            params = params.src_response_channel(&self.ctx.src_response_channel);
        }

        let timeout = Duration::from_nanos(self.ctx.replication_timeout_ns.max(1) as u64);
        replicate_recording_to_completion(
            &mut self.archive,
            src_recording_id,
            CONTROL_STREAM_ID_DEFAULT,
            src_control_channel,
            &params,
            timeout,
            "ClusterBackup replication failed",
        )
    }

    fn resolve_response_channel(
        aeron: &Aeron,
        sub: &aeron_client::Subscription,
        raw: &str,
    ) -> String {
        crate::consensus::resolve_wildcard_response_channel(aeron, sub, raw)
    }

    pub fn close(mut self) {
        self.archive.close();
        self.aeron.close();
    }
}
