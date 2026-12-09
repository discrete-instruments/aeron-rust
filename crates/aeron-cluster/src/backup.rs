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
use aeron_common::bitutil::{NULL_VALUE, NULL_VALUE_I64};
use aeron_common::channel_uri::IPC_CHANNEL;

use crate::codecs::{
    BackupQuery, BackupResponse, EventCode, SbeMessageHeader, SessionAssembler, SessionEvent,
    CLUSTER_SCHEMA_ID, CONSENSUS_PROTOCOL_SEMANTIC_VERSION, INGRESS_STREAM_ID_DEFAULT,
    TEMPLATE_BACKUP_RESPONSE, TEMPLATE_SESSION_EVENT,
};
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

    pub fn replication_channel(mut self, ch: impl Into<String>) -> Self {
        self.replication_channel = ch.into();
        self
    }

    pub fn src_response_channel(mut self, ch: impl Into<String>) -> Self {
        self.src_response_channel = ch.into();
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
        let corr_id = self.aeron.next_correlation_id();

        let mut query_buf = Vec::with_capacity(128);
        BackupQuery {
            correlation_id: corr_id,
            response_stream_id: resp_stream_id,
            version: CONSENSUS_PROTOCOL_SEMANTIC_VERSION,
            log_position: NULL_VALUE_I64,
            response_channel: resolved_catchup_ch,
            encoded_credentials: self.ctx.credentials_supplier.encoded_credentials(),
        }
        .encode(&mut query_buf);

        // Query first reachable member on consensus or ingress endpoint.
        let mut sent = false;
        for m in &members {
            let ep = if !m.ingress_endpoint.is_empty() {
                format!("aeron:udp?endpoint={}", m.ingress_endpoint)
            } else {
                format!("aeron:udp?endpoint={}", m.consensus_endpoint)
            };
            let stream = if !m.ingress_endpoint.is_empty() {
                INGRESS_STREAM_ID_DEFAULT
            } else {
                self.ctx.consensus_stream_id
            };
            if let Ok(mut pub_) = self.aeron.add_exclusive_publication(&ep, stream) {
                let conn_dl = Instant::now() + Duration::from_millis(500);
                while !pub_.is_connected() && Instant::now() < conn_dl {
                    std::thread::sleep(Duration::from_micros(200));
                }
                if pub_.is_connected() && pub_.offer(&query_buf).is_ok() {
                    sent = true;
                }
                let _ = pub_.close();
                if sent {
                    break;
                }
            }
        }
        if !sent {
            let _ = sub.close();
            return Err(ClusterError::Timeout(
                "unable to reach any cluster member for BackupQuery".into(),
            ));
        }

        let mut assembler = SessionAssembler::new();
        let deadline = Instant::now() + Duration::from_nanos(self.ctx.query_timeout_ns);
        let mut response: Option<BackupResponse> = None;
        let mut auth_error: Option<String> = None;
        while response.is_none() && auth_error.is_none() {
            assembler.poll(&sub, 8, |data, _| {
                if let Ok(sh) = SbeMessageHeader::decode(data) {
                    // Skip foreign schemas (e.g. Sequencer schema frames alongside cluster log).
                    if sh.schema_id == CLUSTER_SCHEMA_ID {
                        match sh.template_id {
                            TEMPLATE_BACKUP_RESPONSE => {
                                if let Ok(r) = BackupResponse::decode(data) {
                                    if r.correlation_id == corr_id {
                                        response = Some(r);
                                    }
                                }
                            }
                            TEMPLATE_SESSION_EVENT => {
                                if let Ok(ev) = SessionEvent::decode(data) {
                                    if ev.correlation_id == corr_id
                                        && matches!(
                                            ev.code,
                                            EventCode::AuthenticationRejected | EventCode::Error
                                        )
                                    {
                                        auth_error = Some(ev.detail);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            });
            if response.is_some() || auth_error.is_some() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = sub.close();
                return Err(ClusterError::Timeout("timed out waiting for BackupResponse".into()));
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        let _ = sub.close();
        if let Some(detail) = auth_error {
            return Err(ClusterError::InvalidState(format!(
                "backup authentication rejected: {detail}"
            )));
        }
        let resp = response.unwrap();
        if resp.member_id == NULL_VALUE {
            return Err(ClusterError::InvalidState(
                "backup response had null member_id".into(),
            ));
        }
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

        let source_member = members
            .iter()
            .find(|m| m.id == resp.member_id)
            .or_else(|| members.iter().find(|m| m.id == resp.leader_member_id))
            .unwrap_or(&members[0]);
        let src_archive_ch = format!("aeron:udp?endpoint={}", source_member.archive_endpoint);

        // Replicate missing snapshots.
        let mut snapshots_replicated = 0usize;
        for snap in &resp.snapshots {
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
                    self.recording_log.append_term(
                        local_rec,
                        resp.log_leadership_term_id,
                        resp.log_term_base_log_position,
                        0,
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
            self.recording_log.append_term(
                self.local_log_recording_id,
                resp.log_leadership_term_id,
                resp.log_term_base_log_position,
                0,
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
            .stop_position(stop_position);
        if !self.ctx.replication_channel.is_empty() {
            params = params.replication_channel(&self.ctx.replication_channel);
        }
        if !self.ctx.src_response_channel.is_empty() {
            params = params.src_response_channel(&self.ctx.src_response_channel);
        }

        let rep_id = self.archive.replicate(
            src_recording_id,
            CONTROL_STREAM_ID_DEFAULT,
            src_control_channel,
            &params,
        )?;

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut resolved_rec = dst_recording_id;
        loop {
            for sig in self.archive.poll_for_recording_signals() {
                if resolved_rec == NULL_RECORDING_ID && sig.recording_id >= 0 {
                    resolved_rec = sig.recording_id;
                }
                if sig.signal == aeron_archive::RecordingSignal::Stop
                    && sig.recording_id == resolved_rec
                {
                    let _ = self.archive.stop_replication(rep_id);
                    return Ok(resolved_rec);
                }
            }
            if resolved_rec != NULL_RECORDING_ID && stop_position != aeron_archive::NULL_POSITION {
                if let Ok(pos) = self.archive.get_max_recorded_position(resolved_rec) {
                    if pos >= stop_position {
                        let _ = self.archive.stop_replication(rep_id);
                        return Ok(resolved_rec);
                    }
                }
            }
            if Instant::now() >= deadline {
                let _ = self.archive.stop_replication(rep_id);
                return Err(ClusterError::Timeout(
                    "timed out waiting for ClusterBackup replication".into(),
                ));
            }
            std::thread::sleep(Duration::from_micros(250));
        }
    }

    fn resolve_response_channel(
        aeron: &Aeron,
        sub: &aeron_client::Subscription,
        raw: &str,
    ) -> String {
        if !raw.contains(":0") {
            return raw.to_string();
        }
        let cid = sub.channel_status_id();
        if cid < 0 {
            return raw.to_string();
        }
        let reader = aeron.counters_reader();
        let dl = Instant::now() + Duration::from_millis(250);
        while Instant::now() < dl {
            let resolved = aeron_common::counters::resolve_wildcard_channel(&reader, cid, raw);
            if !resolved.contains(":0") {
                return resolved;
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        raw.to_string()
    }

    pub fn close(mut self) {
        self.archive.close();
        self.aeron.close();
    }
}
