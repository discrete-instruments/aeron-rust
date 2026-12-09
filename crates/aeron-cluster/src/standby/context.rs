use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use aeron_archive::codecs::{
    CONTROL_RESPONSE_STREAM_ID_DEFAULT, CONTROL_STREAM_ID_DEFAULT, LOCAL_CONTROL_STREAM_ID_DEFAULT,
};
use aeron_archive::{
    AeronArchiveContext, CredentialsSupplier, NullCredentialsSupplier,
};
use aeron_common::bitutil::NULL_VALUE;
use aeron_common::channel_uri::{default_aeron_dir, IPC_CHANNEL};
use aeron_common::clock::{EpochClock, NanoClock, SystemEpochClock, SystemNanoClock};
use aeron_common::properties::PropertyStore;

use crate::codecs::{
    CLUSTER_SCHEMA_VERSION, CONSENSUS_STREAM_ID_DEFAULT, REPLAY_STREAM_ID_DEFAULT,
    SERVICE_SNAPSHOT_STREAM_ID_DEFAULT,
};
use crate::error::{ClusterError, Result};
use crate::member::{
    ClusterClock, MicrosecondClusterClock, MillisecondClusterClock, NanosecondClusterClock,
};

pub const DEFAULT_STANDBY_CYCLE_THRESHOLD_NS: i64 = 1_000_000_000;
pub const DEFAULT_BACKUP_INTERVAL_NS: i64 = 3_600_000_000_000; // 1 hour
pub const DEFAULT_BACKUP_RESPONSE_TIMEOUT_NS: i64 = 5_000_000_000; // 5 s
pub const DEFAULT_BACKUP_PROGRESS_TIMEOUT_NS: i64 = 10_000_000_000; // 10 s
pub const DEFAULT_COOL_DOWN_INTERVAL_NS: i64 = 30_000_000_000; // 30 s
pub const DEFAULT_NOTIFICATION_TIMEOUT_NS: i64 = 2_000_000_000; // 2 s

/// Configuration context for [`super::ClusterStandby`], matching §4.1 & §5.3.
#[derive(Clone)]
pub struct ClusterStandbyContext {
    pub cluster_id: i32,
    pub cluster_member_id: i32,
    pub service_count: i32,
    pub aeron_dir: PathBuf,
    pub standby_dir: PathBuf,
    pub cluster_consensus_endpoints: String,
    pub response_endpoint: String,
    pub standby_consensus_endpoint: Option<String>,
    pub standby_archive_endpoint: Option<String>,
    pub catchup_endpoint: Option<String>,
    pub cluster_consensus_response_endpoint: Option<String>,
    pub cluster_archive_response_endpoint: Option<String>,
    pub standby_snapshots_enabled: bool,
    pub standby_snapshot_notifications_enabled: bool,
    pub standby_cycle_threshold_ns: i64,
    pub backup_interval_ns: i64,
    pub backup_response_timeout_ns: i64,
    pub backup_progress_timeout_ns: i64,
    pub cool_down_interval_ns: i64,
    pub standby_snapshot_notification_timeout_ns: i64,
    pub consensus_stream_id: i32,
    pub replay_channel: String,
    pub replay_stream_id: i32,
    pub snapshot_channel: String,
    pub snapshot_stream_id: i32,
    pub archive_control_request_channel: String,
    pub archive_control_request_stream_id: i32,
    pub archive_control_response_channel: String,
    pub archive_control_response_stream_id: i32,
    pub remote_archive_control_stream_id: i32,
    pub error_buffer_length: usize,
    pub liveness_timeout_ms: i64,
    pub delete_dir_on_start: bool,
    pub cluster_clock: Arc<dyn ClusterClock>,
    pub epoch_clock: Arc<dyn EpochClock>,
    pub nano_clock: Arc<dyn NanoClock>,
    pub credentials_supplier: Arc<dyn CredentialsSupplier>,
}

impl Default for ClusterStandbyContext {
    fn default() -> Self {
        Self::new()
    }
}

impl ClusterStandbyContext {
    pub fn new() -> Self {
        Self {
            cluster_id: 0,
            cluster_member_id: NULL_VALUE,
            service_count: 1,
            aeron_dir: default_aeron_dir(),
            standby_dir: PathBuf::from("aeron-cluster-standby"),
            cluster_consensus_endpoints: String::new(),
            response_endpoint: String::new(),
            standby_consensus_endpoint: None,
            standby_archive_endpoint: None,
            catchup_endpoint: None,
            cluster_consensus_response_endpoint: None,
            cluster_archive_response_endpoint: None,
            standby_snapshots_enabled: true,
            standby_snapshot_notifications_enabled: false,
            standby_cycle_threshold_ns: DEFAULT_STANDBY_CYCLE_THRESHOLD_NS,
            backup_interval_ns: DEFAULT_BACKUP_INTERVAL_NS,
            backup_response_timeout_ns: DEFAULT_BACKUP_RESPONSE_TIMEOUT_NS,
            backup_progress_timeout_ns: DEFAULT_BACKUP_PROGRESS_TIMEOUT_NS,
            cool_down_interval_ns: DEFAULT_COOL_DOWN_INTERVAL_NS,
            standby_snapshot_notification_timeout_ns: DEFAULT_NOTIFICATION_TIMEOUT_NS,
            consensus_stream_id: CONSENSUS_STREAM_ID_DEFAULT,
            replay_channel: IPC_CHANNEL.to_string(),
            replay_stream_id: REPLAY_STREAM_ID_DEFAULT + 10,
            snapshot_channel: IPC_CHANNEL.to_string(),
            snapshot_stream_id: SERVICE_SNAPSHOT_STREAM_ID_DEFAULT,
            archive_control_request_channel: IPC_CHANNEL.to_string(),
            archive_control_request_stream_id: LOCAL_CONTROL_STREAM_ID_DEFAULT,
            archive_control_response_channel: IPC_CHANNEL.to_string(),
            archive_control_response_stream_id: CONTROL_RESPONSE_STREAM_ID_DEFAULT + 50,
            remote_archive_control_stream_id: CONTROL_STREAM_ID_DEFAULT,
            error_buffer_length: 1024 * 1024,
            liveness_timeout_ms: 10_000,
            delete_dir_on_start: false,
            cluster_clock: Arc::new(MillisecondClusterClock),
            epoch_clock: Arc::new(SystemEpochClock),
            nano_clock: Arc::new(SystemNanoClock),
            credentials_supplier: Arc::new(NullCredentialsSupplier),
        }
    }

    pub fn cluster_id(mut self, id: i32) -> Self {
        self.cluster_id = id;
        self
    }

    pub fn cluster_member_id(mut self, id: i32) -> Self {
        self.cluster_member_id = id;
        self
    }

    pub fn service_count(mut self, count: i32) -> Self {
        self.service_count = count;
        self
    }

    pub fn aeron_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.aeron_dir = dir.into();
        self
    }

    pub fn standby_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.standby_dir = dir.into();
        self
    }

    pub fn cluster_consensus_endpoints(mut self, endpoints: impl Into<String>) -> Self {
        self.cluster_consensus_endpoints = endpoints.into();
        self
    }

    pub fn response_endpoint(mut self, ep: impl Into<String>) -> Self {
        self.response_endpoint = ep.into();
        self
    }

    pub fn standby_consensus_endpoint(mut self, ep: impl Into<String>) -> Self {
        self.standby_consensus_endpoint = Some(ep.into());
        self
    }

    pub fn standby_archive_endpoint(mut self, ep: impl Into<String>) -> Self {
        self.standby_archive_endpoint = Some(ep.into());
        self
    }

    pub fn catchup_endpoint(mut self, ep: impl Into<String>) -> Self {
        self.catchup_endpoint = Some(ep.into());
        self
    }

    pub fn cluster_consensus_response_endpoint(mut self, ep: impl Into<String>) -> Self {
        self.cluster_consensus_response_endpoint = Some(ep.into());
        self
    }

    pub fn cluster_archive_response_endpoint(mut self, ep: impl Into<String>) -> Self {
        self.cluster_archive_response_endpoint = Some(ep.into());
        self
    }

    pub fn standby_snapshots_enabled(mut self, enabled: bool) -> Self {
        self.standby_snapshots_enabled = enabled;
        self
    }

    pub fn standby_snapshot_notifications_enabled(mut self, enabled: bool) -> Self {
        self.standby_snapshot_notifications_enabled = enabled;
        self
    }

    pub fn standby_cycle_threshold_ns(mut self, ns: i64) -> Self {
        self.standby_cycle_threshold_ns = ns;
        self
    }

    pub fn credentials_supplier(mut self, sup: Arc<dyn CredentialsSupplier>) -> Self {
        self.credentials_supplier = sup;
        self
    }

    pub fn delete_dir_on_start(mut self, delete: bool) -> Self {
        self.delete_dir_on_start = delete;
        self
    }

    /// Populates context fields from a [`PropertyStore`] honoring spec §4.1 & §5.3 keys.
    pub fn from_properties(store: &PropertyStore) -> Result<Self> {
        let mut ctx = Self::new();
        ctx.cluster_id = store.get_i32("aeron.cluster.id", 0)?;
        if let Some(mid) = store.get("aeron.cluster.member.id") {
            ctx.cluster_member_id = mid
                .trim()
                .parse::<i32>()
                .map_err(|e| ClusterError::Configuration(format!("invalid aeron.cluster.member.id: {e}")))?;
        }
        if let Some(d) = store.get("aeron.dir") {
            ctx.aeron_dir = PathBuf::from(d);
        }
        if let Some(d) = store.get("aeron.cluster.standby.dir") {
            ctx.standby_dir = PathBuf::from(d);
        }
        if let Some(eps) = store.get("aeron.cluster.consensus.endpoints") {
            ctx.cluster_consensus_endpoints = eps;
        }
        if let Some(ep) = store.get("aeron.cluster.standby.response.endpoint") {
            ctx.response_endpoint = ep;
        }
        ctx.standby_consensus_endpoint = store.get("aeron.cluster.standby.consensus.endpoint");
        ctx.standby_archive_endpoint = store.get("aeron.cluster.standby.archive.endpoint");
        ctx.catchup_endpoint = store.get("aeron.cluster.standby.catchup.endpoint");
        ctx.cluster_consensus_response_endpoint =
            store.get("aeron.cluster.standby.consensus.response.endpoint");
        ctx.cluster_archive_response_endpoint =
            store.get("aeron.cluster.standby.archive.response.endpoint");
        ctx.standby_snapshots_enabled =
            store.get_bool("aeron.cluster.standby.snapshot.enabled", true)?;
        ctx.standby_snapshot_notifications_enabled =
            store.get_bool("aeron.cluster.standby.snapshot.notifications.enabled", false)?;
        // Spec §4.1: standby cycle threshold MUST read `aeron.cluster.standby.cycle.threshold`,
        // never `aeron.cluster.cycle.threshold`.
        ctx.standby_cycle_threshold_ns = store.get_duration_ns(
            "aeron.cluster.standby.cycle.threshold",
            DEFAULT_STANDBY_CYCLE_THRESHOLD_NS,
        )?;
        ctx.backup_interval_ns =
            store.get_duration_ns("aeron.cluster.backup.interval", DEFAULT_BACKUP_INTERVAL_NS)?;
        ctx.backup_response_timeout_ns = store.get_duration_ns(
            "aeron.cluster.backup.response.timeout",
            DEFAULT_BACKUP_RESPONSE_TIMEOUT_NS,
        )?;
        ctx.backup_progress_timeout_ns = store.get_duration_ns(
            "aeron.cluster.backup.progress.timeout",
            DEFAULT_BACKUP_PROGRESS_TIMEOUT_NS,
        )?;
        ctx.cool_down_interval_ns = store.get_duration_ns(
            "aeron.cluster.backup.cool.down.interval",
            DEFAULT_COOL_DOWN_INTERVAL_NS,
        )?;
        if let Some(clock_cls) = store.get("aeron.cluster.clock") {
            let short = clock_cls.rsplit('.').next().unwrap_or(clock_cls.as_str());
            ctx.cluster_clock = match short {
                "MillisecondClusterClock" => Arc::new(MillisecondClusterClock),
                "MicrosecondClusterClock" => Arc::new(MicrosecondClusterClock),
                "NanosecondClusterClock" => Arc::new(NanosecondClusterClock),
                other => {
                    return Err(ClusterError::Configuration(format!(
                        "unsupported aeron.cluster.clock '{other}'"
                    )));
                }
            };
        }
        Ok(ctx)
    }

    pub fn resolved_catchup_endpoint(&self) -> &str {
        self.catchup_endpoint
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.response_endpoint)
    }

    pub fn resolved_consensus_response_endpoint(&self) -> &str {
        self.cluster_consensus_response_endpoint
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.response_endpoint)
    }

    pub fn resolved_archive_response_endpoint(&self) -> &str {
        self.cluster_archive_response_endpoint
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.response_endpoint)
    }

    pub fn parsed_consensus_endpoints(&self) -> Vec<String> {
        self.cluster_consensus_endpoints
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }

    /// Resolves `clusterConsensusEndpoints` from index 2 (`consensusEndpoint`) of a `clusterMembers` tuple.
    pub fn consensus_endpoints_from_members(cluster_members: &str) -> Result<String> {
        let members = crate::member::ClusterMember::parse(cluster_members)?;
        let eps: Vec<String> = members
            .into_iter()
            .filter(|m| !m.consensus_endpoint.is_empty())
            .map(|m| m.consensus_endpoint)
            .collect();
        Ok(eps.join(","))
    }

    /// Validates standby context rules (spec §4.1 & §13):
    /// - `clusterConsensusEndpoints` and `clusterMemberId` set
    /// - `responseEndpoint` must use `:0` unless all three split endpoints are set
    /// - split endpoints, when explicit, must be mutually distinct
    pub fn conclude(&mut self) -> Result<()> {
        let _ = CLUSTER_SCHEMA_VERSION;
        if self.cluster_consensus_endpoints.trim().is_empty() {
            return Err(ClusterError::Configuration(
                "clusterConsensusEndpoints must be configured".into(),
            ));
        }
        if self.cluster_member_id == NULL_VALUE {
            return Err(ClusterError::Configuration(
                "clusterMemberId must be configured".into(),
            ));
        }

        let has_catchup = self
            .catchup_endpoint
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_cons_resp = self
            .cluster_consensus_response_endpoint
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_arch_resp = self
            .cluster_archive_response_endpoint
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

        let all_split = has_catchup && has_cons_resp && has_arch_resp;
        if !all_split {
            let ep = self.response_endpoint.trim();
            if ep.is_empty() {
                return Err(ClusterError::Configuration(
                    "responseEndpoint must be configured when split endpoints are absent".into(),
                ));
            }
            if !ep.ends_with(":0") {
                return Err(ClusterError::Configuration(format!(
                    "responseEndpoint '{ep}' must use wildcard port ':0' unless catchupEndpoint, \
                     clusterConsensusResponseEndpoint, and clusterArchiveResponseEndpoint are all set"
                )));
            }
        } else {
            let mut uniq = HashSet::new();
            for ep in [
                self.resolved_catchup_endpoint().trim(),
                self.resolved_consensus_response_endpoint().trim(),
                self.resolved_archive_response_endpoint().trim(),
            ] {
                if !uniq.insert(ep.to_string()) {
                    return Err(ClusterError::Configuration(format!(
                        "standby split endpoints must be mutually distinct, duplicate='{ep}'"
                    )));
                }
            }
        }

        if self.delete_dir_on_start && self.standby_dir.exists() {
            let _ = std::fs::remove_dir_all(&self.standby_dir);
        }
        std::fs::create_dir_all(&self.standby_dir)?;
        Ok(())
    }

    pub fn archive_context(&self) -> AeronArchiveContext {
        AeronArchiveContext::new()
            .aeron_directory_name(self.aeron_dir.to_string_lossy().as_ref())
            .control_request_channel(&self.archive_control_request_channel)
            .control_request_stream_id(self.archive_control_request_stream_id)
            .control_response_channel(&self.archive_control_response_channel)
            .control_response_stream_id(self.archive_control_response_stream_id)
            .credentials_supplier(self.credentials_supplier.clone())
    }
}
