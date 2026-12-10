use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use aeron_archive::codecs::{
    CONTROL_RESPONSE_STREAM_ID_DEFAULT, CONTROL_STREAM_ID_DEFAULT, LOCAL_CONTROL_STREAM_ID_DEFAULT,
};
use aeron_archive::{
    AeronArchiveContext, Authenticator, AuthorisationService, CredentialsSupplier, DefaultAuthenticator,
    NullCredentialsSupplier,
};
use aeron_common::bitutil::NULL_VALUE;
use aeron_common::channel_uri::{default_aeron_dir, IPC_CHANNEL};
use aeron_common::clock::{EpochClock, NanoClock, SystemEpochClock, SystemNanoClock};
use aeron_common::concurrent::{IdleStrategy, YieldingIdleStrategy};
use aeron_common::properties::PropertyStore;

use crate::codecs::{
    CLUSTER_SCHEMA_VERSION, CM_SNAPSHOT_STREAM_ID_DEFAULT, CONSENSUS_MODULE_STREAM_ID_DEFAULT,
    CONSENSUS_STREAM_ID_DEFAULT, REPLAY_STREAM_ID_DEFAULT, SERVICE_SNAPSHOT_STREAM_ID_DEFAULT,
    SERVICE_STREAM_ID_DEFAULT,
};
use crate::consensus::{
    AllowBackupAndStandbyAuthorisationService, DEFAULT_SNAPSHOT_REPLICATION_TIMEOUT_NS,
};
use crate::error::{ClusterError, Result};
use crate::member::{
    is_ip_literal_endpoint, ClusterClock, MicrosecondClusterClock, MillisecondClusterClock,
    NanosecondClusterClock,
};

pub const DEFAULT_STANDBY_CYCLE_THRESHOLD_NS: i64 = 1_000_000_000;
pub const DEFAULT_BACKUP_INTERVAL_NS: i64 = 3_600_000_000_000; // 1 hour
pub const DEFAULT_BACKUP_RESPONSE_TIMEOUT_NS: i64 = 5_000_000_000; // 5 s
pub const DEFAULT_BACKUP_PROGRESS_TIMEOUT_NS: i64 = 10_000_000_000; // 10 s
pub const DEFAULT_COOL_DOWN_INTERVAL_NS: i64 = 30_000_000_000; // 30 s
pub const DEFAULT_NOTIFICATION_TIMEOUT_NS: i64 = 2_000_000_000; // 2 s
pub const DEFAULT_STANDBY_SLOW_TICK_INTERVAL_NS: i64 = 1_000_000; // 1 ms
pub const DEFAULT_STANDBY_HEARTBEAT_INTERVAL_NS: i64 = 1_000_000_000; // 1 s

pub type IdleStrategyFactory = Arc<dyn Fn() -> Box<dyn IdleStrategy> + Send + Sync>;

#[inline]
pub(crate) fn is_wildcard_endpoint(ep: &str) -> bool {
    let trimmed = ep.trim();
    let Some((host, port)) = trimmed.rsplit_once(':') else {
        return false;
    };
    !host.trim().is_empty() && port.trim() == "0"
}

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
    pub attach_service_containers: bool,
    pub require_hostname_endpoints: bool,
    pub standby_cycle_threshold_ns: i64,
    pub backup_interval_ns: i64,
    pub backup_response_timeout_ns: i64,
    pub backup_progress_timeout_ns: i64,
    pub snapshot_replication_timeout_ns: i64,
    pub cool_down_interval_ns: i64,
    pub standby_snapshot_notification_timeout_ns: i64,
    pub app_version: i32,
    pub pending_message_capacity: i32,
    pub consensus_stream_id: i32,
    pub service_channel: String,
    pub service_stream_id: i32,
    pub consensus_module_channel: String,
    pub consensus_module_stream_id: i32,
    pub cm_snapshot_channel: String,
    pub cm_snapshot_stream_id: i32,
    pub replay_channel: String,
    pub replay_stream_id: i32,
    pub service_replay_stream_id: Option<i32>,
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
    pub slow_tick_interval_ns: i64,
    pub heartbeat_interval_ns: i64,
    pub cluster_clock: Arc<dyn ClusterClock>,
    pub epoch_clock: Arc<dyn EpochClock>,
    pub nano_clock: Arc<dyn NanoClock>,
    pub credentials_supplier: Arc<dyn CredentialsSupplier>,
    pub authenticator: Arc<dyn Authenticator>,
    pub authorisation_service: Arc<dyn AuthorisationService>,
    pub idle_strategy_factory: IdleStrategyFactory,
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
            attach_service_containers: false,
            require_hostname_endpoints: false,
            standby_cycle_threshold_ns: DEFAULT_STANDBY_CYCLE_THRESHOLD_NS,
            backup_interval_ns: DEFAULT_BACKUP_INTERVAL_NS,
            backup_response_timeout_ns: DEFAULT_BACKUP_RESPONSE_TIMEOUT_NS,
            backup_progress_timeout_ns: DEFAULT_BACKUP_PROGRESS_TIMEOUT_NS,
            snapshot_replication_timeout_ns: DEFAULT_SNAPSHOT_REPLICATION_TIMEOUT_NS,
            cool_down_interval_ns: DEFAULT_COOL_DOWN_INTERVAL_NS,
            standby_snapshot_notification_timeout_ns: DEFAULT_NOTIFICATION_TIMEOUT_NS,
            app_version: 1,
            pending_message_capacity: 0,
            consensus_stream_id: CONSENSUS_STREAM_ID_DEFAULT,
            service_channel: IPC_CHANNEL.to_string(),
            service_stream_id: SERVICE_STREAM_ID_DEFAULT,
            consensus_module_channel: IPC_CHANNEL.to_string(),
            consensus_module_stream_id: CONSENSUS_MODULE_STREAM_ID_DEFAULT,
            cm_snapshot_channel: IPC_CHANNEL.to_string(),
            cm_snapshot_stream_id: CM_SNAPSHOT_STREAM_ID_DEFAULT,
            replay_channel: IPC_CHANNEL.to_string(),
            replay_stream_id: REPLAY_STREAM_ID_DEFAULT + 10,
            service_replay_stream_id: None,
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
            slow_tick_interval_ns: DEFAULT_STANDBY_SLOW_TICK_INTERVAL_NS,
            heartbeat_interval_ns: DEFAULT_STANDBY_HEARTBEAT_INTERVAL_NS,
            cluster_clock: Arc::new(MillisecondClusterClock),
            epoch_clock: Arc::new(SystemEpochClock),
            nano_clock: Arc::new(SystemNanoClock),
            credentials_supplier: Arc::new(NullCredentialsSupplier),
            authenticator: Arc::new(DefaultAuthenticator),
            authorisation_service: Arc::new(AllowBackupAndStandbyAuthorisationService),
            idle_strategy_factory: Arc::new(|| Box::new(YieldingIdleStrategy)),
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

    pub fn attach_service_containers(mut self, attach: bool) -> Self {
        self.attach_service_containers = attach;
        self
    }

    pub fn require_hostname_endpoints(mut self, require: bool) -> Self {
        self.require_hostname_endpoints = require;
        self
    }

    pub fn snapshot_replication_timeout_ns(mut self, ns: i64) -> Self {
        self.snapshot_replication_timeout_ns = ns;
        self
    }

    pub fn pending_message_capacity(mut self, capacity: i32) -> Self {
        self.pending_message_capacity = capacity;
        self
    }

    pub fn app_version(mut self, version: i32) -> Self {
        self.app_version = version;
        self
    }

    pub fn service_channel(mut self, ch: impl Into<String>) -> Self {
        self.service_channel = ch.into();
        self
    }

    pub fn service_stream_id(mut self, id: i32) -> Self {
        self.service_stream_id = id;
        self
    }

    pub fn consensus_module_channel(mut self, ch: impl Into<String>) -> Self {
        self.consensus_module_channel = ch.into();
        self
    }

    pub fn consensus_module_stream_id(mut self, id: i32) -> Self {
        self.consensus_module_stream_id = id;
        self
    }

    pub fn cm_snapshot_channel(mut self, ch: impl Into<String>) -> Self {
        self.cm_snapshot_channel = ch.into();
        self
    }

    pub fn cm_snapshot_stream_id(mut self, id: i32) -> Self {
        self.cm_snapshot_stream_id = id;
        self
    }

    pub fn credentials_supplier(mut self, sup: Arc<dyn CredentialsSupplier>) -> Self {
        self.credentials_supplier = sup;
        self
    }

    pub fn authenticator(mut self, auth: Arc<dyn Authenticator>) -> Self {
        self.authenticator = auth;
        self
    }

    pub fn authorisation_service(mut self, authz: Arc<dyn AuthorisationService>) -> Self {
        self.authorisation_service = authz;
        self
    }

    pub fn idle_strategy_factory(mut self, factory: IdleStrategyFactory) -> Self {
        self.idle_strategy_factory = factory;
        self
    }

    pub fn backup_interval_ns(mut self, ns: i64) -> Self {
        self.backup_interval_ns = ns;
        self
    }

    pub fn backup_response_timeout_ns(mut self, ns: i64) -> Self {
        self.backup_response_timeout_ns = ns;
        self
    }

    pub fn backup_progress_timeout_ns(mut self, ns: i64) -> Self {
        self.backup_progress_timeout_ns = ns;
        self
    }

    pub fn cool_down_interval_ns(mut self, ns: i64) -> Self {
        self.cool_down_interval_ns = ns;
        self
    }

    pub fn standby_snapshot_notification_timeout_ns(mut self, ns: i64) -> Self {
        self.standby_snapshot_notification_timeout_ns = ns;
        self
    }

    pub fn remote_archive_control_stream_id(mut self, id: i32) -> Self {
        self.remote_archive_control_stream_id = id;
        self
    }

    pub fn replay_channel(mut self, ch: impl Into<String>) -> Self {
        self.replay_channel = ch.into();
        self
    }

    pub fn replay_stream_id(mut self, id: i32) -> Self {
        self.replay_stream_id = id;
        self
    }

    pub fn service_replay_stream_id(mut self, id: i32) -> Self {
        self.service_replay_stream_id = Some(id);
        self
    }

    pub fn slow_tick_interval_ns(mut self, ns: i64) -> Self {
        self.slow_tick_interval_ns = ns;
        self
    }

    pub fn heartbeat_interval_ns(mut self, ns: i64) -> Self {
        self.heartbeat_interval_ns = ns;
        self
    }

    #[inline]
    pub fn resolved_service_replay_stream_id(&self) -> i32 {
        self.service_replay_stream_id
            .unwrap_or(self.replay_stream_id + 1)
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
        ctx.service_count = store.get_i32("aeron.cluster.service.count", 1)?;
        if let Some(d) = store.get("aeron.dir") {
            ctx.aeron_dir = PathBuf::from(d.trim());
        }
        if let Some(d) = store.get("aeron.cluster.standby.dir") {
            ctx.standby_dir = PathBuf::from(d.trim());
        }
        if let Some(eps) = store.get("aeron.cluster.consensus.endpoints") {
            ctx.cluster_consensus_endpoints = eps.trim().to_string();
        }
        if let Some(ep) = store.get("aeron.cluster.standby.response.endpoint") {
            ctx.response_endpoint = ep.trim().to_string();
        }
        let trimmed_opt = |k: &str| {
            store
                .get(k)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        ctx.standby_consensus_endpoint = trimmed_opt("aeron.cluster.standby.consensus.endpoint");
        ctx.standby_archive_endpoint = trimmed_opt("aeron.cluster.standby.archive.endpoint");
        ctx.catchup_endpoint = trimmed_opt("aeron.cluster.standby.catchup.endpoint");
        ctx.cluster_consensus_response_endpoint =
            trimmed_opt("aeron.cluster.standby.consensus.response.endpoint");
        ctx.cluster_archive_response_endpoint =
            trimmed_opt("aeron.cluster.standby.archive.response.endpoint");
        ctx.standby_snapshots_enabled =
            store.get_bool("aeron.cluster.standby.snapshot.enabled", true)?;
        ctx.standby_snapshot_notifications_enabled =
            store.get_bool("aeron.cluster.standby.snapshot.notifications.enabled", false)?;
        ctx.attach_service_containers =
            store.get_bool("aeron.cluster.standby.attach.service.containers", false)?;
        ctx.require_hostname_endpoints =
            store.get_bool("aeron.cluster.require.hostname.endpoints", false)?;
        ctx.pending_message_capacity =
            store.get_i32("aeron.cluster.pending.message.capacity", 0)?;
        ctx.remote_archive_control_stream_id = store.get_i32(
            "aeron.cluster.remote.archive.control.stream.id",
            CONTROL_STREAM_ID_DEFAULT,
        )?;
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
        ctx.standby_snapshot_notification_timeout_ns = store.get_duration_ns(
            "aeron.cluster.standby.snapshot.notification.timeout",
            DEFAULT_NOTIFICATION_TIMEOUT_NS,
        )?;
        ctx.snapshot_replication_timeout_ns =
            if store.get("aeron.cluster.standby.snapshot.replication.timeout").is_some() {
                store.get_duration_ns(
                    "aeron.cluster.standby.snapshot.replication.timeout",
                    DEFAULT_SNAPSHOT_REPLICATION_TIMEOUT_NS,
                )?
            } else if store.get("aeron.cluster.backup.progress.timeout").is_some() {
                ctx.backup_progress_timeout_ns
            } else {
                DEFAULT_SNAPSHOT_REPLICATION_TIMEOUT_NS
            };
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
        fn normalize_opt(opt: &mut Option<String>) {
            *opt = opt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
        normalize_opt(&mut self.standby_consensus_endpoint);
        normalize_opt(&mut self.standby_archive_endpoint);
        normalize_opt(&mut self.catchup_endpoint);
        normalize_opt(&mut self.cluster_consensus_response_endpoint);
        normalize_opt(&mut self.cluster_archive_response_endpoint);

        if self.pending_message_capacity < 0 {
            return Err(ClusterError::Configuration(format!(
                "pending_message_capacity must be >= 0, got {}",
                self.pending_message_capacity
            )));
        }
        for (name, val) in [
            ("backup_interval_ns", self.backup_interval_ns),
            ("backup_response_timeout_ns", self.backup_response_timeout_ns),
            ("backup_progress_timeout_ns", self.backup_progress_timeout_ns),
            (
                "snapshot_replication_timeout_ns",
                self.snapshot_replication_timeout_ns,
            ),
            ("cool_down_interval_ns", self.cool_down_interval_ns),
            ("standby_cycle_threshold_ns", self.standby_cycle_threshold_ns),
            (
                "standby_snapshot_notification_timeout_ns",
                self.standby_snapshot_notification_timeout_ns,
            ),
            ("slow_tick_interval_ns", self.slow_tick_interval_ns),
            ("heartbeat_interval_ns", self.heartbeat_interval_ns),
        ] {
            if val <= 0 {
                return Err(ClusterError::Configuration(format!(
                    "{name} must be > 0, got {val}"
                )));
            }
        }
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
        if let (Some(ce), Some(ae)) = (
            self.standby_consensus_endpoint.as_deref(),
            self.standby_archive_endpoint.as_deref(),
        ) {
            if ce == ae && !is_wildcard_endpoint(ce) {
                return Err(ClusterError::Configuration(format!(
                    "standbyConsensusEndpoint and standbyArchiveEndpoint must be distinct, got '{ce}'"
                )));
            }
        }

        if self.require_hostname_endpoints {
            let mut literal_hits: Vec<String> = Vec::new();
            for ep in self.parsed_consensus_endpoints() {
                if is_ip_literal_endpoint(&ep) {
                    literal_hits.push(format!("cluster_consensus_endpoints={ep}"));
                }
            }
            if !self.response_endpoint.trim().is_empty()
                && is_ip_literal_endpoint(&self.response_endpoint)
            {
                literal_hits.push(format!("response_endpoint={}", self.response_endpoint));
            }
            let opt_fields = [
                ("standby_consensus_endpoint", self.standby_consensus_endpoint.as_deref()),
                ("standby_archive_endpoint", self.standby_archive_endpoint.as_deref()),
                ("catchup_endpoint", self.catchup_endpoint.as_deref()),
                (
                    "cluster_consensus_response_endpoint",
                    self.cluster_consensus_response_endpoint.as_deref(),
                ),
                (
                    "cluster_archive_response_endpoint",
                    self.cluster_archive_response_endpoint.as_deref(),
                ),
            ];
            for (name, val) in opt_fields {
                if let Some(ep) = val {
                    if !ep.trim().is_empty() && is_ip_literal_endpoint(ep) {
                        literal_hits.push(format!("{name}={ep}"));
                    }
                }
            }
            if !literal_hits.is_empty() {
                return Err(ClusterError::Configuration(format!(
                    "standby endpoints must use hostnames instead of IP literals: {}",
                    literal_hits.join(", ")
                )));
            }
        }

        let has_catchup = self.catchup_endpoint.is_some();
        let has_cons_resp = self.cluster_consensus_response_endpoint.is_some();
        let has_arch_resp = self.cluster_archive_response_endpoint.is_some();

        let explicit_splits: Vec<&str> = [
            self.catchup_endpoint.as_deref(),
            self.cluster_consensus_response_endpoint.as_deref(),
            self.cluster_archive_response_endpoint.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect();
        let all_split = has_catchup && has_cons_resp && has_arch_resp;
        let mut uniq = HashSet::new();
        for ep in explicit_splits {
            if (all_split || !is_wildcard_endpoint(ep)) && !uniq.insert(ep.to_string()) {
                return Err(ClusterError::Configuration(format!(
                    "standby split endpoints must be mutually distinct, duplicate='{ep}'"
                )));
            }
        }
        if !all_split {
            let ep = self.response_endpoint.trim();
            if ep.is_empty() {
                return Err(ClusterError::Configuration(
                    "responseEndpoint must be configured when split endpoints are absent".into(),
                ));
            }
            if !is_wildcard_endpoint(ep) {
                return Err(ClusterError::Configuration(format!(
                    "responseEndpoint '{ep}' must use wildcard port '<host>:0' unless catchupEndpoint, \
                     clusterConsensusResponseEndpoint, and clusterArchiveResponseEndpoint are all set"
                )));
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
