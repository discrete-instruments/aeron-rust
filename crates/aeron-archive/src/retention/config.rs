use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aeron_common::properties::PropertyStore;

use super::policies::{
    CascadePolicy, DeleteRecordingsAfterPeriodPolicy, DeleteSegmentsAfterPeriodPolicy,
    MatchingRecordingLogPolicy, MatchingStreamsPolicy, RetainEnoughDataForRecoveryPolicy,
    RetainLengthPolicy, RetainMaxOfPolicy, RetainMinOfPolicy, RetentionMode, RetentionTimeUnit,
};
use super::{
    DataRetentionPolicy, DataRetentionRegulatorContext, NoOpBackingUpStrategy, Result,
    RetentionError, SegmentFileBackingUpStrategy,
};

pub type BackingUpStrategyFactory =
    Arc<dyn Fn() -> Result<Arc<dyn SegmentFileBackingUpStrategy>> + Send + Sync>;

#[derive(Clone)]
pub struct BackingUpStrategyRegistry {
    factories: HashMap<String, BackingUpStrategyFactory>,
}

impl Default for BackingUpStrategyRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl BackingUpStrategyRegistry {
    pub fn new() -> Self {
        let mut reg = Self {
            factories: HashMap::new(),
        };
        let noop: BackingUpStrategyFactory = Arc::new(|| Ok(Arc::new(NoOpBackingUpStrategy)));
        reg.register("NoOpBackingUpStrategy", noop.clone());
        reg.register(
            "io.aeron.archive.retention.NoOpBackingUpStrategy",
            noop,
        );
        reg
    }

    pub fn register(
        &mut self,
        name: impl Into<String>,
        factory: BackingUpStrategyFactory,
    ) -> &mut Self {
        self.factories.insert(name.into(), factory);
        self
    }

    pub fn resolve(&self, name: &str) -> Result<Arc<dyn SegmentFileBackingUpStrategy>> {
        let trimmed = name.trim();
        if let Some(f) = self.factories.get(trimmed) {
            return f();
        }
        let short = short_class_name(trimmed);
        if let Some(f) = self.factories.get(short) {
            return f();
        }
        Err(RetentionError::Configuration(format!(
            "unsupported backing up strategy class name in CLI properties: {trimmed}"
        )))
    }
}

pub struct ConfiguredRegulator {
    pub archive_dir: PathBuf,
    pub dry_run: bool,
    pub execute_timeout_ns: i64,
    pub execute_retry_period_ns: i64,
    pub backup_interval_ns: i64,
    pub backup_response_timeout_ns: i64,
    pub backup_progress_timeout_ns: i64,
    pub backup_cool_down_interval_ns: i64,
    pub root_policy: Arc<dyn DataRetentionPolicy>,
    pub backing_up_strategy: Option<Arc<dyn SegmentFileBackingUpStrategy>>,
    pub context: DataRetentionRegulatorContext,
}

pub fn parse_policies_from_args<I, S>(args: I) -> Result<ConfiguredRegulator>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    parse_policies_from_args_with_strategies(args, &BackingUpStrategyRegistry::new())
}

pub fn parse_policies_from_args_with_strategies<I, S>(
    args: I,
    registry: &BackingUpStrategyRegistry,
) -> Result<ConfiguredRegulator>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let (mut store, rest) = PropertyStore::from_cli_args(args)?;
    for arg in rest {
        if arg.starts_with('-') {
            return Err(RetentionError::Configuration(format!(
                "unknown CLI flag '{arg}'"
            )));
        }
        store.load_file(Path::new(&arg))?;
    }
    parse_policies_from_properties_with_strategies(&store, registry)
}

pub fn parse_policies_from_properties(store: &PropertyStore) -> Result<ConfiguredRegulator> {
    parse_policies_from_properties_with_strategies(store, &BackingUpStrategyRegistry::new())
}

pub fn parse_policies_from_properties_with_strategies(
    store: &PropertyStore,
    registry: &BackingUpStrategyRegistry,
) -> Result<ConfiguredRegulator> {
    let root_name = store.get("aeron.data.retention.root.policy").ok_or_else(|| {
        RetentionError::Configuration("missing aeron.data.retention.root.policy".into())
    })?;
    let mut visiting = HashSet::new();
    let root_policy = build_policy(store, root_name.trim(), &mut visiting)?;

    let archive_dir = store
        .get("aeron.archive.dir")
        .map(PathBuf::from)
        .ok_or_else(|| RetentionError::Configuration("missing aeron.archive.dir".into()))?;
    let dry_run = store.get_bool("aeron.data.retention.dry.run", false)?;
    let execute_timeout_ns = store.get_duration_ns("aeron.data.retention.execute.timeout", 0)?;
    if execute_timeout_ns < 0 {
        return Err(RetentionError::Configuration(format!(
            "aeron.data.retention.execute.timeout must be >= 0, got {execute_timeout_ns}"
        )));
    }
    let execute_retry_period_ns =
        store.get_duration_ns("aeron.data.retention.execute.retry.period", 10_000_000_000)?;
    if execute_retry_period_ns <= 0 {
        return Err(RetentionError::Configuration(format!(
            "aeron.data.retention.execute.retry.period must be > 0, got {execute_retry_period_ns}"
        )));
    }
    let backup_interval_ns = store.get_duration_ns("aeron.cluster.backup.interval", 0)?;
    let backup_response_timeout_ns =
        store.get_duration_ns("aeron.cluster.backup.response.timeout", 0)?;
    let backup_progress_timeout_ns =
        store.get_duration_ns("aeron.cluster.backup.progress.timeout", 0)?;
    let backup_cool_down_interval_ns =
        store.get_duration_ns("aeron.cluster.backup.cool.down.interval", 0)?;
    for (k, v) in [
        ("aeron.cluster.backup.interval", backup_interval_ns),
        (
            "aeron.cluster.backup.response.timeout",
            backup_response_timeout_ns,
        ),
        (
            "aeron.cluster.backup.progress.timeout",
            backup_progress_timeout_ns,
        ),
        (
            "aeron.cluster.backup.cool.down.interval",
            backup_cool_down_interval_ns,
        ),
    ] {
        if v < 0 {
            return Err(RetentionError::Configuration(format!(
                "{k} must be >= 0, got {v}"
            )));
        }
    }

    let control_response_stream_id = store.get_i32(
        "aeron.archive.control.response.stream.id",
        super::DEFAULT_CONTROL_RESPONSE_STREAM_ID,
    )?;

    let backing_up_strategy = match store.get("aeron.data.retention.backing.up.strategy") {
        Some(strategy_name) if !strategy_name.trim().is_empty() => {
            Some(registry.resolve(&strategy_name)?)
        }
        _ => None,
    };

    let mut context = DataRetentionRegulatorContext::new(&archive_dir, root_policy.clone())
        .dry_run(dry_run)
        .execute_timeout_ns(execute_timeout_ns)
        .execute_retry_period_ns(execute_retry_period_ns)
        .backup_interval_ns(backup_interval_ns)
        .backup_response_timeout_ns(backup_response_timeout_ns)
        .backup_progress_timeout_ns(backup_progress_timeout_ns)
        .backup_cool_down_interval_ns(backup_cool_down_interval_ns)
        .control_response_stream_id(control_response_stream_id);
    if let Some(ref strategy) = backing_up_strategy {
        context = context.backing_up_strategy(strategy.clone());
    }

    Ok(ConfiguredRegulator {
        archive_dir,
        dry_run,
        execute_timeout_ns,
        execute_retry_period_ns,
        backup_interval_ns,
        backup_response_timeout_ns,
        backup_progress_timeout_ns,
        backup_cool_down_interval_ns,
        root_policy,
        backing_up_strategy,
        context,
    })
}

fn parse_optional_cluster_id(store: &PropertyStore, name: &str) -> Result<i32> {
    let raw = policy_param(store, name, "cluster.id").or_else(|| store.get("aeron.cluster.id"));
    match raw {
        Some(s) if !s.trim().is_empty() => s.trim().parse::<i32>().map_err(|_| {
            RetentionError::Configuration(format!("invalid cluster.id '{s}' on '{name}'"))
        }),
        _ => Ok(aeron_common::NULL_VALUE),
    }
}

fn policy_param(store: &PropertyStore, name: &str, key: &str) -> Option<String> {
    store.get(&format!("aeron.data.retention.policies.{name}.{key}"))
}

fn short_class_name(raw: &str) -> &str {
    raw.trim()
        .rsplit('.')
        .next()
        .unwrap_or_else(|| raw.trim())
}

fn build_policy(
    store: &PropertyStore,
    name: &str,
    visiting: &mut HashSet<String>,
) -> Result<Arc<dyn DataRetentionPolicy>> {
    if !visiting.insert(name.to_string()) {
        return Err(RetentionError::Configuration(format!(
            "cycle detected in retention policy tree at '{name}'"
        )));
    }
    let class_raw = policy_param(store, name, "class").ok_or_else(|| {
        RetentionError::Configuration(format!(
            "missing aeron.data.retention.policies.{name}.class"
        ))
    })?;

    let result: Result<Arc<dyn DataRetentionPolicy>> = match short_class_name(&class_raw) {
        "RetainEnoughDataForRecoveryPolicy" => {
            let count = match policy_param(store, name, "snapshot.count") {
                Some(raw) => {
                    let parsed = raw.trim().parse::<usize>().map_err(|_| {
                        RetentionError::Configuration(format!(
                            "invalid snapshot.count='{raw}' on '{name}'"
                        ))
                    })?;
                    if parsed == 0 {
                        return Err(RetentionError::Configuration(format!(
                            "snapshot.count must be >= 1 on '{name}'"
                        )));
                    }
                    parsed
                }
                None => 1,
            };
            let include_standby = store.get_bool(
                &format!("aeron.data.retention.policies.{name}.include.standby.snapshots"),
                false,
            )?;
            let cluster_dir = policy_param(store, name, "cluster.dir")
                .or_else(|| store.get("aeron.cluster.dir"))
                .map(PathBuf::from);
            let standby_dir = policy_param(store, name, "standby.dir")
                .or_else(|| store.get("aeron.cluster.standby.dir"))
                .map(PathBuf::from);
            let transition_dir = policy_param(store, name, "transition.dir")
                .or_else(|| store.get("aeron.cluster.transition.dir"))
                .map(PathBuf::from);
            let cluster_id = parse_optional_cluster_id(store, name)?;

            let mut pol = RetainEnoughDataForRecoveryPolicy::new(count)
                .include_standby_snapshots(include_standby)
                .cluster_id(cluster_id);
            if let Some(d) = cluster_dir {
                pol = pol.cluster_dir(d);
            }
            if let Some(d) = standby_dir {
                pol = pol.standby_dir(d);
            }
            if let Some(d) = transition_dir {
                pol = pol.transition_dir(d);
            }
            Ok(Arc::new(pol))
        }
        "RetainLengthPolicy" => {
            let raw_len = policy_param(store, name, "length").ok_or_else(|| {
                RetentionError::Configuration(format!(
                    "missing aeron.data.retention.policies.{name}.length"
                ))
            })?;
            let length = agrona::SystemUtil::parse_size(
                &format!("aeron.data.retention.policies.{name}.length"),
                raw_len.trim(),
            )
            .map_err(|e| RetentionError::Configuration(e.to_string()))?;
            Ok(Arc::new(RetainLengthPolicy::try_new(length)?))
        }
        "MatchingStreamsPolicy" => {
            let frag = policy_param(store, name, "original.channel.fragment");
            let stream_id = match policy_param(store, name, "stream.id") {
                Some(raw) => Some(raw.trim().parse::<i32>().map_err(|_| {
                    RetentionError::Configuration(format!("invalid stream.id '{raw}' on '{name}'"))
                })?),
                None => None,
            };
            let child_name = policy_param(store, name, "inner.policy").ok_or_else(|| {
                RetentionError::Configuration(format!(
                    "missing aeron.data.retention.policies.{name}.inner.policy"
                ))
            })?;
            let child = build_policy(store, child_name.trim(), visiting)?;
            Ok(Arc::new(MatchingStreamsPolicy::new(
                frag.as_deref(),
                stream_id,
                child,
            )?))
        }
        "MatchingRecordingLogPolicy" => {
            let child_name = policy_param(store, name, "inner.policy").ok_or_else(|| {
                RetentionError::Configuration(format!(
                    "missing aeron.data.retention.policies.{name}.inner.policy"
                ))
            })?;
            let child = build_policy(store, child_name.trim(), visiting)?;
            let cluster_dir = policy_param(store, name, "cluster.dir")
                .or_else(|| store.get("aeron.cluster.dir"))
                .map(PathBuf::from);
            let standby_dir = policy_param(store, name, "standby.dir")
                .or_else(|| store.get("aeron.cluster.standby.dir"))
                .map(PathBuf::from);
            let transition_dir = policy_param(store, name, "transition.dir")
                .or_else(|| store.get("aeron.cluster.transition.dir"))
                .map(PathBuf::from);
            let cluster_id = parse_optional_cluster_id(store, name)?;
            let mut pol = MatchingRecordingLogPolicy::new(child).cluster_id(cluster_id);
            if let Some(d) = cluster_dir {
                pol = pol.cluster_dir(d);
            }
            if let Some(d) = standby_dir {
                pol = pol.standby_dir(d);
            }
            if let Some(d) = transition_dir {
                pol = pol.transition_dir(d);
            }
            Ok(Arc::new(pol))
        }
        "RetainMaxOfPolicy" => {
            let children = parse_inner_policies(store, name, visiting)?;
            Ok(Arc::new(RetainMaxOfPolicy::new(children)))
        }
        "RetainMinOfPolicy" => {
            let children = parse_inner_policies(store, name, visiting)?;
            Ok(Arc::new(RetainMinOfPolicy::new(children)))
        }
        "CascadePolicy" => {
            let children = parse_inner_policies(store, name, visiting)?;
            Ok(Arc::new(CascadePolicy::new(children)))
        }
        "DeleteRecordingsAfterPeriodPolicy" => {
            let period = policy_param(store, name, "period")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .ok_or_else(|| {
                    RetentionError::Configuration(format!(
                        "missing/invalid period on '{name}'"
                    ))
                })?;
            if period < 0 {
                return Err(RetentionError::Configuration(format!(
                    "period must be >= 0 on '{name}', got {period}"
                )));
            }
            let unit = RetentionTimeUnit::parse(
                &policy_param(store, name, "period.unit").unwrap_or_else(|| "DAYS".to_string()),
            )?;
            Ok(Arc::new(DeleteRecordingsAfterPeriodPolicy::new(period, unit)))
        }
        "DeleteSegmentsAfterPeriodPolicy" => {
            let period = policy_param(store, name, "period")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .ok_or_else(|| {
                    RetentionError::Configuration(format!(
                        "missing/invalid period on '{name}'"
                    ))
                })?;
            if period < 0 {
                return Err(RetentionError::Configuration(format!(
                    "period must be >= 0 on '{name}', got {period}"
                )));
            }
            let unit = RetentionTimeUnit::parse(
                &policy_param(store, name, "period.unit").unwrap_or_else(|| "DAYS".to_string()),
            )?;
            let mode = RetentionMode::parse(
                &policy_param(store, name, "retention.mode")
                    .unwrap_or_else(|| "NO_RETENTION".to_string()),
            )?;
            Ok(Arc::new(DeleteSegmentsAfterPeriodPolicy::new(
                period, unit, mode,
            )))
        }
        other => Err(RetentionError::Configuration(format!(
            "unknown DataRetentionPolicy class '{other}'"
        ))),
    };

    visiting.remove(name);
    result
}

fn parse_inner_policies(
    store: &PropertyStore,
    name: &str,
    visiting: &mut HashSet<String>,
) -> Result<Vec<Arc<dyn DataRetentionPolicy>>> {
    let list_raw = policy_param(store, name, "inner.policies").ok_or_else(|| {
        RetentionError::Configuration(format!(
            "missing aeron.data.retention.policies.{name}.inner.policies"
        ))
    })?;
    let mut children = Vec::new();
    for item in list_raw.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        children.push(build_policy(store, item, visiting)?);
    }
    if children.is_empty() {
        return Err(RetentionError::Configuration(format!(
            "aeron.data.retention.policies.{name}.inner.policies must not be empty"
        )));
    }
    Ok(children)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_snapshot_count_is_rejected() {
        for bad in ["0", "abc"] {
            let mut props = PropertyStore::new();
            props.set_override("aeron.archive.dir", "/tmp/archive");
            props.set_override("aeron.data.retention.root.policy", "rec");
            props.set_override(
                "aeron.data.retention.policies.rec.class",
                "RetainEnoughDataForRecoveryPolicy",
            );
            props.set_override("aeron.data.retention.policies.rec.snapshot.count", bad);
            let err = parse_policies_from_properties(&props).err().unwrap();
            assert!(
                err.to_string().contains("snapshot.count"),
                "unexpected error: {err}"
            );
        }
    }
}
