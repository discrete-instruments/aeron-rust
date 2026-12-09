use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use aeron_common::properties::PropertyStore;

use super::policies::{
    CascadePolicy, DeleteRecordingsAfterPeriodPolicy, DeleteSegmentsAfterPeriodPolicy,
    MatchingRecordingLogPolicy, MatchingStreamsPolicy, RetainEnoughDataForRecoveryPolicy,
    RetainLengthPolicy, RetainMaxOfPolicy, RetainMinOfPolicy, RetentionMode, RetentionTimeUnit,
};
use super::{
    DataRetentionPolicy, DataRetentionRegulatorContext, Result, RetentionError,
    SegmentFileBackingUpStrategy,
};

pub struct ConfiguredRegulator {
    pub archive_dir: PathBuf,
    pub dry_run: bool,
    pub execute_timeout_ns: i64,
    pub execute_retry_period_ns: i64,
    pub root_policy: Arc<dyn DataRetentionPolicy>,
    pub backing_up_strategy: Option<Arc<dyn SegmentFileBackingUpStrategy>>,
    pub context: DataRetentionRegulatorContext,
}

pub fn parse_policies_from_args<I, S>(args: I) -> Result<ConfiguredRegulator>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let (store, _) = PropertyStore::from_cli_args(args)?;
    parse_policies_from_properties(&store)
}

pub fn parse_policies_from_properties(store: &PropertyStore) -> Result<ConfiguredRegulator> {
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
    let execute_retry_period_ns =
        store.get_duration_ns("aeron.data.retention.execute.retry.period", 10_000_000_000)?;
    let control_response_stream_id = store.get_i32(
        "aeron.archive.control.response.stream.id",
        super::DEFAULT_CONTROL_RESPONSE_STREAM_ID,
    )?;

    if let Some(strategy_name) = store.get("aeron.data.retention.backing.up.strategy") {
        let trimmed = strategy_name.trim();
        if !trimmed.is_empty() && !trimmed.ends_with("NoOpBackingUpStrategy") {
            return Err(RetentionError::Configuration(format!(
                "unsupported backing up strategy class name in CLI properties: {trimmed}"
            )));
        }
    }

    let context = DataRetentionRegulatorContext::new(&archive_dir, root_policy.clone())
        .dry_run(dry_run)
        .execute_timeout_ns(execute_timeout_ns)
        .execute_retry_period_ns(execute_retry_period_ns)
        .control_response_stream_id(control_response_stream_id);

    Ok(ConfiguredRegulator {
        archive_dir,
        dry_run,
        execute_timeout_ns,
        execute_retry_period_ns,
        root_policy,
        backing_up_strategy: None,
        context,
    })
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
            let include_standby = policy_param(store, name, "include.standby.snapshots")
                .map(|v| v.trim().eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            let cluster_dir = policy_param(store, name, "cluster.dir")
                .or_else(|| store.get("aeron.cluster.dir"))
                .map(PathBuf::from);
            let standby_dir = policy_param(store, name, "standby.dir")
                .or_else(|| store.get("aeron.cluster.standby.dir"))
                .map(PathBuf::from);
            let cluster_id = policy_param(store, name, "cluster.id")
                .or_else(|| store.get("aeron.cluster.id"))
                .and_then(|s| s.parse::<i32>().ok())
                .unwrap_or(aeron_common::NULL_VALUE);

            let mut pol = RetainEnoughDataForRecoveryPolicy::new(count)
                .include_standby_snapshots(include_standby)
                .cluster_id(cluster_id);
            if let Some(d) = cluster_dir {
                pol = pol.cluster_dir(d);
            }
            if let Some(d) = standby_dir {
                pol = pol.standby_dir(d);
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
            Ok(Arc::new(RetainLengthPolicy::new(length)))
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
            let cluster_id = policy_param(store, name, "cluster.id")
                .or_else(|| store.get("aeron.cluster.id"))
                .and_then(|s| s.parse::<i32>().ok())
                .unwrap_or(aeron_common::NULL_VALUE);
            let mut pol = MatchingRecordingLogPolicy::new(child).cluster_id(cluster_id);
            if let Some(d) = cluster_dir {
                pol = pol.cluster_dir(d);
            }
            if let Some(d) = standby_dir {
                pol = pol.standby_dir(d);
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
    Ok(children)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_snapshot_count_is_rejected() {
        for bad in ["0", "abc"] {
            let mut props = PropertyStore::new();
            props.set_override("aeron.data.retention.policies", "rec");
            props.set_override(
                "aeron.data.retention.policies.rec.class",
                "RetainEnoughDataForRecoveryPolicy",
            );
            props.set_override("aeron.data.retention.policies.rec.snapshot.count", bad);
            assert!(parse_policies_from_properties(&props).is_err());
        }
    }
}
