use std::path::Path;

use crate::observable::{InsightsError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomCounterKind {
    Counter,
    Gauge,
}

impl CustomCounterKind {
    pub fn as_prometheus_type(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomCounterDef {
    pub type_id: i32,
    pub prometheus_name: String,
    pub help: String,
    pub kind: CustomCounterKind,
}

/// Parses CSV rows of `typeId,name,help,type` (`typeId > 1000`, prepending `custom_`).
pub fn parse_custom_counters_csv(content: &str) -> Result<Vec<CustomCounterDef>> {
    let mut defs = Vec::new();
    for (idx, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.splitn(4, ',').collect();
        if parts.len() != 4 {
            return Err(InsightsError::Configuration(format!(
                "invalid custom counter CSV line {}: expected 4 columns",
                idx + 1
            )));
        }
        let type_id = parts[0].trim().parse::<i32>().map_err(|_| {
            InsightsError::Configuration(format!(
                "invalid custom counter typeId '{}' on line {}",
                parts[0].trim(),
                idx + 1
            ))
        })?;
        // Spec §6 & §10: custom counters below 1001 must be rejected.
        if type_id <= 1000 {
            return Err(InsightsError::Configuration(format!(
                "custom counter typeId={type_id} on line {} must be > 1000",
                idx + 1
            )));
        }
        let raw_name = parts[1].trim();
        if !is_valid_prometheus_metric_name(raw_name) {
            return Err(InsightsError::Configuration(format!(
                "invalid Prometheus metric name '{raw_name}' on line {}",
                idx + 1
            )));
        }
        let prometheus_name = if raw_name.starts_with("custom_") {
            raw_name.to_string()
        } else {
            format!("custom_{raw_name}")
        };
        let help = parts[2].trim().to_string();
        let kind = match parts[3].trim().to_ascii_uppercase().as_str() {
            "COUNTER" => CustomCounterKind::Counter,
            "GAUGE" => CustomCounterKind::Gauge,
            other => {
                return Err(InsightsError::Configuration(format!(
                    "invalid custom counter type '{other}' on line {} (expected COUNTER or GAUGE)",
                    idx + 1
                )));
            }
        };
        defs.push(CustomCounterDef {
            type_id,
            prometheus_name,
            help,
            kind,
        });
    }
    Ok(defs)
}

pub fn load_custom_counters_file(path: &Path) -> Result<Vec<CustomCounterDef>> {
    let content = std::fs::read_to_string(path)?;
    parse_custom_counters_csv(&content)
}

fn is_valid_prometheus_metric_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let valid_first = first.is_ascii_alphabetic() || first == '_' || first == ':';
    valid_first
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
}
