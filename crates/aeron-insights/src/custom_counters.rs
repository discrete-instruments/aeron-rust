use std::collections::HashSet;
use std::path::Path;

use aeron_common::mapped_file::read_regular_file_bounded;

use crate::observable::{InsightsError, Result};

pub const DEFAULT_CUSTOM_COUNTERS_FILE: &str = "custom-counters.csv";
const MAX_CUSTOM_COUNTERS_FILE_BYTES: u64 = 1024 * 1024;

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

fn split_csv_fields(line: &str, line_num: usize) -> Result<Vec<String>> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;
    let mut field_started = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(ch);
            }
        } else if ch == '"' && !field_started {
            in_quotes = true;
            field_started = true;
        } else if ch == ',' {
            fields.push(std::mem::take(&mut cur));
            field_started = false;
        } else {
            if !ch.is_ascii_whitespace() {
                field_started = true;
            }
            cur.push(ch);
        }
    }

    if in_quotes {
        return Err(InsightsError::Configuration(format!(
            "unclosed quote on custom counter CSV line {line_num}"
        )));
    }
    fields.push(cur);
    Ok(fields)
}

/// Parses CSV rows of `typeId,name,help,type` (`typeId > 1000`, prepending `custom_`).
pub fn parse_custom_counters_csv(content: &str) -> Result<Vec<CustomCounterDef>> {
    let mut defs = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut seen_names = HashSet::new();
    let mut saw_first_non_empty = false;

    for (idx, raw) in content.lines().enumerate() {
        let line_num = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts = split_csv_fields(line, line_num)?;
        if parts.len() != 4 {
            return Err(InsightsError::Configuration(format!(
                "invalid custom counter CSV line {line_num}: expected 4 columns"
            )));
        }
        if !saw_first_non_empty {
            saw_first_non_empty = true;
            if parts[0].trim().eq_ignore_ascii_case("typeId") {
                continue;
            }
        }
        let type_id = parts[0].trim().parse::<i32>().map_err(|_| {
            InsightsError::Configuration(format!(
                "invalid custom counter typeId '{}' on line {line_num}",
                parts[0].trim(),
            ))
        })?;
        // Spec §6 & §10: custom counters below 1001 must be rejected.
        if type_id <= 1000 {
            return Err(InsightsError::Configuration(format!(
                "custom counter typeId={type_id} on line {line_num} must be > 1000",
            )));
        }
        if !seen_ids.insert(type_id) {
            return Err(InsightsError::Configuration(format!(
                "duplicate custom counter typeId={type_id} on line {line_num}",
            )));
        }
        let raw_name = parts[1].trim();
        if !is_valid_prometheus_metric_name(raw_name) {
            return Err(InsightsError::Configuration(format!(
                "invalid Prometheus metric name '{raw_name}' on line {line_num}",
            )));
        }
        let prometheus_name = if raw_name.starts_with("custom_") {
            raw_name.to_string()
        } else {
            format!("custom_{raw_name}")
        };
        if !seen_names.insert(prometheus_name.clone()) {
            return Err(InsightsError::Configuration(format!(
                "duplicate Prometheus metric name '{prometheus_name}' on line {line_num}",
            )));
        }
        let help = parts[2].trim().to_string();
        let kind = match parts[3].trim().to_ascii_uppercase().as_str() {
            "COUNTER" => CustomCounterKind::Counter,
            "GAUGE" => CustomCounterKind::Gauge,
            other => {
                return Err(InsightsError::Configuration(format!(
                    "invalid custom counter type '{other}' on line {line_num} (expected COUNTER or GAUGE)",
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
    let bytes = read_regular_file_bounded(path, MAX_CUSTOM_COUNTERS_FILE_BYTES)?;
    let content = String::from_utf8(bytes).map_err(|_| {
        InsightsError::Configuration(format!(
            "custom counters file {} is not valid UTF-8",
            path.display()
        ))
    })?;
    parse_custom_counters_csv(&content)
}

/// Resolves custom counter definitions from an explicit config property path or defaults to
/// [`DEFAULT_CUSTOM_COUNTERS_FILE`] when present.
pub fn resolve_custom_counters(configured: Option<&str>) -> Result<Vec<CustomCounterDef>> {
    match configured {
        Some(path) if !path.trim().is_empty() => load_custom_counters_file(Path::new(path.trim())),
        _ => {
            let default_path = Path::new(DEFAULT_CUSTOM_COUNTERS_FILE);
            if std::fs::symlink_metadata(default_path).is_ok_and(|m| m.file_type().is_file()) {
                load_custom_counters_file(default_path)
            } else {
                Ok(Vec::new())
            }
        }
    }
}

pub(crate) fn is_valid_prometheus_metric_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let valid_first = first.is_ascii_alphabetic() || first == '_';
    valid_first && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}
