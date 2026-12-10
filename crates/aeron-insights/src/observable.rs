use std::fmt;
use std::path::{Path, PathBuf};

use aeron_common::properties::PropertyStore;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Off = 0,
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

impl LogLevel {
    pub fn from_env() -> Self {
        match std::env::var("AERON_INSIGHTS_LOG_LEVEL")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "off" | "none" | "0" => Self::Off,
            "error" => Self::Error,
            "warn" | "warning" | "" => Self::Warn,
            "info" => Self::Info,
            "debug" | "trace" => Self::Debug,
            _ => Self::Warn,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Off => "OFF",
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }
}

pub(crate) fn log_msg(level: LogLevel, msg: &str) {
    if level != LogLevel::Off && level <= LogLevel::from_env() {
        eprintln!("[aeron-insights][{}] {msg}", level.as_str());
    }
}

#[derive(Debug)]
pub enum InsightsError {
    Configuration(String),
    RemoteHttp { status: u16, status_line: String },
    Io(std::io::Error),
    Common(aeron_common::AeronError),
    Archive(aeron_archive::ArchiveError),
    Cluster(aeron_cluster::ClusterError),
}

impl fmt::Display for InsightsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(msg) => write!(f, "insights configuration error: {msg}"),
            Self::RemoteHttp { status, status_line } => {
                write!(f, "insights remote HTTP error (status={status}): '{status_line}'")
            }
            Self::Io(e) => write!(f, "insights I/O error: {e}"),
            Self::Common(e) => write!(f, "insights common error: {e}"),
            Self::Archive(e) => write!(f, "insights archive error: {e}"),
            Self::Cluster(e) => write!(f, "insights cluster error: {e}"),
        }
    }
}

impl std::error::Error for InsightsError {}

impl From<std::io::Error> for InsightsError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<aeron_common::AeronError> for InsightsError {
    fn from(value: aeron_common::AeronError) -> Self {
        Self::Common(value)
    }
}

impl From<aeron_archive::ArchiveError> for InsightsError {
    fn from(value: aeron_archive::ArchiveError) -> Self {
        Self::Archive(value)
    }
}

impl From<aeron_cluster::ClusterError> for InsightsError {
    fn from(value: aeron_cluster::ClusterError) -> Self {
        Self::Cluster(value)
    }
}

pub type Result<T> = std::result::Result<T, InsightsError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservableSource {
    Driver {
        version: i32,
        directory: PathBuf,
    },
    Archive {
        version: i32,
        id: i64,
        directory: PathBuf,
    },
    Cluster {
        version: i32,
        id: i32,
        archive_id: Option<i64>,
        directory: PathBuf,
    },
}

impl ObservableSource {
    /// Parses a single `*.properties` file according to spec §1 schemas.
    pub fn from_properties_file(path: &Path) -> Result<Self> {
        let mut store = PropertyStore::new();
        store.load_file(path)?;
        let kind = store
            .get("type")
            .ok_or_else(|| InsightsError::Configuration(format!("missing 'type' in {}", path.display())))?;
        let version = store.get_i32("version", 0)?;
        if version != 0 {
            return Err(InsightsError::Configuration(format!(
                "unsupported observable source version={version} in {} (expected 0)",
                path.display()
            )));
        }
        let dir_raw = store.get("directory").ok_or_else(|| {
            InsightsError::Configuration(format!("missing 'directory' in {}", path.display()))
        })?;
        if dir_raw.trim().is_empty() {
            return Err(InsightsError::Configuration(format!(
                "empty 'directory' in {}",
                path.display()
            )));
        }
        let directory = PathBuf::from(dir_raw.trim());

        match kind.trim() {
            "driver" => Ok(Self::Driver { version, directory }),
            "archive" => {
                let id_raw = store.get("id").ok_or_else(|| {
                    InsightsError::Configuration(format!("missing 'id' in {}", path.display()))
                })?;
                let id = id_raw.trim().parse::<i64>().map_err(|_| {
                    InsightsError::Configuration(format!(
                        "invalid archive id '{id_raw}' in {}",
                        path.display()
                    ))
                })?;
                Ok(Self::Archive {
                    version,
                    id,
                    directory,
                })
            }
            "cluster" => {
                let id_raw = store.get("id").ok_or_else(|| {
                    InsightsError::Configuration(format!("missing 'id' in {}", path.display()))
                })?;
                let id = id_raw.trim().parse::<i32>().map_err(|_| {
                    InsightsError::Configuration(format!(
                        "invalid cluster id '{id_raw}' in {}",
                        path.display()
                    ))
                })?;
                let archive_id = store
                    .get("archiveId")
                    .map(|v| {
                        v.trim().parse::<i64>().map_err(|_| {
                            InsightsError::Configuration(format!("invalid archiveId '{v}'"))
                        })
                    })
                    .transpose()?;
                Ok(Self::Cluster {
                    version,
                    id,
                    archive_id,
                    directory,
                })
            }
            other => Err(InsightsError::Configuration(format!(
                "unknown observable source type '{other}' in {}",
                path.display()
            ))),
        }
    }
}

/// Loads `aeron.observable.sources` (comma-separated files or directories).
///
/// Directories are scanned **non-recursively** for `*.properties` only (spec §1 & §10).
pub fn load_observable_sources(spec: &str) -> Result<Vec<ObservableSource>> {
    let entries: Vec<&str> = spec
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if entries.is_empty() {
        return Err(InsightsError::Configuration(
            "aeron.observable.sources must not be empty".into(),
        ));
    }

    let mut files = Vec::new();
    for raw in entries {
        let p = Path::new(raw);
        if p.is_dir() {
            let mut dir_files = Vec::new();
            for item in std::fs::read_dir(p)? {
                let item = item?;
                let path = item.path();
                if path.is_file() && path.extension().is_some_and(|e| e == "properties") {
                    dir_files.push(path);
                }
            }
            dir_files.sort();
            files.extend(dir_files);
        } else {
            files.push(p.to_path_buf());
        }
    }

    let mut sources = Vec::with_capacity(files.len());
    for file in files {
        sources.push(ObservableSource::from_properties_file(&file)?);
    }
    Ok(sources)
}
