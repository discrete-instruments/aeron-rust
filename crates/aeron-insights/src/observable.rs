use std::fmt;
use std::path::{Path, PathBuf};

use aeron_common::properties::PropertyStore;

#[derive(Debug)]
pub enum InsightsError {
    Configuration(String),
    Io(std::io::Error),
    Common(aeron_common::AeronError),
    Archive(aeron_archive::ArchiveError),
    Cluster(aeron_cluster::ClusterError),
}

impl fmt::Display for InsightsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(msg) => write!(f, "insights configuration error: {msg}"),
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
        let dir_raw = store.get("directory").ok_or_else(|| {
            InsightsError::Configuration(format!("missing 'directory' in {}", path.display()))
        })?;
        let directory = PathBuf::from(dir_raw);

        match kind.trim() {
            "driver" => Ok(Self::Driver { version, directory }),
            "archive" => {
                let id = store.get_i64("id", 0)?;
                Ok(Self::Archive {
                    version,
                    id,
                    directory,
                })
            }
            "cluster" => {
                let id = store.get_i32("id", 0)?;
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
