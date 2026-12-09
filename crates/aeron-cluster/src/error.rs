use std::fmt;
use std::io;

use aeron_archive::ArchiveError;
use aeron_common::error::AeronError;

use crate::codecs::{AdminResponseCode, EventCode};

#[derive(Debug)]
pub enum ClusterError {
    Protocol {
        code: EventCode,
        message: String,
    },
    Admin {
        code: AdminResponseCode,
        message: String,
    },
    Archive(ArchiveError),
    Aeron(AeronError),
    Io(io::Error),
    Timeout(String),
    Codec(String),
    Configuration(String),
    InvalidState(String),
    AuthenticationRejected(String),
    AgentTermination(String),
    Terminated,
    Closed,
}

impl fmt::Display for ClusterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol { code, message } => write!(f, "ClusterError({code:?}): {message}"),
            Self::Admin { code, message } => write!(f, "ClusterAdminError({code:?}): {message}"),
            Self::Archive(e) => write!(f, "Archive error: {e}"),
            Self::Aeron(e) => write!(f, "Aeron error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Timeout(msg) => write!(f, "Timeout: {msg}"),
            Self::Codec(msg) => write!(f, "Codec error: {msg}"),
            Self::Configuration(msg) => write!(f, "Configuration error: {msg}"),
            Self::InvalidState(msg) => write!(f, "Invalid state: {msg}"),
            Self::AuthenticationRejected(msg) => write!(f, "Authentication rejected: {msg}"),
            Self::AgentTermination(msg) => write!(f, "Agent termination requested: {msg}"),
            Self::Terminated => f.write_str("Cluster component terminated"),
            Self::Closed => f.write_str("Cluster client or component closed"),
        }
    }
}

impl std::error::Error for ClusterError {}

impl From<io::Error> for ClusterError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<AeronError> for ClusterError {
    fn from(err: AeronError) -> Self {
        Self::Aeron(err)
    }
}

impl From<ArchiveError> for ClusterError {
    fn from(err: ArchiveError) -> Self {
        Self::Archive(err)
    }
}

pub type Result<T> = std::result::Result<T, ClusterError>;
