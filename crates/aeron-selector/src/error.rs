use std::fmt;

use aeron_common::error::AeronError;

#[derive(Debug)]
pub enum SelectorError {
    AlreadyBound,
    WrongThread,
    VersionMismatch {
        client: (u8, u8, u8),
        daemon: (u8, u8, u8),
    },
    UnsupportedDriverVersion {
        found: i32,
        minimum: i32,
    },
    DuplicateClient(i64),
    Protocol(String),
    Io(std::io::Error),
    Aeron(AeronError),
    Closed,
    InvalidArgument(String),
}

impl fmt::Display for SelectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyBound => write!(f, "selector already bound to this Aeron client"),
            Self::WrongThread => write!(f, "SelectorClient accessed from a non-owning thread"),
            Self::VersionMismatch { client, daemon } => write!(
                f,
                "selector protocol version mismatch: client={}.{}.{} daemon={}.{}.{}",
                client.0, client.1, client.2, daemon.0, daemon.1, daemon.2
            ),
            Self::UnsupportedDriverVersion { found, minimum } => write!(
                f,
                "unsupported media driver version {found:#x}; minimum required {minimum:#x} (1.43.0)"
            ),
            Self::DuplicateClient(id) => write!(
                f,
                "duplicate selector client rejected for Aeron clientId={id}"
            ),
            Self::Protocol(msg) => write!(f, "selector protocol error: {msg}"),
            Self::Io(err) => write!(f, "selector I/O error: {err}"),
            Self::Aeron(err) => write!(f, "aeron error: {err}"),
            Self::Closed => write!(f, "selector client is closed"),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
        }
    }
}

impl std::error::Error for SelectorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Aeron(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for SelectorError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<AeronError> for SelectorError {
    fn from(value: AeronError) -> Self {
        Self::Aeron(value)
    }
}

pub type Result<T> = std::result::Result<T, SelectorError>;
