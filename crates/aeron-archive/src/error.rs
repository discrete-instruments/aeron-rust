use std::fmt;
use std::io;

use aeron_common::error::AeronError;

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArchiveErrorCode {
    Generic = 0,
    ActiveListing = 1,
    ActiveRecording = 2,
    ActiveSubscription = 3,
    UnknownSubscription = 4,
    UnknownRecording = 5,
    UnknownReplay = 6,
    MaxReplays = 7,
    MaxRecordings = 8,
    InvalidExtension = 9,
    AuthenticationRejected = 10,
    StorageSpace = 11,
    UnknownReplication = 12,
    UnauthorisedAction = 13,
    ReplicationConnectionFailure = 14,
    EmptyRecording = 15,
    InvalidPosition = 16,
}

impl ArchiveErrorCode {
    #[inline]
    pub const fn value(self) -> i32 {
        self as i32
    }

    #[inline]
    pub const fn from_i32(value: i32) -> Self {
        match value {
            1 => Self::ActiveListing,
            2 => Self::ActiveRecording,
            3 => Self::ActiveSubscription,
            4 => Self::UnknownSubscription,
            5 => Self::UnknownRecording,
            6 => Self::UnknownReplay,
            7 => Self::MaxReplays,
            8 => Self::MaxRecordings,
            9 => Self::InvalidExtension,
            10 => Self::AuthenticationRejected,
            11 => Self::StorageSpace,
            12 => Self::UnknownReplication,
            13 => Self::UnauthorisedAction,
            14 => Self::ReplicationConnectionFailure,
            15 => Self::EmptyRecording,
            16 => Self::InvalidPosition,
            _ => Self::Generic,
        }
    }
}

#[derive(Debug)]
pub enum ArchiveError {
    Protocol {
        code: ArchiveErrorCode,
        correlation_id: i64,
        relevant_id: i64,
        message: String,
    },
    Aeron(AeronError),
    Io(io::Error),
    Timeout(String),
    ChecksumMismatch {
        position: i64,
        expected: i32,
        actual: i32,
    },
    Configuration(String),
    Codec(String),
    Disconnected,
    Closed,
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol {
                code,
                correlation_id,
                relevant_id,
                message,
            } => write!(
                f,
                "ArchiveError({code:?}, correlationId={correlation_id}, relevantId={relevant_id}): {message}"
            ),
            Self::Aeron(e) => write!(f, "Aeron error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Timeout(msg) => write!(f, "Timeout: {msg}"),
            Self::ChecksumMismatch {
                position,
                expected,
                actual,
            } => write!(
                f,
                "checksum mismatch at position={position}: expected={expected:#x}, actual={actual:#x}"
            ),
            Self::Configuration(msg) => write!(f, "Configuration error: {msg}"),
            Self::Codec(msg) => write!(f, "Codec error: {msg}"),
            Self::Disconnected => write!(f, "Archive client disconnected"),
            Self::Closed => write!(f, "Archive client closed"),
        }
    }
}

impl std::error::Error for ArchiveError {}

impl From<AeronError> for ArchiveError {
    fn from(value: AeronError) -> Self {
        Self::Aeron(value)
    }
}

impl From<io::Error> for ArchiveError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

pub type Result<T> = std::result::Result<T, ArchiveError>;
