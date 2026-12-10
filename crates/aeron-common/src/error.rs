use std::fmt;
use std::io;

pub const NOT_CONNECTED: i64 = -1;
pub const BACK_PRESSURED: i64 = -2;
pub const ADMIN_ACTION: i64 = -3;
pub const CLOSED: i64 = -4;
pub const MAX_POSITION_EXCEEDED: i64 = -5;

/// Error codes between media driver and client and the on-wire protocol.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    Unused = 0,
    InvalidChannel = 1,
    UnknownSubscription = 2,
    UnknownPublication = 3,
    ChannelEndpointError = 4,
    UnknownCounter = 5,
    UnknownCommandTypeId = 6,
    MalformedCommand = 7,
    NotSupported = 8,
    UnknownHost = 9,
    ResourceTemporarilyUnavailable = 10,
    GenericError = 11,
    StorageSpace = 12,
    ImageRejected = 13,
    PublicationRevoked = 14,
    UnknownCodeValue = -1,
}

impl ErrorCode {
    #[inline]
    pub const fn value(self) -> i32 {
        self as i32
    }

    #[inline]
    pub const fn from_i32(value: i32) -> Self {
        match value {
            0 => Self::Unused,
            1 => Self::InvalidChannel,
            2 => Self::UnknownSubscription,
            3 => Self::UnknownPublication,
            4 => Self::ChannelEndpointError,
            5 => Self::UnknownCounter,
            6 => Self::UnknownCommandTypeId,
            7 => Self::MalformedCommand,
            8 => Self::NotSupported,
            9 => Self::UnknownHost,
            10 => Self::ResourceTemporarilyUnavailable,
            11 => Self::GenericError,
            12 => Self::StorageSpace,
            13 => Self::ImageRejected,
            14 => Self::PublicationRevoked,
            _ => Self::UnknownCodeValue,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}({})", self.value())
    }
}

/// Publication offer / try_claim non-positive failure codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfferError {
    NotConnected,
    BackPressured,
    AdminAction,
    Closed,
    MaxPositionExceeded,
}

impl OfferError {
    #[inline]
    pub const fn as_code(self) -> i64 {
        match self {
            Self::NotConnected => NOT_CONNECTED,
            Self::BackPressured => BACK_PRESSURED,
            Self::AdminAction => ADMIN_ACTION,
            Self::Closed => CLOSED,
            Self::MaxPositionExceeded => MAX_POSITION_EXCEEDED,
        }
    }

    #[inline]
    pub const fn from_position(pos: i64) -> std::result::Result<i64, Self> {
        if pos >= 0 {
            Ok(pos)
        } else {
            match pos {
                NOT_CONNECTED => Err(Self::NotConnected),
                BACK_PRESSURED => Err(Self::BackPressured),
                ADMIN_ACTION => Err(Self::AdminAction),
                CLOSED => Err(Self::Closed),
                MAX_POSITION_EXCEEDED => Err(Self::MaxPositionExceeded),
                _ => Err(Self::Closed),
            }
        }
    }
}

impl fmt::Display for OfferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConnected => write!(f, "NOT_CONNECTED (-1)"),
            Self::BackPressured => write!(f, "BACK_PRESSURED (-2)"),
            Self::AdminAction => write!(f, "ADMIN_ACTION (-3)"),
            Self::Closed => write!(f, "CLOSED (-4)"),
            Self::MaxPositionExceeded => write!(f, "MAX_POSITION_EXCEEDED (-5)"),
        }
    }
}

impl std::error::Error for OfferError {}

/// Unified error type across Aeron Rust crates.
#[derive(Debug)]
pub enum AeronError {
    Io(io::Error),
    DriverTimeout(String),
    ClientTimeout(String),
    ConductorServiceTimeout(String),
    Registration {
        correlation_id: i64,
        error_code: ErrorCode,
        message: String,
    },
    ControlProtocol {
        error_code: ErrorCode,
        message: String,
    },
    InvalidChannel(String),
    Configuration(String),
    StorageSpace(String),
    BroadcastLapped(String),
    BufferFull(String),
    IllegalArgument(String),
    IllegalState(String),
    Closed(String),
    VersionMismatch(String),
    ActiveDriver(String),
    AgentTermination(String),
}

impl AeronError {
    pub fn category_name(&self) -> &'static str {
        match self {
            Self::Io(_) => "IO",
            Self::DriverTimeout(_) => "DRIVER_TIMEOUT",
            Self::ClientTimeout(_) => "CLIENT_TIMEOUT",
            Self::ConductorServiceTimeout(_) => "CONDUCTOR_SERVICE_TIMEOUT",
            Self::Registration { .. } => "REGISTRATION",
            Self::ControlProtocol { .. } => "CONTROL_PROTOCOL",
            Self::InvalidChannel(_) => "INVALID_CHANNEL",
            Self::Configuration(_) => "CONFIGURATION",
            Self::StorageSpace(_) => "STORAGE_SPACE",
            Self::BroadcastLapped(_) => "BROADCAST_LAPPED",
            Self::BufferFull(_) => "BUFFER_FULL",
            Self::IllegalArgument(_) => "ILLEGAL_ARGUMENT",
            Self::IllegalState(_) => "ILLEGAL_STATE",
            Self::Closed(_) => "CLOSED",
            Self::VersionMismatch(_) => "VERSION_MISMATCH",
            Self::ActiveDriver(_) => "ACTIVE_DRIVER",
            Self::AgentTermination(_) => "AGENT_TERMINATION",
        }
    }
}

impl fmt::Display for AeronError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "IO error: {e}"),
            Self::DriverTimeout(m) => write!(f, "Driver timeout: {m}"),
            Self::ClientTimeout(m) => write!(f, "Client timeout: {m}"),
            Self::ConductorServiceTimeout(m) => write!(f, "Conductor service timeout: {m}"),
            Self::Registration {
                correlation_id,
                error_code,
                message,
            } => write!(
                f,
                "Registration error (correlation_id={correlation_id}, code={error_code}): {message}"
            ),
            Self::ControlProtocol {
                error_code,
                message,
            } => write!(f, "Control protocol error ({error_code}): {message}"),
            Self::InvalidChannel(m) => write!(f, "Invalid channel: {m}"),
            Self::Configuration(m) => write!(f, "Configuration error: {m}"),
            Self::StorageSpace(m) => write!(f, "Storage space error: {m}"),
            Self::BroadcastLapped(m) => write!(f, "Broadcast lapped: {m}"),
            Self::BufferFull(m) => write!(f, "Buffer full: {m}"),
            Self::IllegalArgument(m) => write!(f, "Illegal argument: {m}"),
            Self::IllegalState(m) => write!(f, "Illegal state: {m}"),
            Self::Closed(m) => write!(f, "Closed: {m}"),
            Self::VersionMismatch(m) => write!(f, "Version mismatch: {m}"),
            Self::ActiveDriver(m) => write!(f, "Active driver detected: {m}"),
            Self::AgentTermination(m) => write!(f, "Agent terminated: {m}"),
        }
    }
}

impl std::error::Error for AeronError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for AeronError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<agrona::AgronaError> for AeronError {
    fn from(err: agrona::AgronaError) -> Self {
        match err {
            agrona::AgronaError::Io(e) => Self::Io(e),
            agrona::AgronaError::InvalidArgument(m) => Self::IllegalArgument(m),
            agrona::AgronaError::InvalidState(m) => Self::IllegalState(m),
            agrona::AgronaError::OutOfBounds(m) | agrona::AgronaError::Unaligned(m) => {
                Self::IllegalArgument(m)
            }
            agrona::AgronaError::AsciiFormat(e) => Self::IllegalArgument(e.to_string()),
            agrona::AgronaError::Affinity(e) => Self::IllegalState(e.to_string()),
        }
    }
}

pub type Result<T> = std::result::Result<T, AeronError>;
