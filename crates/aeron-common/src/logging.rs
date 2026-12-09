use crate::error::{AeronError, Result};

/// Event code namespace identifiers matching upstream `io.aeron.logging.EventCodeType`.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventCodeType {
    Driver = 0,
    Archive = 1,
    Cluster = 2,
    Standby = 3,
    Sequencer = 4,
    User = 0xFFFF,
}

impl EventCodeType {
    #[inline]
    pub const fn type_code(self) -> i32 {
        self as i32
    }

    #[inline]
    pub fn get(code: i32) -> Result<Self> {
        match code {
            0 => Ok(Self::Driver),
            1 => Ok(Self::Archive),
            2 => Ok(Self::Cluster),
            3 => Ok(Self::Standby),
            4 => Ok(Self::Sequencer),
            0xFFFF => Ok(Self::User),
            _ => Err(AeronError::IllegalArgument(format!(
                "Invalid typeCode={code}"
            ))),
        }
    }
}
