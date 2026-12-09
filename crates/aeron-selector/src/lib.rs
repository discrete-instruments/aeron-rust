pub mod client;
pub mod daemon;
pub mod error;
pub mod ffi;
pub mod histogram;
pub mod protocol;

pub use client::SelectorClient;
pub use daemon::{SelectorDaemon, SelectorDaemonConfig};
pub use error::{Result, SelectorError};
pub use histogram::CycleHistogram;
pub use protocol::{
    current_version_tuple, is_protocol_compatible, validate_driver_version, SelectorFrame,
    MIN_DRIVER_VERSION, SELECTOR_COMMIT, SELECTOR_VERSION_MAJOR, SELECTOR_VERSION_MINOR,
    SELECTOR_VERSION_PATCH, SELECTOR_VERSION_TEXT,
};
