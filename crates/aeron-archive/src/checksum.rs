use std::sync::Arc;

use agrona::checksum::{Crc32 as AgronaCrc32, Crc32c as AgronaCrc32c};

use crate::error::{ArchiveError, Result};

/// Computes a 32-bit checksum over recorded frame payloads or catalog descriptors.
pub trait Checksum: Send + Sync {
    fn compute(&self, data: &[u8]) -> i32;
    fn name(&self) -> &str;
}

/// Hardware-accelerated (when supported) IEEE CRC-32 checksum backed by [`agrona::checksum::Crc32`].
#[derive(Debug, Default, Clone, Copy)]
pub struct Crc32;

impl Checksum for Crc32 {
    #[inline]
    fn compute(&self, data: &[u8]) -> i32 {
        AgronaCrc32::crc32(data) as i32
    }

    fn name(&self) -> &str {
        "CRC-32"
    }
}

/// Hardware-accelerated (when supported) Castagnoli CRC-32C checksum backed by [`agrona::checksum::Crc32c`].
#[derive(Debug, Default, Clone, Copy)]
pub struct Crc32c;

impl Checksum for Crc32c {
    #[inline]
    fn compute(&self, data: &[u8]) -> i32 {
        AgronaCrc32c::crc32c(data) as i32
    }

    fn name(&self) -> &str {
        "CRC-32C"
    }
}

pub fn crc32() -> Arc<dyn Checksum> {
    Arc::new(Crc32)
}

pub fn crc32c() -> Arc<dyn Checksum> {
    Arc::new(Crc32c)
}

pub fn checksum_by_name(name: &str) -> Result<Arc<dyn Checksum>> {
    match name.trim() {
        "CRC-32" | "crc32" | "io.aeron.archive.checksum.Crc32" | "org.agrona.checksum.Crc32" => {
            Ok(crc32())
        }
        "CRC-32C" | "crc32c" | "io.aeron.archive.checksum.Crc32c" | "org.agrona.checksum.Crc32c" => {
            Ok(crc32c())
        }
        "" => Err(ArchiveError::Configuration("checksum name is empty".into())),
        other => Err(ArchiveError::Configuration(format!(
            "unknown checksum algorithm: {other}"
        ))),
    }
}
