use std::fmt;

pub use sbe_domain_mapper_macros::{
    data_view_factory, domain_factory, generate_adapter_base, generate_proxy_base,
    sbe_enum_case_name, sbe_message, sbe_package, sbe_path, use_elements_from_package,
    value_converter, SbeDomain,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyOfferStrategy {
    Offer,
    TryClaim,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SbeError {
    BufferOverrun,
    OutOfRange,
    UnknownTemplate(u16),
    SchemaIdMismatch { expected: u16, actual: u16 },
    InvalidUtf8,
    ClaimFailed(i64),
}

impl fmt::Display for SbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferOverrun => write!(f, "SBE buffer overrun on truncated message"),
            Self::OutOfRange => write!(f, "SBE field value outside schema range"),
            Self::UnknownTemplate(id) => write!(f, "unknown SBE template id {id}"),
            Self::SchemaIdMismatch { expected, actual } => {
                write!(f, "SBE schema id mismatch: expected {expected}, got {actual}")
            }
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in SBE string field"),
            Self::ClaimFailed(code) => write!(f, "SBE try_claim failed with code {code}"),
        }
    }
}

impl std::error::Error for SbeError {}

/// Standard 8-byte SBE messageHeader (`blockLength`, `templateId`, `schemaId`, `version`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbeMessageHeader {
    pub block_length: u16,
    pub template_id: u16,
    pub schema_id: u16,
    pub version: u16,
}

impl SbeMessageHeader {
    pub const ENCODED_LENGTH: usize = 8;

    #[inline]
    pub fn decode_le(src: &[u8]) -> Result<Self, SbeError> {
        if src.len() < Self::ENCODED_LENGTH {
            return Err(SbeError::BufferOverrun);
        }
        Ok(Self {
            block_length: u16::from_le_bytes([src[0], src[1]]),
            template_id: u16::from_le_bytes([src[2], src[3]]),
            schema_id: u16::from_le_bytes([src[4], src[5]]),
            version: u16::from_le_bytes([src[6], src[7]]),
        })
    }

    #[inline]
    pub fn decode_be(src: &[u8]) -> Result<Self, SbeError> {
        if src.len() < Self::ENCODED_LENGTH {
            return Err(SbeError::BufferOverrun);
        }
        Ok(Self {
            block_length: u16::from_be_bytes([src[0], src[1]]),
            template_id: u16::from_be_bytes([src[2], src[3]]),
            schema_id: u16::from_be_bytes([src[4], src[5]]),
            version: u16::from_be_bytes([src[6], src[7]]),
        })
    }

    #[inline]
    pub fn encode_le(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..2].copy_from_slice(&self.block_length.to_le_bytes());
        out[2..4].copy_from_slice(&self.template_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.schema_id.to_le_bytes());
        out[6..8].copy_from_slice(&self.version.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_be(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..2].copy_from_slice(&self.block_length.to_be_bytes());
        out[2..4].copy_from_slice(&self.template_id.to_be_bytes());
        out[4..6].copy_from_slice(&self.schema_id.to_be_bytes());
        out[6..8].copy_from_slice(&self.version.to_be_bytes());
        out
    }
}

/// Reusable data-view contract for arrays and var-length SBE data (adapter & proxy).
pub trait DataView {
    fn wrap(&mut self, buffer: &[u8], offset: usize, len: usize);
    fn as_slice(&self) -> &[u8];
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ByteSequenceView {
    buf: Vec<u8>,
}

impl ByteSequenceView {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            buf: bytes.to_vec(),
        }
    }
}

impl DataView for ByteSequenceView {
    fn wrap(&mut self, buffer: &[u8], offset: usize, len: usize) {
        self.buf.clear();
        if let Some(slice) = buffer.get(offset..offset.saturating_add(len)) {
            self.buf.extend_from_slice(slice);
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AsciiSequenceView {
    buf: Vec<u8>,
}

impl AsciiSequenceView {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_str_bytes(s: &str) -> Self {
        Self {
            buf: s.as_bytes().to_vec(),
        }
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf).unwrap_or("")
    }
}

impl DataView for AsciiSequenceView {
    fn wrap(&mut self, buffer: &[u8], offset: usize, len: usize) {
        self.buf.clear();
        if let Some(slice) = buffer.get(offset..offset.saturating_add(len)) {
            self.buf.extend_from_slice(slice);
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

/// Zero-copy borrowing data-view contract for arrays and var-length SBE data.
pub trait DataViewRef<'a> {
    fn wrap_ref(&mut self, buffer: &'a [u8], offset: usize, len: usize);
    fn as_slice(&self) -> &'a [u8];
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BorrowedByteSliceView<'a>(&'a [u8]);

impl<'a> BorrowedByteSliceView<'a> {
    pub fn new() -> Self {
        Self(&[])
    }

    pub fn from_bytes(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl<'a> DataViewRef<'a> for BorrowedByteSliceView<'a> {
    fn wrap_ref(&mut self, buffer: &'a [u8], offset: usize, len: usize) {
        self.0 = buffer
            .get(offset..offset.saturating_add(len))
            .unwrap_or(&[]);
    }

    fn as_slice(&self) -> &'a [u8] {
        self.0
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BorrowedAsciiSliceView<'a>(&'a [u8]);

impl<'a> BorrowedAsciiSliceView<'a> {
    pub fn new() -> Self {
        Self(&[])
    }

    pub fn from_str_bytes(s: &'a str) -> Self {
        Self(s.as_bytes())
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    pub fn as_str(&self) -> Result<&'a str, SbeError> {
        if !self.0.is_ascii() {
            return Err(SbeError::InvalidUtf8);
        }
        std::str::from_utf8(self.0).map_err(|_| SbeError::InvalidUtf8)
    }
}

impl<'a> DataViewRef<'a> for BorrowedAsciiSliceView<'a> {
    fn wrap_ref(&mut self, buffer: &'a [u8], offset: usize, len: usize) {
        self.0 = buffer
            .get(offset..offset.saturating_add(len))
            .unwrap_or(&[]);
    }

    fn as_slice(&self) -> &'a [u8] {
        self.0
    }
}

pub mod wire {
    #[inline]
    pub fn read_u8(buf: &[u8], off: usize) -> u8 {
        buf[off]
    }
    #[inline]
    pub fn read_i8(buf: &[u8], off: usize) -> i8 {
        buf[off] as i8
    }
    #[inline]
    pub fn read_i16_le(buf: &[u8], off: usize) -> i16 {
        i16::from_le_bytes(buf[off..off + 2].try_into().unwrap())
    }
    #[inline]
    pub fn read_i16_be(buf: &[u8], off: usize) -> i16 {
        i16::from_be_bytes(buf[off..off + 2].try_into().unwrap())
    }
    #[inline]
    pub fn read_u16_le(buf: &[u8], off: usize) -> u16 {
        u16::from_le_bytes(buf[off..off + 2].try_into().unwrap())
    }
    #[inline]
    pub fn read_u16_be(buf: &[u8], off: usize) -> u16 {
        u16::from_be_bytes(buf[off..off + 2].try_into().unwrap())
    }
    #[inline]
    pub fn read_i32_le(buf: &[u8], off: usize) -> i32 {
        i32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
    }
    #[inline]
    pub fn read_i32_be(buf: &[u8], off: usize) -> i32 {
        i32::from_be_bytes(buf[off..off + 4].try_into().unwrap())
    }
    #[inline]
    pub fn read_u32_le(buf: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
    }
    #[inline]
    pub fn read_u32_be(buf: &[u8], off: usize) -> u32 {
        u32::from_be_bytes(buf[off..off + 4].try_into().unwrap())
    }
    #[inline]
    pub fn read_i64_le(buf: &[u8], off: usize) -> i64 {
        i64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
    }
    #[inline]
    pub fn read_i64_be(buf: &[u8], off: usize) -> i64 {
        i64::from_be_bytes(buf[off..off + 8].try_into().unwrap())
    }
    #[inline]
    pub fn read_u64_le(buf: &[u8], off: usize) -> u64 {
        u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
    }
    #[inline]
    pub fn read_u64_be(buf: &[u8], off: usize) -> u64 {
        u64::from_be_bytes(buf[off..off + 8].try_into().unwrap())
    }
    #[inline]
    pub fn read_f32_le(buf: &[u8], off: usize) -> f32 {
        f32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
    }
    #[inline]
    pub fn read_f32_be(buf: &[u8], off: usize) -> f32 {
        f32::from_be_bytes(buf[off..off + 4].try_into().unwrap())
    }
    #[inline]
    pub fn read_f64_le(buf: &[u8], off: usize) -> f64 {
        f64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
    }
    #[inline]
    pub fn read_f64_be(buf: &[u8], off: usize) -> f64 {
        f64::from_be_bytes(buf[off..off + 8].try_into().unwrap())
    }

    #[inline]
    pub fn write_u8(buf: &mut [u8], off: usize, v: u8) {
        buf[off] = v;
    }
    #[inline]
    pub fn write_i8(buf: &mut [u8], off: usize, v: i8) {
        buf[off] = v as u8;
    }
    #[inline]
    pub fn write_i16_le(buf: &mut [u8], off: usize, v: i16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    #[inline]
    pub fn write_i16_be(buf: &mut [u8], off: usize, v: i16) {
        buf[off..off + 2].copy_from_slice(&v.to_be_bytes());
    }
    #[inline]
    pub fn write_u16_le(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    #[inline]
    pub fn write_u16_be(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_be_bytes());
    }
    #[inline]
    pub fn write_i32_le(buf: &mut [u8], off: usize, v: i32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    #[inline]
    pub fn write_i32_be(buf: &mut [u8], off: usize, v: i32) {
        buf[off..off + 4].copy_from_slice(&v.to_be_bytes());
    }
    #[inline]
    pub fn write_u32_le(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    #[inline]
    pub fn write_u32_be(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_be_bytes());
    }
    #[inline]
    pub fn write_i64_le(buf: &mut [u8], off: usize, v: i64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    #[inline]
    pub fn write_i64_be(buf: &mut [u8], off: usize, v: i64) {
        buf[off..off + 8].copy_from_slice(&v.to_be_bytes());
    }
    #[inline]
    pub fn write_u64_le(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    #[inline]
    pub fn write_u64_be(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_be_bytes());
    }
    #[inline]
    pub fn write_f32_le(buf: &mut [u8], off: usize, v: f32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    #[inline]
    pub fn write_f32_be(buf: &mut [u8], off: usize, v: f32) {
        buf[off..off + 4].copy_from_slice(&v.to_be_bytes());
    }
    #[inline]
    pub fn write_f64_le(buf: &mut [u8], off: usize, v: f64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    #[inline]
    pub fn write_f64_be(buf: &mut [u8], off: usize, v: f64) {
        buf[off..off + 8].copy_from_slice(&v.to_be_bytes());
    }
}
