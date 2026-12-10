use agrona::checksum::Crc32 as AgronaCrc32;

use crate::{Result, SequencerError};

/// Distinct SBE schema ID for Sequencer traffic (never cluster schema `111`).
pub const SEQUENCER_SCHEMA_ID: u16 = 200;
pub const SEQUENCER_SCHEMA_VERSION: u16 = 1;
pub const SBE_HEADER_LENGTH: usize = 8;

pub const TEMPLATE_SESSION_OPEN_META: u16 = 1;
pub const TEMPLATE_SEQUENCER_INGRESS_MESSAGE: u16 = 2;
pub const TEMPLATE_SEQUENCE_ENTRY: u16 = 3;
pub const TEMPLATE_SEQUENCER_EGRESS_RESPONSE: u16 = 4;
pub const TEMPLATE_LINEARIZABLE_READ_REQUEST: u16 = 5;
pub const TEMPLATE_LINEARIZABLE_READ_RESPONSE: u16 = 6;

pub const TEMPLATE_SNAPSHOT_BEGIN: u16 = 10;
pub const TEMPLATE_SNAPSHOT_SESSION: u16 = 11;
pub const TEMPLATE_SNAPSHOT_DEDUP: u16 = 12;
pub const TEMPLATE_SNAPSHOT_TIMER: u16 = 13;
pub const TEMPLATE_SNAPSHOT_END: u16 = 14;
pub const TEMPLATE_SNAPSHOT_GROUP_HWM: u16 = 24;
pub const TEMPLATE_SNAPSHOT_CLIENT_PRINCIPAL: u16 = 25;

/// 8-byte standard SBE message header matching upstream layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeqSbeHeader {
    pub block_length: u16,
    pub template_id: u16,
    pub schema_id: u16,
    pub version: u16,
}

impl SeqSbeHeader {
    pub fn encode(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.block_length.to_le_bytes());
        buf.extend_from_slice(&self.template_id.to_le_bytes());
        buf.extend_from_slice(&self.schema_id.to_le_bytes());
        buf.extend_from_slice(&self.version.to_le_bytes());
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < SBE_HEADER_LENGTH {
            return Err(SequencerError::Codec(format!(
                "truncated SBE header: len={}",
                buf.len()
            )));
        }
        Ok(Self {
            block_length: u16::from_le_bytes([buf[0], buf[1]]),
            template_id: u16::from_le_bytes([buf[2], buf[3]]),
            schema_id: u16::from_le_bytes([buf[4], buf[5]]),
            version: u16::from_le_bytes([buf[6], buf[7]]),
        })
    }
}

#[inline]
fn put_i32(buf: &mut Vec<u8>, v: i32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_i64(buf: &mut Vec<u8>, v: i64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).expect("sequencer payload length exceeds u32::MAX");
    put_u32(buf, len);
    buf.extend_from_slice(data);
}

#[inline]
fn get_i32(buf: &[u8], off: &mut usize) -> Result<i32> {
    let end = off
        .checked_add(4)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| SequencerError::Codec("truncated i32".into()))?;
    let v = i32::from_le_bytes(buf[*off..end].try_into().unwrap());
    *off = end;
    Ok(v)
}

#[inline]
pub(crate) fn get_u32(buf: &[u8], off: &mut usize) -> Result<u32> {
    let end = off
        .checked_add(4)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| SequencerError::Codec("truncated u32".into()))?;
    let v = u32::from_le_bytes(buf[*off..end].try_into().unwrap());
    *off = end;
    Ok(v)
}

#[inline]
pub(crate) fn get_i64(buf: &[u8], off: &mut usize) -> Result<i64> {
    let end = off
        .checked_add(8)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| SequencerError::Codec("truncated i64".into()))?;
    let v = i64::from_le_bytes(buf[*off..end].try_into().unwrap());
    *off = end;
    Ok(v)
}

#[inline]
pub(crate) fn get_bytes_slice<'a>(buf: &'a [u8], off: &mut usize) -> Result<&'a [u8]> {
    let len = get_u32(buf, off)? as usize;
    let end = off
        .checked_add(len)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| SequencerError::Codec("truncated var bytes".into()))?;
    let out = &buf[*off..end];
    *off = end;
    Ok(out)
}

#[inline]
pub(crate) fn get_bytes(buf: &[u8], off: &mut usize) -> Result<Vec<u8>> {
    Ok(get_bytes_slice(buf, off)?.to_vec())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StatusCode {
    Ok = 0,
    GapDetected = 1,
    Duplicate = 2,
    NotLeader = 3,
    Unauthorized = 4,
}

impl StatusCode {
    pub fn try_from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Ok),
            1 => Ok(Self::GapDetected),
            2 => Ok(Self::Duplicate),
            3 => Ok(Self::NotLeader),
            4 => Ok(Self::Unauthorized),
            other => Err(SequencerError::Codec(format!("unknown status code {other}"))),
        }
    }

    pub fn from_u8(v: u8) -> Self {
        Self::try_from_u8(v).unwrap_or(Self::NotLeader)
    }
}

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Streaming IEEE 802.3 CRC-32 hasher matching [`crc32`].
#[derive(Debug, Clone, Copy)]
pub struct Crc32Hasher {
    state: u32,
}

impl Default for Crc32Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32Hasher {
    #[inline]
    pub const fn new() -> Self {
        Self { state: !0 }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        let mut crc = self.state;
        for &b in data {
            let idx = ((crc ^ b as u32) & 0xFF) as usize;
            crc = (crc >> 8) ^ CRC32_TABLE[idx];
        }
        self.state = crc;
    }

    #[inline]
    pub const fn finish(self) -> u32 {
        !self.state
    }
}

/// Computes IEEE CRC-32 via `agrona::checksum::Crc32`.
#[inline]
pub fn crc32(data: &[u8]) -> u32 {
    AgronaCrc32::crc32(data)
}

#[inline]
fn split_fixed_and_var(
    body: &[u8],
    min_block_length: usize,
    acting_block_length: usize,
) -> Result<(&[u8], &[u8])> {
    if acting_block_length < min_block_length {
        return Err(SequencerError::Codec(format!(
            "undersized block_length: expected >= {min_block_length}, got {acting_block_length}"
        )));
    }
    if body.len() < acting_block_length {
        return Err(SequencerError::Codec(format!(
            "truncated body: need >= {acting_block_length} bytes, got {}",
            body.len()
        )));
    }
    Ok((&body[..min_block_length], &body[acting_block_length..]))
}

#[inline]
fn validate_header_frame(buf: &[u8], expected_template: u16) -> Result<SeqSbeHeader> {
    let hdr = SeqSbeHeader::decode(buf)?;
    if hdr.schema_id != SEQUENCER_SCHEMA_ID || hdr.template_id != expected_template {
        return Err(SequencerError::Codec("unexpected header".into()));
    }
    Ok(hdr)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionOpenMeta {
    pub cluster_session_id: i64,
    pub client_id: i64,
    pub correlation_id: i64,
}

impl SessionOpenMeta {
    pub const BLOCK_LENGTH: u16 = 24;

    pub fn encode(&self, buf: &mut Vec<u8>) {
        SeqSbeHeader {
            block_length: Self::BLOCK_LENGTH,
            template_id: TEMPLATE_SESSION_OPEN_META,
            schema_id: SEQUENCER_SCHEMA_ID,
            version: SEQUENCER_SCHEMA_VERSION,
        }
        .encode(buf);
        put_i64(buf, self.cluster_session_id);
        put_i64(buf, self.client_id);
        put_i64(buf, self.correlation_id);
    }

    pub fn decode_body(body: &[u8]) -> Result<Self> {
        Self::decode_body_with_block_length(body, Self::BLOCK_LENGTH as usize)
    }

    pub fn decode_body_with_block_length(body: &[u8], acting_block_length: usize) -> Result<Self> {
        let (fixed, _) = split_fixed_and_var(body, Self::BLOCK_LENGTH as usize, acting_block_length)?;
        let mut off = 0;
        Ok(Self {
            cluster_session_id: get_i64(fixed, &mut off)?,
            client_id: get_i64(fixed, &mut off)?,
            correlation_id: get_i64(fixed, &mut off)?,
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = validate_header_frame(buf, TEMPLATE_SESSION_OPEN_META)?;
        Self::decode_body_with_block_length(&buf[SBE_HEADER_LENGTH..], hdr.block_length as usize)
    }
}

/// Zero-copy borrowed view of [`SequencerIngressMessage`] decoded from an ingress SBE body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequencerIngressMessageRef<'a> {
    pub client_id: i64,
    pub correlation_id: i64,
    pub cluster_session_id: i64,
    pub message_id: i64,
    pub group_id: i64,
    pub timestamp_ns: i64,
    pub payload: &'a [u8],
}

impl<'a> SequencerIngressMessageRef<'a> {
    pub const BLOCK_LENGTH: u16 = 48;

    pub fn decode_body(body: &'a [u8]) -> Result<Self> {
        Self::decode_body_with_block_length(body, Self::BLOCK_LENGTH as usize)
    }

    pub fn decode_body_with_block_length(
        body: &'a [u8],
        acting_block_length: usize,
    ) -> Result<Self> {
        let (fixed, var) =
            split_fixed_and_var(body, Self::BLOCK_LENGTH as usize, acting_block_length)?;
        let mut off = 0;
        let mut var_off = 0;
        Ok(Self {
            client_id: get_i64(fixed, &mut off)?,
            correlation_id: get_i64(fixed, &mut off)?,
            cluster_session_id: get_i64(fixed, &mut off)?,
            message_id: get_i64(fixed, &mut off)?,
            group_id: get_i64(fixed, &mut off)?,
            timestamp_ns: get_i64(fixed, &mut off)?,
            payload: get_bytes_slice(var, &mut var_off)?,
        })
    }

    pub fn decode(buf: &'a [u8]) -> Result<Self> {
        let hdr =
            validate_header_frame(buf, TEMPLATE_SEQUENCER_INGRESS_MESSAGE)?;
        Self::decode_body_with_block_length(&buf[SBE_HEADER_LENGTH..], hdr.block_length as usize)
    }
}

/// Ingress request offered on cluster ingress under schema `200`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencerIngressMessage {
    pub client_id: i64,
    pub correlation_id: i64,
    pub cluster_session_id: i64,
    pub message_id: i64,
    pub group_id: i64,
    pub timestamp_ns: i64,
    pub payload: Vec<u8>,
}

impl SequencerIngressMessage {
    pub const BLOCK_LENGTH: u16 = 48;

    #[allow(clippy::too_many_arguments)]
    pub fn encode_fields(
        buf: &mut Vec<u8>,
        client_id: i64,
        correlation_id: i64,
        cluster_session_id: i64,
        message_id: i64,
        group_id: i64,
        timestamp_ns: i64,
        payload: &[u8],
    ) {
        SeqSbeHeader {
            block_length: Self::BLOCK_LENGTH,
            template_id: TEMPLATE_SEQUENCER_INGRESS_MESSAGE,
            schema_id: SEQUENCER_SCHEMA_ID,
            version: SEQUENCER_SCHEMA_VERSION,
        }
        .encode(buf);
        put_i64(buf, client_id);
        put_i64(buf, correlation_id);
        put_i64(buf, cluster_session_id);
        put_i64(buf, message_id);
        put_i64(buf, group_id);
        put_i64(buf, timestamp_ns);
        put_bytes(buf, payload);
    }

    pub fn encode(&self, buf: &mut Vec<u8>) {
        Self::encode_fields(
            buf,
            self.client_id,
            self.correlation_id,
            self.cluster_session_id,
            self.message_id,
            self.group_id,
            self.timestamp_ns,
            &self.payload,
        );
    }

    pub fn decode_body(body: &[u8]) -> Result<Self> {
        Self::decode_body_with_block_length(body, Self::BLOCK_LENGTH as usize)
    }

    pub fn decode_body_with_block_length(body: &[u8], acting_block_length: usize) -> Result<Self> {
        let (fixed, var) =
            split_fixed_and_var(body, Self::BLOCK_LENGTH as usize, acting_block_length)?;
        let mut off = 0;
        let mut var_off = 0;
        Ok(Self {
            client_id: get_i64(fixed, &mut off)?,
            correlation_id: get_i64(fixed, &mut off)?,
            cluster_session_id: get_i64(fixed, &mut off)?,
            message_id: get_i64(fixed, &mut off)?,
            group_id: get_i64(fixed, &mut off)?,
            timestamp_ns: get_i64(fixed, &mut off)?,
            payload: get_bytes(var, &mut var_off)?,
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr =
            validate_header_frame(buf, TEMPLATE_SEQUENCER_INGRESS_MESSAGE)?;
        Self::decode_body_with_block_length(&buf[SBE_HEADER_LENGTH..], hdr.block_length as usize)
    }
}

/// Totally ordered sequenced entry written by the leader into the cluster log (`08` §4–§5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequenceEntry {
    pub sequence_index: i64,
    pub leadership_term_id: i64,
    pub cluster_session_id: i64,
    pub client_id: i64,
    pub correlation_id: i64,
    pub message_id: i64,
    pub group_id: i64,
    pub timestamp: i64,
    pub payload: Vec<u8>,
}

impl SequenceEntry {
    pub const BLOCK_LENGTH: u16 = 64;

    #[allow(clippy::too_many_arguments)]
    pub fn encode_fields(
        buf: &mut Vec<u8>,
        sequence_index: i64,
        leadership_term_id: i64,
        cluster_session_id: i64,
        client_id: i64,
        correlation_id: i64,
        message_id: i64,
        group_id: i64,
        timestamp: i64,
        payload: &[u8],
    ) {
        SeqSbeHeader {
            block_length: Self::BLOCK_LENGTH,
            template_id: TEMPLATE_SEQUENCE_ENTRY,
            schema_id: SEQUENCER_SCHEMA_ID,
            version: SEQUENCER_SCHEMA_VERSION,
        }
        .encode(buf);
        put_i64(buf, sequence_index);
        put_i64(buf, leadership_term_id);
        put_i64(buf, cluster_session_id);
        put_i64(buf, client_id);
        put_i64(buf, correlation_id);
        put_i64(buf, message_id);
        put_i64(buf, group_id);
        put_i64(buf, timestamp);
        put_bytes(buf, payload);
    }

    pub fn encode(&self, buf: &mut Vec<u8>) {
        Self::encode_fields(
            buf,
            self.sequence_index,
            self.leadership_term_id,
            self.cluster_session_id,
            self.client_id,
            self.correlation_id,
            self.message_id,
            self.group_id,
            self.timestamp,
            &self.payload,
        );
    }

    pub fn encode_body(&self, buf: &mut Vec<u8>) {
        put_i64(buf, self.sequence_index);
        put_i64(buf, self.leadership_term_id);
        put_i64(buf, self.cluster_session_id);
        put_i64(buf, self.client_id);
        put_i64(buf, self.correlation_id);
        put_i64(buf, self.message_id);
        put_i64(buf, self.group_id);
        put_i64(buf, self.timestamp);
        put_bytes(buf, &self.payload);
    }

    /// Decodes from a header-stripped slice (matches `on_log_extension_message` `offset = 8`).
    pub fn decode_body(body: &[u8]) -> Result<Self> {
        Self::decode_body_with_block_length(body, Self::BLOCK_LENGTH as usize)
    }

    pub fn decode_body_with_block_length(body: &[u8], acting_block_length: usize) -> Result<Self> {
        let (fixed, var) =
            split_fixed_and_var(body, Self::BLOCK_LENGTH as usize, acting_block_length)?;
        let mut off = 0;
        let mut var_off = 0;
        Ok(Self {
            sequence_index: get_i64(fixed, &mut off)?,
            leadership_term_id: get_i64(fixed, &mut off)?,
            cluster_session_id: get_i64(fixed, &mut off)?,
            client_id: get_i64(fixed, &mut off)?,
            correlation_id: get_i64(fixed, &mut off)?,
            message_id: get_i64(fixed, &mut off)?,
            group_id: get_i64(fixed, &mut off)?,
            timestamp: get_i64(fixed, &mut off)?,
            payload: get_bytes(var, &mut var_off)?,
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = validate_header_frame(buf, TEMPLATE_SEQUENCE_ENTRY)?;
        Self::decode_body_with_block_length(&buf[SBE_HEADER_LENGTH..], hdr.block_length as usize)
    }
}

/// Committed (or cached duplicate / gap-rejected) sequencer response sent on cluster egress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencerEgressResponse {
    pub sequence_index: i64,
    pub cluster_session_id: i64,
    pub client_id: i64,
    pub correlation_id: i64,
    pub message_id: i64,
    pub is_duplicate: bool,
    pub status: StatusCode,
    pub response_payload: Vec<u8>,
}

impl SequencerEgressResponse {
    pub const BLOCK_LENGTH: u16 = 42;

    pub fn encode(&self, buf: &mut Vec<u8>) {
        SeqSbeHeader {
            block_length: Self::BLOCK_LENGTH,
            template_id: TEMPLATE_SEQUENCER_EGRESS_RESPONSE,
            schema_id: SEQUENCER_SCHEMA_ID,
            version: SEQUENCER_SCHEMA_VERSION,
        }
        .encode(buf);
        put_i64(buf, self.sequence_index);
        put_i64(buf, self.cluster_session_id);
        put_i64(buf, self.client_id);
        put_i64(buf, self.correlation_id);
        put_i64(buf, self.message_id);
        buf.push(if self.is_duplicate { 1 } else { 0 });
        buf.push(self.status as u8);
        put_bytes(buf, &self.response_payload);
    }

    pub fn decode_body(body: &[u8]) -> Result<Self> {
        Self::decode_body_with_block_length(body, Self::BLOCK_LENGTH as usize)
    }

    pub fn decode_body_with_block_length(body: &[u8], acting_block_length: usize) -> Result<Self> {
        let (fixed, var) =
            split_fixed_and_var(body, Self::BLOCK_LENGTH as usize, acting_block_length)?;
        let mut off = 0;
        let sequence_index = get_i64(fixed, &mut off)?;
        let cluster_session_id = get_i64(fixed, &mut off)?;
        let client_id = get_i64(fixed, &mut off)?;
        let correlation_id = get_i64(fixed, &mut off)?;
        let message_id = get_i64(fixed, &mut off)?;
        if off + 2 > fixed.len() {
            return Err(SequencerError::Codec("truncated response flags".into()));
        }
        let is_duplicate = fixed[off] != 0;
        let status = StatusCode::try_from_u8(fixed[off + 1])?;
        let mut var_off = 0;
        let response_payload = get_bytes(var, &mut var_off)?;
        Ok(Self {
            sequence_index,
            cluster_session_id,
            client_id,
            correlation_id,
            message_id,
            is_duplicate,
            status,
            response_payload,
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr =
            validate_header_frame(buf, TEMPLATE_SEQUENCER_EGRESS_RESPONSE)?;
        Self::decode_body_with_block_length(&buf[SBE_HEADER_LENGTH..], hdr.block_length as usize)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinearizableReadRequest {
    pub correlation_id: i64,
    pub cluster_session_id: i64,
}

impl LinearizableReadRequest {
    pub const BLOCK_LENGTH: u16 = 16;

    pub fn encode(&self, buf: &mut Vec<u8>) {
        SeqSbeHeader {
            block_length: Self::BLOCK_LENGTH,
            template_id: TEMPLATE_LINEARIZABLE_READ_REQUEST,
            schema_id: SEQUENCER_SCHEMA_ID,
            version: SEQUENCER_SCHEMA_VERSION,
        }
        .encode(buf);
        put_i64(buf, self.correlation_id);
        put_i64(buf, self.cluster_session_id);
    }

    pub fn decode_body(body: &[u8]) -> Result<Self> {
        Self::decode_body_with_block_length(body, Self::BLOCK_LENGTH as usize)
    }

    pub fn decode_body_with_block_length(body: &[u8], acting_block_length: usize) -> Result<Self> {
        let (fixed, _) =
            split_fixed_and_var(body, Self::BLOCK_LENGTH as usize, acting_block_length)?;
        let mut off = 0;
        Ok(Self {
            correlation_id: get_i64(fixed, &mut off)?,
            cluster_session_id: get_i64(fixed, &mut off)?,
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr =
            validate_header_frame(buf, TEMPLATE_LINEARIZABLE_READ_REQUEST)?;
        Self::decode_body_with_block_length(&buf[SBE_HEADER_LENGTH..], hdr.block_length as usize)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinearizableReadResponse {
    pub correlation_id: i64,
    pub sequence_index: i64,
}

impl LinearizableReadResponse {
    pub const BLOCK_LENGTH: u16 = 16;

    pub fn encode(&self, buf: &mut Vec<u8>) {
        SeqSbeHeader {
            block_length: Self::BLOCK_LENGTH,
            template_id: TEMPLATE_LINEARIZABLE_READ_RESPONSE,
            schema_id: SEQUENCER_SCHEMA_ID,
            version: SEQUENCER_SCHEMA_VERSION,
        }
        .encode(buf);
        put_i64(buf, self.correlation_id);
        put_i64(buf, self.sequence_index);
    }

    pub fn decode_body(body: &[u8]) -> Result<Self> {
        Self::decode_body_with_block_length(body, Self::BLOCK_LENGTH as usize)
    }

    pub fn decode_body_with_block_length(body: &[u8], acting_block_length: usize) -> Result<Self> {
        let (fixed, _) =
            split_fixed_and_var(body, Self::BLOCK_LENGTH as usize, acting_block_length)?;
        let mut off = 0;
        Ok(Self {
            correlation_id: get_i64(fixed, &mut off)?,
            sequence_index: get_i64(fixed, &mut off)?,
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr =
            validate_header_frame(buf, TEMPLATE_LINEARIZABLE_READ_RESPONSE)?;
        Self::decode_body_with_block_length(&buf[SBE_HEADER_LENGTH..], hdr.block_length as usize)
    }
}

// ---------------------------------------------------------------------------
// Self-delimiting, version-tagged Sequencer snapshot section (`08` §3.3 & §6)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequencerSnapshotBegin {
    pub version: i32,
    pub next_sequence_index: i64,
    pub committed_sequence_index: i64,
    pub group_hwm: i64,
    pub dedup_capacity: i64,
    pub dedup_count: i64,
}

impl SequencerSnapshotBegin {
    pub const BLOCK_LENGTH: u16 = 44;

    pub fn encode(&self, buf: &mut Vec<u8>) {
        SeqSbeHeader {
            block_length: Self::BLOCK_LENGTH,
            template_id: TEMPLATE_SNAPSHOT_BEGIN,
            schema_id: SEQUENCER_SCHEMA_ID,
            version: SEQUENCER_SCHEMA_VERSION,
        }
        .encode(buf);
        self.encode_body(buf);
    }

    pub fn encode_body(&self, buf: &mut Vec<u8>) {
        put_i32(buf, self.version);
        put_i64(buf, self.next_sequence_index);
        put_i64(buf, self.committed_sequence_index);
        put_i64(buf, self.group_hwm);
        put_i64(buf, self.dedup_capacity);
        put_i64(buf, self.dedup_count);
    }

    pub fn decode_body(body: &[u8]) -> Result<Self> {
        Self::decode_body_with_block_length(body, Self::BLOCK_LENGTH as usize)
    }

    pub fn decode_body_with_block_length(body: &[u8], acting_block_length: usize) -> Result<Self> {
        let (fixed, _) =
            split_fixed_and_var(body, Self::BLOCK_LENGTH as usize, acting_block_length)?;
        let mut off = 0;
        Ok(Self {
            version: get_i32(fixed, &mut off)?,
            next_sequence_index: get_i64(fixed, &mut off)?,
            committed_sequence_index: get_i64(fixed, &mut off)?,
            group_hwm: get_i64(fixed, &mut off)?,
            dedup_capacity: get_i64(fixed, &mut off)?,
            dedup_count: get_i64(fixed, &mut off)?,
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = validate_header_frame(buf, TEMPLATE_SNAPSHOT_BEGIN)?;
        Self::decode_body_with_block_length(&buf[SBE_HEADER_LENGTH..], hdr.block_length as usize)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequencerSessionSnapshot {
    pub cluster_session_id: i64,
    pub client_id: i64,
    pub greatest_message_id: i64,
    pub committed_message_id: i64,
    pub message_count: i64,
    pub greatest_timestamp: i64,
    pub has_client_id: bool,
}

impl SequencerSessionSnapshot {
    pub const BLOCK_LENGTH: u16 = 49;

    pub fn encode(&self, buf: &mut Vec<u8>) {
        SeqSbeHeader {
            block_length: Self::BLOCK_LENGTH,
            template_id: TEMPLATE_SNAPSHOT_SESSION,
            schema_id: SEQUENCER_SCHEMA_ID,
            version: SEQUENCER_SCHEMA_VERSION,
        }
        .encode(buf);
        self.encode_body(buf);
    }

    pub fn encode_body(&self, buf: &mut Vec<u8>) {
        put_i64(buf, self.cluster_session_id);
        put_i64(buf, self.client_id);
        put_i64(buf, self.greatest_message_id);
        put_i64(buf, self.committed_message_id);
        put_i64(buf, self.message_count);
        put_i64(buf, self.greatest_timestamp);
        buf.push(u8::from(self.has_client_id));
    }

    pub fn decode_body(body: &[u8]) -> Result<Self> {
        Self::decode_body_with_block_length(body, Self::BLOCK_LENGTH as usize)
    }

    pub fn decode_body_with_block_length(body: &[u8], acting_block_length: usize) -> Result<Self> {
        let (fixed, _) =
            split_fixed_and_var(body, Self::BLOCK_LENGTH as usize, acting_block_length)?;
        let mut off = 0;
        let cluster_session_id = get_i64(fixed, &mut off)?;
        let client_id = get_i64(fixed, &mut off)?;
        let greatest_message_id = get_i64(fixed, &mut off)?;
        let committed_message_id = get_i64(fixed, &mut off)?;
        let message_count = get_i64(fixed, &mut off)?;
        let greatest_timestamp = get_i64(fixed, &mut off)?;
        if off >= fixed.len() {
            return Err(SequencerError::Codec("truncated has_client_id".into()));
        }
        let flag = fixed[off];
        if flag > 1 {
            return Err(SequencerError::Codec(format!(
                "invalid has_client_id byte {flag}"
            )));
        }
        Ok(Self {
            cluster_session_id,
            client_id,
            greatest_message_id,
            committed_message_id,
            message_count,
            greatest_timestamp,
            has_client_id: flag == 1,
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = validate_header_frame(buf, TEMPLATE_SNAPSHOT_SESSION)?;
        Self::decode_body_with_block_length(&buf[SBE_HEADER_LENGTH..], hdr.block_length as usize)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencerDedupSnapshot {
    pub client_id: i64,
    pub correlation_id: i64,
    pub sequence_index: i64,
    pub log_position: i64,
    pub response: Vec<u8>,
}

impl SequencerDedupSnapshot {
    pub const BLOCK_LENGTH: u16 = 32;

    pub fn encode(&self, buf: &mut Vec<u8>) {
        SeqSbeHeader {
            block_length: Self::BLOCK_LENGTH,
            template_id: TEMPLATE_SNAPSHOT_DEDUP,
            schema_id: SEQUENCER_SCHEMA_ID,
            version: SEQUENCER_SCHEMA_VERSION,
        }
        .encode(buf);
        self.encode_body(buf);
    }

    pub fn encode_body(&self, buf: &mut Vec<u8>) {
        put_i64(buf, self.client_id);
        put_i64(buf, self.correlation_id);
        put_i64(buf, self.sequence_index);
        put_i64(buf, self.log_position);
        put_bytes(buf, &self.response);
    }

    pub fn decode_body(body: &[u8]) -> Result<Self> {
        Self::decode_body_with_block_length(body, Self::BLOCK_LENGTH as usize)
    }

    pub fn decode_body_with_block_length(body: &[u8], acting_block_length: usize) -> Result<Self> {
        let (fixed, var) =
            split_fixed_and_var(body, Self::BLOCK_LENGTH as usize, acting_block_length)?;
        let mut off = 0;
        let mut var_off = 0;
        Ok(Self {
            client_id: get_i64(fixed, &mut off)?,
            correlation_id: get_i64(fixed, &mut off)?,
            sequence_index: get_i64(fixed, &mut off)?,
            log_position: get_i64(fixed, &mut off)?,
            response: get_bytes(var, &mut var_off)?,
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = validate_header_frame(buf, TEMPLATE_SNAPSHOT_DEDUP)?;
        Self::decode_body_with_block_length(&buf[SBE_HEADER_LENGTH..], hdr.block_length as usize)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequencerTimerSnapshot {
    pub correlation_id: i64,
    pub deadline: i64,
}

impl SequencerTimerSnapshot {
    pub const BLOCK_LENGTH: u16 = 16;

    pub fn encode(&self, buf: &mut Vec<u8>) {
        SeqSbeHeader {
            block_length: Self::BLOCK_LENGTH,
            template_id: TEMPLATE_SNAPSHOT_TIMER,
            schema_id: SEQUENCER_SCHEMA_ID,
            version: SEQUENCER_SCHEMA_VERSION,
        }
        .encode(buf);
        self.encode_body(buf);
    }

    pub fn encode_body(&self, buf: &mut Vec<u8>) {
        put_i64(buf, self.correlation_id);
        put_i64(buf, self.deadline);
    }

    pub fn decode_body(body: &[u8]) -> Result<Self> {
        Self::decode_body_with_block_length(body, Self::BLOCK_LENGTH as usize)
    }

    pub fn decode_body_with_block_length(body: &[u8], acting_block_length: usize) -> Result<Self> {
        let (fixed, _) =
            split_fixed_and_var(body, Self::BLOCK_LENGTH as usize, acting_block_length)?;
        let mut off = 0;
        Ok(Self {
            correlation_id: get_i64(fixed, &mut off)?,
            deadline: get_i64(fixed, &mut off)?,
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = validate_header_frame(buf, TEMPLATE_SNAPSHOT_TIMER)?;
        Self::decode_body_with_block_length(&buf[SBE_HEADER_LENGTH..], hdr.block_length as usize)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequencerSnapshotEnd {
    pub next_sequence_index: i64,
    pub crc32: u32,
}

impl SequencerSnapshotEnd {
    pub const BLOCK_LENGTH: u16 = 12;

    pub fn encode(&self, buf: &mut Vec<u8>) {
        SeqSbeHeader {
            block_length: Self::BLOCK_LENGTH,
            template_id: TEMPLATE_SNAPSHOT_END,
            schema_id: SEQUENCER_SCHEMA_ID,
            version: SEQUENCER_SCHEMA_VERSION,
        }
        .encode(buf);
        put_i64(buf, self.next_sequence_index);
        put_u32(buf, self.crc32);
    }

    pub fn decode_body(body: &[u8]) -> Result<Self> {
        Self::decode_body_with_block_length(body, Self::BLOCK_LENGTH as usize)
    }

    pub fn decode_body_with_block_length(body: &[u8], acting_block_length: usize) -> Result<Self> {
        let (fixed, _) =
            split_fixed_and_var(body, Self::BLOCK_LENGTH as usize, acting_block_length)?;
        let mut off = 0;
        Ok(Self {
            next_sequence_index: get_i64(fixed, &mut off)?,
            crc32: get_u32(fixed, &mut off)?,
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = validate_header_frame(buf, TEMPLATE_SNAPSHOT_END)?;
        Self::decode_body_with_block_length(&buf[SBE_HEADER_LENGTH..], hdr.block_length as usize)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequencerGroupHwmSnapshot {
    pub group_id: i64,
    pub hwm: i64,
}

impl SequencerGroupHwmSnapshot {
    pub const BLOCK_LENGTH: u16 = 16;

    pub fn encode(&self, buf: &mut Vec<u8>) {
        SeqSbeHeader {
            block_length: Self::BLOCK_LENGTH,
            template_id: TEMPLATE_SNAPSHOT_GROUP_HWM,
            schema_id: SEQUENCER_SCHEMA_ID,
            version: SEQUENCER_SCHEMA_VERSION,
        }
        .encode(buf);
        put_i64(buf, self.group_id);
        put_i64(buf, self.hwm);
    }

    pub fn decode_body(body: &[u8]) -> Result<Self> {
        Self::decode_body_with_block_length(body, Self::BLOCK_LENGTH as usize)
    }

    pub fn decode_body_with_block_length(body: &[u8], acting_block_length: usize) -> Result<Self> {
        let (fixed, _) =
            split_fixed_and_var(body, Self::BLOCK_LENGTH as usize, acting_block_length)?;
        let mut off = 0;
        Ok(Self {
            group_id: get_i64(fixed, &mut off)?,
            hwm: get_i64(fixed, &mut off)?,
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = validate_header_frame(buf, TEMPLATE_SNAPSHOT_GROUP_HWM)?;
        Self::decode_body_with_block_length(&buf[SBE_HEADER_LENGTH..], hdr.block_length as usize)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencerClientPrincipalSnapshot {
    pub client_id: i64,
    pub principal: Vec<u8>,
}

impl SequencerClientPrincipalSnapshot {
    pub const BLOCK_LENGTH: u16 = 8;

    pub fn encode(&self, buf: &mut Vec<u8>) {
        SeqSbeHeader {
            block_length: Self::BLOCK_LENGTH,
            template_id: TEMPLATE_SNAPSHOT_CLIENT_PRINCIPAL,
            schema_id: SEQUENCER_SCHEMA_ID,
            version: SEQUENCER_SCHEMA_VERSION,
        }
        .encode(buf);
        put_i64(buf, self.client_id);
        put_bytes(buf, &self.principal);
    }

    pub fn decode_body(body: &[u8]) -> Result<Self> {
        Self::decode_body_with_block_length(body, Self::BLOCK_LENGTH as usize)
    }

    pub fn decode_body_with_block_length(body: &[u8], acting_block_length: usize) -> Result<Self> {
        let (fixed, var) =
            split_fixed_and_var(body, Self::BLOCK_LENGTH as usize, acting_block_length)?;
        let mut off = 0;
        let mut var_off = 0;
        Ok(Self {
            client_id: get_i64(fixed, &mut off)?,
            principal: get_bytes(var, &mut var_off)?,
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr =
            validate_header_frame(buf, TEMPLATE_SNAPSHOT_CLIENT_PRINCIPAL)?;
        Self::decode_body_with_block_length(&buf[SBE_HEADER_LENGTH..], hdr.block_length as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_crc32_matches_one_shot() {
        assert_eq!(Crc32Hasher::new().finish(), crc32(b""));
        let mut std_vec = Crc32Hasher::new();
        std_vec.update(b"123456789");
        assert_eq!(std_vec.finish(), 0xCBF4_3926);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);

        let data: Vec<u8> = (0..512).map(|i| (i * 31 + 7) as u8).collect();
        let mut split = Crc32Hasher::default();
        split.update(&[]);
        split.update(&data[..13]);
        split.update(&data[13..257]);
        split.update(&data[257..]);
        assert_eq!(split.finish(), crc32(&data));
    }

    #[test]
    fn sequencer_decoders_reject_undersized_block_length() {
        let undersized_frame = |template_id: u16| {
            let mut buf = Vec::new();
            SeqSbeHeader {
                block_length: 2,
                template_id,
                schema_id: SEQUENCER_SCHEMA_ID,
                version: SEQUENCER_SCHEMA_VERSION,
            }
            .encode(&mut buf);
            buf.extend_from_slice(&[0u8; 64]);
            buf
        };
        assert!(SequencerIngressMessage::decode(&undersized_frame(TEMPLATE_SEQUENCER_INGRESS_MESSAGE)).is_err());
        assert!(SequenceEntry::decode(&undersized_frame(TEMPLATE_SEQUENCE_ENTRY)).is_err());
        assert!(SequencerEgressResponse::decode(&undersized_frame(TEMPLATE_SEQUENCER_EGRESS_RESPONSE)).is_err());
    }

    #[test]
    fn codecs_block_padding_unauthorized_and_extended_snapshots() {
        // Extra fixed-block padding bytes between BLOCK_LENGTH and var payload must be skipped.
        let mut padded = Vec::new();
        SeqSbeHeader {
            block_length: SequencerIngressMessage::BLOCK_LENGTH + 8,
            template_id: TEMPLATE_SEQUENCER_INGRESS_MESSAGE,
            schema_id: SEQUENCER_SCHEMA_ID,
            version: SEQUENCER_SCHEMA_VERSION,
        }
        .encode(&mut padded);
        put_i64(&mut padded, 42);
        put_i64(&mut padded, 99);
        put_i64(&mut padded, 7);
        put_i64(&mut padded, 3);
        put_i64(&mut padded, 11);
        put_i64(&mut padded, 123_456);
        padded.extend_from_slice(&[0xAAu8; 8]); // future SBE fixed-block evolution padding
        put_bytes(&mut padded, b"padded-payload");

        let decoded = SequencerIngressMessage::decode(&padded).unwrap();
        assert_eq!(decoded.client_id, 42);
        assert_eq!(decoded.correlation_id, 99);
        assert_eq!(decoded.cluster_session_id, 7);
        assert_eq!(decoded.message_id, 3);
        assert_eq!(decoded.group_id, 11);
        assert_eq!(decoded.timestamp_ns, 123_456);
        assert_eq!(decoded.payload, b"padded-payload");

        let borrowed = SequencerIngressMessageRef::decode(&padded).unwrap();
        assert_eq!(borrowed.payload, b"padded-payload");

        assert!(
            SequenceEntry::decode_body_with_block_length(&[0u8; 128], 16).is_err(),
            "undersized acting_block_length must fail"
        );
        assert_eq!(StatusCode::try_from_u8(4).unwrap(), StatusCode::Unauthorized);
        assert_eq!(StatusCode::Unauthorized as u8, 4);

        let mut buf = Vec::new();
        let hwm = SequencerGroupHwmSnapshot {
            group_id: 77,
            hwm: 999,
        };
        hwm.encode(&mut buf);
        assert_eq!(SequencerGroupHwmSnapshot::decode(&buf).unwrap(), hwm);

        buf.clear();
        let cp = SequencerClientPrincipalSnapshot {
            client_id: 123,
            principal: b"alice@example".to_vec(),
        };
        cp.encode(&mut buf);
        assert_eq!(SequencerClientPrincipalSnapshot::decode(&buf).unwrap(), cp);
    }
}
