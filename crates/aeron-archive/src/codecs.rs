use aeron_common::bitutil::{semantic_version_compose, NULL_VALUE};

use crate::error::{ArchiveError, Result};

pub const ARCHIVE_SCHEMA_ID: u16 = 101;
pub const ARCHIVE_SCHEMA_VERSION: u16 = 14;

pub const MARK_SCHEMA_ID: u16 = 100;
pub const MARK_SCHEMA_VERSION: u16 = 2;

pub const PROTOCOL_MAJOR_VERSION: u8 = 1;
pub const PROTOCOL_MINOR_VERSION: u8 = 12;
pub const PROTOCOL_PATCH_VERSION: u8 = 0;
pub const PROTOCOL_SEMANTIC_VERSION: i32 = semantic_version_compose(
    PROTOCOL_MAJOR_VERSION,
    PROTOCOL_MINOR_VERSION,
    PROTOCOL_PATCH_VERSION,
);
pub const PROTOCOL_VERSION_WITH_ARCHIVE_ID: i32 = semantic_version_compose(1, 11, 0);

pub const CONTROL_STREAM_ID_DEFAULT: i32 = 10;
pub const LOCAL_CONTROL_STREAM_ID_DEFAULT: i32 = CONTROL_STREAM_ID_DEFAULT;
pub const CONTROL_RESPONSE_STREAM_ID_DEFAULT: i32 = 20;
pub const RECORDING_EVENTS_STREAM_ID_DEFAULT: i32 = 30;

pub const NULL_TIMESTAMP: i64 = NULL_VALUE as i64;
pub const NULL_POSITION: i64 = NULL_VALUE as i64;
pub const NULL_LENGTH: i64 = NULL_VALUE as i64;
pub const NULL_RECORDING_ID: i64 = NULL_VALUE as i64;
pub const REPLAY_ALL_AND_FOLLOW: i64 = NULL_LENGTH;
pub const REPLAY_ALL_AND_STOP: i64 = -2;

pub const SBE_MESSAGE_HEADER_LENGTH: usize = 8;

pub const TEMPLATE_CONTROL_RESPONSE: u16 = 1;
pub const TEMPLATE_CLOSE_SESSION_REQUEST: u16 = 3;
pub const TEMPLATE_START_RECORDING_REQUEST: u16 = 4;
pub const TEMPLATE_STOP_RECORDING_REQUEST: u16 = 5;
pub const TEMPLATE_REPLAY_REQUEST: u16 = 6;
pub const TEMPLATE_STOP_REPLAY_REQUEST: u16 = 7;
pub const TEMPLATE_LIST_RECORDINGS_REQUEST: u16 = 8;
pub const TEMPLATE_LIST_RECORDINGS_FOR_URI_REQUEST: u16 = 9;
pub const TEMPLATE_LIST_RECORDING_REQUEST: u16 = 10;
pub const TEMPLATE_EXTEND_RECORDING_REQUEST: u16 = 11;
pub const TEMPLATE_RECORDING_POSITION_REQUEST: u16 = 12;
pub const TEMPLATE_TRUNCATE_RECORDING_REQUEST: u16 = 13;
pub const TEMPLATE_STOP_RECORDING_SUBSCRIPTION_REQUEST: u16 = 14;
pub const TEMPLATE_STOP_POSITION_REQUEST: u16 = 15;
pub const TEMPLATE_FIND_LAST_MATCHING_RECORDING_REQUEST: u16 = 16;
pub const TEMPLATE_LIST_RECORDING_SUBSCRIPTIONS_REQUEST: u16 = 17;
pub const TEMPLATE_BOUNDED_REPLAY_REQUEST: u16 = 18;
pub const TEMPLATE_STOP_ALL_REPLAYS_REQUEST: u16 = 19;
pub const TEMPLATE_CATALOG_HEADER: u16 = 20;
pub const TEMPLATE_RECORDING_DESCRIPTOR_HEADER: u16 = 21;
pub const TEMPLATE_RECORDING_DESCRIPTOR: u16 = 22;
pub const TEMPLATE_RECORDING_SUBSCRIPTION_DESCRIPTOR: u16 = 23;
pub const TEMPLATE_RECORDING_SIGNAL_EVENT: u16 = 24;
pub const TEMPLATE_REPLICATE_REQUEST: u16 = 50;
pub const TEMPLATE_STOP_REPLICATION_REQUEST: u16 = 51;
pub const TEMPLATE_START_POSITION_REQUEST: u16 = 52;
pub const TEMPLATE_DETACH_SEGMENTS_REQUEST: u16 = 53;
pub const TEMPLATE_DELETE_DETACHED_SEGMENTS_REQUEST: u16 = 54;
pub const TEMPLATE_PURGE_SEGMENTS_REQUEST: u16 = 55;
pub const TEMPLATE_ATTACH_SEGMENTS_REQUEST: u16 = 56;
pub const TEMPLATE_MIGRATE_SEGMENTS_REQUEST: u16 = 57;
pub const TEMPLATE_AUTH_CONNECT_REQUEST: u16 = 58;
pub const TEMPLATE_CHALLENGE: u16 = 59;
pub const TEMPLATE_CHALLENGE_RESPONSE: u16 = 60;
pub const TEMPLATE_KEEP_ALIVE_REQUEST: u16 = 61;
pub const TEMPLATE_TAGGED_REPLICATE_REQUEST: u16 = 62;
pub const TEMPLATE_START_RECORDING_REQUEST_2: u16 = 63;
pub const TEMPLATE_EXTEND_RECORDING_REQUEST_2: u16 = 64;
pub const TEMPLATE_STOP_RECORDING_BY_IDENTITY_REQUEST: u16 = 65;
pub const TEMPLATE_REPLICATE_REQUEST_2: u16 = 66;
pub const TEMPLATE_MAX_RECORDED_POSITION_REQUEST: u16 = 67;
pub const TEMPLATE_ARCHIVE_ID_REQUEST: u16 = 68;
pub const TEMPLATE_RECORDING_STARTED: u16 = 101;
pub const TEMPLATE_RECORDING_PROGRESS: u16 = 102;
pub const TEMPLATE_RECORDING_STOPPED: u16 = 103;
pub const TEMPLATE_PURGE_RECORDING_REQUEST: u16 = 104;
pub const TEMPLATE_REPLAY_TOKEN_REQUEST: u16 = 105;
pub const TEMPLATE_PING: u16 = 106;
pub const TEMPLATE_UPDATE_CHANNEL_REQUEST: u16 = 107;
pub const TEMPLATE_MARK_FILE_HEADER: u16 = 200;

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlResponseCode {
    Ok = 0,
    Error = 1,
    RecordingUnknown = 2,
    SubscriptionUnknown = 3,
}

impl ControlResponseCode {
    pub fn from_i32(v: i32) -> Result<Self> {
        match v {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Error),
            2 => Ok(Self::RecordingUnknown),
            3 => Ok(Self::SubscriptionUnknown),
            _ => Err(ArchiveError::Codec(format!(
                "invalid ControlResponseCode: {v}"
            ))),
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceLocation {
    Local = 0,
    Remote = 1,
}

impl SourceLocation {
    pub fn from_i32(v: i32) -> Result<Self> {
        match v {
            0 => Ok(Self::Local),
            1 => Ok(Self::Remote),
            _ => Err(ArchiveError::Codec(format!("invalid SourceLocation: {v}"))),
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordingSignal {
    Start = 0,
    Stop = 1,
    Extend = 2,
    Replicate = 3,
    Merge = 4,
    Sync = 5,
    Delete = 6,
    ReplicateEnd = 7,
}

impl RecordingSignal {
    pub fn from_i32(v: i32) -> Result<Self> {
        match v {
            0 => Ok(Self::Start),
            1 => Ok(Self::Stop),
            2 => Ok(Self::Extend),
            3 => Ok(Self::Replicate),
            4 => Ok(Self::Merge),
            5 => Ok(Self::Sync),
            6 => Ok(Self::Delete),
            7 => Ok(Self::ReplicateEnd),
            _ => Err(ArchiveError::Codec(format!(
                "invalid RecordingSignal: {v}"
            ))),
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordingState {
    Invalid = 0,
    Valid = 1,
    Deleted = 2,
}

impl RecordingState {
    pub fn from_i32(v: i32) -> Result<Self> {
        match v {
            0 => Ok(Self::Invalid),
            1 => Ok(Self::Valid),
            2 => Ok(Self::Deleted),
            _ => Err(ArchiveError::Codec(format!("invalid RecordingState: {v}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbeMessageHeader {
    pub block_length: u16,
    pub template_id: u16,
    pub schema_id: u16,
    pub version: u16,
}

impl SbeMessageHeader {
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < SBE_MESSAGE_HEADER_LENGTH {
            return Err(ArchiveError::Codec(format!(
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

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.block_length.to_le_bytes());
        out.extend_from_slice(&self.template_id.to_le_bytes());
        out.extend_from_slice(&self.schema_id.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
    }
}

#[inline]
fn get_i32(buf: &[u8], off: usize) -> Result<i32> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| ArchiveError::Codec(format!("truncated i32 at offset {off}")))?;
    Ok(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn get_u32(buf: &[u8], off: usize) -> Result<u32> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| ArchiveError::Codec(format!("truncated u32 at offset {off}")))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn get_i64(buf: &[u8], off: usize) -> Result<i64> {
    let slice = buf
        .get(off..off + 8)
        .ok_or_else(|| ArchiveError::Codec(format!("truncated i64 at offset {off}")))?;
    Ok(i64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[inline]
fn get_var_data(buf: &[u8], cursor: &mut usize) -> Result<Vec<u8>> {
    let len = get_u32(buf, *cursor)? as usize;
    *cursor += 4;
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| ArchiveError::Codec("varData length overflow".into()))?;
    let slice = buf
        .get(*cursor..end)
        .ok_or_else(|| ArchiveError::Codec(format!("truncated varData len={len}")))?;
    *cursor = end;
    Ok(slice.to_vec())
}

#[inline]
fn get_var_ascii(buf: &[u8], cursor: &mut usize) -> Result<String> {
    let bytes = get_var_data(buf, cursor)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[inline]
fn put_i32(out: &mut Vec<u8>, v: i32) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_i64(out: &mut Vec<u8>, v: i64) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_var_data(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

#[inline]
fn put_var_ascii(out: &mut Vec<u8>, s: &str) {
    put_var_data(out, s.as_bytes());
}

fn check_schema(hdr: SbeMessageHeader, expected_schema: u16, expected_template: u16) -> Result<()> {
    if hdr.schema_id != expected_schema {
        return Err(ArchiveError::Codec(format!(
            "unexpected SBE schemaId={} (expected {expected_schema})",
            hdr.schema_id
        )));
    }
    if hdr.template_id != expected_template {
        return Err(ArchiveError::Codec(format!(
            "unexpected SBE templateId={} (expected {expected_template})",
            hdr.template_id
        )));
    }
    Ok(())
}

fn check_schema_and_block(
    hdr: SbeMessageHeader,
    expected_schema: u16,
    expected_template: u16,
    min_block_length: u16,
    buf_len: usize,
) -> Result<()> {
    check_schema(hdr, expected_schema, expected_template)?;
    if hdr.block_length < min_block_length {
        return Err(ArchiveError::Codec(format!(
            "truncated SBE blockLength={} for templateId={} (min {min_block_length})",
            hdr.block_length, expected_template
        )));
    }
    let block_end = SBE_MESSAGE_HEADER_LENGTH
        .checked_add(hdr.block_length as usize)
        .ok_or_else(|| ArchiveError::Codec("SBE blockLength overflow".into()))?;
    if buf_len < block_end {
        return Err(ArchiveError::Codec(format!(
            "truncated SBE message len={buf_len} < header+blockLength={block_end} for templateId={expected_template}"
        )));
    }
    Ok(())
}

fn begin_archive_msg(out: &mut Vec<u8>, block_length: u16, template_id: u16) {
    out.clear();
    SbeMessageHeader {
        block_length,
        template_id,
        schema_id: ARCHIVE_SCHEMA_ID,
        version: ARCHIVE_SCHEMA_VERSION,
    }
    .encode_into(out);
}

#[inline]
fn bool_to_i32(v: bool) -> i32 {
    if v { 1 } else { 0 }
}

// =============================================================================
// Responses & Notifications
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlResponse {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub relevant_id: i64,
    pub code: ControlResponseCode,
    pub version: i32,
    pub error_message: String,
}

impl ControlResponse {
    pub const BLOCK_LENGTH: u16 = 32;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CONTROL_RESPONSE);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.relevant_id);
        put_i32(out, self.code as i32);
        put_i32(out, self.version);
        put_var_ascii(out, &self.error_message);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_CONTROL_RESPONSE,
            28,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let relevant_id = get_i64(root, 16)?;
        let code = ControlResponseCode::from_i32(get_i32(root, 24)?)?;
        let version = if hdr.version >= 4 && hdr.block_length >= 32 {
            get_i32(root, 28)?
        } else {
            0
        };
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let error_message = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            relevant_id,
            code,
            version,
            error_message,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub version: i32,
    pub encoded_challenge: Vec<u8>,
}

impl Challenge {
    pub const BLOCK_LENGTH: u16 = 20;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CHALLENGE);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i32(out, self.version);
        put_var_data(out, &self.encoded_challenge);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_CHALLENGE,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let version = get_i32(root, 16)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let encoded_challenge = get_var_data(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            version,
            encoded_challenge,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingDescriptor {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub recording_id: i64,
    pub start_timestamp: i64,
    pub stop_timestamp: i64,
    pub start_position: i64,
    pub stop_position: i64,
    pub initial_term_id: i32,
    pub segment_file_length: i32,
    pub term_buffer_length: i32,
    pub mtu_length: i32,
    pub session_id: i32,
    pub stream_id: i32,
    pub stripped_channel: String,
    pub original_channel: String,
    pub source_identity: String,
}

impl RecordingDescriptor {
    pub const BLOCK_LENGTH: u16 = 80;

    pub fn encoded_body_length(&self) -> usize {
        Self::BLOCK_LENGTH as usize
            + 4
            + self.stripped_channel.len()
            + 4
            + self.original_channel.len()
            + 4
            + self.source_identity.len()
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_RECORDING_DESCRIPTOR);
        self.encode_body_into(out);
    }

    pub fn encode_body_into(&self, out: &mut Vec<u8>) {
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.recording_id);
        put_i64(out, self.start_timestamp);
        put_i64(out, self.stop_timestamp);
        put_i64(out, self.start_position);
        put_i64(out, self.stop_position);
        put_i32(out, self.initial_term_id);
        put_i32(out, self.segment_file_length);
        put_i32(out, self.term_buffer_length);
        put_i32(out, self.mtu_length);
        put_i32(out, self.session_id);
        put_i32(out, self.stream_id);
        put_var_ascii(out, &self.stripped_channel);
        put_var_ascii(out, &self.original_channel);
        put_var_ascii(out, &self.source_identity);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_RECORDING_DESCRIPTOR,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        Self::decode_body(
            &buf[SBE_MESSAGE_HEADER_LENGTH..],
            hdr.block_length as usize,
        )
    }

    pub fn decode_body(body: &[u8], block_len: usize) -> Result<Self> {
        if body.len() < block_len || block_len < Self::BLOCK_LENGTH as usize {
            return Err(ArchiveError::Codec(format!(
                "truncated RecordingDescriptor body: len={}, block={block_len}",
                body.len()
            )));
        }
        let control_session_id = get_i64(body, 0)?;
        let correlation_id = get_i64(body, 8)?;
        let recording_id = get_i64(body, 16)?;
        let start_timestamp = get_i64(body, 24)?;
        let stop_timestamp = get_i64(body, 32)?;
        let start_position = get_i64(body, 40)?;
        let stop_position = get_i64(body, 48)?;
        let initial_term_id = get_i32(body, 56)?;
        let segment_file_length = get_i32(body, 60)?;
        let term_buffer_length = get_i32(body, 64)?;
        let mtu_length = get_i32(body, 68)?;
        let session_id = get_i32(body, 72)?;
        let stream_id = get_i32(body, 76)?;
        let mut cur = block_len;
        let stripped_channel = get_var_ascii(body, &mut cur)?;
        let original_channel = get_var_ascii(body, &mut cur)?;
        let source_identity = get_var_ascii(body, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            recording_id,
            start_timestamp,
            stop_timestamp,
            start_position,
            stop_position,
            initial_term_id,
            segment_file_length,
            term_buffer_length,
            mtu_length,
            session_id,
            stream_id,
            stripped_channel,
            original_channel,
            source_identity,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingSubscriptionDescriptor {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub subscription_id: i64,
    pub stream_id: i32,
    pub stripped_channel: String,
}

impl RecordingSubscriptionDescriptor {
    pub const BLOCK_LENGTH: u16 = 28;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(
            out,
            Self::BLOCK_LENGTH,
            TEMPLATE_RECORDING_SUBSCRIPTION_DESCRIPTOR,
        );
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.subscription_id);
        put_i32(out, self.stream_id);
        put_var_ascii(out, &self.stripped_channel);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_RECORDING_SUBSCRIPTION_DESCRIPTOR,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let subscription_id = get_i64(root, 16)?;
        let stream_id = get_i32(root, 24)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let stripped_channel = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            subscription_id,
            stream_id,
            stripped_channel,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordingSignalEvent {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub recording_id: i64,
    pub subscription_id: i64,
    pub position: i64,
    pub signal: RecordingSignal,
}

impl RecordingSignalEvent {
    pub const BLOCK_LENGTH: u16 = 44;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_RECORDING_SIGNAL_EVENT);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.recording_id);
        put_i64(out, self.subscription_id);
        put_i64(out, self.position);
        put_i32(out, self.signal as i32);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_RECORDING_SIGNAL_EVENT,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            control_session_id: get_i64(root, 0)?,
            correlation_id: get_i64(root, 8)?,
            recording_id: get_i64(root, 16)?,
            subscription_id: get_i64(root, 24)?,
            position: get_i64(root, 32)?,
            signal: RecordingSignal::from_i32(get_i32(root, 40)?)?,
        })
    }
}

// =============================================================================
// Requests
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthConnectRequest {
    pub correlation_id: i64,
    pub response_stream_id: i32,
    pub version: i32,
    pub response_channel: String,
    pub encoded_credentials: Vec<u8>,
    pub client_info: String,
}

impl AuthConnectRequest {
    pub const BLOCK_LENGTH: u16 = 16;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_AUTH_CONNECT_REQUEST);
        put_i64(out, self.correlation_id);
        put_i32(out, self.response_stream_id);
        put_i32(out, self.version);
        put_var_ascii(out, &self.response_channel);
        put_var_data(out, &self.encoded_credentials);
        put_var_ascii(out, &self.client_info);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_AUTH_CONNECT_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let correlation_id = get_i64(root, 0)?;
        let response_stream_id = get_i32(root, 8)?;
        let version = get_i32(root, 12)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let response_channel = get_var_ascii(buf, &mut cur)?;
        let encoded_credentials = get_var_data(buf, &mut cur)?;
        let client_info = if hdr.version >= 12 && cur + 4 <= buf.len() {
            get_var_ascii(buf, &mut cur)?
        } else {
            String::new()
        };
        Ok(Self {
            correlation_id,
            response_stream_id,
            version,
            response_channel,
            encoded_credentials,
            client_info,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeResponse {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub encoded_credentials: Vec<u8>,
}

impl ChallengeResponse {
    pub const BLOCK_LENGTH: u16 = 16;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CHALLENGE_RESPONSE);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_var_data(out, &self.encoded_credentials);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_CHALLENGE_RESPONSE,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let encoded_credentials = get_var_data(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            encoded_credentials,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloseSessionRequest {
    pub control_session_id: i64,
}

impl CloseSessionRequest {
    pub const BLOCK_LENGTH: u16 = 8;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CLOSE_SESSION_REQUEST);
        put_i64(out, self.control_session_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_CLOSE_SESSION_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            control_session_id: get_i64(root, 0)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepAliveRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
}

impl KeepAliveRequest {
    pub const BLOCK_LENGTH: u16 = 16;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_KEEP_ALIVE_REQUEST);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_KEEP_ALIVE_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            control_session_id: get_i64(root, 0)?,
            correlation_id: get_i64(root, 8)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ping {
    pub control_session_id: i64,
}

impl Ping {
    pub const BLOCK_LENGTH: u16 = 8;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_PING);
        put_i64(out, self.control_session_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_PING,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            control_session_id: get_i64(root, 0)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveIdRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
}

impl ArchiveIdRequest {
    pub const BLOCK_LENGTH: u16 = 16;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_ARCHIVE_ID_REQUEST);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_ARCHIVE_ID_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            control_session_id: get_i64(root, 0)?,
            correlation_id: get_i64(root, 8)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartRecordingRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub stream_id: i32,
    pub source_location: SourceLocation,
    pub auto_stop: bool,
    pub channel: String,
}

impl StartRecordingRequest {
    pub const BLOCK_LENGTH_V1: u16 = 24;
    pub const BLOCK_LENGTH_V2: u16 = 28;

    pub fn encode_v1(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH_V1, TEMPLATE_START_RECORDING_REQUEST);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i32(out, self.stream_id);
        put_i32(out, self.source_location as i32);
        put_var_ascii(out, &self.channel);
    }

    pub fn encode_v2(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH_V2, TEMPLATE_START_RECORDING_REQUEST_2);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i32(out, self.stream_id);
        put_i32(out, self.source_location as i32);
        put_i32(out, bool_to_i32(self.auto_stop));
        put_var_ascii(out, &self.channel);
    }

    pub fn decode_v1(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_START_RECORDING_REQUEST,
            Self::BLOCK_LENGTH_V1,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let stream_id = get_i32(root, 16)?;
        let source_location = SourceLocation::from_i32(get_i32(root, 20)?)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let channel = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            stream_id,
            source_location,
            auto_stop: false,
            channel,
        })
    }

    pub fn decode_v2(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_START_RECORDING_REQUEST_2,
            Self::BLOCK_LENGTH_V2,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let stream_id = get_i32(root, 16)?;
        let source_location = SourceLocation::from_i32(get_i32(root, 20)?)?;
        let auto_stop = get_i32(root, 24)? != 0;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let channel = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            stream_id,
            source_location,
            auto_stop,
            channel,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendRecordingRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub recording_id: i64,
    pub stream_id: i32,
    pub source_location: SourceLocation,
    pub auto_stop: bool,
    pub channel: String,
}

impl ExtendRecordingRequest {
    pub const BLOCK_LENGTH_V1: u16 = 32;
    pub const BLOCK_LENGTH_V2: u16 = 36;

    pub fn encode_v1(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH_V1, TEMPLATE_EXTEND_RECORDING_REQUEST);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.recording_id);
        put_i32(out, self.stream_id);
        put_i32(out, self.source_location as i32);
        put_var_ascii(out, &self.channel);
    }

    pub fn encode_v2(&self, out: &mut Vec<u8>) {
        begin_archive_msg(
            out,
            Self::BLOCK_LENGTH_V2,
            TEMPLATE_EXTEND_RECORDING_REQUEST_2,
        );
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.recording_id);
        put_i32(out, self.stream_id);
        put_i32(out, self.source_location as i32);
        put_i32(out, bool_to_i32(self.auto_stop));
        put_var_ascii(out, &self.channel);
    }

    pub fn decode_v1(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_EXTEND_RECORDING_REQUEST,
            Self::BLOCK_LENGTH_V1,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let recording_id = get_i64(root, 16)?;
        let stream_id = get_i32(root, 24)?;
        let source_location = SourceLocation::from_i32(get_i32(root, 28)?)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let channel = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            recording_id,
            stream_id,
            source_location,
            auto_stop: false,
            channel,
        })
    }

    pub fn decode_v2(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_EXTEND_RECORDING_REQUEST_2,
            Self::BLOCK_LENGTH_V2,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let recording_id = get_i64(root, 16)?;
        let stream_id = get_i32(root, 24)?;
        let source_location = SourceLocation::from_i32(get_i32(root, 28)?)?;
        let auto_stop = get_i32(root, 32)? != 0;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let channel = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            recording_id,
            stream_id,
            source_location,
            auto_stop,
            channel,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopRecordingRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub stream_id: i32,
    pub channel: String,
}

impl StopRecordingRequest {
    pub const BLOCK_LENGTH: u16 = 20;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_STOP_RECORDING_REQUEST);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i32(out, self.stream_id);
        put_var_ascii(out, &self.channel);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_STOP_RECORDING_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let stream_id = get_i32(root, 16)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let channel = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            stream_id,
            channel,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopRecordingSubscriptionRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub subscription_id: i64,
}

impl StopRecordingSubscriptionRequest {
    pub const BLOCK_LENGTH: u16 = 24;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(
            out,
            Self::BLOCK_LENGTH,
            TEMPLATE_STOP_RECORDING_SUBSCRIPTION_REQUEST,
        );
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.subscription_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_STOP_RECORDING_SUBSCRIPTION_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            control_session_id: get_i64(root, 0)?,
            correlation_id: get_i64(root, 8)?,
            subscription_id: get_i64(root, 16)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopRecordingByIdentityRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub recording_id: i64,
}

impl StopRecordingByIdentityRequest {
    pub const BLOCK_LENGTH: u16 = 24;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(
            out,
            Self::BLOCK_LENGTH,
            TEMPLATE_STOP_RECORDING_BY_IDENTITY_REQUEST,
        );
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.recording_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_STOP_RECORDING_BY_IDENTITY_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            control_session_id: get_i64(root, 0)?,
            correlation_id: get_i64(root, 8)?,
            recording_id: get_i64(root, 16)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub recording_id: i64,
    pub position: i64,
    pub length: i64,
    pub replay_stream_id: i32,
    pub file_io_max_length: i32,
    pub replay_token: i64,
    pub replay_channel: String,
}

impl ReplayRequest {
    pub const BLOCK_LENGTH: u16 = 56;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_REPLAY_REQUEST);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.recording_id);
        put_i64(out, self.position);
        put_i64(out, self.length);
        put_i32(out, self.replay_stream_id);
        put_i32(out, self.file_io_max_length);
        put_i64(out, self.replay_token);
        put_var_ascii(out, &self.replay_channel);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_REPLAY_REQUEST,
            44,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let recording_id = get_i64(root, 16)?;
        let position = get_i64(root, 24)?;
        let length = get_i64(root, 32)?;
        let replay_stream_id = get_i32(root, 40)?;
        let file_io_max_length = if hdr.version >= 7 && hdr.block_length >= 48 {
            get_i32(root, 44)?
        } else {
            NULL_VALUE
        };
        let replay_token = if hdr.version >= 10 && hdr.block_length >= 56 {
            get_i64(root, 48)?
        } else {
            NULL_VALUE as i64
        };
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let replay_channel = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            recording_id,
            position,
            length,
            replay_stream_id,
            file_io_max_length,
            replay_token,
            replay_channel,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedReplayRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub recording_id: i64,
    pub position: i64,
    pub length: i64,
    pub limit_counter_id: i32,
    pub replay_stream_id: i32,
    pub file_io_max_length: i32,
    pub replay_token: i64,
    pub replay_channel: String,
}

impl BoundedReplayRequest {
    pub const BLOCK_LENGTH: u16 = 60;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_BOUNDED_REPLAY_REQUEST);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.recording_id);
        put_i64(out, self.position);
        put_i64(out, self.length);
        put_i32(out, self.limit_counter_id);
        put_i32(out, self.replay_stream_id);
        put_i32(out, self.file_io_max_length);
        put_i64(out, self.replay_token);
        put_var_ascii(out, &self.replay_channel);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_BOUNDED_REPLAY_REQUEST,
            48,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let recording_id = get_i64(root, 16)?;
        let position = get_i64(root, 24)?;
        let length = get_i64(root, 32)?;
        let limit_counter_id = get_i32(root, 40)?;
        let replay_stream_id = get_i32(root, 44)?;
        let file_io_max_length = if hdr.version >= 7 && hdr.block_length >= 52 {
            get_i32(root, 48)?
        } else {
            NULL_VALUE
        };
        let replay_token = if hdr.version >= 10 && hdr.block_length >= 60 {
            get_i64(root, 52)?
        } else {
            NULL_VALUE as i64
        };
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let replay_channel = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            recording_id,
            position,
            length,
            limit_counter_id,
            replay_stream_id,
            file_io_max_length,
            replay_token,
            replay_channel,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopReplayRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub replay_session_id: i64,
}

impl StopReplayRequest {
    pub const BLOCK_LENGTH: u16 = 24;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_STOP_REPLAY_REQUEST);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.replay_session_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_STOP_REPLAY_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            control_session_id: get_i64(root, 0)?,
            correlation_id: get_i64(root, 8)?,
            replay_session_id: get_i64(root, 16)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListRecordingsRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub from_recording_id: i64,
    pub record_count: i32,
}

impl ListRecordingsRequest {
    pub const BLOCK_LENGTH: u16 = 28;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_LIST_RECORDINGS_REQUEST);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.from_recording_id);
        put_i32(out, self.record_count);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_LIST_RECORDINGS_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            control_session_id: get_i64(root, 0)?,
            correlation_id: get_i64(root, 8)?,
            from_recording_id: get_i64(root, 16)?,
            record_count: get_i32(root, 24)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRecordingsForUriRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub from_recording_id: i64,
    pub record_count: i32,
    pub stream_id: i32,
    pub channel: String,
}

impl ListRecordingsForUriRequest {
    pub const BLOCK_LENGTH: u16 = 32;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(
            out,
            Self::BLOCK_LENGTH,
            TEMPLATE_LIST_RECORDINGS_FOR_URI_REQUEST,
        );
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.from_recording_id);
        put_i32(out, self.record_count);
        put_i32(out, self.stream_id);
        put_var_ascii(out, &self.channel);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_LIST_RECORDINGS_FOR_URI_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let from_recording_id = get_i64(root, 16)?;
        let record_count = get_i32(root, 24)?;
        let stream_id = get_i32(root, 28)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let channel = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            from_recording_id,
            record_count,
            stream_id,
            channel,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindLastMatchingRecordingRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub min_recording_id: i64,
    pub session_id: i32,
    pub stream_id: i32,
    pub channel: String,
}

impl FindLastMatchingRecordingRequest {
    pub const BLOCK_LENGTH: u16 = 32;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(
            out,
            Self::BLOCK_LENGTH,
            TEMPLATE_FIND_LAST_MATCHING_RECORDING_REQUEST,
        );
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.min_recording_id);
        put_i32(out, self.session_id);
        put_i32(out, self.stream_id);
        put_var_ascii(out, &self.channel);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_FIND_LAST_MATCHING_RECORDING_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let min_recording_id = get_i64(root, 16)?;
        let session_id = get_i32(root, 24)?;
        let stream_id = get_i32(root, 28)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let channel = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            min_recording_id,
            session_id,
            stream_id,
            channel,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRecordingSubscriptionsRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub pseudo_index: i32,
    pub subscription_count: i32,
    pub apply_stream_id: bool,
    pub stream_id: i32,
    pub channel: String,
}

impl ListRecordingSubscriptionsRequest {
    pub const BLOCK_LENGTH: u16 = 32;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(
            out,
            Self::BLOCK_LENGTH,
            TEMPLATE_LIST_RECORDING_SUBSCRIPTIONS_REQUEST,
        );
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i32(out, self.pseudo_index);
        put_i32(out, self.subscription_count);
        put_i32(out, bool_to_i32(self.apply_stream_id));
        put_i32(out, self.stream_id);
        put_var_ascii(out, &self.channel);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_LIST_RECORDING_SUBSCRIPTIONS_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let pseudo_index = get_i32(root, 16)?;
        let subscription_count = get_i32(root, 20)?;
        let apply_stream_id = get_i32(root, 24)? != 0;
        let stream_id = get_i32(root, 28)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let channel = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            pseudo_index,
            subscription_count,
            apply_stream_id,
            stream_id,
            channel,
        })
    }
}

/// Shared layout for all `(controlSessionId: i64, correlationId: i64, id: i64)` requests:
/// `ListRecording` (10), `RecordingPosition` (12), `StopPosition` (15), `StopAllReplays` (19),
/// `StopReplication` (51), `StartPosition` (52), `DeleteDetachedSegments` (54),
/// `AttachSegments` (56), `MaxRecordedPosition` (67), `PurgeRecording` (104), `ReplayToken` (105).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordingIdRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub recording_id: i64,
}

impl RecordingIdRequest {
    pub const BLOCK_LENGTH: u16 = 24;

    pub fn encode(&self, template_id: u16, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, template_id);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.recording_id);
    }

    pub fn decode(expected_template_id: u16, buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            expected_template_id,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            control_session_id: get_i64(root, 0)?,
            correlation_id: get_i64(root, 8)?,
            recording_id: get_i64(root, 16)?,
        })
    }
}

/// Shared layout for `(controlSessionId: i64, correlationId: i64, recordingId: i64, position: i64)`:
/// `TruncateRecording` (13), `DetachSegments` (53), `PurgeSegments` (55).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordingPositionValueRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub recording_id: i64,
    pub position: i64,
}

impl RecordingPositionValueRequest {
    pub const BLOCK_LENGTH: u16 = 32;

    pub fn encode(&self, template_id: u16, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, template_id);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.recording_id);
        put_i64(out, self.position);
    }

    pub fn decode(expected_template_id: u16, buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            expected_template_id,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            control_session_id: get_i64(root, 0)?,
            correlation_id: get_i64(root, 8)?,
            recording_id: get_i64(root, 16)?,
            position: get_i64(root, 24)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrateSegmentsRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub src_recording_id: i64,
    pub dst_recording_id: i64,
}

impl MigrateSegmentsRequest {
    pub const BLOCK_LENGTH: u16 = 32;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_MIGRATE_SEGMENTS_REQUEST);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.src_recording_id);
        put_i64(out, self.dst_recording_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_MIGRATE_SEGMENTS_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            control_session_id: get_i64(root, 0)?,
            correlation_id: get_i64(root, 8)?,
            src_recording_id: get_i64(root, 16)?,
            dst_recording_id: get_i64(root, 24)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateChannelRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub recording_id: i64,
    pub channel: String,
}

impl UpdateChannelRequest {
    pub const BLOCK_LENGTH: u16 = 24;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_UPDATE_CHANNEL_REQUEST);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.recording_id);
        put_var_ascii(out, &self.channel);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_UPDATE_CHANNEL_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let recording_id = get_i64(root, 16)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let channel = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            recording_id,
            channel,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicateRequest {
    pub control_session_id: i64,
    pub correlation_id: i64,
    pub src_recording_id: i64,
    pub dst_recording_id: i64,
    pub stop_position: i64,
    pub channel_tag_id: i64,
    pub subscription_tag_id: i64,
    pub src_control_stream_id: i32,
    pub file_io_max_length: i32,
    pub replication_session_id: i32,
    pub src_control_channel: String,
    pub live_destination: String,
    pub replication_channel: String,
    pub encoded_credentials: Vec<u8>,
    pub src_response_channel: String,
}

impl ReplicateRequest {
    pub const BLOCK_LENGTH_V1: u16 = 36;
    pub const BLOCK_LENGTH_TAGGED: u16 = 52;
    pub const BLOCK_LENGTH_V2: u16 = 68;

    pub fn encode_v1(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH_V1, TEMPLATE_REPLICATE_REQUEST);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.src_recording_id);
        put_i64(out, self.dst_recording_id);
        put_i32(out, self.src_control_stream_id);
        put_var_ascii(out, &self.src_control_channel);
        put_var_ascii(out, &self.live_destination);
    }

    pub fn encode_tagged(&self, out: &mut Vec<u8>) {
        begin_archive_msg(
            out,
            Self::BLOCK_LENGTH_TAGGED,
            TEMPLATE_TAGGED_REPLICATE_REQUEST,
        );
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.src_recording_id);
        put_i64(out, self.dst_recording_id);
        put_i64(out, self.channel_tag_id);
        put_i64(out, self.subscription_tag_id);
        put_i32(out, self.src_control_stream_id);
        put_var_ascii(out, &self.src_control_channel);
        put_var_ascii(out, &self.live_destination);
    }

    pub fn encode_v2(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH_V2, TEMPLATE_REPLICATE_REQUEST_2);
        put_i64(out, self.control_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.src_recording_id);
        put_i64(out, self.dst_recording_id);
        put_i64(out, self.stop_position);
        put_i64(out, self.channel_tag_id);
        put_i64(out, self.subscription_tag_id);
        put_i32(out, self.src_control_stream_id);
        put_i32(out, self.file_io_max_length);
        put_i32(out, self.replication_session_id);
        put_var_ascii(out, &self.src_control_channel);
        put_var_ascii(out, &self.live_destination);
        put_var_ascii(out, &self.replication_channel);
        put_var_data(out, &self.encoded_credentials);
        put_var_ascii(out, &self.src_response_channel);
    }

    pub fn decode_v1(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_REPLICATE_REQUEST,
            Self::BLOCK_LENGTH_V1,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let src_recording_id = get_i64(root, 16)?;
        let dst_recording_id = get_i64(root, 24)?;
        let src_control_stream_id = get_i32(root, 32)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let src_control_channel = get_var_ascii(buf, &mut cur)?;
        let live_destination = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            src_recording_id,
            dst_recording_id,
            stop_position: NULL_POSITION,
            channel_tag_id: NULL_VALUE as i64,
            subscription_tag_id: NULL_VALUE as i64,
            src_control_stream_id,
            file_io_max_length: NULL_VALUE,
            replication_session_id: NULL_VALUE,
            src_control_channel,
            live_destination,
            replication_channel: String::new(),
            encoded_credentials: Vec::new(),
            src_response_channel: String::new(),
        })
    }

    pub fn decode_tagged(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_TAGGED_REPLICATE_REQUEST,
            Self::BLOCK_LENGTH_TAGGED,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let src_recording_id = get_i64(root, 16)?;
        let dst_recording_id = get_i64(root, 24)?;
        let channel_tag_id = get_i64(root, 32)?;
        let subscription_tag_id = get_i64(root, 40)?;
        let src_control_stream_id = get_i32(root, 48)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let src_control_channel = get_var_ascii(buf, &mut cur)?;
        let live_destination = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            control_session_id,
            correlation_id,
            src_recording_id,
            dst_recording_id,
            stop_position: NULL_POSITION,
            channel_tag_id,
            subscription_tag_id,
            src_control_stream_id,
            file_io_max_length: NULL_VALUE,
            replication_session_id: NULL_VALUE,
            src_control_channel,
            live_destination,
            replication_channel: String::new(),
            encoded_credentials: Vec::new(),
            src_response_channel: String::new(),
        })
    }

    pub fn decode_v2(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_REPLICATE_REQUEST_2,
            60,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let control_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let src_recording_id = get_i64(root, 16)?;
        let dst_recording_id = get_i64(root, 24)?;
        let stop_position = get_i64(root, 32)?;
        let channel_tag_id = get_i64(root, 40)?;
        let subscription_tag_id = get_i64(root, 48)?;
        let src_control_stream_id = get_i32(root, 56)?;
        let file_io_max_length = if hdr.version >= 7 && hdr.block_length >= 64 {
            get_i32(root, 60)?
        } else {
            NULL_VALUE
        };
        let replication_session_id = if hdr.version >= 8 && hdr.block_length >= 68 {
            get_i32(root, 64)?
        } else {
            NULL_VALUE
        };
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let src_control_channel = get_var_ascii(buf, &mut cur)?;
        let live_destination = get_var_ascii(buf, &mut cur)?;
        let replication_channel = get_var_ascii(buf, &mut cur)?;
        let encoded_credentials = if hdr.version >= 8 && cur + 4 <= buf.len() {
            get_var_data(buf, &mut cur)?
        } else {
            Vec::new()
        };
        let src_response_channel = if hdr.version >= 10 && cur + 4 <= buf.len() {
            get_var_ascii(buf, &mut cur)?
        } else {
            String::new()
        };
        Ok(Self {
            control_session_id,
            correlation_id,
            src_recording_id,
            dst_recording_id,
            stop_position,
            channel_tag_id,
            subscription_tag_id,
            src_control_stream_id,
            file_io_max_length,
            replication_session_id,
            src_control_channel,
            live_destination,
            replication_channel,
            encoded_credentials,
            src_response_channel,
        })
    }
}

// =============================================================================
// Recording Progress Events (templates 101..=103)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingStarted {
    pub recording_id: i64,
    pub start_position: i64,
    pub session_id: i32,
    pub stream_id: i32,
    pub channel: String,
    pub source_identity: String,
}

impl RecordingStarted {
    pub const BLOCK_LENGTH: u16 = 24;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_RECORDING_STARTED);
        put_i64(out, self.recording_id);
        put_i64(out, self.start_position);
        put_i32(out, self.session_id);
        put_i32(out, self.stream_id);
        put_var_ascii(out, &self.channel);
        put_var_ascii(out, &self.source_identity);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_RECORDING_STARTED,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let recording_id = get_i64(root, 0)?;
        let start_position = get_i64(root, 8)?;
        let session_id = get_i32(root, 16)?;
        let stream_id = get_i32(root, 20)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let channel = get_var_ascii(buf, &mut cur)?;
        let source_identity = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            recording_id,
            start_position,
            session_id,
            stream_id,
            channel,
            source_identity,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordingProgress {
    pub recording_id: i64,
    pub start_position: i64,
    pub position: i64,
}

impl RecordingProgress {
    pub const BLOCK_LENGTH: u16 = 24;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_RECORDING_PROGRESS);
        put_i64(out, self.recording_id);
        put_i64(out, self.start_position);
        put_i64(out, self.position);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_RECORDING_PROGRESS,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            recording_id: get_i64(root, 0)?,
            start_position: get_i64(root, 8)?,
            position: get_i64(root, 16)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordingStopped {
    pub recording_id: i64,
    pub start_position: i64,
    pub stop_position: i64,
}

impl RecordingStopped {
    pub const BLOCK_LENGTH: u16 = 24;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_archive_msg(out, Self::BLOCK_LENGTH, TEMPLATE_RECORDING_STOPPED);
        put_i64(out, self.recording_id);
        put_i64(out, self.start_position);
        put_i64(out, self.stop_position);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            ARCHIVE_SCHEMA_ID,
            TEMPLATE_RECORDING_STOPPED,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            recording_id: get_i64(root, 0)?,
            start_position: get_i64(root, 8)?,
            stop_position: get_i64(root, 16)?,
        })
    }
}

// =============================================================================
// Catalog Headers & Mark File Header (unprefixed / schema 100)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogHeader {
    pub version: i32,
    pub length: i32,
    pub next_recording_id: i64,
    pub alignment: i32,
}

impl CatalogHeader {
    pub const BLOCK_LENGTH: usize = 32;

    pub fn encode_into(&self, dst: &mut [u8; Self::BLOCK_LENGTH]) {
        dst.fill(0);
        dst[0..4].copy_from_slice(&self.version.to_le_bytes());
        dst[4..8].copy_from_slice(&self.length.to_le_bytes());
        dst[8..16].copy_from_slice(&self.next_recording_id.to_le_bytes());
        dst[16..20].copy_from_slice(&self.alignment.to_le_bytes());
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        Ok(Self {
            version: get_i32(buf, 0)?,
            length: get_i32(buf, 4)?,
            next_recording_id: get_i64(buf, 8)?,
            alignment: get_i32(buf, 16)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordingDescriptorHeader {
    pub length: i32,
    pub state: RecordingState,
    pub checksum: i32,
}

impl RecordingDescriptorHeader {
    pub const BLOCK_LENGTH: usize = 32;

    pub fn encode_into(&self, dst: &mut [u8; Self::BLOCK_LENGTH]) {
        dst.fill(0);
        dst[0..4].copy_from_slice(&self.length.to_le_bytes());
        dst[4..8].copy_from_slice(&(self.state as i32).to_le_bytes());
        dst[8..12].copy_from_slice(&self.checksum.to_le_bytes());
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        Ok(Self {
            length: get_i32(buf, 0)?,
            state: RecordingState::from_i32(get_i32(buf, 4)?)?,
            checksum: get_i32(buf, 8)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkFileHeader {
    pub version: i32,
    pub activity_timestamp: i64,
    pub start_timestamp: i64,
    pub pid: i64,
    pub control_stream_id: i32,
    pub local_control_stream_id: i32,
    pub events_stream_id: i32,
    pub header_length: i32,
    pub error_buffer_length: i32,
    pub archive_id: i64,
    pub control_channel: String,
    pub local_control_channel: String,
    pub events_channel: String,
    pub aeron_directory: String,
}

impl MarkFileHeader {
    pub const BLOCK_LENGTH: u16 = 128;
    pub const VERSION_OFFSET: usize = SBE_MESSAGE_HEADER_LENGTH;
    pub const ACTIVITY_TIMESTAMP_OFFSET: usize = SBE_MESSAGE_HEADER_LENGTH + 8;

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.clear();
        SbeMessageHeader {
            block_length: Self::BLOCK_LENGTH,
            template_id: TEMPLATE_MARK_FILE_HEADER,
            schema_id: MARK_SCHEMA_ID,
            version: MARK_SCHEMA_VERSION,
        }
        .encode_into(out);

        let block_start = out.len();
        out.resize(block_start + Self::BLOCK_LENGTH as usize, 0);
        let blk = &mut out[block_start..block_start + Self::BLOCK_LENGTH as usize];
        blk[0..4].copy_from_slice(&self.version.to_le_bytes());
        blk[8..16].copy_from_slice(&self.activity_timestamp.to_le_bytes());
        blk[16..24].copy_from_slice(&self.start_timestamp.to_le_bytes());
        blk[24..32].copy_from_slice(&self.pid.to_le_bytes());
        blk[32..36].copy_from_slice(&self.control_stream_id.to_le_bytes());
        blk[36..40].copy_from_slice(&self.local_control_stream_id.to_le_bytes());
        blk[40..44].copy_from_slice(&self.events_stream_id.to_le_bytes());
        blk[44..48].copy_from_slice(&self.header_length.to_le_bytes());
        blk[48..52].copy_from_slice(&self.error_buffer_length.to_le_bytes());
        blk[56..64].copy_from_slice(&self.archive_id.to_le_bytes());

        put_var_ascii(out, &self.control_channel);
        put_var_ascii(out, &self.local_control_channel);
        put_var_ascii(out, &self.events_channel);
        put_var_ascii(out, &self.aeron_directory);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            MARK_SCHEMA_ID,
            TEMPLATE_MARK_FILE_HEADER,
            44,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let version = get_i32(root, 0)?;
        let activity_timestamp = get_i64(root, 8)?;
        let start_timestamp = get_i64(root, 16)?;
        let pid = get_i64(root, 24)?;
        let control_stream_id = get_i32(root, 32)?;
        let local_control_stream_id = get_i32(root, 36)?;
        let events_stream_id = get_i32(root, 40)?;
        let header_length = if hdr.version >= 1 && hdr.block_length >= 52 {
            get_i32(root, 44)?
        } else {
            0
        };
        let error_buffer_length = if hdr.version >= 1 && hdr.block_length >= 52 {
            get_i32(root, 48)?
        } else {
            0
        };
        let archive_id = if hdr.version >= 2 && hdr.block_length >= 64 {
            get_i64(root, 56)?
        } else {
            NULL_VALUE as i64
        };
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let control_channel = get_var_ascii(buf, &mut cur)?;
        let local_control_channel = get_var_ascii(buf, &mut cur)?;
        let events_channel = get_var_ascii(buf, &mut cur)?;
        let aeron_directory = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            version,
            activity_timestamp,
            start_timestamp,
            pid,
            control_stream_id,
            local_control_stream_id,
            events_stream_id,
            header_length,
            error_buffer_length,
            archive_id,
            control_channel,
            local_control_channel,
            events_channel,
            aeron_directory,
        })
    }
}
