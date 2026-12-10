use agrona::collections::Prim2ObjectHashMap;

use aeron_client::{BufferBuilder, Header, Subscription};
use aeron_common::bitutil::semantic_version_compose;
use aeron_common::logbuffer::frame_descriptor::{BEGIN_FRAG_FLAG, END_FRAG_FLAG, UNFRAGMENTED};
use aeron_common::protocol::DATA_HEADER_LENGTH;

use crate::error::{ClusterError, Result};

pub const CLUSTER_SCHEMA_ID: u16 = 111;
pub const CLUSTER_SCHEMA_VERSION: u16 = 18;
pub const MARK_SCHEMA_ID: u16 = 110;
pub const MARK_SCHEMA_VERSION: u16 = 2;
pub const NODE_STATE_SCHEMA_ID: u16 = 112;
pub const NODE_STATE_SCHEMA_VERSION: u16 = 10;

pub const SBE_MESSAGE_HEADER_LENGTH: usize = 8;
pub const NODE_STATE_MESSAGE_HEADER_LENGTH: usize = 16;
pub const SESSION_HEADER_LENGTH: usize = SBE_MESSAGE_HEADER_LENGTH + 24;
pub const DEFAULT_MAX_MESSAGE_LENGTH: usize = 16 * 1024 * 1024;

pub const CLIENT_PROTOCOL_MAJOR_VERSION: u8 = 0;
pub const CLIENT_PROTOCOL_MINOR_VERSION: u8 = 3;
pub const CLIENT_PROTOCOL_PATCH_VERSION: u8 = 0;
pub const CLIENT_PROTOCOL_SEMANTIC_VERSION: i32 = semantic_version_compose(
    CLIENT_PROTOCOL_MAJOR_VERSION,
    CLIENT_PROTOCOL_MINOR_VERSION,
    CLIENT_PROTOCOL_PATCH_VERSION,
);

pub const CONSENSUS_PROTOCOL_MAJOR_VERSION: u8 = 1;
pub const CONSENSUS_PROTOCOL_MINOR_VERSION: u8 = 0;
pub const CONSENSUS_PROTOCOL_PATCH_VERSION: u8 = 0;
pub const CONSENSUS_PROTOCOL_SEMANTIC_VERSION: i32 = semantic_version_compose(
    CONSENSUS_PROTOCOL_MAJOR_VERSION,
    CONSENSUS_PROTOCOL_MINOR_VERSION,
    CONSENSUS_PROTOCOL_PATCH_VERSION,
);

pub const LOG_STREAM_ID_DEFAULT: i32 = 100;
pub const INGRESS_STREAM_ID_DEFAULT: i32 = 101;
pub const EGRESS_STREAM_ID_DEFAULT: i32 = 102;
pub const REPLAY_STREAM_ID_DEFAULT: i32 = 103;
pub const SERVICE_STREAM_ID_DEFAULT: i32 = 104;
pub const CONSENSUS_MODULE_STREAM_ID_DEFAULT: i32 = 105;
pub const SERVICE_SNAPSHOT_STREAM_ID_DEFAULT: i32 = 106;
pub const CM_SNAPSHOT_STREAM_ID_DEFAULT: i32 = 107;
pub const CONSENSUS_STREAM_ID_DEFAULT: i32 = 108;

pub const CM_SNAPSHOT_TYPE_ID: i64 = 1;
pub const SERVICE_SNAPSHOT_TYPE_ID: i64 = 2;
pub const CONSENSUS_MODULE_SERVICE_ID: i32 = aeron_common::bitutil::NULL_VALUE;

pub const TEMPLATE_SESSION_MESSAGE_HEADER: u16 = 1;
pub const TEMPLATE_SESSION_EVENT: u16 = 2;
pub const TEMPLATE_SESSION_CONNECT_REQUEST: u16 = 3;
pub const TEMPLATE_SESSION_CLOSE_REQUEST: u16 = 4;
pub const TEMPLATE_SESSION_KEEP_ALIVE: u16 = 5;
pub const TEMPLATE_NEW_LEADER_EVENT: u16 = 6;
pub const TEMPLATE_CHALLENGE: u16 = 7;
pub const TEMPLATE_CHALLENGE_RESPONSE: u16 = 8;

pub const TEMPLATE_TIMER_EVENT: u16 = 20;
pub const TEMPLATE_SESSION_OPEN_EVENT: u16 = 21;
pub const TEMPLATE_SESSION_CLOSE_EVENT: u16 = 22;
pub const TEMPLATE_CLUSTER_ACTION_REQUEST: u16 = 23;
pub const TEMPLATE_NEW_LEADERSHIP_TERM_EVENT: u16 = 24;
pub const TEMPLATE_MEMBERSHIP_CHANGE_EVENT: u16 = 25;
pub const TEMPLATE_ADMIN_REQUEST: u16 = 26;
pub const TEMPLATE_ADMIN_RESPONSE: u16 = 27;

pub const TEMPLATE_CLOSE_SESSION: u16 = 30;
pub const TEMPLATE_SCHEDULE_TIMER: u16 = 31;
pub const TEMPLATE_CANCEL_TIMER: u16 = 32;
pub const TEMPLATE_SERVICE_ACK: u16 = 33;
pub const TEMPLATE_CLUSTER_MEMBERS_QUERY: u16 = 34;
pub const TEMPLATE_REMOVE_MEMBER: u16 = 35;

pub const TEMPLATE_JOIN_LOG: u16 = 40;
pub const TEMPLATE_CLUSTER_MEMBERS_RESPONSE: u16 = 41;
pub const TEMPLATE_SERVICE_TERMINATION_POSITION: u16 = 42;
pub const TEMPLATE_CLUSTER_MEMBERS_EXTENDED_RESPONSE: u16 = 43;
pub const TEMPLATE_REQUEST_SERVICE_ACK: u16 = 108;

pub const TEMPLATE_CANVASS_POSITION: u16 = 50;
pub const TEMPLATE_REQUEST_VOTE: u16 = 51;
pub const TEMPLATE_VOTE: u16 = 52;
pub const TEMPLATE_NEW_LEADERSHIP_TERM: u16 = 53;
pub const TEMPLATE_APPEND_POSITION: u16 = 54;
pub const TEMPLATE_COMMIT_POSITION: u16 = 55;
pub const TEMPLATE_CATCHUP_POSITION: u16 = 56;
pub const TEMPLATE_STOP_CATCHUP: u16 = 57;

pub const TEMPLATE_ADD_PASSIVE_MEMBER: u16 = 70;
pub const TEMPLATE_CLUSTER_MEMBERS_CHANGE: u16 = 71;
pub const TEMPLATE_SNAPSHOT_RECORDING_QUERY: u16 = 72;
pub const TEMPLATE_SNAPSHOT_RECORDINGS: u16 = 73;
pub const TEMPLATE_JOIN_CLUSTER: u16 = 74;
pub const TEMPLATE_TERMINATION_POSITION: u16 = 75;
pub const TEMPLATE_TERMINATION_ACK: u16 = 76;
pub const TEMPLATE_BACKUP_QUERY: u16 = 77;
pub const TEMPLATE_BACKUP_RESPONSE: u16 = 78;
pub const TEMPLATE_HEARTBEAT_REQUEST: u16 = 79;
pub const TEMPLATE_HEARTBEAT_RESPONSE: u16 = 80;
pub const TEMPLATE_STANDBY_SNAPSHOT: u16 = 81;
/// Custom cluster extension message ID under `CLUSTER_SCHEMA_ID` (`111`) for programmatic transition triggers.
pub const TEMPLATE_TRANSITION_NODE: u16 = 200;

pub const CLUSTER_ACTION_FLAGS_DEFAULT: i32 = 0;
pub const CLUSTER_ACTION_FLAGS_STANDBY_SNAPSHOT: i32 = 1;

pub const TEMPLATE_SNAPSHOT_MARKER: u16 = 100;
pub const TEMPLATE_CLIENT_SESSION: u16 = 102;
pub const TEMPLATE_CLUSTER_SESSION: u16 = 103;
pub const TEMPLATE_TIMER: u16 = 104;
pub const TEMPLATE_CONSENSUS_MODULE: u16 = 105;
pub const TEMPLATE_CLUSTER_MEMBERS: u16 = 106;
pub const TEMPLATE_PENDING_MESSAGE_TRACKER: u16 = 107;

pub const TEMPLATE_MARK_FILE_HEADER: u16 = 200;
pub const TEMPLATE_NODE_STATE_HEADER: u16 = 300;
pub const TEMPLATE_CANDIDATE_TERM: u16 = 301;
pub const TEMPLATE_NODE_STATE_CLUSTER_MEMBERS: u16 = 303;
pub const TEMPLATE_NODE_STATE_FOOTER: u16 = 304;

// =========================================================================
// Enums
// =========================================================================

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventCode {
    Ok = 0,
    Error = 1,
    Redirect = 2,
    AuthenticationRejected = 3,
    Closed = 4,
}

impl EventCode {
    pub fn from_i32(v: i32) -> Result<Self> {
        match v {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Error),
            2 => Ok(Self::Redirect),
            3 => Ok(Self::AuthenticationRejected),
            4 => Ok(Self::Closed),
            _ => Err(ClusterError::Codec(format!("invalid EventCode: {v}"))),
        }
    }
}

pub const SERVICE_SESSION_ID_BASE: i64 = i64::MIN;

#[inline]
pub const fn is_service_session_id(session_id: i64) -> bool {
    session_id < 0
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    NullVal = i32::MIN,
    ClientAction = 0,
    ServiceAction = 1,
    Timeout = 2,
}

impl CloseReason {
    pub fn from_i32(v: i32) -> Result<Self> {
        match v {
            i32::MIN => Ok(Self::NullVal),
            0 => Ok(Self::ClientAction),
            1 => Ok(Self::ServiceAction),
            2 => Ok(Self::Timeout),
            _ => Err(ClusterError::Codec(format!("invalid CloseReason: {v}"))),
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterAction {
    Suspend = 0,
    Resume = 1,
    Snapshot = 2,
}

impl ClusterAction {
    pub fn from_i32(v: i32) -> Result<Self> {
        match v {
            0 => Ok(Self::Suspend),
            1 => Ok(Self::Resume),
            2 => Ok(Self::Snapshot),
            _ => Err(ClusterError::Codec(format!("invalid ClusterAction: {v}"))),
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotMark {
    Begin = 0,
    Section = 1,
    End = 2,
}

impl SnapshotMark {
    pub fn from_i32(v: i32) -> Result<Self> {
        match v {
            0 => Ok(Self::Begin),
            1 => Ok(Self::Section),
            2 => Ok(Self::End),
            _ => Err(ClusterError::Codec(format!("invalid SnapshotMark: {v}"))),
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeType {
    Join = 0,
    Quit = 1,
}

impl ChangeType {
    pub fn from_i32(v: i32) -> Result<Self> {
        match v {
            0 => Ok(Self::Join),
            1 => Ok(Self::Quit),
            _ => Err(ClusterError::Codec(format!("invalid ChangeType: {v}"))),
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterTimeUnit {
    Millis = 0,
    Micros = 1,
    Nanos = 2,
}

impl ClusterTimeUnit {
    pub fn from_i32(v: i32) -> Result<Self> {
        match v {
            0 => Ok(Self::Millis),
            1 => Ok(Self::Micros),
            2 => Ok(Self::Nanos),
            _ => Err(ClusterError::Codec(format!("invalid ClusterTimeUnit: {v}"))),
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminRequestType {
    Snapshot = 0,
}

impl AdminRequestType {
    pub fn from_i32(v: i32) -> Result<Self> {
        match v {
            0 => Ok(Self::Snapshot),
            _ => Err(ClusterError::Codec(format!(
                "invalid AdminRequestType: {v}"
            ))),
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminResponseCode {
    Ok = 0,
    Error = 1,
    UnauthorisedAccess = 2,
}

impl AdminResponseCode {
    pub fn from_i32(v: i32) -> Result<Self> {
        match v {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Error),
            2 => Ok(Self::UnauthorisedAccess),
            _ => Err(ClusterError::Codec(format!(
                "invalid AdminResponseCode: {v}"
            ))),
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterComponentType {
    Unknown = 0,
    ConsensusModule = 1,
    Container = 2,
    Backup = 3,
    Standby = 4,
}

impl ClusterComponentType {
    pub fn from_i32(v: i32) -> Result<Self> {
        match v {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::ConsensusModule),
            2 => Ok(Self::Container),
            3 => Ok(Self::Backup),
            4 => Ok(Self::Standby),
            _ => Err(ClusterError::Codec(format!(
                "invalid ClusterComponentType: {v}"
            ))),
        }
    }
}

// =========================================================================
// Low-level SBE wire helpers
// =========================================================================

#[inline]
fn get_u16(buf: &[u8], off: usize) -> Result<u16> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| ClusterError::Codec(format!("u16 offset overflow at {off}")))?;
    if end > buf.len() {
        return Err(ClusterError::Codec(format!("truncated u16 at {off}")));
    }
    Ok(u16::from_le_bytes([buf[off], buf[off + 1]]))
}

#[inline]
fn get_i32(buf: &[u8], off: usize) -> Result<i32> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| ClusterError::Codec(format!("i32 offset overflow at {off}")))?;
    if end > buf.len() {
        return Err(ClusterError::Codec(format!("truncated i32 at {off}")));
    }
    Ok(i32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

#[inline]
fn get_u32(buf: &[u8], off: usize) -> Result<u32> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| ClusterError::Codec(format!("u32 offset overflow at {off}")))?;
    if end > buf.len() {
        return Err(ClusterError::Codec(format!("truncated u32 at {off}")));
    }
    Ok(u32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

#[inline]
fn get_i64(buf: &[u8], off: usize) -> Result<i64> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| ClusterError::Codec(format!("i64 offset overflow at {off}")))?;
    if end > buf.len() {
        return Err(ClusterError::Codec(format!("truncated i64 at {off}")));
    }
    Ok(i64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ]))
}

#[inline]
fn get_u8(buf: &[u8], off: usize) -> Result<u8> {
    buf.get(off)
        .copied()
        .ok_or_else(|| ClusterError::Codec(format!("truncated u8 at {off}")))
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
fn put_bool(out: &mut Vec<u8>, v: bool) {
    put_i32(out, i32::from(v));
}

#[inline]
fn put_var_data(out: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).expect("cluster varData field exceeds u32::MAX");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
}

#[inline]
fn put_var_ascii(out: &mut Vec<u8>, s: &str) {
    put_var_data(out, s.as_bytes());
}

fn get_var_data(buf: &[u8], cursor: &mut usize) -> Result<Vec<u8>> {
    let len = get_u32(buf, *cursor)? as usize;
    let payload_off = cursor
        .checked_add(4)
        .ok_or_else(|| ClusterError::Codec("varData cursor overflow".into()))?;
    let end = payload_off
        .checked_add(len)
        .ok_or_else(|| ClusterError::Codec(format!("varData length overflow len={len}")))?;
    if end > buf.len() {
        return Err(ClusterError::Codec(format!(
            "truncated varData at {payload_off} len={len}"
        )));
    }
    let slice = buf[payload_off..end].to_vec();
    *cursor = end;
    Ok(slice)
}

fn get_var_ascii(buf: &[u8], cursor: &mut usize) -> Result<String> {
    let bytes = get_var_data(buf, cursor)?;
    String::from_utf8(bytes).map_err(|e| ClusterError::Codec(format!("invalid ASCII/UTF-8: {e}")))
}

#[inline]
fn begin_cluster_msg(out: &mut Vec<u8>, block_length: u16, template_id: u16) {
    out.clear();
    SbeMessageHeader {
        block_length,
        template_id,
        schema_id: CLUSTER_SCHEMA_ID,
        version: CLUSTER_SCHEMA_VERSION,
    }
    .encode_into(out);
}

#[inline]
fn check_schema_and_block(
    hdr: SbeMessageHeader,
    schema_id: u16,
    expected_template_id: u16,
    min_block_length: u16,
    buf_len: usize,
) -> Result<()> {
    if hdr.schema_id != schema_id {
        return Err(ClusterError::Codec(format!(
            "unexpected schemaId={}, expected={schema_id}",
            hdr.schema_id
        )));
    }
    if hdr.template_id != expected_template_id {
        return Err(ClusterError::Codec(format!(
            "unexpected templateId={}, expected={expected_template_id}",
            hdr.template_id
        )));
    }
    if hdr.block_length < min_block_length {
        return Err(ClusterError::Codec(format!(
            "truncated SBE blockLength={} for templateId={expected_template_id} (min {min_block_length})",
            hdr.block_length
        )));
    }
    let block_end = SBE_MESSAGE_HEADER_LENGTH
        .checked_add(hdr.block_length as usize)
        .ok_or_else(|| ClusterError::Codec("SBE blockLength overflow".into()))?;
    if buf_len < block_end {
        return Err(ClusterError::Codec(format!(
            "truncated SBE message len={buf_len} < header+blockLength={block_end} for templateId={expected_template_id}"
        )));
    }
    Ok(())
}

fn read_group_header(
    buf: &[u8],
    cur: &mut usize,
    min_block_len: usize,
    fixed_var_header_bytes: usize,
    group_name: &str,
) -> Result<(usize, usize)> {
    let block_len = get_u16(buf, *cur)? as usize;
    let count_off = cur
        .checked_add(2)
        .ok_or_else(|| ClusterError::Codec(format!("{group_name} cursor overflow")))?;
    let count = get_u16(buf, count_off)? as usize;
    *cur = cur
        .checked_add(4)
        .ok_or_else(|| ClusterError::Codec(format!("{group_name} header overflow")))?;
    if block_len < min_block_len {
        return Err(ClusterError::Codec(format!(
            "invalid {group_name} group block_length={block_len} (min {min_block_len})"
        )));
    }
    let min_entry_wire = block_len
        .checked_add(fixed_var_header_bytes)
        .ok_or_else(|| ClusterError::Codec(format!("{group_name} entry size overflow")))?;
    let remaining = buf.len().saturating_sub(*cur);
    if count
        .checked_mul(min_entry_wire)
        .is_none_or(|need| need > remaining)
    {
        return Err(ClusterError::Codec(format!(
            "truncated {group_name} group count={count} min_entry={min_entry_wire} remaining={remaining}"
        )));
    }
    Ok((block_len, count))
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
            return Err(ClusterError::Codec(format!(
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

// =========================================================================
// Session Protocol Messages (templates 1..=8)
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionMessageHeader {
    pub leadership_term_id: i64,
    pub cluster_session_id: i64,
    pub timestamp: i64,
}

impl SessionMessageHeader {
    pub const BLOCK_LENGTH: u16 = 24;

    #[inline]
    pub fn encode_header_bytes(&self) -> [u8; SESSION_HEADER_LENGTH] {
        let mut out = [0u8; SESSION_HEADER_LENGTH];
        out[0..2].copy_from_slice(&Self::BLOCK_LENGTH.to_le_bytes());
        out[2..4].copy_from_slice(&TEMPLATE_SESSION_MESSAGE_HEADER.to_le_bytes());
        out[4..6].copy_from_slice(&CLUSTER_SCHEMA_ID.to_le_bytes());
        out[6..8].copy_from_slice(&CLUSTER_SCHEMA_VERSION.to_le_bytes());
        out[8..16].copy_from_slice(&self.leadership_term_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.cluster_session_id.to_le_bytes());
        out[24..32].copy_from_slice(&self.timestamp.to_le_bytes());
        out
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(&self.encode_header_bytes());
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_SESSION_MESSAGE_HEADER,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        Ok(Self {
            leadership_term_id: get_i64(buf, 8)?,
            cluster_session_id: get_i64(buf, 16)?,
            timestamp: get_i64(buf, 24)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEvent {
    pub cluster_session_id: i64,
    pub correlation_id: i64,
    pub leadership_term_id: i64,
    pub leader_member_id: i32,
    pub code: EventCode,
    pub version: i32,
    pub leader_heartbeat_timeout_ns: i64,
    pub detail: String,
}

impl SessionEvent {
    pub const BLOCK_LENGTH: u16 = 44;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_SESSION_EVENT);
        put_i64(out, self.cluster_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.leadership_term_id);
        put_i32(out, self.leader_member_id);
        put_i32(out, self.code as i32);
        put_i32(out, self.version);
        put_i64(out, self.leader_heartbeat_timeout_ns);
        put_var_ascii(out, &self.detail);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(hdr, CLUSTER_SCHEMA_ID, TEMPLATE_SESSION_EVENT, 32, buf.len())?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let cluster_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let leadership_term_id = get_i64(root, 16)?;
        let leader_member_id = get_i32(root, 24)?;
        let code = EventCode::from_i32(get_i32(root, 28)?)?;
        let version = if hdr.version >= 6 && hdr.block_length >= 36 {
            get_i32(root, 32)?
        } else {
            0
        };
        let leader_heartbeat_timeout_ns = if hdr.version >= 13 && hdr.block_length >= 44 {
            get_i64(root, 36)?
        } else {
            0
        };
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let detail = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            cluster_session_id,
            correlation_id,
            leadership_term_id,
            leader_member_id,
            code,
            version,
            leader_heartbeat_timeout_ns,
            detail,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionConnectRequest {
    pub correlation_id: i64,
    pub response_stream_id: i32,
    pub version: i32,
    pub response_channel: String,
    pub encoded_credentials: Vec<u8>,
    pub client_info: String,
}

impl SessionConnectRequest {
    pub const BLOCK_LENGTH: u16 = 16;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_SESSION_CONNECT_REQUEST);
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
            CLUSTER_SCHEMA_ID,
            TEMPLATE_SESSION_CONNECT_REQUEST,
            12,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let correlation_id = get_i64(root, 0)?;
        let response_stream_id = get_i32(root, 8)?;
        let version = if hdr.version >= 2 && hdr.block_length >= 16 {
            get_i32(root, 12)?
        } else {
            0
        };
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let response_channel = get_var_ascii(buf, &mut cur)?;
        let encoded_credentials = get_var_data(buf, &mut cur)?;
        let client_info = if hdr.version >= 14 && cur.checked_add(4).is_some_and(|e| e <= buf.len()) {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionCloseRequest {
    pub leadership_term_id: i64,
    pub cluster_session_id: i64,
}

impl SessionCloseRequest {
    pub const BLOCK_LENGTH: u16 = 16;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_SESSION_CLOSE_REQUEST);
        put_i64(out, self.leadership_term_id);
        put_i64(out, self.cluster_session_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_SESSION_CLOSE_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            leadership_term_id: get_i64(root, 0)?,
            cluster_session_id: get_i64(root, 8)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionKeepAlive {
    pub leadership_term_id: i64,
    pub cluster_session_id: i64,
}

impl SessionKeepAlive {
    pub const BLOCK_LENGTH: u16 = 16;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_SESSION_KEEP_ALIVE);
        put_i64(out, self.leadership_term_id);
        put_i64(out, self.cluster_session_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_SESSION_KEEP_ALIVE,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            leadership_term_id: get_i64(root, 0)?,
            cluster_session_id: get_i64(root, 8)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLeaderEvent {
    pub leadership_term_id: i64,
    pub cluster_session_id: i64,
    pub leader_member_id: i32,
    pub ingress_endpoints: String,
}

impl NewLeaderEvent {
    pub const BLOCK_LENGTH: u16 = 20;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_NEW_LEADER_EVENT);
        put_i64(out, self.leadership_term_id);
        put_i64(out, self.cluster_session_id);
        put_i32(out, self.leader_member_id);
        put_var_ascii(out, &self.ingress_endpoints);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_NEW_LEADER_EVENT,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let leadership_term_id = get_i64(root, 0)?;
        let cluster_session_id = get_i64(root, 8)?;
        let leader_member_id = get_i32(root, 16)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let ingress_endpoints = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            leadership_term_id,
            cluster_session_id,
            leader_member_id,
            ingress_endpoints,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub correlation_id: i64,
    pub cluster_session_id: i64,
    pub encoded_challenge: Vec<u8>,
}

impl Challenge {
    pub const BLOCK_LENGTH: u16 = 16;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CHALLENGE);
        put_i64(out, self.correlation_id);
        put_i64(out, self.cluster_session_id);
        put_var_data(out, &self.encoded_challenge);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_CHALLENGE,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let correlation_id = get_i64(root, 0)?;
        let cluster_session_id = get_i64(root, 8)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let encoded_challenge = get_var_data(buf, &mut cur)?;
        Ok(Self {
            correlation_id,
            cluster_session_id,
            encoded_challenge,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeResponse {
    pub correlation_id: i64,
    pub cluster_session_id: i64,
    pub encoded_credentials: Vec<u8>,
}

impl ChallengeResponse {
    pub const BLOCK_LENGTH: u16 = 16;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CHALLENGE_RESPONSE);
        put_i64(out, self.correlation_id);
        put_i64(out, self.cluster_session_id);
        put_var_data(out, &self.encoded_credentials);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_CHALLENGE_RESPONSE,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let correlation_id = get_i64(root, 0)?;
        let cluster_session_id = get_i64(root, 8)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let encoded_credentials = get_var_data(buf, &mut cur)?;
        Ok(Self {
            correlation_id,
            cluster_session_id,
            encoded_credentials,
        })
    }
}

// =========================================================================
// Log Events (templates 20..=27)
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerEvent {
    pub leadership_term_id: i64,
    pub correlation_id: i64,
    pub timestamp: i64,
}

impl TimerEvent {
    pub const BLOCK_LENGTH: u16 = 24;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_TIMER_EVENT);
        put_i64(out, self.leadership_term_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.timestamp);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_TIMER_EVENT,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            leadership_term_id: get_i64(root, 0)?,
            correlation_id: get_i64(root, 8)?,
            timestamp: get_i64(root, 16)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionOpenEvent {
    pub leadership_term_id: i64,
    pub correlation_id: i64,
    pub cluster_session_id: i64,
    pub timestamp: i64,
    pub response_stream_id: i32,
    pub response_channel: String,
    pub encoded_principal: Vec<u8>,
}

impl SessionOpenEvent {
    pub const BLOCK_LENGTH: u16 = 36;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_SESSION_OPEN_EVENT);
        put_i64(out, self.leadership_term_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.cluster_session_id);
        put_i64(out, self.timestamp);
        put_i32(out, self.response_stream_id);
        put_var_ascii(out, &self.response_channel);
        put_var_data(out, &self.encoded_principal);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_SESSION_OPEN_EVENT,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let leadership_term_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let cluster_session_id = get_i64(root, 16)?;
        let timestamp = get_i64(root, 24)?;
        let response_stream_id = get_i32(root, 32)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let response_channel = get_var_ascii(buf, &mut cur)?;
        let encoded_principal = get_var_data(buf, &mut cur)?;
        Ok(Self {
            leadership_term_id,
            correlation_id,
            cluster_session_id,
            timestamp,
            response_stream_id,
            response_channel,
            encoded_principal,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionCloseEvent {
    pub leadership_term_id: i64,
    pub cluster_session_id: i64,
    pub timestamp: i64,
    pub close_reason: CloseReason,
}

impl SessionCloseEvent {
    pub const BLOCK_LENGTH: u16 = 28;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_SESSION_CLOSE_EVENT);
        put_i64(out, self.leadership_term_id);
        put_i64(out, self.cluster_session_id);
        put_i64(out, self.timestamp);
        put_i32(out, self.close_reason as i32);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_SESSION_CLOSE_EVENT,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            leadership_term_id: get_i64(root, 0)?,
            cluster_session_id: get_i64(root, 8)?,
            timestamp: get_i64(root, 16)?,
            close_reason: CloseReason::from_i32(get_i32(root, 24)?)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterActionRequest {
    pub leadership_term_id: i64,
    pub log_position: i64,
    pub timestamp: i64,
    pub action: ClusterAction,
    pub flags: i32,
    pub term_base_log_position: i64,
}

impl ClusterActionRequest {
    pub const BLOCK_LENGTH: u16 = 40;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CLUSTER_ACTION_REQUEST);
        put_i64(out, self.leadership_term_id);
        put_i64(out, self.log_position);
        put_i64(out, self.timestamp);
        put_i32(out, self.action as i32);
        put_i32(out, self.flags);
        put_i64(out, self.term_base_log_position);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_CLUSTER_ACTION_REQUEST,
            28,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            leadership_term_id: get_i64(root, 0)?,
            log_position: get_i64(root, 8)?,
            timestamp: get_i64(root, 16)?,
            action: ClusterAction::from_i32(get_i32(root, 24)?)?,
            flags: if hdr.version >= 11 && hdr.block_length >= 32 {
                get_i32(root, 28)?
            } else {
                0
            },
            term_base_log_position: if hdr.version >= 18 && hdr.block_length >= 40 {
                get_i64(root, 32)?
            } else {
                -1
            },
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewLeadershipTermEvent {
    pub leadership_term_id: i64,
    pub log_position: i64,
    pub timestamp: i64,
    pub term_base_log_position: i64,
    pub leader_member_id: i32,
    pub log_session_id: i32,
    pub time_unit: ClusterTimeUnit,
    pub app_version: i32,
}

impl NewLeadershipTermEvent {
    pub const BLOCK_LENGTH: u16 = 48;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(
            out,
            Self::BLOCK_LENGTH,
            TEMPLATE_NEW_LEADERSHIP_TERM_EVENT,
        );
        put_i64(out, self.leadership_term_id);
        put_i64(out, self.log_position);
        put_i64(out, self.timestamp);
        put_i64(out, self.term_base_log_position);
        put_i32(out, self.leader_member_id);
        put_i32(out, self.log_session_id);
        put_i32(out, self.time_unit as i32);
        put_i32(out, self.app_version);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_NEW_LEADERSHIP_TERM_EVENT,
            40,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let time_unit = if hdr.version >= 4 && hdr.block_length >= 44 {
            ClusterTimeUnit::from_i32(get_i32(root, 40)?)?
        } else {
            ClusterTimeUnit::Millis
        };
        let app_version = if hdr.version >= 4 && hdr.block_length >= 48 {
            get_i32(root, 44)?
        } else {
            0
        };
        Ok(Self {
            leadership_term_id: get_i64(root, 0)?,
            log_position: get_i64(root, 8)?,
            timestamp: get_i64(root, 16)?,
            term_base_log_position: get_i64(root, 24)?,
            leader_member_id: get_i32(root, 32)?,
            log_session_id: get_i32(root, 36)?,
            time_unit,
            app_version,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberStatusEntry {
    pub leadership_term_id: i64,
    pub log_position: i64,
    pub time_of_last_append_ns: i64,
    pub member_id: i32,
    pub ingress_endpoint: String,
    pub consensus_endpoint: String,
    pub log_endpoint: String,
    pub catchup_endpoint: String,
    pub archive_endpoint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterMembersExtendedResponse {
    pub correlation_id: i64,
    pub current_time_ns: i64,
    pub leader_member_id: i32,
    pub member_id: i32,
    pub active_members: Vec<MemberStatusEntry>,
    pub passive_members: Vec<MemberStatusEntry>,
}

impl ClusterMembersExtendedResponse {
    pub const BLOCK_LENGTH: u16 = 24;
    const ENTRY_BLOCK_LENGTH: u16 = 28;

    fn encode_group(out: &mut Vec<u8>, members: &[MemberStatusEntry]) {
        let count = u16::try_from(members.len()).expect("cluster member group exceeds u16::MAX");
        out.extend_from_slice(&Self::ENTRY_BLOCK_LENGTH.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for m in members {
            put_i64(out, m.leadership_term_id);
            put_i64(out, m.log_position);
            put_i64(out, m.time_of_last_append_ns);
            put_i32(out, m.member_id);
            put_var_ascii(out, &m.ingress_endpoint);
            put_var_ascii(out, &m.consensus_endpoint);
            put_var_ascii(out, &m.log_endpoint);
            put_var_ascii(out, &m.catchup_endpoint);
            put_var_ascii(out, &m.archive_endpoint);
        }
    }

    fn decode_group(buf: &[u8], cur: &mut usize) -> Result<Vec<MemberStatusEntry>> {
        let (block_len, count) = read_group_header(
            buf,
            cur,
            Self::ENTRY_BLOCK_LENGTH as usize,
            20,
            "MemberStatusEntry",
        )?;
        let mut out = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            let entry_end = cur
                .checked_add(block_len)
                .ok_or_else(|| ClusterError::Codec("MemberStatusEntry offset overflow".into()))?;
            if entry_end > buf.len() {
                return Err(ClusterError::Codec("truncated MemberStatusEntry".into()));
            }
            let b = &buf[*cur..entry_end];
            *cur = entry_end;
            out.push(MemberStatusEntry {
                leadership_term_id: get_i64(b, 0)?,
                log_position: get_i64(b, 8)?,
                time_of_last_append_ns: get_i64(b, 16)?,
                member_id: get_i32(b, 24)?,
                ingress_endpoint: get_var_ascii(buf, cur)?,
                consensus_endpoint: get_var_ascii(buf, cur)?,
                log_endpoint: get_var_ascii(buf, cur)?,
                catchup_endpoint: get_var_ascii(buf, cur)?,
                archive_endpoint: get_var_ascii(buf, cur)?,
            });
        }
        Ok(out)
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(
            out,
            Self::BLOCK_LENGTH,
            TEMPLATE_CLUSTER_MEMBERS_EXTENDED_RESPONSE,
        );
        put_i64(out, self.correlation_id);
        put_i64(out, self.current_time_ns);
        put_i32(out, self.leader_member_id);
        put_i32(out, self.member_id);
        Self::encode_group(out, &self.active_members);
        Self::encode_group(out, &self.passive_members);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_CLUSTER_MEMBERS_EXTENDED_RESPONSE,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let correlation_id = get_i64(root, 0)?;
        let current_time_ns = get_i64(root, 8)?;
        let leader_member_id = get_i32(root, 16)?;
        let member_id = get_i32(root, 20)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let active_members = Self::decode_group(buf, &mut cur)?;
        let passive_members = Self::decode_group(buf, &mut cur)?;
        Ok(Self {
            correlation_id,
            current_time_ns,
            leader_member_id,
            member_id,
            active_members,
            passive_members,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipChangeEvent {
    pub leadership_term_id: i64,
    pub log_position: i64,
    pub timestamp: i64,
    pub leader_member_id: i32,
    pub cluster_size: i32,
    pub change_type: ChangeType,
    pub member_id: i32,
    pub cluster_members: String,
}

impl MembershipChangeEvent {
    pub const BLOCK_LENGTH: u16 = 40;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_MEMBERSHIP_CHANGE_EVENT);
        put_i64(out, self.leadership_term_id);
        put_i64(out, self.log_position);
        put_i64(out, self.timestamp);
        put_i32(out, self.leader_member_id);
        put_i32(out, self.cluster_size);
        put_i32(out, self.change_type as i32);
        put_i32(out, self.member_id);
        put_var_ascii(out, &self.cluster_members);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_MEMBERSHIP_CHANGE_EVENT,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let leadership_term_id = get_i64(root, 0)?;
        let log_position = get_i64(root, 8)?;
        let timestamp = get_i64(root, 16)?;
        let leader_member_id = get_i32(root, 24)?;
        let cluster_size = get_i32(root, 28)?;
        let change_type = ChangeType::from_i32(get_i32(root, 32)?)?;
        let member_id = get_i32(root, 36)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let cluster_members = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            leadership_term_id,
            log_position,
            timestamp,
            leader_member_id,
            cluster_size,
            change_type,
            member_id,
            cluster_members,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRequest {
    pub leadership_term_id: i64,
    pub cluster_session_id: i64,
    pub correlation_id: i64,
    pub request_type: AdminRequestType,
    pub payload: Vec<u8>,
}

impl AdminRequest {
    pub const BLOCK_LENGTH: u16 = 28;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_ADMIN_REQUEST);
        put_i64(out, self.leadership_term_id);
        put_i64(out, self.cluster_session_id);
        put_i64(out, self.correlation_id);
        put_i32(out, self.request_type as i32);
        put_var_data(out, &self.payload);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_ADMIN_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let leadership_term_id = get_i64(root, 0)?;
        let cluster_session_id = get_i64(root, 8)?;
        let correlation_id = get_i64(root, 16)?;
        let request_type = AdminRequestType::from_i32(get_i32(root, 24)?)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let payload = get_var_data(buf, &mut cur)?;
        Ok(Self {
            leadership_term_id,
            cluster_session_id,
            correlation_id,
            request_type,
            payload,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminResponse {
    pub cluster_session_id: i64,
    pub correlation_id: i64,
    pub request_type: AdminRequestType,
    pub response_code: AdminResponseCode,
    pub message: String,
    pub payload: Vec<u8>,
}

impl AdminResponse {
    pub const BLOCK_LENGTH: u16 = 24;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_ADMIN_RESPONSE);
        put_i64(out, self.cluster_session_id);
        put_i64(out, self.correlation_id);
        put_i32(out, self.request_type as i32);
        put_i32(out, self.response_code as i32);
        put_var_ascii(out, &self.message);
        put_var_data(out, &self.payload);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_ADMIN_RESPONSE,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let cluster_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let request_type = AdminRequestType::from_i32(get_i32(root, 16)?)?;
        let response_code = AdminResponseCode::from_i32(get_i32(root, 20)?)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let message = get_var_ascii(buf, &mut cur)?;
        let payload = get_var_data(buf, &mut cur)?;
        Ok(Self {
            cluster_session_id,
            correlation_id,
            request_type,
            response_code,
            message,
            payload,
        })
    }
}

// =========================================================================
// Service <-> ConsensusModule Control Messages (templates 30..=43, 108)
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloseSession {
    pub cluster_session_id: i64,
}

impl CloseSession {
    pub const BLOCK_LENGTH: u16 = 8;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CLOSE_SESSION);
        put_i64(out, self.cluster_session_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_CLOSE_SESSION,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        Ok(Self {
            cluster_session_id: get_i64(buf, SBE_MESSAGE_HEADER_LENGTH)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduleTimer {
    pub correlation_id: i64,
    pub deadline: i64,
}

impl ScheduleTimer {
    pub const BLOCK_LENGTH: u16 = 16;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_SCHEDULE_TIMER);
        put_i64(out, self.correlation_id);
        put_i64(out, self.deadline);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_SCHEDULE_TIMER,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            correlation_id: get_i64(root, 0)?,
            deadline: get_i64(root, 8)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CancelTimer {
    pub correlation_id: i64,
}

impl CancelTimer {
    pub const BLOCK_LENGTH: u16 = 8;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CANCEL_TIMER);
        put_i64(out, self.correlation_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_CANCEL_TIMER,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        Ok(Self {
            correlation_id: get_i64(buf, SBE_MESSAGE_HEADER_LENGTH)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceAck {
    pub log_position: i64,
    pub timestamp: i64,
    pub ack_id: i64,
    pub relevant_id: i64,
    pub service_id: i32,
}

impl ServiceAck {
    pub const BLOCK_LENGTH: u16 = 36;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_SERVICE_ACK);
        put_i64(out, self.log_position);
        put_i64(out, self.timestamp);
        put_i64(out, self.ack_id);
        put_i64(out, self.relevant_id);
        put_i32(out, self.service_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_SERVICE_ACK,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            log_position: get_i64(root, 0)?,
            timestamp: get_i64(root, 8)?,
            ack_id: get_i64(root, 16)?,
            relevant_id: get_i64(root, 24)?,
            service_id: get_i32(root, 32)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterMembersQuery {
    pub correlation_id: i64,
    pub extended: bool,
}

impl ClusterMembersQuery {
    pub const BLOCK_LENGTH: u16 = 12;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CLUSTER_MEMBERS_QUERY);
        put_i64(out, self.correlation_id);
        put_bool(out, self.extended);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_CLUSTER_MEMBERS_QUERY,
            8,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            correlation_id: get_i64(root, 0)?,
            extended: if hdr.version >= 5 && hdr.block_length >= 12 {
                get_i32(root, 8)? != 0
            } else {
                false
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinLog {
    pub log_position: i64,
    pub max_log_position: i64,
    pub member_id: i32,
    pub log_session_id: i32,
    pub log_stream_id: i32,
    pub is_startup: bool,
    pub role: i32,
    pub is_standby: bool,
    pub log_channel: String,
}

impl JoinLog {
    pub const BLOCK_LENGTH: u16 = 40;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_JOIN_LOG);
        put_i64(out, self.log_position);
        put_i64(out, self.max_log_position);
        put_i32(out, self.member_id);
        put_i32(out, self.log_session_id);
        put_i32(out, self.log_stream_id);
        put_bool(out, self.is_startup);
        put_i32(out, self.role);
        put_bool(out, self.is_standby);
        put_var_ascii(out, &self.log_channel);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(hdr, CLUSTER_SCHEMA_ID, TEMPLATE_JOIN_LOG, 36, buf.len())?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let log_position = get_i64(root, 0)?;
        let max_log_position = get_i64(root, 8)?;
        let member_id = get_i32(root, 16)?;
        let log_session_id = get_i32(root, 20)?;
        let log_stream_id = get_i32(root, 24)?;
        let is_startup = get_i32(root, 28)? != 0;
        let role = get_i32(root, 32)?;
        let is_standby = if hdr.version >= 16 && hdr.block_length >= 40 {
            get_i32(root, 36)? != 0
        } else {
            false
        };
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let log_channel = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            log_position,
            max_log_position,
            member_id,
            log_session_id,
            log_stream_id,
            is_startup,
            role,
            is_standby,
            log_channel,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterMembersResponse {
    pub correlation_id: i64,
    pub leader_member_id: i32,
    pub active_members: String,
    pub passive_followers: String,
}

impl ClusterMembersResponse {
    pub const BLOCK_LENGTH: u16 = 12;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CLUSTER_MEMBERS_RESPONSE);
        put_i64(out, self.correlation_id);
        put_i32(out, self.leader_member_id);
        put_var_ascii(out, &self.active_members);
        put_var_ascii(out, &self.passive_followers);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_CLUSTER_MEMBERS_RESPONSE,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let correlation_id = get_i64(root, 0)?;
        let leader_member_id = get_i32(root, 8)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let active_members = get_var_ascii(buf, &mut cur)?;
        let passive_followers = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            correlation_id,
            leader_member_id,
            active_members,
            passive_followers,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceTerminationPosition {
    pub log_position: i64,
    pub ack_required: bool,
}

impl ServiceTerminationPosition {
    pub const BLOCK_LENGTH: u16 = 12;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(
            out,
            Self::BLOCK_LENGTH,
            TEMPLATE_SERVICE_TERMINATION_POSITION,
        );
        put_i64(out, self.log_position);
        put_bool(out, self.ack_required);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_SERVICE_TERMINATION_POSITION,
            8,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            log_position: get_i64(root, 0)?,
            ack_required: if hdr.version >= 17 && hdr.block_length >= 12 {
                get_i32(root, 8)? != 0
            } else {
                true
            },
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestServiceAck {
    pub log_position: i64,
}

impl RequestServiceAck {
    pub const BLOCK_LENGTH: u16 = 8;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_REQUEST_SERVICE_ACK);
        put_i64(out, self.log_position);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_REQUEST_SERVICE_ACK,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        Ok(Self {
            log_position: get_i64(buf, SBE_MESSAGE_HEADER_LENGTH)?,
        })
    }
}

// =========================================================================
// Cluster Consensus Protocol Messages (templates 50..=57, 75..=81)
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanvassPosition {
    pub log_leadership_term_id: i64,
    pub log_position: i64,
    pub leadership_term_id: i64,
    pub follower_member_id: i32,
    pub protocol_version: i32,
}

impl CanvassPosition {
    pub const BLOCK_LENGTH: u16 = 32;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CANVASS_POSITION);
        put_i64(out, self.log_leadership_term_id);
        put_i64(out, self.log_position);
        put_i64(out, self.leadership_term_id);
        put_i32(out, self.follower_member_id);
        put_i32(out, self.protocol_version);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_CANVASS_POSITION,
            28,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            log_leadership_term_id: get_i64(root, 0)?,
            log_position: get_i64(root, 8)?,
            leadership_term_id: get_i64(root, 16)?,
            follower_member_id: get_i32(root, 24)?,
            protocol_version: if hdr.version >= 9 && hdr.block_length >= 32 {
                get_i32(root, 28)?
            } else {
                0
            },
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestVote {
    pub log_leadership_term_id: i64,
    pub log_position: i64,
    pub candidate_term_id: i64,
    pub candidate_member_id: i32,
    pub protocol_version: i32,
}

impl RequestVote {
    pub const BLOCK_LENGTH: u16 = 32;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_REQUEST_VOTE);
        put_i64(out, self.log_leadership_term_id);
        put_i64(out, self.log_position);
        put_i64(out, self.candidate_term_id);
        put_i32(out, self.candidate_member_id);
        put_i32(out, self.protocol_version);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_REQUEST_VOTE,
            28,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            log_leadership_term_id: get_i64(root, 0)?,
            log_position: get_i64(root, 8)?,
            candidate_term_id: get_i64(root, 16)?,
            candidate_member_id: get_i32(root, 24)?,
            protocol_version: if hdr.version >= 9 && hdr.block_length >= 32 {
                get_i32(root, 28)?
            } else {
                0
            },
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vote {
    pub candidate_term_id: i64,
    pub log_leadership_term_id: i64,
    pub log_position: i64,
    pub candidate_member_id: i32,
    pub follower_member_id: i32,
    pub vote: bool,
}

impl Vote {
    pub const BLOCK_LENGTH: u16 = 36;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_VOTE);
        put_i64(out, self.candidate_term_id);
        put_i64(out, self.log_leadership_term_id);
        put_i64(out, self.log_position);
        put_i32(out, self.candidate_member_id);
        put_i32(out, self.follower_member_id);
        put_bool(out, self.vote);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_VOTE,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            candidate_term_id: get_i64(root, 0)?,
            log_leadership_term_id: get_i64(root, 8)?,
            log_position: get_i64(root, 16)?,
            candidate_member_id: get_i32(root, 24)?,
            follower_member_id: get_i32(root, 28)?,
            vote: get_i32(root, 32)? != 0,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewLeadershipTerm {
    pub log_leadership_term_id: i64,
    pub next_leadership_term_id: i64,
    pub next_term_base_log_position: i64,
    pub next_log_position: i64,
    pub leadership_term_id: i64,
    pub term_base_log_position: i64,
    pub log_position: i64,
    pub leader_recording_id: i64,
    pub timestamp: i64,
    pub leader_member_id: i32,
    pub log_session_id: i32,
    pub app_version: i32,
    pub is_startup: bool,
    pub commit_position: i64,
}

impl NewLeadershipTerm {
    pub const BLOCK_LENGTH: u16 = 96;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_NEW_LEADERSHIP_TERM);
        put_i64(out, self.log_leadership_term_id);
        put_i64(out, self.next_leadership_term_id);
        put_i64(out, self.next_term_base_log_position);
        put_i64(out, self.next_log_position);
        put_i64(out, self.leadership_term_id);
        put_i64(out, self.term_base_log_position);
        put_i64(out, self.log_position);
        put_i64(out, self.leader_recording_id);
        put_i64(out, self.timestamp);
        put_i32(out, self.leader_member_id);
        put_i32(out, self.log_session_id);
        put_i32(out, self.app_version);
        put_bool(out, self.is_startup);
        put_i64(out, self.commit_position);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_NEW_LEADERSHIP_TERM,
            88,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            log_leadership_term_id: get_i64(root, 0)?,
            next_leadership_term_id: get_i64(root, 8)?,
            next_term_base_log_position: get_i64(root, 16)?,
            next_log_position: get_i64(root, 24)?,
            leadership_term_id: get_i64(root, 32)?,
            term_base_log_position: get_i64(root, 40)?,
            log_position: get_i64(root, 48)?,
            leader_recording_id: get_i64(root, 56)?,
            timestamp: get_i64(root, 64)?,
            leader_member_id: get_i32(root, 72)?,
            log_session_id: get_i32(root, 76)?,
            app_version: get_i32(root, 80)?,
            is_startup: get_i32(root, 84)? != 0,
            commit_position: if hdr.version >= 15 && hdr.block_length >= 96 {
                get_i64(root, 88)?
            } else {
                get_i64(root, 48)?
            },
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendPosition {
    pub leadership_term_id: i64,
    pub log_position: i64,
    pub follower_member_id: i32,
    pub flags: u8,
}

impl AppendPosition {
    pub const BLOCK_LENGTH: u16 = 21;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_APPEND_POSITION);
        put_i64(out, self.leadership_term_id);
        put_i64(out, self.log_position);
        put_i32(out, self.follower_member_id);
        out.push(self.flags);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_APPEND_POSITION,
            20,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let flags = if hdr.version >= 8 && hdr.block_length >= 21 {
            get_u8(root, 20)?
        } else {
            0
        };
        Ok(Self {
            leadership_term_id: get_i64(root, 0)?,
            log_position: get_i64(root, 8)?,
            follower_member_id: get_i32(root, 16)?,
            flags,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitPosition {
    pub leadership_term_id: i64,
    pub log_position: i64,
    pub leader_member_id: i32,
}

impl CommitPosition {
    pub const BLOCK_LENGTH: u16 = 20;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_COMMIT_POSITION);
        put_i64(out, self.leadership_term_id);
        put_i64(out, self.log_position);
        put_i32(out, self.leader_member_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_COMMIT_POSITION,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            leadership_term_id: get_i64(root, 0)?,
            log_position: get_i64(root, 8)?,
            leader_member_id: get_i32(root, 16)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatchupPosition {
    pub leadership_term_id: i64,
    pub log_position: i64,
    pub follower_member_id: i32,
    pub catchup_endpoint: String,
}

impl CatchupPosition {
    pub const BLOCK_LENGTH: u16 = 20;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CATCHUP_POSITION);
        put_i64(out, self.leadership_term_id);
        put_i64(out, self.log_position);
        put_i32(out, self.follower_member_id);
        put_var_ascii(out, &self.catchup_endpoint);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_CATCHUP_POSITION,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let leadership_term_id = get_i64(root, 0)?;
        let log_position = get_i64(root, 8)?;
        let follower_member_id = get_i32(root, 16)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let catchup_endpoint = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            leadership_term_id,
            log_position,
            follower_member_id,
            catchup_endpoint,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopCatchup {
    pub leadership_term_id: i64,
    pub follower_member_id: i32,
}

impl StopCatchup {
    pub const BLOCK_LENGTH: u16 = 12;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_STOP_CATCHUP);
        put_i64(out, self.leadership_term_id);
        put_i32(out, self.follower_member_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_STOP_CATCHUP,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            leadership_term_id: get_i64(root, 0)?,
            follower_member_id: get_i32(root, 8)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminationPosition {
    pub leadership_term_id: i64,
    pub log_position: i64,
}

impl TerminationPosition {
    pub const BLOCK_LENGTH: u16 = 16;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_TERMINATION_POSITION);
        put_i64(out, self.leadership_term_id);
        put_i64(out, self.log_position);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_TERMINATION_POSITION,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            leadership_term_id: get_i64(root, 0)?,
            log_position: get_i64(root, 8)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminationAck {
    pub leadership_term_id: i64,
    pub log_position: i64,
    pub member_id: i32,
}

impl TerminationAck {
    pub const BLOCK_LENGTH: u16 = 20;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_TERMINATION_ACK);
        put_i64(out, self.leadership_term_id);
        put_i64(out, self.log_position);
        put_i32(out, self.member_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_TERMINATION_ACK,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            leadership_term_id: get_i64(root, 0)?,
            log_position: get_i64(root, 8)?,
            member_id: get_i32(root, 16)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupQuery {
    pub correlation_id: i64,
    pub response_stream_id: i32,
    pub version: i32,
    pub log_position: i64,
    pub response_channel: String,
    pub encoded_credentials: Vec<u8>,
}

impl BackupQuery {
    pub const BLOCK_LENGTH: u16 = 24;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_BACKUP_QUERY);
        put_i64(out, self.correlation_id);
        put_i32(out, self.response_stream_id);
        put_i32(out, self.version);
        put_i64(out, self.log_position);
        put_var_ascii(out, &self.response_channel);
        put_var_data(out, &self.encoded_credentials);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_BACKUP_QUERY,
            12,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let correlation_id = get_i64(root, 0)?;
        let response_stream_id = get_i32(root, 8)?;
        let version = if hdr.version >= 2 && hdr.block_length >= 16 {
            get_i32(root, 12)?
        } else {
            0
        };
        let log_position = if hdr.version >= 16 && hdr.block_length >= 24 {
            get_i64(root, 16)?
        } else {
            -1
        };
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let response_channel = get_var_ascii(buf, &mut cur)?;
        let encoded_credentials = get_var_data(buf, &mut cur)?;
        Ok(Self {
            correlation_id,
            response_stream_id,
            version,
            log_position,
            response_channel,
            encoded_credentials,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupSnapshotEntry {
    pub recording_id: i64,
    pub leadership_term_id: i64,
    pub term_base_log_position: i64,
    pub log_position: i64,
    pub timestamp: i64,
    pub service_id: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupResponse {
    pub correlation_id: i64,
    pub log_recording_id: i64,
    pub log_leadership_term_id: i64,
    pub log_term_base_log_position: i64,
    pub last_leadership_term_id: i64,
    pub last_term_base_log_position: i64,
    pub commit_position_counter_id: i32,
    pub leader_member_id: i32,
    pub member_id: i32,
    pub snapshots: Vec<BackupSnapshotEntry>,
    pub cluster_members: String,
}

impl BackupResponse {
    pub const BLOCK_LENGTH: u16 = 60;
    const GROUP_BLOCK_LENGTH: u16 = 44;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_BACKUP_RESPONSE);
        put_i64(out, self.correlation_id);
        put_i64(out, self.log_recording_id);
        put_i64(out, self.log_leadership_term_id);
        put_i64(out, self.log_term_base_log_position);
        put_i64(out, self.last_leadership_term_id);
        put_i64(out, self.last_term_base_log_position);
        put_i32(out, self.commit_position_counter_id);
        put_i32(out, self.leader_member_id);
        put_i32(out, self.member_id);

        let snap_count =
            u16::try_from(self.snapshots.len()).expect("BackupResponse snapshots exceed u16::MAX");
        out.extend_from_slice(&Self::GROUP_BLOCK_LENGTH.to_le_bytes());
        out.extend_from_slice(&snap_count.to_le_bytes());
        for s in &self.snapshots {
            put_i64(out, s.recording_id);
            put_i64(out, s.leadership_term_id);
            put_i64(out, s.term_base_log_position);
            put_i64(out, s.log_position);
            put_i64(out, s.timestamp);
            put_i32(out, s.service_id);
        }

        put_var_ascii(out, &self.cluster_members);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_BACKUP_RESPONSE,
            56,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let correlation_id = get_i64(root, 0)?;
        let log_recording_id = get_i64(root, 8)?;
        let log_leadership_term_id = get_i64(root, 16)?;
        let log_term_base_log_position = get_i64(root, 24)?;
        let last_leadership_term_id = get_i64(root, 32)?;
        let last_term_base_log_position = get_i64(root, 40)?;
        let commit_position_counter_id = get_i32(root, 48)?;
        let leader_member_id = get_i32(root, 52)?;
        let member_id = if hdr.version >= 10 && hdr.block_length >= 60 {
            get_i32(root, 56)?
        } else {
            -1
        };

        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let (grp_block_len, grp_count) = read_group_header(
            buf,
            &mut cur,
            Self::GROUP_BLOCK_LENGTH as usize,
            0,
            "BackupResponse",
        )?;

        let mut snapshots = Vec::with_capacity(grp_count.min(256));
        for _ in 0..grp_count {
            let entry_end = cur
                .checked_add(grp_block_len)
                .ok_or_else(|| ClusterError::Codec("BackupResponse group offset overflow".into()))?;
            if entry_end > buf.len() {
                return Err(ClusterError::Codec("truncated BackupResponse group".into()));
            }
            let entry = &buf[cur..entry_end];
            snapshots.push(BackupSnapshotEntry {
                recording_id: get_i64(entry, 0)?,
                leadership_term_id: get_i64(entry, 8)?,
                term_base_log_position: get_i64(entry, 16)?,
                log_position: get_i64(entry, 24)?,
                timestamp: get_i64(entry, 32)?,
                service_id: get_i32(entry, 40)?,
            });
            cur = entry_end;
        }
        let cluster_members = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            correlation_id,
            log_recording_id,
            log_leadership_term_id,
            log_term_base_log_position,
            last_leadership_term_id,
            last_term_base_log_position,
            commit_position_counter_id,
            leader_member_id,
            member_id,
            snapshots,
            cluster_members,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatRequest {
    pub correlation_id: i64,
    pub response_stream_id: i32,
    pub response_channel: String,
    pub encoded_credentials: Vec<u8>,
}

impl HeartbeatRequest {
    pub const BLOCK_LENGTH: u16 = 12;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_HEARTBEAT_REQUEST);
        put_i64(out, self.correlation_id);
        put_i32(out, self.response_stream_id);
        put_var_ascii(out, &self.response_channel);
        put_var_data(out, &self.encoded_credentials);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_HEARTBEAT_REQUEST,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let correlation_id = get_i64(root, 0)?;
        let response_stream_id = get_i32(root, 8)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let response_channel = get_var_ascii(buf, &mut cur)?;
        let encoded_credentials = get_var_data(buf, &mut cur)?;
        Ok(Self {
            correlation_id,
            response_stream_id,
            response_channel,
            encoded_credentials,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeartbeatResponse {
    pub correlation_id: i64,
}

impl HeartbeatResponse {
    pub const BLOCK_LENGTH: u16 = 8;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_HEARTBEAT_RESPONSE);
        put_i64(out, self.correlation_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_HEARTBEAT_RESPONSE,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        Ok(Self {
            correlation_id: get_i64(buf, SBE_MESSAGE_HEADER_LENGTH)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandbySnapshotEntry {
    pub recording_id: i64,
    pub leadership_term_id: i64,
    pub term_base_log_position: i64,
    pub log_position: i64,
    pub timestamp: i64,
    pub service_id: i32,
    pub archive_endpoint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandbySnapshot {
    pub correlation_id: i64,
    pub version: i32,
    pub response_stream_id: i32,
    pub snapshots: Vec<StandbySnapshotEntry>,
    pub response_channel: String,
    pub encoded_credentials: Vec<u8>,
}

impl StandbySnapshot {
    pub const BLOCK_LENGTH: u16 = 16;
    const GROUP_BLOCK_LENGTH: u16 = 44;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_STANDBY_SNAPSHOT);
        put_i64(out, self.correlation_id);
        put_i32(out, self.version);
        put_i32(out, self.response_stream_id);

        let snap_count =
            u16::try_from(self.snapshots.len()).expect("StandbySnapshot snapshots exceed u16::MAX");
        out.extend_from_slice(&Self::GROUP_BLOCK_LENGTH.to_le_bytes());
        out.extend_from_slice(&snap_count.to_le_bytes());
        for s in &self.snapshots {
            put_i64(out, s.recording_id);
            put_i64(out, s.leadership_term_id);
            put_i64(out, s.term_base_log_position);
            put_i64(out, s.log_position);
            put_i64(out, s.timestamp);
            put_i32(out, s.service_id);
            put_var_ascii(out, &s.archive_endpoint);
        }

        put_var_ascii(out, &self.response_channel);
        put_var_data(out, &self.encoded_credentials);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_STANDBY_SNAPSHOT,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let correlation_id = get_i64(root, 0)?;
        let version = get_i32(root, 8)?;
        let response_stream_id = get_i32(root, 12)?;

        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let (grp_block_len, grp_count) = read_group_header(
            buf,
            &mut cur,
            Self::GROUP_BLOCK_LENGTH as usize,
            4,
            "StandbySnapshot",
        )?;

        let mut snapshots = Vec::with_capacity(grp_count.min(256));
        for _ in 0..grp_count {
            let entry_end = cur
                .checked_add(grp_block_len)
                .ok_or_else(|| ClusterError::Codec("StandbySnapshot group offset overflow".into()))?;
            if entry_end > buf.len() {
                return Err(ClusterError::Codec("truncated StandbySnapshot group".into()));
            }
            let entry = &buf[cur..entry_end];
            let recording_id = get_i64(entry, 0)?;
            let leadership_term_id = get_i64(entry, 8)?;
            let term_base_log_position = get_i64(entry, 16)?;
            let log_position = get_i64(entry, 24)?;
            let timestamp = get_i64(entry, 32)?;
            let service_id = get_i32(entry, 40)?;
            cur = entry_end;
            let archive_endpoint = get_var_ascii(buf, &mut cur)?;
            snapshots.push(StandbySnapshotEntry {
                recording_id,
                leadership_term_id,
                term_base_log_position,
                log_position,
                timestamp,
                service_id,
                archive_endpoint,
            });
        }

        let response_channel = get_var_ascii(buf, &mut cur)?;
        let encoded_credentials = get_var_data(buf, &mut cur)?;
        Ok(Self {
            correlation_id,
            version,
            response_stream_id,
            snapshots,
            response_channel,
            encoded_credentials,
        })
    }
}

/// Programmatic command triggering standby-to-consensus transition (`member_id == NULL_VALUE` for new cluster).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionNode {
    pub correlation_id: i64,
    pub member_id: i32,
    pub delay_ns: i64,
}

impl TransitionNode {
    pub const BLOCK_LENGTH: u16 = 20;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_TRANSITION_NODE);
        put_i64(out, self.correlation_id);
        put_i32(out, self.member_id);
        put_i64(out, self.delay_ns);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_TRANSITION_NODE,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            correlation_id: get_i64(root, 0)?,
            member_id: get_i32(root, 8)?,
            delay_ns: get_i64(root, 12)?,
        })
    }
}

// =========================================================================
// Snapshot Serialisation Messages (templates 100..=107)
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotMarker {
    pub type_id: i64,
    pub log_position: i64,
    pub leadership_term_id: i64,
    pub index: i32,
    pub mark: SnapshotMark,
    pub time_unit: ClusterTimeUnit,
    pub app_version: i32,
    pub term_base_log_position: i64,
}

impl SnapshotMarker {
    pub const BLOCK_LENGTH: u16 = 48;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_SNAPSHOT_MARKER);
        put_i64(out, self.type_id);
        put_i64(out, self.log_position);
        put_i64(out, self.leadership_term_id);
        put_i32(out, self.index);
        put_i32(out, self.mark as i32);
        put_i32(out, self.time_unit as i32);
        put_i32(out, self.app_version);
        put_i64(out, self.term_base_log_position);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_SNAPSHOT_MARKER,
            32,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            type_id: get_i64(root, 0)?,
            log_position: get_i64(root, 8)?,
            leadership_term_id: get_i64(root, 16)?,
            index: get_i32(root, 24)?,
            mark: SnapshotMark::from_i32(get_i32(root, 28)?)?,
            time_unit: if hdr.version >= 4 && hdr.block_length >= 36 {
                ClusterTimeUnit::from_i32(get_i32(root, 32)?)?
            } else {
                ClusterTimeUnit::Millis
            },
            app_version: if hdr.version >= 4 && hdr.block_length >= 40 {
                get_i32(root, 36)?
            } else {
                0
            },
            term_base_log_position: if hdr.version >= 18 && hdr.block_length >= 48 {
                get_i64(root, 40)?
            } else {
                -1
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSessionSnapshot {
    pub cluster_session_id: i64,
    pub response_stream_id: i32,
    pub response_channel: String,
    pub encoded_principal: Vec<u8>,
}

impl ClientSessionSnapshot {
    pub const BLOCK_LENGTH: u16 = 12;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CLIENT_SESSION);
        put_i64(out, self.cluster_session_id);
        put_i32(out, self.response_stream_id);
        put_var_ascii(out, &self.response_channel);
        put_var_data(out, &self.encoded_principal);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_CLIENT_SESSION,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let cluster_session_id = get_i64(root, 0)?;
        let response_stream_id = get_i32(root, 8)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let response_channel = get_var_ascii(buf, &mut cur)?;
        let encoded_principal = get_var_data(buf, &mut cur)?;
        Ok(Self {
            cluster_session_id,
            response_stream_id,
            response_channel,
            encoded_principal,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterSessionSnapshot {
    pub cluster_session_id: i64,
    pub correlation_id: i64,
    pub opened_log_position: i64,
    pub time_of_last_activity: i64,
    pub close_reason: CloseReason,
    pub response_stream_id: i32,
    pub response_channel: String,
}

impl ClusterSessionSnapshot {
    pub const BLOCK_LENGTH: u16 = 40;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CLUSTER_SESSION);
        put_i64(out, self.cluster_session_id);
        put_i64(out, self.correlation_id);
        put_i64(out, self.opened_log_position);
        put_i64(out, self.time_of_last_activity);
        put_i32(out, self.close_reason as i32);
        put_i32(out, self.response_stream_id);
        put_var_ascii(out, &self.response_channel);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_CLUSTER_SESSION,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let cluster_session_id = get_i64(root, 0)?;
        let correlation_id = get_i64(root, 8)?;
        let opened_log_position = get_i64(root, 16)?;
        let time_of_last_activity = get_i64(root, 24)?;
        let close_reason = CloseReason::from_i32(get_i32(root, 32)?)?;
        let response_stream_id = get_i32(root, 36)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let response_channel = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            cluster_session_id,
            correlation_id,
            opened_log_position,
            time_of_last_activity,
            close_reason,
            response_stream_id,
            response_channel,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerSnapshot {
    pub correlation_id: i64,
    pub deadline: i64,
}

impl TimerSnapshot {
    pub const BLOCK_LENGTH: u16 = 16;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_TIMER);
        put_i64(out, self.correlation_id);
        put_i64(out, self.deadline);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_TIMER,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            correlation_id: get_i64(root, 0)?,
            deadline: get_i64(root, 8)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsensusModuleSnapshot {
    pub next_session_id: i64,
    pub next_service_session_id: i64,
    pub log_service_session_id: i64,
    pub pending_message_capacity: i32,
}

impl ConsensusModuleSnapshot {
    pub const BLOCK_LENGTH: u16 = 28;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CONSENSUS_MODULE);
        put_i64(out, self.next_session_id);
        put_i64(out, self.next_service_session_id);
        put_i64(out, self.log_service_session_id);
        put_i32(out, self.pending_message_capacity);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_CONSENSUS_MODULE,
            8,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            next_session_id: get_i64(root, 0)?,
            next_service_session_id: if hdr.version >= 3 && hdr.block_length >= 16 {
                get_i64(root, 8)?
            } else {
                0
            },
            log_service_session_id: if hdr.version >= 3 && hdr.block_length >= 24 {
                get_i64(root, 16)?
            } else {
                0
            },
            pending_message_capacity: if hdr.version >= 3 && hdr.block_length >= 28 {
                get_i32(root, 24)?
            } else {
                0
            },
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingMessageTrackerSnapshot {
    pub next_service_session_id: i64,
    pub log_service_session_id: i64,
    pub pending_message_capacity: i32,
    pub service_id: i32,
}

impl PendingMessageTrackerSnapshot {
    pub const BLOCK_LENGTH: u16 = 24;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_PENDING_MESSAGE_TRACKER);
        put_i64(out, self.next_service_session_id);
        put_i64(out, self.log_service_session_id);
        put_i32(out, self.pending_message_capacity);
        put_i32(out, self.service_id);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_PENDING_MESSAGE_TRACKER,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        Ok(Self {
            next_service_session_id: get_i64(root, 0)?,
            log_service_session_id: get_i64(root, 8)?,
            pending_message_capacity: get_i32(root, 16)?,
            service_id: get_i32(root, 20)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterMembersSnapshot {
    pub member_id: i32,
    pub high_member_id: i32,
    pub cluster_members: String,
}

impl ClusterMembersSnapshot {
    pub const BLOCK_LENGTH: u16 = 8;

    pub fn encode(&self, out: &mut Vec<u8>) {
        begin_cluster_msg(out, Self::BLOCK_LENGTH, TEMPLATE_CLUSTER_MEMBERS);
        put_i32(out, self.member_id);
        put_i32(out, self.high_member_id);
        put_var_ascii(out, &self.cluster_members);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            CLUSTER_SCHEMA_ID,
            TEMPLATE_CLUSTER_MEMBERS,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let member_id = get_i32(root, 0)?;
        let high_member_id = get_i32(root, 4)?;
        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let cluster_members = get_var_ascii(buf, &mut cur)?;
        Ok(Self {
            member_id,
            high_member_id,
            cluster_members,
        })
    }
}

// =========================================================================
// Mark File Header (schema 110, id=200) & NodeState (schema 112)
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterMarkFileHeader {
    pub version: i32,
    pub component_type: ClusterComponentType,
    pub activity_timestamp: i64,
    pub start_timestamp: i64,
    pub pid: i64,
    pub candidate_term_id: i64,
    pub archive_stream_id: i32,
    pub service_stream_id: i32,
    pub consensus_module_stream_id: i32,
    pub ingress_stream_id: i32,
    pub member_id: i32,
    pub service_id: i32,
    pub header_length: i32,
    pub error_buffer_length: i32,
    pub cluster_id: i32,
    pub aeron_directory: String,
    pub control_channel: String,
    pub ingress_channel: String,
    pub service_name: String,
    pub authenticator: String,
    pub services_cluster_dir: String,
}

impl ClusterMarkFileHeader {
    pub const BLOCK_LENGTH: u16 = 128;
    pub const VERSION_OFFSET: usize = SBE_MESSAGE_HEADER_LENGTH;
    pub const ACTIVITY_TIMESTAMP_OFFSET: usize = SBE_MESSAGE_HEADER_LENGTH + 8;
    pub const CANDIDATE_TERM_ID_OFFSET: usize = SBE_MESSAGE_HEADER_LENGTH + 32;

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
        blk[4..8].copy_from_slice(&(self.component_type as i32).to_le_bytes());
        blk[8..16].copy_from_slice(&self.activity_timestamp.to_le_bytes());
        blk[16..24].copy_from_slice(&self.start_timestamp.to_le_bytes());
        blk[24..32].copy_from_slice(&self.pid.to_le_bytes());
        blk[32..40].copy_from_slice(&self.candidate_term_id.to_le_bytes());
        blk[40..44].copy_from_slice(&self.archive_stream_id.to_le_bytes());
        blk[44..48].copy_from_slice(&self.service_stream_id.to_le_bytes());
        blk[48..52].copy_from_slice(&self.consensus_module_stream_id.to_le_bytes());
        blk[52..56].copy_from_slice(&self.ingress_stream_id.to_le_bytes());
        blk[56..60].copy_from_slice(&self.member_id.to_le_bytes());
        blk[60..64].copy_from_slice(&self.service_id.to_le_bytes());
        blk[64..68].copy_from_slice(&self.header_length.to_le_bytes());
        blk[68..72].copy_from_slice(&self.error_buffer_length.to_le_bytes());
        blk[72..76].copy_from_slice(&self.cluster_id.to_le_bytes());

        put_var_ascii(out, &self.aeron_directory);
        put_var_ascii(out, &self.control_channel);
        put_var_ascii(out, &self.ingress_channel);
        put_var_ascii(out, &self.service_name);
        put_var_ascii(out, &self.authenticator);
        put_var_ascii(out, &self.services_cluster_dir);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let hdr = SbeMessageHeader::decode(buf)?;
        check_schema_and_block(
            hdr,
            MARK_SCHEMA_ID,
            TEMPLATE_MARK_FILE_HEADER,
            Self::BLOCK_LENGTH,
            buf.len(),
        )?;
        let root = &buf[SBE_MESSAGE_HEADER_LENGTH..];
        let version = get_i32(root, 0)?;
        let component_type = ClusterComponentType::from_i32(get_i32(root, 4)?)?;
        let activity_timestamp = get_i64(root, 8)?;
        let start_timestamp = get_i64(root, 16)?;
        let pid = get_i64(root, 24)?;
        let candidate_term_id = get_i64(root, 32)?;
        let archive_stream_id = get_i32(root, 40)?;
        let service_stream_id = get_i32(root, 44)?;
        let consensus_module_stream_id = get_i32(root, 48)?;
        let ingress_stream_id = get_i32(root, 52)?;
        let member_id = get_i32(root, 56)?;
        let service_id = get_i32(root, 60)?;
        let header_length = get_i32(root, 64)?;
        let error_buffer_length = get_i32(root, 68)?;
        let cluster_id = get_i32(root, 72)?;

        let mut cur = SBE_MESSAGE_HEADER_LENGTH + hdr.block_length as usize;
        let aeron_directory = get_var_ascii(buf, &mut cur)?;
        let control_channel = get_var_ascii(buf, &mut cur)?;
        let ingress_channel = get_var_ascii(buf, &mut cur)?;
        let service_name = get_var_ascii(buf, &mut cur)?;
        let authenticator = get_var_ascii(buf, &mut cur)?;
        let services_cluster_dir =
            if hdr.version >= 1 && cur.checked_add(4).is_some_and(|e| e <= buf.len()) {
                get_var_ascii(buf, &mut cur)?
            } else {
                String::new()
            };
        Ok(Self {
            version,
            component_type,
            activity_timestamp,
            start_timestamp,
            pid,
            candidate_term_id,
            archive_stream_id,
            service_stream_id,
            consensus_module_stream_id,
            ingress_stream_id,
            member_id,
            service_id,
            header_length,
            error_buffer_length,
            cluster_id,
            aeron_directory,
            control_channel,
            ingress_channel,
            service_name,
            authenticator,
            services_cluster_dir,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeStateMessageHeader {
    pub block_length: u16,
    pub template_id: u16,
    pub schema_id: u16,
    pub version: u16,
    pub frame_length: i32,
    pub padding: i32,
}

impl NodeStateMessageHeader {
    pub fn encode_into(&self, dst: &mut [u8]) {
        dst[0..2].copy_from_slice(&self.block_length.to_le_bytes());
        dst[2..4].copy_from_slice(&self.template_id.to_le_bytes());
        dst[4..6].copy_from_slice(&self.schema_id.to_le_bytes());
        dst[6..8].copy_from_slice(&self.version.to_le_bytes());
        dst[8..12].copy_from_slice(&self.frame_length.to_le_bytes());
        dst[12..16].copy_from_slice(&self.padding.to_le_bytes());
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < NODE_STATE_MESSAGE_HEADER_LENGTH {
            return Err(ClusterError::Codec("truncated NodeStateMessageHeader".into()));
        }
        Ok(Self {
            block_length: get_u16(buf, 0)?,
            template_id: get_u16(buf, 2)?,
            schema_id: get_u16(buf, 4)?,
            version: get_u16(buf, 6)?,
            frame_length: get_i32(buf, 8)?,
            padding: get_i32(buf, 12)?,
        })
    }
}

/// Per-image SBE fragment assembler (`Send`) for cluster ingress/egress/consensus polling.
pub struct SessionAssembler {
    builders: Prim2ObjectHashMap<i64, BufferBuilder>,
    max_message_length: usize,
    next_index: usize,
}

impl Default for SessionAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionAssembler {
    pub fn new() -> Self {
        Self::with_max_message_length(DEFAULT_MAX_MESSAGE_LENGTH)
    }

    pub fn with_max_message_length(max_message_length: usize) -> Self {
        Self {
            builders: Prim2ObjectHashMap::new(),
            max_message_length,
            next_index: 0,
        }
    }

    pub fn on_fragment<F>(
        &mut self,
        session_key: i64,
        data: &[u8],
        header: &Header,
        mut on_msg: F,
    ) where
        F: FnMut(&[u8], &Header),
    {
        let _ = self.on_controlled_fragment(session_key, data, header, |bytes, hdr| {
            on_msg(bytes, hdr);
            aeron_client::ControlledAction::Continue
        });
    }

    pub fn on_controlled_fragment<F>(
        &mut self,
        session_key: i64,
        data: &[u8],
        header: &Header,
        mut on_msg: F,
    ) -> aeron_client::ControlledAction
    where
        F: FnMut(&[u8], &Header) -> aeron_client::ControlledAction,
    {
        self.on_controlled_fragment_dyn(session_key, data, header, &mut on_msg)
    }

    fn on_controlled_fragment_dyn(
        &mut self,
        session_key: i64,
        data: &[u8],
        header: &Header,
        on_msg: &mut dyn FnMut(&[u8], &Header) -> aeron_client::ControlledAction,
    ) -> aeron_client::ControlledAction {
        #[repr(C, align(8))]
        struct AlignedDataHeader([u8; DATA_HEADER_LENGTH]);

        let flags = header.flags();
        if (flags & UNFRAGMENTED) == UNFRAGMENTED {
            let drop_oversized = if let Some(b) = self.builders.get_mut(session_key) {
                let oversized = b.capacity() > 64 * 1024;
                b.reset();
                oversized
            } else {
                false
            };
            if drop_oversized {
                self.builders.remove(session_key);
            }
            if data.len() > self.max_message_length {
                return aeron_client::ControlledAction::Continue;
            }
            return on_msg(data, header);
        }
        if (flags & BEGIN_FRAG_FLAG) == BEGIN_FRAG_FLAG {
            if data.len() > self.max_message_length {
                let drop_oversized = if let Some(b) = self.builders.get_mut(session_key) {
                    let oversized = b.capacity() > 64 * 1024;
                    b.reset();
                    oversized
                } else {
                    false
                };
                if drop_oversized {
                    self.builders.remove(session_key);
                }
                return aeron_client::ControlledAction::Continue;
            }
            let existing_oversized = self
                .builders
                .get(session_key)
                .is_some_and(|b| b.capacity() > 64 * 1024);
            if existing_oversized {
                self.builders.remove(session_key);
            }
            if !self.builders.contains_key(session_key) {
                self.builders.put(
                    session_key,
                    BufferBuilder::with_max_message_length(0, self.max_message_length),
                );
            }
            let builder = self.builders.get_mut(session_key).expect("inserted");
            builder.reset().capture_header(header);
            if builder.append_checked(data) {
                builder.set_next_term_offset(header.next_term_offset());
            } else {
                let oversized = builder.capacity() > 64 * 1024;
                builder.reset();
                if oversized {
                    self.builders.remove(session_key);
                }
            }
            return aeron_client::ControlledAction::Continue;
        }
        let mut drop_oversized = false;
        if let Some(builder) = self.builders.get_mut(session_key) {
            if builder.next_term_offset() >= 0
                && header.term_offset() == builder.next_term_offset()
            {
                let prev_len = builder.limit();
                if !builder.append_checked(data) {
                    drop_oversized = builder.capacity() > 64 * 1024;
                    builder.reset();
                } else if (flags & END_FRAG_FLAG) == END_FRAG_FLAG {
                    let mut hdr_scratch = AlignedDataHeader([0u8; DATA_HEADER_LENGTH]);
                    let action = {
                        let (msg_bytes, complete_hdr) =
                            builder.build_complete_header_into(header, &mut hdr_scratch.0);
                        on_msg(msg_bytes, &complete_hdr)
                    };
                    if action == aeron_client::ControlledAction::Abort {
                        builder.set_limit(prev_len);
                    } else {
                        drop_oversized = builder.capacity() > 64 * 1024;
                        builder.reset();
                    }
                    if drop_oversized {
                        self.builders.remove(session_key);
                    }
                    return action;
                } else {
                    builder.set_next_term_offset(header.next_term_offset());
                    return aeron_client::ControlledAction::Continue;
                }
            } else {
                drop_oversized = builder.capacity() > 64 * 1024;
                builder.reset();
            }
        }
        if drop_oversized {
            self.builders.remove(session_key);
        }
        aeron_client::ControlledAction::Continue
    }

    fn poll_images<F>(
        &mut self,
        sub: &Subscription,
        fragment_limit: usize,
        mut poll_one: F,
    ) -> usize
    where
        F: FnMut(&mut Self, &aeron_client::Image, usize) -> (usize, bool),
    {
        if fragment_limit == 0 {
            return 0;
        }
        let images = sub.images();
        let mut remaining = fragment_limit;
        let mut total = 0usize;
        if !images.is_empty() {
            let len = images.len();
            let start = self.next_index % len;
            self.next_index = self.next_index.wrapping_add(1);
            for i in 0..len {
                if remaining == 0 {
                    break;
                }
                let img = &images[(start + i) % len];
                let (polled, stop) = poll_one(self, img, remaining);
                total += polled;
                remaining = remaining.saturating_sub(polled);
                if stop {
                    break;
                }
            }
        }
        self.builders
            .retain(|cid, _| images.iter().any(|img| img.correlation_id() == cid));
        total
    }

    pub fn poll<F>(&mut self, sub: &Subscription, fragment_limit: usize, mut on_msg: F) -> usize
    where
        F: FnMut(&[u8], &Header),
    {
        self.poll_with_image(sub, fragment_limit, |data, header, _| on_msg(data, header))
    }

    pub fn poll_with_image<F>(
        &mut self,
        sub: &Subscription,
        fragment_limit: usize,
        mut on_msg: F,
    ) -> usize
    where
        F: FnMut(&[u8], &Header, i64),
    {
        self.poll_images(sub, fragment_limit, |this, img, remaining| {
            let corr_id = img.correlation_id();
            let polled = img.poll(
                |data, header| {
                    this.on_controlled_fragment_dyn(
                        corr_id,
                        data,
                        header,
                        &mut |d, h| {
                            on_msg(d, h, corr_id);
                            aeron_client::ControlledAction::Continue
                        },
                    );
                },
                remaining,
            );
            (polled, false)
        })
    }

    pub fn controlled_poll<F>(
        &mut self,
        sub: &Subscription,
        fragment_limit: usize,
        mut on_msg: F,
    ) -> usize
    where
        F: FnMut(&[u8], &Header) -> aeron_client::ControlledAction,
    {
        self.controlled_poll_with_image(sub, fragment_limit, |data, header, _| {
            on_msg(data, header)
        })
    }

    pub fn controlled_poll_with_image<F>(
        &mut self,
        sub: &Subscription,
        fragment_limit: usize,
        mut on_msg: F,
    ) -> usize
    where
        F: FnMut(&[u8], &Header, i64) -> aeron_client::ControlledAction,
    {
        self.poll_images(sub, fragment_limit, |this, img, remaining| {
            let corr_id = img.correlation_id();
            let mut stop = false;
            let polled = img.controlled_poll(
                |data, header| {
                    let action = this.on_controlled_fragment_dyn(
                        corr_id,
                        data,
                        header,
                        &mut |d, h| on_msg(d, h, corr_id),
                    );
                    if matches!(
                        action,
                        aeron_client::ControlledAction::Break
                            | aeron_client::ControlledAction::Abort
                    ) {
                        stop = true;
                    }
                    action
                },
                remaining,
            );
            (polled, stop)
        })
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use aeron_common::concurrent::AtomicBuffer;
    use aeron_common::logbuffer::Header;
    use aeron_common::protocol::{
        DataHeader, CURRENT_VERSION, DATA_BEGIN_FLAG, DATA_END_FLAG, DATA_HEADER_LENGTH,
        HDR_TYPE_DATA,
    };

    fn make_header(flags: u8, session_id: i32, term_offset: i32, payload_len: usize) -> (Vec<u8>, Header) {
        let frame_len = DATA_HEADER_LENGTH + payload_len;
        let mut raw = vec![0u8; DATA_HEADER_LENGTH];
        let ab = unsafe { AtomicBuffer::from_mut_slice(&mut raw) };
        DataHeader {
            frame_length: frame_len as i32,
            version: CURRENT_VERSION,
            flags,
            header_type: HDR_TYPE_DATA,
            term_offset,
            session_id,
            stream_id: 1,
            term_id: 1,
            reserved_value: 0,
        }
        .encode(ab, 0);
        let mut hdr = Header::new(1, 65536);
        hdr.set_buffer(unsafe { AtomicBuffer::from_slice(&raw) }, 0);
        (raw, hdr)
    }

    #[test]
    fn rejects_oversized_group_counts_and_undersized_blocks() {
        // Oversized repeating group count on short buffers fails cleanly.
        let mut ext = Vec::new();
        SbeMessageHeader {
            block_length: 24,
            template_id: TEMPLATE_CLUSTER_MEMBERS_EXTENDED_RESPONSE,
            schema_id: CLUSTER_SCHEMA_ID,
            version: 0,
        }
        .encode_into(&mut ext);
        ext.extend_from_slice(&[0u8; 24]);
        ext.extend_from_slice(&28u16.to_le_bytes());
        ext.extend_from_slice(&u16::MAX.to_le_bytes());
        assert!(ClusterMembersExtendedResponse::decode(&ext).is_err());

        let mut backup = Vec::new();
        SbeMessageHeader {
            block_length: 56,
            template_id: TEMPLATE_BACKUP_RESPONSE,
            schema_id: CLUSTER_SCHEMA_ID,
            version: 0,
        }
        .encode_into(&mut backup);
        backup.extend_from_slice(&[0u8; 56]);
        backup.extend_from_slice(&44u16.to_le_bytes());
        backup.extend_from_slice(&u16::MAX.to_le_bytes());
        assert!(BackupResponse::decode(&backup).is_err());

        let mut standby = Vec::new();
        SbeMessageHeader {
            block_length: 16,
            template_id: TEMPLATE_STANDBY_SNAPSHOT,
            schema_id: CLUSTER_SCHEMA_ID,
            version: 0,
        }
        .encode_into(&mut standby);
        standby.extend_from_slice(&[0u8; 16]);
        standby.extend_from_slice(&44u16.to_le_bytes());
        standby.extend_from_slice(&u16::MAX.to_le_bytes());
        assert!(StandbySnapshot::decode(&standby).is_err());

        // Undersized block_length and wrong schema_id return Err.
        let mut undersized = Vec::new();
        SbeMessageHeader {
            block_length: 4,
            template_id: TEMPLATE_CLUSTER_ACTION_REQUEST,
            schema_id: CLUSTER_SCHEMA_ID,
            version: 0,
        }
        .encode_into(&mut undersized);
        undersized.extend_from_slice(&[0u8; 40]);
        assert!(ClusterActionRequest::decode(&undersized).is_err());

        let mut wrong_schema = Vec::new();
        SbeMessageHeader {
            block_length: 40,
            template_id: TEMPLATE_CLUSTER_ACTION_REQUEST,
            schema_id: CLUSTER_SCHEMA_ID.wrapping_add(1),
            version: 0,
        }
        .encode_into(&mut wrong_schema);
        wrong_schema.extend_from_slice(&[0u8; 40]);
        assert!(ClusterActionRequest::decode(&wrong_schema).is_err());
    }

    #[test]
    fn session_assembler_isolates_correlations_ignores_orphans_caps_len_and_aborts() {
        let mut asm = SessionAssembler::with_max_message_length(8);

        // Orphan non-BEGIN fragment does not create builder state.
        let (_raw_orphan, hdr_orphan) = make_header(DATA_END_FLAG, 10, 64, 4);
        asm.on_fragment(1001, b"abcd", &hdr_orphan, |_, _| panic!("must not emit"));
        assert!(!asm.builders.contains_key(1001));

        // Oversized BEGIN fragment (> 8 bytes) is dropped.
        let (_raw_big, hdr_big) = make_header(DATA_BEGIN_FLAG, 10, 0, 12);
        asm.on_fragment(1002, b"0123456789ab", &hdr_big, |_, _| panic!("must not emit"));

        // Two distinct correlation keys sharing session_id=10 remain isolated.
        let (_raw_b1, hdr_b1) = make_header(DATA_BEGIN_FLAG, 10, 0, 4);
        let (_raw_b2, hdr_b2) = make_header(DATA_BEGIN_FLAG, 10, 0, 4);
        let next_off = hdr_b1.next_term_offset();
        let (_raw_e1, hdr_e1) = make_header(DATA_END_FLAG, 10, next_off, 4);
        let (_raw_e2, hdr_e2) = make_header(DATA_END_FLAG, 10, next_off, 4);

        asm.on_fragment(2001, b"AAAA", &hdr_b1, |_, _| {});
        asm.on_fragment(2002, b"BBBB", &hdr_b2, |_, _| {});

        let mut delivered = Vec::new();
        // First END delivery on 2001 returns Abort -> rolls back limit so retry delivers intact message.
        let action = asm.on_controlled_fragment(2001, b"1111", &hdr_e1, |msg, _| {
            assert_eq!(msg, b"AAAA1111");
            aeron_client::ControlledAction::Abort
        });
        assert_eq!(action, aeron_client::ControlledAction::Abort);

        let action_retry = asm.on_controlled_fragment(2001, b"1111", &hdr_e1, |msg, _| {
            delivered.push(msg.to_vec());
            aeron_client::ControlledAction::Continue
        });
        assert_eq!(action_retry, aeron_client::ControlledAction::Continue);

        asm.on_fragment(2002, b"2222", &hdr_e2, |msg, _| {
            delivered.push(msg.to_vec());
        });
        assert_eq!(delivered, vec![b"AAAA1111".to_vec(), b"BBBB2222".to_vec()]);
    }

    #[test]
    fn clus2_02_session_assembler_resets_on_unfragmented_and_preserves_abort() {
        let mut asm = SessionAssembler::with_max_message_length(16);
        let (_raw_b, hdr_b) = make_header(DATA_BEGIN_FLAG, 10, 0, 4);
        let (_raw_u, hdr_u) = make_header(
            aeron_common::logbuffer::frame_descriptor::UNFRAGMENTED,
            10,
            64,
            4,
        );
        let next_off = hdr_b.next_term_offset();
        let (_raw_e, hdr_e) = make_header(DATA_END_FLAG, 10, next_off, 4);

        asm.on_fragment(999, b"PART", &hdr_b, |_, _| panic!("must not emit"));
        assert!(asm.builders.contains_key(999));

        // Receiving an unfragmented frame must clear any stale partial assembly buffer.
        let action = asm.on_controlled_fragment(999, b"UNFR", &hdr_u, |msg, _| {
            assert_eq!(msg, b"UNFR");
            aeron_client::ControlledAction::Continue
        });
        assert_eq!(action, aeron_client::ControlledAction::Continue);

        // Stale END fragment after UNFRAGMENTED reset is ignored rather than concatenating.
        asm.on_fragment(999, b"TAIL", &hdr_e, |_, _| panic!("stale partial must not emit"));
    }
}
