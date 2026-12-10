use std::net::SocketAddr;

use crate::bitutil::{align, semantic_version_compose, SIZE_OF_INT, SIZE_OF_LONG, SIZE_OF_SHORT};
use crate::concurrent::AtomicBuffer;
use crate::error::{AeronError, ErrorCode, Result};
use crate::protocol::{decode_socket_addr, encode_ip_address_bytes};

pub const CONTROL_PROTOCOL_MAJOR_VERSION: u8 = 1;
pub const CONTROL_PROTOCOL_MINOR_VERSION: u8 = 0;
pub const CONTROL_PROTOCOL_PATCH_VERSION: u8 = 0;
pub const CONTROL_PROTOCOL_SEMANTIC_VERSION: i32 = semantic_version_compose(
    CONTROL_PROTOCOL_MAJOR_VERSION,
    CONTROL_PROTOCOL_MINOR_VERSION,
    CONTROL_PROTOCOL_PATCH_VERSION,
);

// Client -> Driver commands
pub const ADD_PUBLICATION: i32 = 0x01;
pub const REMOVE_PUBLICATION: i32 = 0x02;
pub const ADD_EXCLUSIVE_PUBLICATION: i32 = 0x03;
pub const ADD_SUBSCRIPTION: i32 = 0x04;
pub const REMOVE_SUBSCRIPTION: i32 = 0x05;
pub const CLIENT_KEEPALIVE: i32 = 0x06;
pub const ADD_DESTINATION: i32 = 0x07;
pub const REMOVE_DESTINATION: i32 = 0x08;
pub const ADD_COUNTER: i32 = 0x09;
pub const REMOVE_COUNTER: i32 = 0x0A;
pub const CLIENT_CLOSE: i32 = 0x0B;
pub const ADD_RCV_DESTINATION: i32 = 0x0C;
pub const REMOVE_RCV_DESTINATION: i32 = 0x0D;
pub const TERMINATE_DRIVER: i32 = 0x0E;
pub const ADD_STATIC_COUNTER: i32 = 0x0F;
pub const REJECT_IMAGE: i32 = 0x10;
pub const REMOVE_DESTINATION_BY_ID: i32 = 0x11;
pub const GET_NEXT_AVAILABLE_SESSION_ID: i32 = 0x12;

// Driver -> Client responses
pub const ON_ERROR: i32 = 0x0F01;
pub const ON_AVAILABLE_IMAGE: i32 = 0x0F02;
pub const ON_PUBLICATION_READY: i32 = 0x0F03;
pub const ON_OPERATION_SUCCESS: i32 = 0x0F04;
pub const ON_UNAVAILABLE_IMAGE: i32 = 0x0F05;
pub const ON_EXCLUSIVE_PUBLICATION_READY: i32 = 0x0F06;
pub const ON_SUBSCRIPTION_READY: i32 = 0x0F07;
pub const ON_COUNTER_READY: i32 = 0x0F08;
pub const ON_UNAVAILABLE_COUNTER: i32 = 0x0F09;
pub const ON_CLIENT_TIMEOUT: i32 = 0x0F0A;
pub const ON_STATIC_COUNTER: i32 = 0x0F0B;
pub const ON_PUBLICATION_ERROR: i32 = 0x0F0C;
pub const ON_NEXT_AVAILABLE_SESSION_ID: i32 = 0x0F0D;

pub const REMOVE_PUBLICATION_FLAG_REVOKE: u64 = 0x1;

// CorrelatedMessageFlyweight
pub const CORRELATED_CLIENT_ID_OFFSET: usize = 0;
pub const CORRELATED_CORRELATION_ID_OFFSET: usize = SIZE_OF_LONG; // 8
pub const CORRELATED_LENGTH: usize = 2 * SIZE_OF_LONG; // 16

fn malformed(msg_type_id: i32, detail: impl Into<String>) -> AeronError {
    AeronError::ControlProtocol {
        error_code: ErrorCode::MalformedCommand,
        message: format!("command={msg_type_id:#x} {}", detail.into()),
    }
}

fn check_decode_bounds(
    buf: AtomicBuffer,
    offset: usize,
    len: usize,
    min_len: usize,
    msg_type_id: i32,
) -> Result<AtomicBuffer> {
    if len < min_len {
        return Err(malformed(msg_type_id, format!("too short: len={len}")));
    }
    let end = offset
        .checked_add(len)
        .ok_or_else(|| malformed(msg_type_id, "offset overflow"))?;
    if end > buf.len() {
        return Err(malformed(
            msg_type_id,
            format!("out of bounds: offset={offset}, len={len}, cap={}", buf.len()),
        ));
    }
    Ok(buf.sub_buffer(offset, len))
}

fn read_string_ascii_once(
    sub: AtomicBuffer,
    rel_offset: usize,
    msg_type_id: i32,
    field: &str,
) -> Result<(String, usize)> {
    let payload_off = rel_offset
        .checked_add(SIZE_OF_INT)
        .ok_or_else(|| malformed(msg_type_id, format!("{field} offset overflow")))?;
    if payload_off > sub.len() {
        return Err(malformed(msg_type_id, format!("too short for {field}")));
    }
    let raw_len = sub.get_int_volatile(rel_offset);
    if raw_len < 0 {
        return Err(malformed(msg_type_id, format!("invalid {field} length")));
    }
    let str_len = raw_len as usize;
    let end = payload_off
        .checked_add(str_len)
        .ok_or_else(|| malformed(msg_type_id, format!("{field} length overflow")))?;
    if end > sub.len() {
        return Err(malformed(msg_type_id, format!("invalid {field} length")));
    }
    let mut raw = vec![0u8; str_len];
    if str_len > 0 {
        sub.get_bytes(payload_off, &mut raw);
    }
    let s = String::from_utf8(raw)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    Ok((s, str_len))
}

fn read_aligned_key_and_label(
    sub: AtomicBuffer,
    key_len_offset: usize,
    key_buf_offset: usize,
    msg_type_id: i32,
) -> Result<(Vec<u8>, String)> {
    let key_len_i = sub.get_int_volatile(key_len_offset);
    if key_len_i < 0 {
        return Err(malformed(msg_type_id, "negative key length"));
    }
    let key_len = key_len_i as usize;
    let max_key_space = sub.len().saturating_sub(key_buf_offset);
    if key_len > max_key_space {
        return Err(malformed(msg_type_id, "too short for key"));
    }
    let aligned_key_len = align(key_len, SIZE_OF_INT);
    let label_len_offset = key_buf_offset
        .checked_add(aligned_key_len)
        .ok_or_else(|| malformed(msg_type_id, "key length overflow"))?;
    if label_len_offset
        .checked_add(SIZE_OF_INT)
        .is_none_or(|e| e > sub.len())
    {
        return Err(malformed(msg_type_id, "too short for key"));
    }
    let mut key = vec![0u8; key_len];
    if key_len > 0 {
        sub.get_bytes(key_buf_offset, &mut key);
    }
    let (label, _) = read_string_ascii_once(sub, label_len_offset, msg_type_id, "label")?;
    Ok((key, label))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorrelatedMessage {
    pub client_id: i64,
    pub correlation_id: i64,
}

impl CorrelatedMessage {
    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize, msg_type_id: i32) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, CORRELATED_LENGTH, msg_type_id)?;
        Ok(Self {
            client_id: sub.get_long(CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: sub.get_long(CORRELATED_CORRELATION_ID_OFFSET),
        })
    }

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + CORRELATED_CLIENT_ID_OFFSET, self.client_id);
        buf.put_long(offset + CORRELATED_CORRELATION_ID_OFFSET, self.correlation_id);
        CORRELATED_LENGTH
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationMessage {
    pub client_id: i64,
    pub correlation_id: i64,
    pub stream_id: i32,
    pub channel: String,
}

impl PublicationMessage {
    const STREAM_ID_OFFSET: usize = CORRELATED_LENGTH; // 16
    const CHANNEL_OFFSET: usize = Self::STREAM_ID_OFFSET + SIZE_OF_INT; // 20
    const MIN_LEN: usize = Self::CHANNEL_OFFSET + SIZE_OF_INT; // 24

    pub fn encoded_length(channel: &str) -> usize {
        Self::MIN_LEN + channel.len()
    }

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + CORRELATED_CLIENT_ID_OFFSET, self.client_id);
        buf.put_long(offset + CORRELATED_CORRELATION_ID_OFFSET, self.correlation_id);
        buf.put_int(offset + Self::STREAM_ID_OFFSET, self.stream_id);
        let chan_written = buf.put_string_ascii(offset + Self::CHANNEL_OFFSET, &self.channel);
        Self::CHANNEL_OFFSET + chan_written
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize, msg_type_id: i32) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::MIN_LEN, msg_type_id)?;
        let (channel, _) =
            read_string_ascii_once(sub, Self::CHANNEL_OFFSET, msg_type_id, "channel")?;
        Ok(Self {
            client_id: sub.get_long(CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: sub.get_long(CORRELATED_CORRELATION_ID_OFFSET),
            stream_id: sub.get_int(Self::STREAM_ID_OFFSET),
            channel,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionMessage {
    pub client_id: i64,
    pub correlation_id: i64,
    pub registration_correlation_id: i64,
    pub stream_id: i32,
    pub channel: String,
}

impl SubscriptionMessage {
    const REG_CORRELATION_ID_OFFSET: usize = CORRELATED_LENGTH; // 16
    const STREAM_ID_OFFSET: usize = Self::REG_CORRELATION_ID_OFFSET + SIZE_OF_LONG; // 24
    const CHANNEL_OFFSET: usize = Self::STREAM_ID_OFFSET + SIZE_OF_INT; // 28
    const MIN_LEN: usize = Self::CHANNEL_OFFSET + SIZE_OF_INT; // 32

    pub fn encoded_length(channel: &str) -> usize {
        Self::MIN_LEN + channel.len()
    }

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + CORRELATED_CLIENT_ID_OFFSET, self.client_id);
        buf.put_long(offset + CORRELATED_CORRELATION_ID_OFFSET, self.correlation_id);
        buf.put_long(
            offset + Self::REG_CORRELATION_ID_OFFSET,
            self.registration_correlation_id,
        );
        buf.put_int(offset + Self::STREAM_ID_OFFSET, self.stream_id);
        let chan_written = buf.put_string_ascii(offset + Self::CHANNEL_OFFSET, &self.channel);
        Self::CHANNEL_OFFSET + chan_written
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize, msg_type_id: i32) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::MIN_LEN, msg_type_id)?;
        let (channel, _) =
            read_string_ascii_once(sub, Self::CHANNEL_OFFSET, msg_type_id, "channel")?;
        Ok(Self {
            client_id: sub.get_long(CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: sub.get_long(CORRELATED_CORRELATION_ID_OFFSET),
            registration_correlation_id: sub.get_long(Self::REG_CORRELATION_ID_OFFSET),
            stream_id: sub.get_int(Self::STREAM_ID_OFFSET),
            channel,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoveMessage {
    pub client_id: i64,
    pub correlation_id: i64,
    pub registration_id: i64,
}

impl RemoveMessage {
    pub const REGISTRATION_ID_OFFSET: usize = CORRELATED_LENGTH; // 16
    pub const LENGTH: usize = Self::REGISTRATION_ID_OFFSET + SIZE_OF_LONG; // 24

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + CORRELATED_CLIENT_ID_OFFSET, self.client_id);
        buf.put_long(offset + CORRELATED_CORRELATION_ID_OFFSET, self.correlation_id);
        buf.put_long(offset + Self::REGISTRATION_ID_OFFSET, self.registration_id);
        Self::LENGTH
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize, msg_type_id: i32) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::LENGTH, msg_type_id)?;
        Ok(Self {
            client_id: sub.get_long(CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: sub.get_long(CORRELATED_CORRELATION_ID_OFFSET),
            registration_id: sub.get_long(Self::REGISTRATION_ID_OFFSET),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemovePublicationMessage {
    pub client_id: i64,
    pub correlation_id: i64,
    pub registration_id: i64,
    pub revoke: bool,
}

impl RemovePublicationMessage {
    pub const FLAGS_OFFSET: usize = RemoveMessage::LENGTH; // 24
    pub const LENGTH: usize = Self::FLAGS_OFFSET + SIZE_OF_LONG; // 32

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        RemoveMessage {
            client_id: self.client_id,
            correlation_id: self.correlation_id,
            registration_id: self.registration_id,
        }
        .encode(buf, offset);
        let flags = if self.revoke {
            REMOVE_PUBLICATION_FLAG_REVOKE as i64
        } else {
            0
        };
        buf.put_long(offset + Self::FLAGS_OFFSET, flags);
        Self::LENGTH
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize, msg_type_id: i32) -> Result<Self> {
        let base = RemoveMessage::decode(buf, offset, len, msg_type_id)?;
        let revoke = if len >= Self::LENGTH {
            (buf.get_long(offset + Self::FLAGS_OFFSET) as u64 & REMOVE_PUBLICATION_FLAG_REVOKE) != 0
        } else {
            false
        };
        Ok(Self {
            client_id: base.client_id,
            correlation_id: base.correlation_id,
            registration_id: base.registration_id,
            revoke,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationMessage {
    pub client_id: i64,
    pub correlation_id: i64,
    pub registration_correlation_id: i64,
    pub channel: String,
}

impl DestinationMessage {
    const REG_CORRELATION_ID_OFFSET: usize = CORRELATED_LENGTH; // 16
    const CHANNEL_OFFSET: usize = Self::REG_CORRELATION_ID_OFFSET + SIZE_OF_LONG; // 24
    const MIN_LEN: usize = Self::CHANNEL_OFFSET + SIZE_OF_INT; // 28

    pub fn encoded_length(channel: &str) -> usize {
        Self::MIN_LEN + channel.len()
    }

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + CORRELATED_CLIENT_ID_OFFSET, self.client_id);
        buf.put_long(offset + CORRELATED_CORRELATION_ID_OFFSET, self.correlation_id);
        buf.put_long(
            offset + Self::REG_CORRELATION_ID_OFFSET,
            self.registration_correlation_id,
        );
        let chan_written = buf.put_string_ascii(offset + Self::CHANNEL_OFFSET, &self.channel);
        Self::CHANNEL_OFFSET + chan_written
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize, msg_type_id: i32) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::MIN_LEN, msg_type_id)?;
        let (channel, _) = read_string_ascii_once(
            sub,
            Self::CHANNEL_OFFSET,
            msg_type_id,
            "destination channel",
        )?;
        Ok(Self {
            client_id: sub.get_long(CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: sub.get_long(CORRELATED_CORRELATION_ID_OFFSET),
            registration_correlation_id: sub.get_long(Self::REG_CORRELATION_ID_OFFSET),
            channel,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DestinationByIdMessage {
    pub client_id: i64,
    pub correlation_id: i64,
    pub resource_registration_id: i64,
    pub destination_registration_id: i64,
}

impl DestinationByIdMessage {
    const RESOURCE_REG_ID_OFFSET: usize = CORRELATED_LENGTH; // 16
    const DEST_REG_ID_OFFSET: usize = Self::RESOURCE_REG_ID_OFFSET + SIZE_OF_LONG; // 24
    pub const LENGTH: usize = Self::DEST_REG_ID_OFFSET + SIZE_OF_LONG; // 32

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + CORRELATED_CLIENT_ID_OFFSET, self.client_id);
        buf.put_long(offset + CORRELATED_CORRELATION_ID_OFFSET, self.correlation_id);
        buf.put_long(
            offset + Self::RESOURCE_REG_ID_OFFSET,
            self.resource_registration_id,
        );
        buf.put_long(
            offset + Self::DEST_REG_ID_OFFSET,
            self.destination_registration_id,
        );
        Self::LENGTH
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize, msg_type_id: i32) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::LENGTH, msg_type_id)?;
        Ok(Self {
            client_id: sub.get_long(CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: sub.get_long(CORRELATED_CORRELATION_ID_OFFSET),
            resource_registration_id: sub.get_long(Self::RESOURCE_REG_ID_OFFSET),
            destination_registration_id: sub.get_long(Self::DEST_REG_ID_OFFSET),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterMessage {
    pub client_id: i64,
    pub correlation_id: i64,
    pub type_id: i32,
    pub key: Vec<u8>,
    pub label: String,
}

impl CounterMessage {
    const TYPE_ID_OFFSET: usize = CORRELATED_LENGTH; // 16
    const KEY_LENGTH_OFFSET: usize = Self::TYPE_ID_OFFSET + SIZE_OF_INT; // 20
    const KEY_BUFFER_OFFSET: usize = Self::KEY_LENGTH_OFFSET + SIZE_OF_INT; // 24
    const MIN_LEN: usize = Self::KEY_BUFFER_OFFSET + SIZE_OF_INT; // 28

    pub fn encoded_length(key_len: usize, label_len: usize) -> usize {
        Self::MIN_LEN + align(key_len, SIZE_OF_INT) + label_len
    }

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + CORRELATED_CLIENT_ID_OFFSET, self.client_id);
        buf.put_long(offset + CORRELATED_CORRELATION_ID_OFFSET, self.correlation_id);
        buf.put_int(offset + Self::TYPE_ID_OFFSET, self.type_id);
        buf.put_int(offset + Self::KEY_LENGTH_OFFSET, self.key.len() as i32);
        let aligned_key_len = align(self.key.len(), SIZE_OF_INT);
        if !self.key.is_empty() {
            buf.put_bytes(offset + Self::KEY_BUFFER_OFFSET, &self.key);
        }
        for i in self.key.len()..aligned_key_len {
            buf.put_byte(offset + Self::KEY_BUFFER_OFFSET + i, 0);
        }
        let label_len_offset = Self::KEY_BUFFER_OFFSET + aligned_key_len;
        let written = buf.put_string_ascii(offset + label_len_offset, &self.label);
        label_len_offset + written
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize, msg_type_id: i32) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::MIN_LEN, msg_type_id)?;
        let (key, label) = read_aligned_key_and_label(
            sub,
            Self::KEY_LENGTH_OFFSET,
            Self::KEY_BUFFER_OFFSET,
            msg_type_id,
        )?;
        Ok(Self {
            client_id: sub.get_long(CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: sub.get_long(CORRELATED_CORRELATION_ID_OFFSET),
            type_id: sub.get_int(Self::TYPE_ID_OFFSET),
            key,
            label,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticCounterMessage {
    pub client_id: i64,
    pub correlation_id: i64,
    pub registration_id: i64,
    pub type_id: i32,
    pub key: Vec<u8>,
    pub label: String,
}

impl StaticCounterMessage {
    const REGISTRATION_ID_OFFSET: usize = CORRELATED_LENGTH; // 16
    const TYPE_ID_OFFSET: usize = Self::REGISTRATION_ID_OFFSET + SIZE_OF_LONG; // 24
    const KEY_LENGTH_OFFSET: usize = Self::TYPE_ID_OFFSET + SIZE_OF_INT; // 28
    const KEY_BUFFER_OFFSET: usize = Self::KEY_LENGTH_OFFSET + SIZE_OF_INT; // 32
    const MIN_LEN: usize = Self::KEY_BUFFER_OFFSET + SIZE_OF_INT; // 36

    pub fn encoded_length(key_len: usize, label_len: usize) -> usize {
        Self::MIN_LEN + align(key_len, SIZE_OF_INT) + label_len
    }

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + CORRELATED_CLIENT_ID_OFFSET, self.client_id);
        buf.put_long(offset + CORRELATED_CORRELATION_ID_OFFSET, self.correlation_id);
        buf.put_long(offset + Self::REGISTRATION_ID_OFFSET, self.registration_id);
        buf.put_int(offset + Self::TYPE_ID_OFFSET, self.type_id);
        buf.put_int(offset + Self::KEY_LENGTH_OFFSET, self.key.len() as i32);
        let aligned_key_len = align(self.key.len(), SIZE_OF_INT);
        if !self.key.is_empty() {
            buf.put_bytes(offset + Self::KEY_BUFFER_OFFSET, &self.key);
        }
        for i in self.key.len()..aligned_key_len {
            buf.put_byte(offset + Self::KEY_BUFFER_OFFSET + i, 0);
        }
        let label_len_offset = Self::KEY_BUFFER_OFFSET + aligned_key_len;
        let written = buf.put_string_ascii(offset + label_len_offset, &self.label);
        label_len_offset + written
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize, msg_type_id: i32) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::MIN_LEN, msg_type_id)?;
        let (key, label) = read_aligned_key_and_label(
            sub,
            Self::KEY_LENGTH_OFFSET,
            Self::KEY_BUFFER_OFFSET,
            msg_type_id,
        )?;
        Ok(Self {
            client_id: sub.get_long(CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: sub.get_long(CORRELATED_CORRELATION_ID_OFFSET),
            registration_id: sub.get_long(Self::REGISTRATION_ID_OFFSET),
            type_id: sub.get_int(Self::TYPE_ID_OFFSET),
            key,
            label,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminateDriverMessage {
    pub client_id: i64,
    pub correlation_id: i64,
    pub token: Vec<u8>,
}

impl TerminateDriverMessage {
    const TOKEN_LENGTH_OFFSET: usize = CORRELATED_LENGTH; // 16
    const TOKEN_OFFSET: usize = Self::TOKEN_LENGTH_OFFSET + SIZE_OF_INT; // 20

    pub fn encoded_length(token_len: usize) -> usize {
        Self::TOKEN_OFFSET + token_len
    }

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + CORRELATED_CLIENT_ID_OFFSET, self.client_id);
        buf.put_long(offset + CORRELATED_CORRELATION_ID_OFFSET, self.correlation_id);
        let written = buf.put_length_prefixed_bytes(offset + Self::TOKEN_LENGTH_OFFSET, &self.token);
        Self::TOKEN_LENGTH_OFFSET + written
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize, msg_type_id: i32) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::TOKEN_OFFSET, msg_type_id)?;
        let token_len_i = sub.get_int_volatile(Self::TOKEN_LENGTH_OFFSET);
        if token_len_i < 0 {
            return Err(malformed(msg_type_id, "invalid token length"));
        }
        let token_len = token_len_i as usize;
        if Self::TOKEN_OFFSET
            .checked_add(token_len)
            .is_none_or(|e| e > sub.len())
        {
            return Err(malformed(msg_type_id, "invalid token length"));
        }
        let mut token = vec![0u8; token_len];
        if token_len > 0 {
            sub.get_bytes(Self::TOKEN_OFFSET, &mut token);
        }
        Ok(Self {
            client_id: sub.get_long(CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: sub.get_long(CORRELATED_CORRELATION_ID_OFFSET),
            token,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectImageMessage {
    pub client_id: i64,
    pub correlation_id: i64,
    pub image_correlation_id: i64,
    pub position: i64,
    pub reason: String,
}

impl RejectImageMessage {
    const IMAGE_CORRELATION_ID_OFFSET: usize = CORRELATED_LENGTH; // 16
    const POSITION_OFFSET: usize = Self::IMAGE_CORRELATION_ID_OFFSET + SIZE_OF_LONG; // 24
    const REASON_OFFSET: usize = Self::POSITION_OFFSET + SIZE_OF_LONG; // 32
    const MIN_LEN: usize = Self::REASON_OFFSET + SIZE_OF_INT; // 36

    pub fn encoded_length(reason: &str) -> usize {
        Self::MIN_LEN + reason.len()
    }

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + CORRELATED_CLIENT_ID_OFFSET, self.client_id);
        buf.put_long(offset + CORRELATED_CORRELATION_ID_OFFSET, self.correlation_id);
        buf.put_long(
            offset + Self::IMAGE_CORRELATION_ID_OFFSET,
            self.image_correlation_id,
        );
        buf.put_long(offset + Self::POSITION_OFFSET, self.position);
        let written = buf.put_string_ascii(offset + Self::REASON_OFFSET, &self.reason);
        Self::REASON_OFFSET + written
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize, msg_type_id: i32) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::MIN_LEN, msg_type_id)?;
        let (reason, _) = read_string_ascii_once(sub, Self::REASON_OFFSET, msg_type_id, "reason")?;
        Ok(Self {
            client_id: sub.get_long(CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: sub.get_long(CORRELATED_CORRELATION_ID_OFFSET),
            image_correlation_id: sub.get_long(Self::IMAGE_CORRELATION_ID_OFFSET),
            position: sub.get_long(Self::POSITION_OFFSET),
            reason,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetNextAvailableSessionIdMessage {
    pub client_id: i64,
    pub correlation_id: i64,
    pub stream_id: i32,
}

impl GetNextAvailableSessionIdMessage {
    const STREAM_ID_OFFSET: usize = CORRELATED_LENGTH; // 16
    pub const LENGTH: usize = Self::STREAM_ID_OFFSET + SIZE_OF_INT; // 20

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + CORRELATED_CLIENT_ID_OFFSET, self.client_id);
        buf.put_long(offset + CORRELATED_CORRELATION_ID_OFFSET, self.correlation_id);
        buf.put_int(offset + Self::STREAM_ID_OFFSET, self.stream_id);
        Self::LENGTH
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize, msg_type_id: i32) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::LENGTH, msg_type_id)?;
        Ok(Self {
            client_id: sub.get_long(CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: sub.get_long(CORRELATED_CORRELATION_ID_OFFSET),
            stream_id: sub.get_int(Self::STREAM_ID_OFFSET),
        })
    }
}

// Responses (Driver -> Client)

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationBuffersReady {
    pub correlation_id: i64,
    pub registration_id: i64,
    pub session_id: i32,
    pub stream_id: i32,
    pub publication_limit_counter_id: i32,
    pub channel_status_indicator_id: i32,
    pub log_file_name: String,
}

impl PublicationBuffersReady {
    const CORRELATION_ID_OFFSET: usize = 0;
    const REGISTRATION_ID_OFFSET: usize = SIZE_OF_LONG; // 8
    const SESSION_ID_OFFSET: usize = Self::REGISTRATION_ID_OFFSET + SIZE_OF_LONG; // 16
    const STREAM_ID_OFFSET: usize = Self::SESSION_ID_OFFSET + SIZE_OF_INT; // 20
    const PUB_LIMIT_ID_OFFSET: usize = Self::STREAM_ID_OFFSET + SIZE_OF_INT; // 24
    const CHANNEL_STATUS_ID_OFFSET: usize = Self::PUB_LIMIT_ID_OFFSET + SIZE_OF_INT; // 28
    const LOG_FILE_OFFSET: usize = Self::CHANNEL_STATUS_ID_OFFSET + SIZE_OF_INT; // 32
    const MIN_LEN: usize = Self::LOG_FILE_OFFSET + SIZE_OF_INT; // 36

    pub fn encoded_length(log_file_name: &str) -> usize {
        Self::MIN_LEN + log_file_name.len()
    }

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + Self::CORRELATION_ID_OFFSET, self.correlation_id);
        buf.put_long(offset + Self::REGISTRATION_ID_OFFSET, self.registration_id);
        buf.put_int(offset + Self::SESSION_ID_OFFSET, self.session_id);
        buf.put_int(offset + Self::STREAM_ID_OFFSET, self.stream_id);
        buf.put_int(
            offset + Self::PUB_LIMIT_ID_OFFSET,
            self.publication_limit_counter_id,
        );
        buf.put_int(
            offset + Self::CHANNEL_STATUS_ID_OFFSET,
            self.channel_status_indicator_id,
        );
        let written = buf.put_string_ascii(offset + Self::LOG_FILE_OFFSET, &self.log_file_name);
        Self::LOG_FILE_OFFSET + written
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::MIN_LEN, ON_PUBLICATION_READY)?;
        let (log_file_name, _) =
            read_string_ascii_once(sub, Self::LOG_FILE_OFFSET, ON_PUBLICATION_READY, "log_file")?;
        Ok(Self {
            correlation_id: sub.get_long(Self::CORRELATION_ID_OFFSET),
            registration_id: sub.get_long(Self::REGISTRATION_ID_OFFSET),
            session_id: sub.get_int(Self::SESSION_ID_OFFSET),
            stream_id: sub.get_int(Self::STREAM_ID_OFFSET),
            publication_limit_counter_id: sub.get_int(Self::PUB_LIMIT_ID_OFFSET),
            channel_status_indicator_id: sub.get_int(Self::CHANNEL_STATUS_ID_OFFSET),
            log_file_name,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubscriptionReady {
    pub correlation_id: i64,
    pub channel_status_indicator_id: i32,
}

impl SubscriptionReady {
    const CORRELATION_ID_OFFSET: usize = 0;
    const CHANNEL_STATUS_ID_OFFSET: usize = SIZE_OF_LONG; // 8
    pub const LENGTH: usize = Self::CHANNEL_STATUS_ID_OFFSET + SIZE_OF_INT; // 12

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + Self::CORRELATION_ID_OFFSET, self.correlation_id);
        buf.put_int(
            offset + Self::CHANNEL_STATUS_ID_OFFSET,
            self.channel_status_indicator_id,
        );
        Self::LENGTH
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::LENGTH, ON_SUBSCRIPTION_READY)?;
        Ok(Self {
            correlation_id: sub.get_long(Self::CORRELATION_ID_OFFSET),
            channel_status_indicator_id: sub.get_int(Self::CHANNEL_STATUS_ID_OFFSET),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageBuffersReady {
    pub correlation_id: i64,
    pub session_id: i32,
    pub stream_id: i32,
    pub subscription_registration_id: i64,
    pub subscriber_position_id: i32,
    pub log_file_name: String,
    pub source_identity: String,
}

impl ImageBuffersReady {
    const CORRELATION_ID_OFFSET: usize = 0;
    const SESSION_ID_OFFSET: usize = SIZE_OF_LONG; // 8
    const STREAM_ID_OFFSET: usize = Self::SESSION_ID_OFFSET + SIZE_OF_INT; // 12
    const SUB_REG_ID_OFFSET: usize = Self::STREAM_ID_OFFSET + SIZE_OF_INT; // 16
    const SUB_POS_ID_OFFSET: usize = Self::SUB_REG_ID_OFFSET + SIZE_OF_LONG; // 24
    const LOG_FILE_OFFSET: usize = Self::SUB_POS_ID_OFFSET + SIZE_OF_INT; // 28

    pub fn encoded_length(log_file_name: &str, source_identity: &str) -> usize {
        Self::LOG_FILE_OFFSET
            + SIZE_OF_INT
            + align(log_file_name.len(), SIZE_OF_INT)
            + SIZE_OF_INT
            + source_identity.len()
    }

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + Self::CORRELATION_ID_OFFSET, self.correlation_id);
        buf.put_int(offset + Self::SESSION_ID_OFFSET, self.session_id);
        buf.put_int(offset + Self::STREAM_ID_OFFSET, self.stream_id);
        buf.put_long(
            offset + Self::SUB_REG_ID_OFFSET,
            self.subscription_registration_id,
        );
        buf.put_int(offset + Self::SUB_POS_ID_OFFSET, self.subscriber_position_id);
        buf.put_string_ascii(offset + Self::LOG_FILE_OFFSET, &self.log_file_name);
        let aligned_log_len = align(self.log_file_name.len(), SIZE_OF_INT);
        for i in self.log_file_name.len()..aligned_log_len {
            buf.put_byte(offset + Self::LOG_FILE_OFFSET + SIZE_OF_INT + i, 0);
        }
        let src_id_offset = Self::LOG_FILE_OFFSET + SIZE_OF_INT + aligned_log_len;
        let written = buf.put_string_ascii(offset + src_id_offset, &self.source_identity);
        src_id_offset + written
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize) -> Result<Self> {
        let sub = check_decode_bounds(
            buf,
            offset,
            len,
            Self::LOG_FILE_OFFSET + SIZE_OF_INT,
            ON_AVAILABLE_IMAGE,
        )?;
        let (log_file_name, raw_log_len) =
            read_string_ascii_once(sub, Self::LOG_FILE_OFFSET, ON_AVAILABLE_IMAGE, "log_file")?;
        let src_id_offset = Self::LOG_FILE_OFFSET
            .checked_add(SIZE_OF_INT)
            .and_then(|o| o.checked_add(align(raw_log_len, SIZE_OF_INT)))
            .ok_or_else(|| malformed(ON_AVAILABLE_IMAGE, "source_identity offset overflow"))?;
        let (source_identity, _) =
            read_string_ascii_once(sub, src_id_offset, ON_AVAILABLE_IMAGE, "source_identity")?;
        Ok(Self {
            correlation_id: sub.get_long(Self::CORRELATION_ID_OFFSET),
            session_id: sub.get_int(Self::SESSION_ID_OFFSET),
            stream_id: sub.get_int(Self::STREAM_ID_OFFSET),
            subscription_registration_id: sub.get_long(Self::SUB_REG_ID_OFFSET),
            subscriber_position_id: sub.get_int(Self::SUB_POS_ID_OFFSET),
            log_file_name,
            source_identity,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageMessage {
    pub correlation_id: i64,
    pub subscription_registration_id: i64,
    pub stream_id: i32,
    pub channel: String,
}

impl ImageMessage {
    const CORRELATION_ID_OFFSET: usize = 0;
    const SUB_REG_ID_OFFSET: usize = SIZE_OF_LONG; // 8
    const STREAM_ID_OFFSET: usize = Self::SUB_REG_ID_OFFSET + SIZE_OF_LONG; // 16
    const CHANNEL_OFFSET: usize = Self::STREAM_ID_OFFSET + SIZE_OF_INT; // 20
    const MIN_LEN: usize = Self::CHANNEL_OFFSET + SIZE_OF_INT; // 24

    pub fn encoded_length(channel: &str) -> usize {
        Self::MIN_LEN + channel.len()
    }

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + Self::CORRELATION_ID_OFFSET, self.correlation_id);
        buf.put_long(
            offset + Self::SUB_REG_ID_OFFSET,
            self.subscription_registration_id,
        );
        buf.put_int(offset + Self::STREAM_ID_OFFSET, self.stream_id);
        let written = buf.put_string_ascii(offset + Self::CHANNEL_OFFSET, &self.channel);
        Self::CHANNEL_OFFSET + written
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::MIN_LEN, ON_UNAVAILABLE_IMAGE)?;
        let (channel, _) =
            read_string_ascii_once(sub, Self::CHANNEL_OFFSET, ON_UNAVAILABLE_IMAGE, "channel")?;
        Ok(Self {
            correlation_id: sub.get_long(Self::CORRELATION_ID_OFFSET),
            subscription_registration_id: sub.get_long(Self::SUB_REG_ID_OFFSET),
            stream_id: sub.get_int(Self::STREAM_ID_OFFSET),
            channel,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorResponse {
    pub offending_command_correlation_id: i64,
    pub error_code: ErrorCode,
    pub error_message: String,
}

impl ErrorResponse {
    const CORRELATION_ID_OFFSET: usize = 0;
    const ERROR_CODE_OFFSET: usize = SIZE_OF_LONG; // 8
    const ERROR_MSG_OFFSET: usize = Self::ERROR_CODE_OFFSET + SIZE_OF_INT; // 12
    const MIN_LEN: usize = Self::ERROR_MSG_OFFSET + SIZE_OF_INT; // 16

    pub fn encoded_length(msg: &str) -> usize {
        Self::MIN_LEN + msg.len()
    }

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(
            offset + Self::CORRELATION_ID_OFFSET,
            self.offending_command_correlation_id,
        );
        buf.put_int(offset + Self::ERROR_CODE_OFFSET, self.error_code.value());
        let written = buf.put_string_ascii(offset + Self::ERROR_MSG_OFFSET, &self.error_message);
        Self::ERROR_MSG_OFFSET + written
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::MIN_LEN, ON_ERROR)?;
        let (error_message, _) =
            read_string_ascii_once(sub, Self::ERROR_MSG_OFFSET, ON_ERROR, "error_message")?;
        Ok(Self {
            offending_command_correlation_id: sub.get_long(Self::CORRELATION_ID_OFFSET),
            error_code: ErrorCode::from_i32(sub.get_int(Self::ERROR_CODE_OFFSET)),
            error_message,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationSucceeded {
    pub correlation_id: i64,
}

impl OperationSucceeded {
    pub const LENGTH: usize = SIZE_OF_LONG;

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset, self.correlation_id);
        Self::LENGTH
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::LENGTH, ON_OPERATION_SUCCESS)?;
        Ok(Self {
            correlation_id: sub.get_long(0),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterUpdate {
    pub correlation_id: i64,
    pub counter_id: i32,
}

impl CounterUpdate {
    const CORRELATION_ID_OFFSET: usize = 0;
    const COUNTER_ID_OFFSET: usize = SIZE_OF_LONG; // 8
    pub const LENGTH: usize = Self::COUNTER_ID_OFFSET + SIZE_OF_INT; // 12

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + Self::CORRELATION_ID_OFFSET, self.correlation_id);
        buf.put_int(offset + Self::COUNTER_ID_OFFSET, self.counter_id);
        Self::LENGTH
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize) -> Result<Self> {
        Self::decode_for(buf, offset, len, ON_COUNTER_READY)
    }

    pub fn decode_for(
        buf: AtomicBuffer,
        offset: usize,
        len: usize,
        msg_type_id: i32,
    ) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::LENGTH, msg_type_id)?;
        Ok(Self {
            correlation_id: sub.get_long(Self::CORRELATION_ID_OFFSET),
            counter_id: sub.get_int(Self::COUNTER_ID_OFFSET),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientTimeout {
    pub client_id: i64,
}

impl ClientTimeout {
    pub const LENGTH: usize = SIZE_OF_LONG;

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset, self.client_id);
        Self::LENGTH
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::LENGTH, ON_CLIENT_TIMEOUT)?;
        Ok(Self {
            client_id: sub.get_long(0),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NextAvailableSessionIdResponse {
    pub correlation_id: i64,
    pub next_session_id: i32,
}

impl NextAvailableSessionIdResponse {
    const CORRELATION_ID_OFFSET: usize = 0;
    const NEXT_SESSION_ID_OFFSET: usize = SIZE_OF_LONG; // 8
    pub const LENGTH: usize = Self::NEXT_SESSION_ID_OFFSET + SIZE_OF_INT; // 12

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + Self::CORRELATION_ID_OFFSET, self.correlation_id);
        buf.put_int(offset + Self::NEXT_SESSION_ID_OFFSET, self.next_session_id);
        Self::LENGTH
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::LENGTH, ON_NEXT_AVAILABLE_SESSION_ID)?;
        Ok(Self {
            correlation_id: sub.get_long(Self::CORRELATION_ID_OFFSET),
            next_session_id: sub.get_int(Self::NEXT_SESSION_ID_OFFSET),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationErrorFrame {
    pub registration_id: i64,
    pub destination_registration_id: i64,
    pub session_id: i32,
    pub stream_id: i32,
    pub receiver_id: i64,
    pub group_tag: i64,
    pub source_address: SocketAddr,
    pub error_code: ErrorCode,
    pub error_message: String,
}

impl PublicationErrorFrame {
    const REGISTRATION_ID_OFFSET: usize = 0;
    const DESTINATION_REGISTRATION_ID_OFFSET: usize = Self::REGISTRATION_ID_OFFSET + SIZE_OF_LONG; // 8
    const SESSION_ID_OFFSET: usize = Self::DESTINATION_REGISTRATION_ID_OFFSET + SIZE_OF_LONG; // 16
    const STREAM_ID_OFFSET: usize = Self::SESSION_ID_OFFSET + SIZE_OF_INT; // 20
    const RECEIVER_ID_OFFSET: usize = Self::STREAM_ID_OFFSET + SIZE_OF_INT; // 24
    const GROUP_TAG_OFFSET: usize = Self::RECEIVER_ID_OFFSET + SIZE_OF_LONG; // 32
    const ADDRESS_TYPE_OFFSET: usize = Self::GROUP_TAG_OFFSET + SIZE_OF_LONG; // 40
    const ADDRESS_PORT_OFFSET: usize = Self::ADDRESS_TYPE_OFFSET + SIZE_OF_SHORT; // 42
    const ADDRESS_OFFSET: usize = Self::ADDRESS_PORT_OFFSET + SIZE_OF_SHORT; // 44
    const ERROR_CODE_OFFSET: usize = Self::ADDRESS_OFFSET + 16; // 60
    const ERROR_MESSAGE_OFFSET: usize = Self::ERROR_CODE_OFFSET + SIZE_OF_INT; // 64
    const MIN_LEN: usize = Self::ERROR_MESSAGE_OFFSET + SIZE_OF_INT; // 68

    pub fn encoded_length(error_message: &str) -> usize {
        Self::MIN_LEN + error_message.len()
    }

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        buf.put_long(offset + Self::REGISTRATION_ID_OFFSET, self.registration_id);
        buf.put_long(
            offset + Self::DESTINATION_REGISTRATION_ID_OFFSET,
            self.destination_registration_id,
        );
        buf.put_int(offset + Self::SESSION_ID_OFFSET, self.session_id);
        buf.put_int(offset + Self::STREAM_ID_OFFSET, self.stream_id);
        buf.put_long(offset + Self::RECEIVER_ID_OFFSET, self.receiver_id);
        buf.put_long(offset + Self::GROUP_TAG_OFFSET, self.group_tag);
        let (addr_type, addr_bytes) = encode_ip_address_bytes(self.source_address.ip());
        buf.put_short(offset + Self::ADDRESS_TYPE_OFFSET, addr_type);
        buf.put_u16(offset + Self::ADDRESS_PORT_OFFSET, self.source_address.port());
        buf.put_bytes(offset + Self::ADDRESS_OFFSET, &addr_bytes);
        buf.put_int(offset + Self::ERROR_CODE_OFFSET, self.error_code.value());
        let written = buf.put_string_ascii(offset + Self::ERROR_MESSAGE_OFFSET, &self.error_message);
        Self::ERROR_MESSAGE_OFFSET + written
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize) -> Result<Self> {
        let sub = check_decode_bounds(buf, offset, len, Self::MIN_LEN, ON_PUBLICATION_ERROR)?;
        let addr_type = sub.get_short(Self::ADDRESS_TYPE_OFFSET);
        let port = sub.get_u16(Self::ADDRESS_PORT_OFFSET);
        let mut addr_bytes = [0u8; 16];
        sub.get_bytes(Self::ADDRESS_OFFSET, &mut addr_bytes);
        let source_address = decode_socket_addr(addr_type, port, &addr_bytes)
            .ok_or_else(|| malformed(ON_PUBLICATION_ERROR, "invalid address type"))?;
        let (error_message, _) = read_string_ascii_once(
            sub,
            Self::ERROR_MESSAGE_OFFSET,
            ON_PUBLICATION_ERROR,
            "error_message",
        )?;
        Ok(Self {
            registration_id: sub.get_long(Self::REGISTRATION_ID_OFFSET),
            destination_registration_id: sub.get_long(Self::DESTINATION_REGISTRATION_ID_OFFSET),
            session_id: sub.get_int(Self::SESSION_ID_OFFSET),
            stream_id: sub.get_int(Self::STREAM_ID_OFFSET),
            receiver_id: sub.get_long(Self::RECEIVER_ID_OFFSET),
            group_tag: sub.get_long(Self::GROUP_TAG_OFFSET),
            source_address,
            error_code: ErrorCode::from_i32(sub.get_int(Self::ERROR_CODE_OFFSET)),
            error_message,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_01_bounds_check_rejects_oob_and_lossy_utf8_aligns_on_raw_len() {
        let mut backing = vec![0u8; 16];
        let ab = unsafe { AtomicBuffer::from_mut_slice(&mut backing) };
        assert!(CorrelatedMessage::decode(ab, 8, 16, CLIENT_KEEPALIVE).is_err());
        assert!(PublicationMessage::decode(ab, 8, 24, ADD_PUBLICATION).is_err());
        assert!(CounterMessage::decode(ab, 8, 28, ADD_COUNTER).is_err());
        assert!(ImageBuffersReady::decode(ab, 8, 32).is_err());

        // Raw invalid UTF-8 bytes ([0xFF, 0xFE]) in log_file_name expand under lossy UTF-8,
        // so source_identity offset must still align on raw byte length (2 -> aligned 4).
        let mut img_buf = vec![0u8; 64];
        let img_ab = unsafe { AtomicBuffer::from_mut_slice(&mut img_buf) };
        img_ab.put_long(0, 11);
        img_ab.put_int(8, 22);
        img_ab.put_int(12, 33);
        img_ab.put_long(16, 44);
        img_ab.put_int(24, 55);
        // log_file_name at 28: len=2, bytes=[0xFF, 0xFE], aligned=4 => next offset = 28 + 4 + 4 = 36
        img_ab.put_int(28, 2);
        img_ab.put_bytes(32, &[0xFF, 0xFE]);
        let src_written = img_ab.put_string_ascii(36, "127.0.0.1:40123");
        let decoded = ImageBuffersReady::decode(img_ab, 0, 36 + src_written).unwrap();
        assert_eq!(decoded.source_identity, "127.0.0.1:40123");
    }

    #[test]
    fn cmd_02_unaligned_mutable_publication_decode() {
        let mut buf = [0u8; 64];
        let off = if (buf.as_ptr() as usize).is_multiple_of(4) { 1 } else { 0 };
        let ab = unsafe { AtomicBuffer::from_mut_slice(&mut buf) };
        ab.put_long(off, 100);
        ab.put_long(off + 8, 200);
        ab.put_int(off + 16, 1001);
        let chan_written = ab.put_string_ascii(off + 20, "aeron:ipc");
        let msg = PublicationMessage::decode(ab, off, 20 + chan_written, ADD_PUBLICATION).unwrap();
        assert_eq!(msg.stream_id, 1001);
        assert_eq!(msg.channel, "aeron:ipc");

        // Also test unaligned 0-filled buffer (reproduces crash-690975004a490f41.min.bin path).
        let mut zero_buf = [0u8; 64];
        let zoff = if (zero_buf.as_ptr() as usize).is_multiple_of(4) { 3 } else { 0 };
        let zab = unsafe { AtomicBuffer::from_mut_slice(&mut zero_buf) };
        let res = PublicationMessage::decode(zab, zoff, 36, ADD_PUBLICATION);
        assert!(res.is_ok());
    }
}
