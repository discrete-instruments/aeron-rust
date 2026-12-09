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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorrelatedMessage {
    pub client_id: i64,
    pub correlation_id: i64,
}

impl CorrelatedMessage {
    pub fn decode(buf: AtomicBuffer, offset: usize, len: usize, msg_type_id: i32) -> Result<Self> {
        if len < CORRELATED_LENGTH {
            return Err(malformed(msg_type_id, format!("too short: len={len}")));
        }
        Ok(Self {
            client_id: buf.get_long(offset + CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: buf.get_long(offset + CORRELATED_CORRELATION_ID_OFFSET),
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
        if len < Self::MIN_LEN {
            return Err(malformed(msg_type_id, format!("too short: len={len}")));
        }
        let chan_len = buf.get_int(offset + Self::CHANNEL_OFFSET);
        if chan_len < 0 || Self::MIN_LEN + chan_len as usize > len {
            return Err(malformed(
                msg_type_id,
                format!("invalid channel length: chan_len={chan_len}, len={len}"),
            ));
        }
        let channel = buf
            .sub_buffer(offset, len)
            .try_get_string_ascii(Self::CHANNEL_OFFSET)
            .map_err(|e| malformed(msg_type_id, e))?;
        Ok(Self {
            client_id: buf.get_long(offset + CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: buf.get_long(offset + CORRELATED_CORRELATION_ID_OFFSET),
            stream_id: buf.get_int(offset + Self::STREAM_ID_OFFSET),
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
        if len < Self::MIN_LEN {
            return Err(malformed(msg_type_id, format!("too short: len={len}")));
        }
        let chan_len = buf.get_int(offset + Self::CHANNEL_OFFSET);
        if chan_len < 0 || Self::MIN_LEN + chan_len as usize > len {
            return Err(malformed(msg_type_id, "invalid channel length"));
        }
        let channel = buf
            .sub_buffer(offset, len)
            .try_get_string_ascii(Self::CHANNEL_OFFSET)
            .map_err(|e| malformed(msg_type_id, e))?;
        Ok(Self {
            client_id: buf.get_long(offset + CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: buf.get_long(offset + CORRELATED_CORRELATION_ID_OFFSET),
            registration_correlation_id: buf.get_long(offset + Self::REG_CORRELATION_ID_OFFSET),
            stream_id: buf.get_int(offset + Self::STREAM_ID_OFFSET),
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
        if len < Self::LENGTH {
            return Err(malformed(msg_type_id, format!("too short: len={len}")));
        }
        Ok(Self {
            client_id: buf.get_long(offset + CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: buf.get_long(offset + CORRELATED_CORRELATION_ID_OFFSET),
            registration_id: buf.get_long(offset + Self::REGISTRATION_ID_OFFSET),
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
        if len < Self::MIN_LEN {
            return Err(malformed(msg_type_id, format!("too short: len={len}")));
        }
        let chan_len = buf.get_int(offset + Self::CHANNEL_OFFSET);
        if chan_len < 0 || Self::MIN_LEN + chan_len as usize > len {
            return Err(malformed(msg_type_id, "invalid destination channel length"));
        }
        let channel = buf
            .sub_buffer(offset, len)
            .try_get_string_ascii(Self::CHANNEL_OFFSET)
            .map_err(|e| malformed(msg_type_id, e))?;
        Ok(Self {
            client_id: buf.get_long(offset + CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: buf.get_long(offset + CORRELATED_CORRELATION_ID_OFFSET),
            registration_correlation_id: buf.get_long(offset + Self::REG_CORRELATION_ID_OFFSET),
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
        if len < Self::LENGTH {
            return Err(malformed(msg_type_id, format!("too short: len={len}")));
        }
        Ok(Self {
            client_id: buf.get_long(offset + CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: buf.get_long(offset + CORRELATED_CORRELATION_ID_OFFSET),
            resource_registration_id: buf.get_long(offset + Self::RESOURCE_REG_ID_OFFSET),
            destination_registration_id: buf.get_long(offset + Self::DEST_REG_ID_OFFSET),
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
        if len < Self::MIN_LEN {
            return Err(malformed(msg_type_id, format!("too short: len={len}")));
        }
        let key_len_i = buf.get_int(offset + Self::KEY_LENGTH_OFFSET);
        if key_len_i < 0 {
            return Err(malformed(msg_type_id, "negative key length"));
        }
        let key_len = key_len_i as usize;
        let label_len_offset = Self::KEY_BUFFER_OFFSET + align(key_len, SIZE_OF_INT);
        if label_len_offset + SIZE_OF_INT > len {
            return Err(malformed(msg_type_id, "too short for key"));
        }
        let label_len_i = buf.get_int(offset + label_len_offset);
        if label_len_i < 0 || label_len_offset + SIZE_OF_INT + label_len_i as usize > len {
            return Err(malformed(msg_type_id, "too short for label"));
        }
        let mut key = vec![0u8; key_len];
        if key_len > 0 {
            buf.get_bytes(offset + Self::KEY_BUFFER_OFFSET, &mut key);
        }
        let label = buf
            .sub_buffer(offset, len)
            .try_get_string_ascii(label_len_offset)
            .map_err(|e| malformed(msg_type_id, e))?;
        Ok(Self {
            client_id: buf.get_long(offset + CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: buf.get_long(offset + CORRELATED_CORRELATION_ID_OFFSET),
            type_id: buf.get_int(offset + Self::TYPE_ID_OFFSET),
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
        if len < Self::MIN_LEN {
            return Err(malformed(msg_type_id, format!("too short: len={len}")));
        }
        let key_len_i = buf.get_int(offset + Self::KEY_LENGTH_OFFSET);
        if key_len_i < 0 {
            return Err(malformed(msg_type_id, "negative key length"));
        }
        let key_len = key_len_i as usize;
        let label_len_offset = Self::KEY_BUFFER_OFFSET + align(key_len, SIZE_OF_INT);
        if label_len_offset + SIZE_OF_INT > len {
            return Err(malformed(msg_type_id, "too short for key"));
        }
        let label_len_i = buf.get_int(offset + label_len_offset);
        if label_len_i < 0 || label_len_offset + SIZE_OF_INT + label_len_i as usize > len {
            return Err(malformed(msg_type_id, "too short for label"));
        }
        let mut key = vec![0u8; key_len];
        if key_len > 0 {
            buf.get_bytes(offset + Self::KEY_BUFFER_OFFSET, &mut key);
        }
        let label = buf
            .sub_buffer(offset, len)
            .try_get_string_ascii(label_len_offset)
            .map_err(|e| malformed(msg_type_id, e))?;
        Ok(Self {
            client_id: buf.get_long(offset + CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: buf.get_long(offset + CORRELATED_CORRELATION_ID_OFFSET),
            registration_id: buf.get_long(offset + Self::REGISTRATION_ID_OFFSET),
            type_id: buf.get_int(offset + Self::TYPE_ID_OFFSET),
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
        if len < Self::TOKEN_OFFSET {
            return Err(malformed(msg_type_id, "too short"));
        }
        let token_len_i = buf.get_int(offset + Self::TOKEN_LENGTH_OFFSET);
        if token_len_i < 0 || Self::TOKEN_OFFSET + token_len_i as usize > len {
            return Err(malformed(msg_type_id, "invalid token length"));
        }
        let token_len = token_len_i as usize;
        let mut token = vec![0u8; token_len];
        if token_len > 0 {
            buf.get_bytes(offset + Self::TOKEN_OFFSET, &mut token);
        }
        Ok(Self {
            client_id: buf.get_long(offset + CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: buf.get_long(offset + CORRELATED_CORRELATION_ID_OFFSET),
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
        if len < Self::MIN_LEN {
            return Err(malformed(msg_type_id, format!("too short: len={len}")));
        }
        let reason_len = buf.get_int(offset + Self::REASON_OFFSET);
        if reason_len < 0 || Self::MIN_LEN + reason_len as usize > len {
            return Err(malformed(msg_type_id, "invalid reason length"));
        }
        let reason = buf
            .sub_buffer(offset, len)
            .try_get_string_ascii(Self::REASON_OFFSET)
            .map_err(|e| malformed(msg_type_id, e))?;
        Ok(Self {
            client_id: buf.get_long(offset + CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: buf.get_long(offset + CORRELATED_CORRELATION_ID_OFFSET),
            image_correlation_id: buf.get_long(offset + Self::IMAGE_CORRELATION_ID_OFFSET),
            position: buf.get_long(offset + Self::POSITION_OFFSET),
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
        if len < Self::LENGTH {
            return Err(malformed(msg_type_id, format!("too short: len={len}")));
        }
        Ok(Self {
            client_id: buf.get_long(offset + CORRELATED_CLIENT_ID_OFFSET),
            correlation_id: buf.get_long(offset + CORRELATED_CORRELATION_ID_OFFSET),
            stream_id: buf.get_int(offset + Self::STREAM_ID_OFFSET),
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
        if len < Self::MIN_LEN {
            return Err(malformed(ON_PUBLICATION_READY, "too short"));
        }
        let log_file_name = buf
            .sub_buffer(offset, len)
            .try_get_string_ascii(Self::LOG_FILE_OFFSET)
            .map_err(|e| malformed(ON_PUBLICATION_READY, e))?;
        Ok(Self {
            correlation_id: buf.get_long(offset + Self::CORRELATION_ID_OFFSET),
            registration_id: buf.get_long(offset + Self::REGISTRATION_ID_OFFSET),
            session_id: buf.get_int(offset + Self::SESSION_ID_OFFSET),
            stream_id: buf.get_int(offset + Self::STREAM_ID_OFFSET),
            publication_limit_counter_id: buf.get_int(offset + Self::PUB_LIMIT_ID_OFFSET),
            channel_status_indicator_id: buf.get_int(offset + Self::CHANNEL_STATUS_ID_OFFSET),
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
        if len < Self::LENGTH {
            return Err(malformed(ON_SUBSCRIPTION_READY, "too short"));
        }
        Ok(Self {
            correlation_id: buf.get_long(offset + Self::CORRELATION_ID_OFFSET),
            channel_status_indicator_id: buf.get_int(offset + Self::CHANNEL_STATUS_ID_OFFSET),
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
        if len < Self::LOG_FILE_OFFSET + SIZE_OF_INT {
            return Err(malformed(ON_AVAILABLE_IMAGE, "too short"));
        }
        let sub = buf.sub_buffer(offset, len);
        let log_file_raw_len = sub.get_int(Self::LOG_FILE_OFFSET).max(0) as usize;
        let log_file_name = sub
            .try_get_string_ascii(Self::LOG_FILE_OFFSET)
            .map_err(|e| malformed(ON_AVAILABLE_IMAGE, e))?;
        let src_id_offset =
            Self::LOG_FILE_OFFSET + SIZE_OF_INT + align(log_file_raw_len, SIZE_OF_INT);
        let source_identity = sub
            .try_get_string_ascii(src_id_offset)
            .map_err(|e| malformed(ON_AVAILABLE_IMAGE, e))?;
        Ok(Self {
            correlation_id: buf.get_long(offset + Self::CORRELATION_ID_OFFSET),
            session_id: buf.get_int(offset + Self::SESSION_ID_OFFSET),
            stream_id: buf.get_int(offset + Self::STREAM_ID_OFFSET),
            subscription_registration_id: buf.get_long(offset + Self::SUB_REG_ID_OFFSET),
            subscriber_position_id: buf.get_int(offset + Self::SUB_POS_ID_OFFSET),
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
        if len < Self::MIN_LEN {
            return Err(malformed(ON_UNAVAILABLE_IMAGE, "too short"));
        }
        let channel = buf
            .sub_buffer(offset, len)
            .try_get_string_ascii(Self::CHANNEL_OFFSET)
            .map_err(|e| malformed(ON_UNAVAILABLE_IMAGE, e))?;
        Ok(Self {
            correlation_id: buf.get_long(offset + Self::CORRELATION_ID_OFFSET),
            subscription_registration_id: buf.get_long(offset + Self::SUB_REG_ID_OFFSET),
            stream_id: buf.get_int(offset + Self::STREAM_ID_OFFSET),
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
        if len < Self::MIN_LEN {
            return Err(malformed(ON_ERROR, "too short"));
        }
        let error_message = buf
            .sub_buffer(offset, len)
            .try_get_string_ascii(Self::ERROR_MSG_OFFSET)
            .map_err(|e| malformed(ON_ERROR, e))?;
        Ok(Self {
            offending_command_correlation_id: buf.get_long(offset + Self::CORRELATION_ID_OFFSET),
            error_code: ErrorCode::from_i32(buf.get_int(offset + Self::ERROR_CODE_OFFSET)),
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
        if len < Self::LENGTH {
            return Err(malformed(ON_OPERATION_SUCCESS, "too short"));
        }
        Ok(Self {
            correlation_id: buf.get_long(offset),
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
        if len < Self::LENGTH {
            return Err(malformed(msg_type_id, "too short"));
        }
        Ok(Self {
            correlation_id: buf.get_long(offset + Self::CORRELATION_ID_OFFSET),
            counter_id: buf.get_int(offset + Self::COUNTER_ID_OFFSET),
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
        if len < Self::LENGTH {
            return Err(malformed(ON_CLIENT_TIMEOUT, "too short"));
        }
        Ok(Self {
            client_id: buf.get_long(offset),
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
        if len < Self::LENGTH {
            return Err(malformed(ON_NEXT_AVAILABLE_SESSION_ID, "too short"));
        }
        Ok(Self {
            correlation_id: buf.get_long(offset + Self::CORRELATION_ID_OFFSET),
            next_session_id: buf.get_int(offset + Self::NEXT_SESSION_ID_OFFSET),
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
        if len < Self::MIN_LEN {
            return Err(malformed(ON_PUBLICATION_ERROR, "too short"));
        }
        let addr_type = buf.get_short(offset + Self::ADDRESS_TYPE_OFFSET);
        let port = buf.get_u16(offset + Self::ADDRESS_PORT_OFFSET);
        let mut addr_bytes = [0u8; 16];
        buf.get_bytes(offset + Self::ADDRESS_OFFSET, &mut addr_bytes);
        let source_address = decode_socket_addr(addr_type, port, &addr_bytes)
            .ok_or_else(|| malformed(ON_PUBLICATION_ERROR, "invalid address type"))?;
        let error_message = buf
            .sub_buffer(offset, len)
            .try_get_string_ascii(Self::ERROR_MESSAGE_OFFSET)
            .map_err(|e| malformed(ON_PUBLICATION_ERROR, e))?;
        Ok(Self {
            registration_id: buf.get_long(offset + Self::REGISTRATION_ID_OFFSET),
            destination_registration_id: buf
                .get_long(offset + Self::DESTINATION_REGISTRATION_ID_OFFSET),
            session_id: buf.get_int(offset + Self::SESSION_ID_OFFSET),
            stream_id: buf.get_int(offset + Self::STREAM_ID_OFFSET),
            receiver_id: buf.get_long(offset + Self::RECEIVER_ID_OFFSET),
            group_tag: buf.get_long(offset + Self::GROUP_TAG_OFFSET),
            source_address,
            error_code: ErrorCode::from_i32(buf.get_int(offset + Self::ERROR_CODE_OFFSET)),
            error_message,
        })
    }
}
