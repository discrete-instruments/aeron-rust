use aeron_common::bitutil::{
    semantic_version_compose, semantic_version_major, semantic_version_minor, semantic_version_patch,
};

use crate::error::{Result, SelectorError};

pub const SELECTOR_VERSION_MAJOR: u8 = 0;
pub const SELECTOR_VERSION_MINOR: u8 = 2;
pub const SELECTOR_VERSION_PATCH: u8 = 0;
pub const SELECTOR_VERSION_TEXT: &str = "0.2.0";
pub const SELECTOR_COMMIT: &str = match option_env!("AERON_SELECTOR_COMMIT") {
    Some(c) => c,
    None => "rust-1.55.0",
};

pub const MIN_DRIVER_VERSION_TUPLE: (u8, u8, u8) = (1, 43, 0);
pub const MIN_DRIVER_VERSION: i32 = semantic_version_compose(1, 43, 0);

pub const MAX_FRAME_PAYLOAD_LEN: usize = 64 * 1024;
pub const MAX_REGISTER_CHANNEL_LEN: usize = MAX_FRAME_PAYLOAD_LEN - 17;
pub const MAX_READY_NOTIFY_IDS: usize = (MAX_FRAME_PAYLOAD_LEN - 13) / 8;

pub const ERR_VERSION_MISMATCH: u16 = 1;
pub const ERR_DUPLICATE_CLIENT: u16 = 2;
pub const ERR_INVALID_REQUEST: u16 = 3;
pub const ERR_DRIVER_ERROR: u16 = 4;

pub const MSG_CLIENT_HELLO: u8 = 0x01;
pub const MSG_SERVER_HELLO: u8 = 0x02;
pub const MSG_REGISTER_SUBSCRIPTION: u8 = 0x03;
pub const MSG_UNREGISTER_SUBSCRIPTION: u8 = 0x04;
pub const MSG_ACK: u8 = 0x05;
pub const MSG_WAIT_READY: u8 = 0x06;
pub const MSG_READY_NOTIFY: u8 = 0x07;
pub const MSG_CLOSE: u8 = 0x08;
pub const MSG_ERROR: u8 = 0x7F;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectorFrame {
    ClientHello {
        major: u8,
        minor: u8,
        patch: u8,
        aeron_client_id: i64,
    },
    ServerHello {
        major: u8,
        minor: u8,
        patch: u8,
        assigned_client_id: i64,
    },
    RegisterSubscription {
        sub_registration_id: i64,
        stream_id: i32,
        channel: String,
    },
    UnregisterSubscription {
        sub_registration_id: i64,
    },
    Ack {
        ref_id: i64,
    },
    WaitReady {
        seq: u64,
        immediate_only: bool,
    },
    ReadyNotify {
        seq: u64,
        ready_sub_reg_ids: Vec<i64>,
    },
    Close,
    Error {
        code: u16,
        message: String,
    },
}

#[inline]
pub fn current_version_tuple() -> (u8, u8, u8) {
    (
        SELECTOR_VERSION_MAJOR,
        SELECTOR_VERSION_MINOR,
        SELECTOR_VERSION_PATCH,
    )
}

#[inline]
pub fn is_protocol_compatible(client: (u8, u8, u8), daemon: (u8, u8, u8)) -> bool {
    client.0 == daemon.0 && client.1 == daemon.1
}

/// Validates that the connected Media Driver version meets the `1.43.0` minimum.
pub fn validate_driver_version(version: i32) -> Result<()> {
    let found = (
        semantic_version_major(version),
        semantic_version_minor(version),
        semantic_version_patch(version),
    );
    if found < MIN_DRIVER_VERSION_TUPLE {
        return Err(SelectorError::UnsupportedDriverVersion {
            found: version,
            minimum: MIN_DRIVER_VERSION,
        });
    }
    Ok(())
}

impl SelectorFrame {
    pub fn encode_ready_notify(seq: u64, ready_sub_reg_ids: &[i64], out: &mut Vec<u8>) {
        let count = ready_sub_reg_ids.len().min(MAX_READY_NOTIFY_IDS);
        let len_pos = out.len();
        out.extend_from_slice(&[0u8; 4]);
        let start = out.len();
        out.push(MSG_READY_NOTIFY);
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&(count as u32).to_le_bytes());
        for id in &ready_sub_reg_ids[..count] {
            out.extend_from_slice(&id.to_le_bytes());
        }
        let payload_len = (out.len() - start) as u32;
        out[len_pos..len_pos + 4].copy_from_slice(&payload_len.to_le_bytes());
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        let len_pos = out.len();
        out.extend_from_slice(&[0u8; 4]);
        let start = out.len();
        match self {
            Self::ClientHello {
                major,
                minor,
                patch,
                aeron_client_id,
            } => {
                out.push(MSG_CLIENT_HELLO);
                out.push(*major);
                out.push(*minor);
                out.push(*patch);
                out.extend_from_slice(&aeron_client_id.to_le_bytes());
            }
            Self::ServerHello {
                major,
                minor,
                patch,
                assigned_client_id,
            } => {
                out.push(MSG_SERVER_HELLO);
                out.push(*major);
                out.push(*minor);
                out.push(*patch);
                out.extend_from_slice(&assigned_client_id.to_le_bytes());
            }
            Self::RegisterSubscription {
                sub_registration_id,
                stream_id,
                channel,
            } => {
                out.push(MSG_REGISTER_SUBSCRIPTION);
                out.extend_from_slice(&sub_registration_id.to_le_bytes());
                out.extend_from_slice(&stream_id.to_le_bytes());
                let bytes = channel.as_bytes();
                out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(bytes);
            }
            Self::UnregisterSubscription { sub_registration_id } => {
                out.push(MSG_UNREGISTER_SUBSCRIPTION);
                out.extend_from_slice(&sub_registration_id.to_le_bytes());
            }
            Self::Ack { ref_id } => {
                out.push(MSG_ACK);
                out.extend_from_slice(&ref_id.to_le_bytes());
            }
            Self::WaitReady {
                seq,
                immediate_only,
            } => {
                out.push(MSG_WAIT_READY);
                out.extend_from_slice(&seq.to_le_bytes());
                out.push(u8::from(*immediate_only));
            }
            Self::ReadyNotify {
                seq,
                ready_sub_reg_ids,
            } => {
                out.truncate(len_pos);
                Self::encode_ready_notify(*seq, ready_sub_reg_ids, out);
                return;
            }
            Self::Close => {
                out.push(MSG_CLOSE);
            }
            Self::Error { code, message } => {
                out.push(MSG_ERROR);
                out.extend_from_slice(&code.to_le_bytes());
                let bytes = message.as_bytes();
                out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(bytes);
            }
        }
        let payload_len = (out.len() - start) as u32;
        out[len_pos..len_pos + 4].copy_from_slice(&payload_len.to_le_bytes());
    }

    pub fn try_decode(buf: &[u8]) -> Result<Option<(Self, usize)>> {
        if buf.len() < 4 {
            return Ok(None);
        }
        let payload_len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if payload_len == 0 || payload_len > MAX_FRAME_PAYLOAD_LEN {
            return Err(SelectorError::Protocol(format!(
                "invalid selector frame length {payload_len}"
            )));
        }
        if buf.len() < 4 + payload_len {
            return Ok(None);
        }
        let payload = &buf[4..4 + payload_len];
        let msg_type = payload[0];
        let body = &payload[1..];
        let frame = match msg_type {
            MSG_CLIENT_HELLO => {
                if body.len() != 11 {
                    return Err(SelectorError::Protocol("invalid ClientHello".into()));
                }
                Self::ClientHello {
                    major: body[0],
                    minor: body[1],
                    patch: body[2],
                    aeron_client_id: i64::from_le_bytes(body[3..11].try_into().unwrap()),
                }
            }
            MSG_SERVER_HELLO => {
                if body.len() != 11 {
                    return Err(SelectorError::Protocol("invalid ServerHello".into()));
                }
                Self::ServerHello {
                    major: body[0],
                    minor: body[1],
                    patch: body[2],
                    assigned_client_id: i64::from_le_bytes(body[3..11].try_into().unwrap()),
                }
            }
            MSG_REGISTER_SUBSCRIPTION => {
                if body.len() < 16 {
                    return Err(SelectorError::Protocol("invalid RegisterSubscription".into()));
                }
                let sub_registration_id = i64::from_le_bytes(body[0..8].try_into().unwrap());
                let stream_id = i32::from_le_bytes(body[8..12].try_into().unwrap());
                let chan_len = u32::from_le_bytes(body[12..16].try_into().unwrap()) as usize;
                if chan_len.checked_add(16) != Some(body.len()) {
                    return Err(SelectorError::Protocol(
                        "mismatched channel length in RegisterSubscription".into(),
                    ));
                }
                let channel = std::str::from_utf8(&body[16..])
                    .map_err(|_| SelectorError::Protocol("non-UTF8 channel URI".into()))?
                    .to_string();
                Self::RegisterSubscription {
                    sub_registration_id,
                    stream_id,
                    channel,
                }
            }
            MSG_UNREGISTER_SUBSCRIPTION => {
                if body.len() != 8 {
                    return Err(SelectorError::Protocol("invalid UnregisterSubscription".into()));
                }
                Self::UnregisterSubscription {
                    sub_registration_id: i64::from_le_bytes(body[0..8].try_into().unwrap()),
                }
            }
            MSG_ACK => {
                if body.len() != 8 {
                    return Err(SelectorError::Protocol("invalid Ack".into()));
                }
                Self::Ack {
                    ref_id: i64::from_le_bytes(body[0..8].try_into().unwrap()),
                }
            }
            MSG_WAIT_READY => {
                if body.len() != 9 {
                    return Err(SelectorError::Protocol("invalid WaitReady".into()));
                }
                Self::WaitReady {
                    seq: u64::from_le_bytes(body[0..8].try_into().unwrap()),
                    immediate_only: body[8] != 0,
                }
            }
            MSG_READY_NOTIFY => {
                if body.len() < 12 {
                    return Err(SelectorError::Protocol("invalid ReadyNotify".into()));
                }
                let seq = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let count = u32::from_le_bytes(body[8..12].try_into().unwrap()) as usize;
                if count.checked_mul(8).and_then(|n| n.checked_add(12)) != Some(body.len()) {
                    return Err(SelectorError::Protocol("invalid ReadyNotify count".into()));
                }
                let mut ids = Vec::with_capacity(count);
                for i in 0..count {
                    let off = 12 + i * 8;
                    ids.push(i64::from_le_bytes(body[off..off + 8].try_into().unwrap()));
                }
                Self::ReadyNotify {
                    seq,
                    ready_sub_reg_ids: ids,
                }
            }
            MSG_CLOSE => {
                if !body.is_empty() {
                    return Err(SelectorError::Protocol("invalid Close".into()));
                }
                Self::Close
            }
            MSG_ERROR => {
                if body.len() < 6 {
                    return Err(SelectorError::Protocol("invalid Error frame".into()));
                }
                let code = u16::from_le_bytes(body[0..2].try_into().unwrap());
                let msg_len = u32::from_le_bytes(body[2..6].try_into().unwrap()) as usize;
                if msg_len.checked_add(6) != Some(body.len()) {
                    return Err(SelectorError::Protocol("mismatched Error length".into()));
                }
                let message = std::str::from_utf8(&body[6..])
                    .map_err(|_| SelectorError::Protocol("non-UTF8 error message".into()))?
                    .to_string();
                Self::Error { code, message }
            }
            other => {
                return Err(SelectorError::Protocol(format!(
                    "unknown selector frame type {other:#x}"
                )));
            }
        };
        Ok(Some((frame, 4 + payload_len)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_notify_caps_len_and_decode_checks_overflow() {
        let ids: Vec<i64> = (0..=(MAX_READY_NOTIFY_IDS + 20) as i64).collect();
        let mut encoded = Vec::new();
        SelectorFrame::encode_ready_notify(42, &ids, &mut encoded);
        let payload_len = u32::from_le_bytes(encoded[0..4].try_into().unwrap()) as usize;
        assert!(payload_len <= MAX_FRAME_PAYLOAD_LEN);
        let (decoded, consumed) = SelectorFrame::try_decode(&encoded).unwrap().unwrap();
        assert_eq!(consumed, encoded.len());
        match decoded {
            SelectorFrame::ReadyNotify {
                seq,
                ready_sub_reg_ids,
            } => {
                assert_eq!(seq, 42);
                assert_eq!(ready_sub_reg_ids.len(), MAX_READY_NOTIFY_IDS);
            }
            other => panic!("unexpected decoded frame: {other:?}"),
        }

        // Crafted ReadyNotify with count = u32::MAX / 0x2000_0000 must fail cleanly without overflow.
        let mut bad = Vec::new();
        bad.extend_from_slice(&13u32.to_le_bytes());
        bad.push(MSG_READY_NOTIFY);
        bad.extend_from_slice(&1u64.to_le_bytes());
        bad.extend_from_slice(&0x2000_0000u32.to_le_bytes());
        assert!(SelectorFrame::try_decode(&bad).is_err());
    }
}
