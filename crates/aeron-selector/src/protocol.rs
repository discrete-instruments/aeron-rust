use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use aeron_common::bitutil::{
    fill_crypto_random, semantic_version_compose, semantic_version_major, semantic_version_minor,
    semantic_version_patch,
};
use aeron_common::mapped_file::open_nofollow_regular;

use crate::error::{Result, SelectorError};

pub const SELECTOR_VERSION_MAJOR: u8 = 0;
pub const SELECTOR_VERSION_MINOR: u8 = 3;
pub const SELECTOR_VERSION_PATCH: u8 = 0;
pub const SELECTOR_VERSION_TEXT: &str = "0.3.0";
pub const SELECTOR_COMMIT: &str = match option_env!("AERON_SELECTOR_COMMIT") {
    Some(c) => c,
    None => "rust-1.55.0",
};

pub const MIN_DRIVER_VERSION_TUPLE: (u8, u8, u8) = (1, 43, 0);
pub const MIN_DRIVER_VERSION: i32 = semantic_version_compose(1, 43, 0);

pub const MAX_FRAME_PAYLOAD_LEN: usize = 64 * 1024;
pub const MAX_REGISTER_CHANNEL_LEN: usize = MAX_FRAME_PAYLOAD_LEN - 17;
pub const MAX_ERROR_MESSAGE_LEN: usize = MAX_FRAME_PAYLOAD_LEN - 7;
pub const MAX_READY_NOTIFY_IDS: usize = (MAX_FRAME_PAYLOAD_LEN - 13) / 8;

pub const ERR_VERSION_MISMATCH: u16 = 1;
pub const ERR_DUPLICATE_CLIENT: u16 = 2;
pub const ERR_INVALID_REQUEST: u16 = 3;
pub const ERR_DRIVER_ERROR: u16 = 4;
pub const ERR_AUTH_FAILED: u16 = 5;

#[inline]
pub fn ct_eq_token(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

pub const SELECTOR_AUTH_TOKEN_FILE_ENV: &str = "AERON_SELECTOR_AUTH_TOKEN_FILE";
pub const DEFAULT_TOKEN_FILE_NAME: &str = "aeronsd.token";

#[inline]
pub(crate) fn zero_bytes_volatile(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // Prevent dead-store elimination when scrubbing sensitive token material.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub(crate) fn decode_auth_token_bytes(raw: &[u8]) -> Result<[u8; 32]> {
    if raw.len() == 32 {
        let mut token = [0u8; 32];
        token.copy_from_slice(raw);
        if token == [0u8; 32] {
            return Err(SelectorError::InvalidArgument(
                "all-zero selector auth token is rejected".into(),
            ));
        }
        return Ok(token);
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| SelectorError::InvalidArgument("selector auth token file is not valid UTF-8".into()))?;
    let hex = text.trim();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SelectorError::InvalidArgument(
            "selector auth token must be 32 raw bytes or 64 hex characters".into(),
        ));
    }
    let mut token = [0u8; 32];
    let bytes = hex.as_bytes();
    for i in 0..32 {
        let s = std::str::from_utf8(&bytes[i * 2..i * 2 + 2]).unwrap();
        token[i] = u8::from_str_radix(s, 16)
            .map_err(|_| SelectorError::InvalidArgument("invalid hex in selector auth token".into()))?;
    }
    if token == [0u8; 32] {
        return Err(SelectorError::InvalidArgument(
            "all-zero selector auth token is rejected".into(),
        ));
    }
    Ok(token)
}

pub(crate) fn load_auth_token_file(path: &Path) -> Result<[u8; 32]> {
    let file = open_nofollow_regular(path, true, false)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(SelectorError::InvalidArgument(format!(
                "selector auth token path must be a regular non-symlink file: {}",
                path.display()
            )));
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(SelectorError::InvalidArgument(format!(
                "selector auth token file has overly permissive permissions (must be 0600 or 0400): {}",
                path.display()
            )));
        }
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(SelectorError::InvalidArgument(format!(
                "selector auth token file owner uid {} != euid {}: {}",
                meta.uid(),
                euid,
                path.display()
            )));
        }
    }
    let mut bytes = Vec::new();
    file.take(257).read_to_end(&mut bytes)?;
    if bytes.len() > 256 {
        zero_bytes_volatile(&mut bytes);
        return Err(SelectorError::InvalidArgument(format!(
            "selector auth token file exceeds 256 bytes: {}",
            path.display()
        )));
    }
    let res = decode_auth_token_bytes(&bytes);
    zero_bytes_volatile(&mut bytes);
    res
}

pub(crate) fn resolve_client_auth_token_path(aeron_dir: &Path) -> PathBuf {
    if let Some(path) = std::env::var_os(SELECTOR_AUTH_TOKEN_FILE_ENV).filter(|p| !p.is_empty()) {
        return PathBuf::from(path);
    }
    aeron_dir.join(DEFAULT_TOKEN_FILE_NAME)
}

pub(crate) fn write_auth_token_file_0600(path: &Path, token: &[u8; 32]) -> Result<()> {
    let mut hex = String::with_capacity(65);
    for b in token {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex.push('\n');

    let mut rand_bytes = [0u8; 8];
    fill_crypto_random(&mut rand_bytes)?;
    let suffix = u64::from_le_bytes(rand_bytes);
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or(DEFAULT_TOKEN_FILE_NAME);
    let tmp_path = parent.join(format!(".{file_name}.{suffix:016x}.tmp"));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    use std::io::Write;
    let mut file = opts.open(&tmp_path)?;
    let write_res = file.write_all(hex.as_bytes()).and_then(|()| file.sync_all());
    // SAFETY: hex contains ASCII bytes exclusively and is zeroed before drop.
    zero_bytes_volatile(unsafe { hex.as_bytes_mut() });
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(SelectorError::Io(e));
    }
    drop(file);
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

pub const MSG_CLIENT_HELLO: u8 = 0x01;
pub const MSG_SERVER_HELLO: u8 = 0x02;
pub const MSG_REGISTER_SUBSCRIPTION: u8 = 0x03;
pub const MSG_UNREGISTER_SUBSCRIPTION: u8 = 0x04;
pub const MSG_ACK: u8 = 0x05;
pub const MSG_WAIT_READY: u8 = 0x06;
pub const MSG_READY_NOTIFY: u8 = 0x07;
pub const MSG_CLOSE: u8 = 0x08;
pub const MSG_ERROR: u8 = 0x7F;

#[derive(Clone, PartialEq, Eq)]
pub enum SelectorFrame {
    ClientHello {
        major: u8,
        minor: u8,
        patch: u8,
        aeron_client_id: i64,
        auth_token: [u8; 32],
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

impl fmt::Debug for SelectorFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientHello {
                major,
                minor,
                patch,
                aeron_client_id,
                auth_token: _,
            } => f
                .debug_struct("ClientHello")
                .field("major", major)
                .field("minor", minor)
                .field("patch", patch)
                .field("aeron_client_id", aeron_client_id)
                .field("auth_token", &"<redacted>")
                .finish(),
            Self::ServerHello {
                major,
                minor,
                patch,
                assigned_client_id,
            } => f
                .debug_struct("ServerHello")
                .field("major", major)
                .field("minor", minor)
                .field("patch", patch)
                .field("assigned_client_id", assigned_client_id)
                .finish(),
            Self::RegisterSubscription {
                sub_registration_id,
                stream_id,
                channel,
            } => f
                .debug_struct("RegisterSubscription")
                .field("sub_registration_id", sub_registration_id)
                .field("stream_id", stream_id)
                .field("channel", channel)
                .finish(),
            Self::UnregisterSubscription { sub_registration_id } => f
                .debug_struct("UnregisterSubscription")
                .field("sub_registration_id", sub_registration_id)
                .finish(),
            Self::Ack { ref_id } => f.debug_struct("Ack").field("ref_id", ref_id).finish(),
            Self::WaitReady {
                seq,
                immediate_only,
            } => f
                .debug_struct("WaitReady")
                .field("seq", seq)
                .field("immediate_only", immediate_only)
                .finish(),
            Self::ReadyNotify {
                seq,
                ready_sub_reg_ids,
            } => f
                .debug_struct("ReadyNotify")
                .field("seq", seq)
                .field("ready_sub_reg_ids", ready_sub_reg_ids)
                .finish(),
            Self::Close => f.write_str("Close"),
            Self::Error { code, message } => f
                .debug_struct("Error")
                .field("code", code)
                .field("message", message)
                .finish(),
        }
    }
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
                auth_token,
            } => {
                out.push(MSG_CLIENT_HELLO);
                out.push(*major);
                out.push(*minor);
                out.push(*patch);
                out.extend_from_slice(&aeron_client_id.to_le_bytes());
                out.extend_from_slice(auth_token);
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
                let mut end = message.len().min(MAX_ERROR_MESSAGE_LEN);
                while end > 0 && !message.is_char_boundary(end) {
                    end -= 1;
                }
                let bytes = &message.as_bytes()[..end];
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
                if body.len() != 43 {
                    return Err(SelectorError::Protocol("invalid ClientHello".into()));
                }
                let mut auth_token = [0u8; 32];
                auth_token.copy_from_slice(&body[11..43]);
                Self::ClientHello {
                    major: body[0],
                    minor: body[1],
                    patch: body[2],
                    aeron_client_id: i64::from_le_bytes(body[3..11].try_into().unwrap()),
                    auth_token,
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

    #[test]
    fn sel_03_error_frame_truncates_utf8_to_max_payload() {
        let long_msg = "é".repeat(40_000);
        let frame = SelectorFrame::Error {
            code: ERR_INVALID_REQUEST,
            message: long_msg,
        };
        let mut encoded = Vec::new();
        frame.encode(&mut encoded);
        let payload_len = u32::from_le_bytes(encoded[0..4].try_into().unwrap()) as usize;
        assert!(payload_len <= MAX_FRAME_PAYLOAD_LEN);
        let (decoded, consumed) = SelectorFrame::try_decode(&encoded).unwrap().unwrap();
        assert_eq!(consumed, encoded.len());
        match decoded {
            SelectorFrame::Error { code, message } => {
                assert_eq!(code, ERR_INVALID_REQUEST);
                assert!(message.len() <= MAX_ERROR_MESSAGE_LEN);
                assert!(!message.is_empty());
            }
            other => panic!("unexpected decoded frame: {other:?}"),
        }
    }
}
