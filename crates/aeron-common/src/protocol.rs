use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::bitutil::{align, is_aligned, SIZE_OF_LONG, SIZE_OF_SHORT};
use crate::concurrent::AtomicBuffer;
use crate::error::{AeronError, ErrorCode, Result};

pub const CURRENT_VERSION: i8 = 0;

pub const HDR_TYPE_PAD: i16 = 0x00;
pub const HDR_TYPE_DATA: i16 = 0x01;
pub const HDR_TYPE_NAK: i16 = 0x02;
pub const HDR_TYPE_SM: i16 = 0x03;
pub const HDR_TYPE_ERR: i16 = 0x04;
pub const HDR_TYPE_SETUP: i16 = 0x05;
pub const HDR_TYPE_RTTM: i16 = 0x06;
pub const HDR_TYPE_RES: i16 = 0x07;
pub const HDR_TYPE_ATS_DATA: i16 = 0x08;
pub const HDR_TYPE_ATS_SETUP: i16 = 0x09;
pub const HDR_TYPE_ATS_SM: i16 = 0x0A;
pub const HDR_TYPE_RSP_SETUP: i16 = 0x0B;
pub const HDR_TYPE_EXT: i16 = -1;

pub const FRAME_ALIGNMENT: usize = 32;
pub const FRAME_MAX_MESSAGE_LENGTH: usize = 16 * 1024 * 1024;
pub const MAX_UDP_PAYLOAD_LENGTH: usize = 65_504;

// HeaderFlyweight (8 bytes)
pub const FRAME_LENGTH_FIELD_OFFSET: usize = 0;
pub const VERSION_FIELD_OFFSET: usize = 4;
pub const FLAGS_FIELD_OFFSET: usize = 5;
pub const TYPE_FIELD_OFFSET: usize = 6;
pub const MIN_HEADER_LENGTH: usize = 8;

// DataHeaderFlyweight (32 bytes)
pub const DATA_TERM_OFFSET_FIELD_OFFSET: usize = 8;
pub const DATA_SESSION_ID_FIELD_OFFSET: usize = 12;
pub const DATA_STREAM_ID_FIELD_OFFSET: usize = 16;
pub const DATA_TERM_ID_FIELD_OFFSET: usize = 20;
pub const DATA_RESERVED_VALUE_OFFSET: usize = 24;
pub const DATA_HEADER_LENGTH: usize = 32;
pub const DATA_DEFAULT_RESERVED_VALUE: i64 = 0;

pub const DATA_BEGIN_FLAG: u8 = 0x80;
pub const DATA_END_FLAG: u8 = 0x40;
pub const DATA_EOS_FLAG: u8 = 0x20;
pub const DATA_REVOKED_FLAG: u8 = 0x10;
pub const DATA_UNFRAGMENTED: u8 = DATA_BEGIN_FLAG | DATA_END_FLAG;

// SetupFlyweight (40 bytes)
pub const SETUP_TERM_OFFSET_FIELD_OFFSET: usize = 8;
pub const SETUP_SESSION_ID_FIELD_OFFSET: usize = 12;
pub const SETUP_STREAM_ID_FIELD_OFFSET: usize = 16;
pub const SETUP_INITIAL_TERM_ID_FIELD_OFFSET: usize = 20;
pub const SETUP_ACTIVE_TERM_ID_FIELD_OFFSET: usize = 24;
pub const SETUP_TERM_LENGTH_FIELD_OFFSET: usize = 28;
pub const SETUP_MTU_LENGTH_FIELD_OFFSET: usize = 32;
pub const SETUP_TTL_FIELD_OFFSET: usize = 36;
pub const SETUP_HEADER_LENGTH: usize = 40;
pub const SETUP_SEND_RESPONSE_FLAG: u8 = 0x80;
pub const SETUP_GROUP_FLAG: u8 = 0x40;

// StatusMessageFlyweight (36 bytes + optional 8-byte group_tag = 44 bytes)
pub const SM_SESSION_ID_FIELD_OFFSET: usize = 8;
pub const SM_STREAM_ID_FIELD_OFFSET: usize = 12;
pub const SM_CONSUMPTION_TERM_ID_FIELD_OFFSET: usize = 16;
pub const SM_CONSUMPTION_TERM_OFFSET_FIELD_OFFSET: usize = 20;
pub const SM_RECEIVER_WINDOW_FIELD_OFFSET: usize = 24;
pub const SM_RECEIVER_ID_FIELD_OFFSET: usize = 28;
pub const SM_HEADER_LENGTH: usize = 36;
pub const SM_GROUP_TAG_FIELD_OFFSET: usize = 36;
pub const SM_HEADER_LENGTH_WITH_GROUP_TAG: usize = 44;
pub const SM_SEND_SETUP_FLAG: u8 = 0x80;
pub const SM_EOS_FLAG: u8 = 0x40;

// NakFlyweight (28 bytes)
pub const NAK_SESSION_ID_FIELD_OFFSET: usize = 8;
pub const NAK_STREAM_ID_FIELD_OFFSET: usize = 12;
pub const NAK_TERM_ID_FIELD_OFFSET: usize = 16;
pub const NAK_TERM_OFFSET_FIELD_OFFSET: usize = 20;
pub const NAK_LENGTH_FIELD_OFFSET: usize = 24;
pub const NAK_HEADER_LENGTH: usize = 28;

// ErrorFlyweight (40 bytes + text)
pub const ERR_SESSION_ID_FIELD_OFFSET: usize = 8;
pub const ERR_STREAM_ID_FIELD_OFFSET: usize = 12;
pub const ERR_RECEIVER_ID_FIELD_OFFSET: usize = 16;
pub const ERR_GROUP_TAG_FIELD_OFFSET: usize = 24;
pub const ERR_ERROR_CODE_FIELD_OFFSET: usize = 32;
pub const ERR_ERROR_LENGTH_FIELD_OFFSET: usize = 36;
pub const ERR_ERROR_TEXT_OFFSET: usize = 40;
pub const ERR_HEADER_LENGTH: usize = 40;
pub const ERROR_MAX_TEXT_LENGTH: usize = 1023;
pub const ERROR_MAX_FRAME_LENGTH: usize = ERR_HEADER_LENGTH + ERROR_MAX_TEXT_LENGTH;
pub const ERROR_HAS_GROUP_TAG_FLAG: u8 = 0x08;

// RttMeasurementFlyweight (40 bytes)
pub const RTTM_SESSION_ID_FIELD_OFFSET: usize = 8;
pub const RTTM_STREAM_ID_FIELD_OFFSET: usize = 12;
pub const RTTM_ECHO_TIMESTAMP_OFFSET: usize = 16;
pub const RTTM_RECEPTION_DELTA_OFFSET: usize = 24;
pub const RTTM_RECEIVER_ID_OFFSET: usize = 32;
pub const RTTM_HEADER_LENGTH: usize = 40;
pub const RTTM_REPLY_FLAG: u8 = 0x80;

// ResponseSetupFlyweight (20 bytes)
pub const RSP_SETUP_SESSION_ID_OFFSET: usize = 8;
pub const RSP_SETUP_STREAM_ID_OFFSET: usize = 12;
pub const RSP_SETUP_RESPONSE_SESSION_ID_OFFSET: usize = 16;
pub const RSP_SETUP_HEADER_LENGTH: usize = 20;

// ResolutionEntryFlyweight
pub const RES_TYPE_NAME_TO_IP4_MD: i8 = 0x01;
pub const RES_TYPE_NAME_TO_IP6_MD: i8 = 0x02;
pub const RES_SELF_FLAG: u8 = 0x80;
pub const RES_HEADER_LENGTH: usize = 8;
pub const RES_HEADER_IPV4_LENGTH: usize = 14;
pub const RES_HEADER_IPV6_LENGTH: usize = 26;
pub const RES_MAX_NAME_LENGTH: usize = 512;

/// Flyweight codec for `ResolutionEntry` (UDP `HDR_TYPE_RES` payload entries).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionEntry {
    pub res_type: i8,
    pub res_flags: u8,
    pub udp_port: u16,
    pub age_in_ms: i32,
    pub address: [u8; 16],
    pub name: String,
}

impl ResolutionEntry {
    #[inline]
    pub fn address_len(res_type: i8) -> Option<usize> {
        match res_type {
            RES_TYPE_NAME_TO_IP4_MD => Some(4),
            RES_TYPE_NAME_TO_IP6_MD => Some(16),
            _ => None,
        }
    }

    #[inline]
    pub fn name_offset(res_type: i8) -> Option<usize> {
        Self::address_len(res_type).map(|addr_len| RES_HEADER_LENGTH + addr_len)
    }

    #[inline]
    pub fn encoded_length(&self) -> usize {
        let min_len = match self.res_type {
            RES_TYPE_NAME_TO_IP6_MD => RES_HEADER_IPV6_LENGTH,
            _ => RES_HEADER_IPV4_LENGTH,
        };
        crate::bitutil::align(min_len + self.name.len(), SIZE_OF_LONG)
    }

    pub fn entry_length_in(buf: AtomicBuffer, offset: usize, remaining: usize) -> Option<usize> {
        if remaining < RES_HEADER_IPV4_LENGTH {
            return None;
        }
        let res_type = buf.get_byte(offset) as i8;
        let name_off = Self::name_offset(res_type)?;
        let min_len = name_off + SIZE_OF_SHORT;
        if remaining < min_len {
            return None;
        }
        let name_len = buf.get_u16(offset + name_off) as usize;
        if name_len == 0 || name_len > RES_MAX_NAME_LENGTH || remaining - min_len < name_len {
            return None;
        }
        let aligned = crate::bitutil::align(min_len + name_len, SIZE_OF_LONG);
        Some(aligned.min(remaining))
    }

    pub fn encode(&self, buf: AtomicBuffer, offset: usize) -> usize {
        let addr_len = Self::address_len(self.res_type).unwrap_or(4);
        let name_off = RES_HEADER_LENGTH + addr_len;
        let name_bytes = self.name.as_bytes();
        let name_len = name_bytes.len().min(RES_MAX_NAME_LENGTH);
        let total = crate::bitutil::align(name_off + SIZE_OF_SHORT + name_len, SIZE_OF_LONG);

        buf.put_byte(offset, self.res_type as u8);
        buf.put_byte(offset + 1, self.res_flags);
        buf.put_u16(offset + 2, self.udp_port);
        buf.put_int(offset + 4, self.age_in_ms);
        buf.put_bytes(offset + RES_HEADER_LENGTH, &self.address[..addr_len]);
        buf.put_u16(offset + name_off, name_len as u16);
        if name_len > 0 {
            buf.put_bytes(offset + name_off + SIZE_OF_SHORT, &name_bytes[..name_len]);
        }
        for i in (name_off + SIZE_OF_SHORT + name_len)..total {
            buf.put_byte(offset + i, 0);
        }
        total
    }

    pub fn decode(buf: AtomicBuffer, offset: usize, remaining: usize) -> Option<(Self, usize)> {
        if remaining < RES_HEADER_IPV4_LENGTH {
            return None;
        }
        let res_type = buf.get_byte(offset) as i8;
        let addr_len = Self::address_len(res_type)?;
        let name_off = RES_HEADER_LENGTH + addr_len;
        let min_len = name_off + SIZE_OF_SHORT;
        if remaining < min_len {
            return None;
        }
        let name_len = buf.get_u16(offset + name_off) as usize;
        if name_len == 0 || name_len > RES_MAX_NAME_LENGTH || remaining - min_len < name_len {
            return None;
        }
        let mut address = [0u8; 16];
        buf.get_bytes(offset + RES_HEADER_LENGTH, &mut address[..addr_len]);
        let mut name_bytes = vec![0u8; name_len];
        buf.get_bytes(offset + name_off + SIZE_OF_SHORT, &mut name_bytes);
        let name = String::from_utf8(name_bytes).ok()?;
        let aligned = crate::bitutil::align(min_len + name_len, SIZE_OF_LONG).min(remaining);
        Some((
            Self {
                res_type,
                res_flags: buf.get_byte(offset + 1),
                udp_port: buf.get_u16(offset + 2),
                age_in_ms: buf.get_int(offset + 4),
                address,
                name,
            },
            aligned,
        ))
    }
}

#[inline]
pub fn compute_max_message_length(term_length: usize) -> usize {
    (term_length >> 3).min(FRAME_MAX_MESSAGE_LENGTH)
}

#[inline]
pub fn frame_length(buf: AtomicBuffer, offset: usize) -> i32 {
    buf.get_int(offset + FRAME_LENGTH_FIELD_OFFSET)
}

#[inline]
pub fn set_frame_length(buf: AtomicBuffer, offset: usize, len: i32) {
    buf.put_int(offset + FRAME_LENGTH_FIELD_OFFSET, len);
}

#[inline]
pub fn frame_version(buf: AtomicBuffer, offset: usize) -> i8 {
    buf.get_byte(offset + VERSION_FIELD_OFFSET) as i8
}

#[inline]
pub fn set_frame_version(buf: AtomicBuffer, offset: usize, version: i8) {
    buf.put_byte(offset + VERSION_FIELD_OFFSET, version as u8);
}

#[inline]
pub fn frame_flags(buf: AtomicBuffer, offset: usize) -> u8 {
    buf.get_byte(offset + FLAGS_FIELD_OFFSET)
}

#[inline]
pub fn set_frame_flags(buf: AtomicBuffer, offset: usize, flags: u8) {
    buf.put_byte(offset + FLAGS_FIELD_OFFSET, flags);
}

#[inline]
pub fn frame_type(buf: AtomicBuffer, offset: usize) -> i16 {
    buf.get_short(offset + TYPE_FIELD_OFFSET)
}

#[inline]
pub fn set_frame_type(buf: AtomicBuffer, offset: usize, hdr_type: i16) {
    buf.put_short(offset + TYPE_FIELD_OFFSET, hdr_type);
}

/// Validates an incoming UDP packet against `aeron_is_frame_valid` in `aeron_udp_protocol.h`.
#[inline]
pub fn is_frame_valid(packet: &[u8]) -> bool {
    if packet.len() < MIN_HEADER_LENGTH {
        return false;
    }
    let buf = unsafe { AtomicBuffer::from_slice(packet) };
    let flen = frame_length(buf, 0);
    let ver = frame_version(buf, 0);
    let hdr_type = frame_type(buf, 0);

    if flen < 0 || ver != CURRENT_VERSION {
        return false;
    }

    if hdr_type == HDR_TYPE_DATA || hdr_type == HDR_TYPE_PAD {
        return packet.len() >= DATA_HEADER_LENGTH && is_aligned(packet.len(), FRAME_ALIGNMENT);
    }

    let flen_u = flen as usize;
    match hdr_type {
        HDR_TYPE_NAK => packet.len() >= NAK_HEADER_LENGTH && flen_u <= packet.len(),
        HDR_TYPE_SM => packet.len() >= SM_HEADER_LENGTH && flen_u <= packet.len(),
        HDR_TYPE_ERR => packet.len() >= ERR_HEADER_LENGTH && flen_u <= packet.len(),
        HDR_TYPE_SETUP => packet.len() >= SETUP_HEADER_LENGTH,
        HDR_TYPE_RTTM => packet.len() >= RTTM_HEADER_LENGTH && flen_u <= packet.len(),
        HDR_TYPE_RES => {
            packet.len() >= MIN_HEADER_LENGTH + RES_HEADER_IPV4_LENGTH && flen_u <= packet.len()
        }
        HDR_TYPE_RSP_SETUP => packet.len() >= RSP_SETUP_HEADER_LENGTH && flen_u <= packet.len(),
        _ => false,
    }
}

/// Zero-copy view over a `DATA` (or `PAD`) header.
#[derive(Debug, Clone, Copy)]
pub struct DataHeader {
    pub frame_length: i32,
    pub version: i8,
    pub flags: u8,
    pub header_type: i16,
    pub term_offset: i32,
    pub session_id: i32,
    pub stream_id: i32,
    pub term_id: i32,
    pub reserved_value: i64,
}

impl DataHeader {
    #[inline]
    pub fn decode(buf: AtomicBuffer, offset: usize) -> Self {
        Self {
            frame_length: frame_length(buf, offset),
            version: frame_version(buf, offset),
            flags: frame_flags(buf, offset),
            header_type: frame_type(buf, offset),
            term_offset: buf.get_int(offset + DATA_TERM_OFFSET_FIELD_OFFSET),
            session_id: buf.get_int(offset + DATA_SESSION_ID_FIELD_OFFSET),
            stream_id: buf.get_int(offset + DATA_STREAM_ID_FIELD_OFFSET),
            term_id: buf.get_int(offset + DATA_TERM_ID_FIELD_OFFSET),
            reserved_value: buf.get_long(offset + DATA_RESERVED_VALUE_OFFSET),
        }
    }

    #[inline]
    pub fn encode(&self, buf: AtomicBuffer, offset: usize) {
        set_frame_length(buf, offset, self.frame_length);
        set_frame_version(buf, offset, self.version);
        set_frame_flags(buf, offset, self.flags);
        set_frame_type(buf, offset, self.header_type);
        buf.put_int(offset + DATA_TERM_OFFSET_FIELD_OFFSET, self.term_offset);
        buf.put_int(offset + DATA_SESSION_ID_FIELD_OFFSET, self.session_id);
        buf.put_int(offset + DATA_STREAM_ID_FIELD_OFFSET, self.stream_id);
        buf.put_int(offset + DATA_TERM_ID_FIELD_OFFSET, self.term_id);
        buf.put_long(offset + DATA_RESERVED_VALUE_OFFSET, self.reserved_value);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupFrame {
    pub flags: u8,
    pub term_offset: i32,
    pub session_id: i32,
    pub stream_id: i32,
    pub initial_term_id: i32,
    pub active_term_id: i32,
    pub term_length: i32,
    pub mtu_length: i32,
    pub ttl: i32,
}

impl SetupFrame {
    #[inline]
    pub fn decode(packet: &[u8]) -> Option<Self> {
        if packet.len() < SETUP_HEADER_LENGTH {
            return None;
        }
        let buf = unsafe { AtomicBuffer::from_slice(packet) };
        Some(Self {
            flags: frame_flags(buf, 0),
            term_offset: buf.get_int(SETUP_TERM_OFFSET_FIELD_OFFSET),
            session_id: buf.get_int(SETUP_SESSION_ID_FIELD_OFFSET),
            stream_id: buf.get_int(SETUP_STREAM_ID_FIELD_OFFSET),
            initial_term_id: buf.get_int(SETUP_INITIAL_TERM_ID_FIELD_OFFSET),
            active_term_id: buf.get_int(SETUP_ACTIVE_TERM_ID_FIELD_OFFSET),
            term_length: buf.get_int(SETUP_TERM_LENGTH_FIELD_OFFSET),
            mtu_length: buf.get_int(SETUP_MTU_LENGTH_FIELD_OFFSET),
            ttl: buf.get_int(SETUP_TTL_FIELD_OFFSET),
        })
    }

    #[inline]
    pub fn encode(&self, buf: &mut [u8; SETUP_HEADER_LENGTH]) {
        let ab = unsafe { AtomicBuffer::from_mut_slice(buf) };
        set_frame_length(ab, 0, SETUP_HEADER_LENGTH as i32);
        set_frame_version(ab, 0, CURRENT_VERSION);
        set_frame_flags(ab, 0, self.flags);
        set_frame_type(ab, 0, HDR_TYPE_SETUP);
        ab.put_int(SETUP_TERM_OFFSET_FIELD_OFFSET, self.term_offset);
        ab.put_int(SETUP_SESSION_ID_FIELD_OFFSET, self.session_id);
        ab.put_int(SETUP_STREAM_ID_FIELD_OFFSET, self.stream_id);
        ab.put_int(SETUP_INITIAL_TERM_ID_FIELD_OFFSET, self.initial_term_id);
        ab.put_int(SETUP_ACTIVE_TERM_ID_FIELD_OFFSET, self.active_term_id);
        ab.put_int(SETUP_TERM_LENGTH_FIELD_OFFSET, self.term_length);
        ab.put_int(SETUP_MTU_LENGTH_FIELD_OFFSET, self.mtu_length);
        ab.put_int(SETUP_TTL_FIELD_OFFSET, self.ttl);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusMessageFrame {
    pub flags: u8,
    pub session_id: i32,
    pub stream_id: i32,
    pub consumption_term_id: i32,
    pub consumption_term_offset: i32,
    pub receiver_window: i32,
    pub receiver_id: i64,
    pub group_tag: Option<i64>,
}

impl StatusMessageFrame {
    #[inline]
    pub fn decode(packet: &[u8]) -> Option<Self> {
        if packet.len() < SM_HEADER_LENGTH {
            return None;
        }
        let buf = unsafe { AtomicBuffer::from_slice(packet) };
        let flen = frame_length(buf, 0) as usize;
        let htype = frame_type(buf, 0);
        let group_tag = if htype == HDR_TYPE_SM
            && flen == SM_HEADER_LENGTH_WITH_GROUP_TAG
            && packet.len() >= SM_HEADER_LENGTH_WITH_GROUP_TAG
        {
            Some(buf.get_long(SM_GROUP_TAG_FIELD_OFFSET))
        } else {
            None
        };
        Some(Self {
            flags: frame_flags(buf, 0),
            session_id: buf.get_int(SM_SESSION_ID_FIELD_OFFSET),
            stream_id: buf.get_int(SM_STREAM_ID_FIELD_OFFSET),
            consumption_term_id: buf.get_int(SM_CONSUMPTION_TERM_ID_FIELD_OFFSET),
            consumption_term_offset: buf.get_int(SM_CONSUMPTION_TERM_OFFSET_FIELD_OFFSET),
            receiver_window: buf.get_int(SM_RECEIVER_WINDOW_FIELD_OFFSET),
            receiver_id: buf.get_long(SM_RECEIVER_ID_FIELD_OFFSET),
            group_tag,
        })
    }

    #[inline]
    pub fn encode(&self, buf: &mut [u8]) -> usize {
        let len = if self.group_tag.is_some() {
            SM_HEADER_LENGTH_WITH_GROUP_TAG
        } else {
            SM_HEADER_LENGTH
        };
        let ab = unsafe { AtomicBuffer::from_mut_slice(&mut buf[..len]) };
        set_frame_length(ab, 0, len as i32);
        set_frame_version(ab, 0, CURRENT_VERSION);
        set_frame_flags(ab, 0, self.flags);
        set_frame_type(ab, 0, HDR_TYPE_SM);
        ab.put_int(SM_SESSION_ID_FIELD_OFFSET, self.session_id);
        ab.put_int(SM_STREAM_ID_FIELD_OFFSET, self.stream_id);
        ab.put_int(
            SM_CONSUMPTION_TERM_ID_FIELD_OFFSET,
            self.consumption_term_id,
        );
        ab.put_int(
            SM_CONSUMPTION_TERM_OFFSET_FIELD_OFFSET,
            self.consumption_term_offset,
        );
        ab.put_int(SM_RECEIVER_WINDOW_FIELD_OFFSET, self.receiver_window);
        ab.put_long(SM_RECEIVER_ID_FIELD_OFFSET, self.receiver_id);
        if let Some(gtag) = self.group_tag {
            ab.put_long(SM_GROUP_TAG_FIELD_OFFSET, gtag);
        }
        len
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NakFrame {
    pub session_id: i32,
    pub stream_id: i32,
    pub term_id: i32,
    pub term_offset: i32,
    pub length: i32,
}

impl NakFrame {
    #[inline]
    pub fn decode(packet: &[u8]) -> Option<Self> {
        if packet.len() < NAK_HEADER_LENGTH {
            return None;
        }
        let buf = unsafe { AtomicBuffer::from_slice(packet) };
        Some(Self {
            session_id: buf.get_int(NAK_SESSION_ID_FIELD_OFFSET),
            stream_id: buf.get_int(NAK_STREAM_ID_FIELD_OFFSET),
            term_id: buf.get_int(NAK_TERM_ID_FIELD_OFFSET),
            term_offset: buf.get_int(NAK_TERM_OFFSET_FIELD_OFFSET),
            length: buf.get_int(NAK_LENGTH_FIELD_OFFSET),
        })
    }

    #[inline]
    pub fn encode(&self, buf: &mut [u8; NAK_HEADER_LENGTH]) {
        let ab = unsafe { AtomicBuffer::from_mut_slice(buf) };
        set_frame_length(ab, 0, NAK_HEADER_LENGTH as i32);
        set_frame_version(ab, 0, CURRENT_VERSION);
        set_frame_flags(ab, 0, 0);
        set_frame_type(ab, 0, HDR_TYPE_NAK);
        ab.put_int(NAK_SESSION_ID_FIELD_OFFSET, self.session_id);
        ab.put_int(NAK_STREAM_ID_FIELD_OFFSET, self.stream_id);
        ab.put_int(NAK_TERM_ID_FIELD_OFFSET, self.term_id);
        ab.put_int(NAK_TERM_OFFSET_FIELD_OFFSET, self.term_offset);
        ab.put_int(NAK_LENGTH_FIELD_OFFSET, self.length);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorFrame {
    pub flags: u8,
    pub session_id: i32,
    pub stream_id: i32,
    pub receiver_id: i64,
    pub group_tag: i64,
    pub error_code: ErrorCode,
    pub error_message: String,
}

impl ErrorFrame {
    pub fn decode(packet: &[u8]) -> Option<Self> {
        if packet.len() < ERR_HEADER_LENGTH {
            return None;
        }
        let buf = unsafe { AtomicBuffer::from_slice(packet) };
        let msg_len = buf
            .get_int(ERR_ERROR_LENGTH_FIELD_OFFSET)
            .max(0) as usize;
        let clamped_len = msg_len.min(packet.len() - ERR_ERROR_TEXT_OFFSET);
        let msg = String::from_utf8_lossy(
            &packet[ERR_ERROR_TEXT_OFFSET..ERR_ERROR_TEXT_OFFSET + clamped_len],
        )
        .into_owned();
        Some(Self {
            flags: frame_flags(buf, 0),
            session_id: buf.get_int(ERR_SESSION_ID_FIELD_OFFSET),
            stream_id: buf.get_int(ERR_STREAM_ID_FIELD_OFFSET),
            receiver_id: buf.get_long(ERR_RECEIVER_ID_FIELD_OFFSET),
            group_tag: buf.get_long(ERR_GROUP_TAG_FIELD_OFFSET),
            error_code: ErrorCode::from_i32(buf.get_int(ERR_ERROR_CODE_FIELD_OFFSET)),
            error_message: msg,
        })
    }

    #[inline]
    pub fn encode(&self, buf: &mut [u8]) -> usize {
        let msg_bytes = self.error_message.as_bytes();
        let msg_len = msg_bytes.len().min(ERROR_MAX_TEXT_LENGTH);
        let total_len = ERR_HEADER_LENGTH + msg_len;
        let ab = unsafe { AtomicBuffer::from_mut_slice(&mut buf[..total_len]) };
        set_frame_length(ab, 0, total_len as i32);
        set_frame_version(ab, 0, CURRENT_VERSION);
        set_frame_flags(ab, 0, self.flags);
        set_frame_type(ab, 0, HDR_TYPE_ERR);
        ab.put_int(ERR_SESSION_ID_FIELD_OFFSET, self.session_id);
        ab.put_int(ERR_STREAM_ID_FIELD_OFFSET, self.stream_id);
        ab.put_long(ERR_RECEIVER_ID_FIELD_OFFSET, self.receiver_id);
        ab.put_long(ERR_GROUP_TAG_FIELD_OFFSET, self.group_tag);
        ab.put_int(ERR_ERROR_CODE_FIELD_OFFSET, self.error_code.value());
        ab.put_int(ERR_ERROR_LENGTH_FIELD_OFFSET, msg_len as i32);
        ab.put_bytes(ERR_ERROR_TEXT_OFFSET, &msg_bytes[..msg_len]);
        total_len
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttMeasurementFrame {
    pub flags: u8,
    pub session_id: i32,
    pub stream_id: i32,
    pub echo_timestamp: i64,
    pub reception_delta: i64,
    pub receiver_id: i64,
}

impl RttMeasurementFrame {
    pub fn decode(packet: &[u8]) -> Option<Self> {
        if packet.len() < RTTM_HEADER_LENGTH {
            return None;
        }
        let buf = unsafe { AtomicBuffer::from_slice(packet) };
        Some(Self {
            flags: frame_flags(buf, 0),
            session_id: buf.get_int(RTTM_SESSION_ID_FIELD_OFFSET),
            stream_id: buf.get_int(RTTM_STREAM_ID_FIELD_OFFSET),
            echo_timestamp: buf.get_long(RTTM_ECHO_TIMESTAMP_OFFSET),
            reception_delta: buf.get_long(RTTM_RECEPTION_DELTA_OFFSET),
            receiver_id: buf.get_long(RTTM_RECEIVER_ID_OFFSET),
        })
    }

    pub fn encode(&self, buf: &mut [u8; RTTM_HEADER_LENGTH]) {
        let ab = unsafe { AtomicBuffer::from_mut_slice(buf) };
        set_frame_length(ab, 0, RTTM_HEADER_LENGTH as i32);
        set_frame_version(ab, 0, CURRENT_VERSION);
        set_frame_flags(ab, 0, self.flags);
        set_frame_type(ab, 0, HDR_TYPE_RTTM);
        ab.put_int(RTTM_SESSION_ID_FIELD_OFFSET, self.session_id);
        ab.put_int(RTTM_STREAM_ID_FIELD_OFFSET, self.stream_id);
        ab.put_long(RTTM_ECHO_TIMESTAMP_OFFSET, self.echo_timestamp);
        ab.put_long(RTTM_RECEPTION_DELTA_OFFSET, self.reception_delta);
        ab.put_long(RTTM_RECEIVER_ID_OFFSET, self.receiver_id);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseSetupFrame {
    pub session_id: i32,
    pub stream_id: i32,
    pub response_session_id: i32,
}

impl ResponseSetupFrame {
    pub fn decode(packet: &[u8]) -> Option<Self> {
        if packet.len() < RSP_SETUP_HEADER_LENGTH {
            return None;
        }
        let buf = unsafe { AtomicBuffer::from_slice(packet) };
        Some(Self {
            session_id: buf.get_int(RSP_SETUP_SESSION_ID_OFFSET),
            stream_id: buf.get_int(RSP_SETUP_STREAM_ID_OFFSET),
            response_session_id: buf.get_int(RSP_SETUP_RESPONSE_SESSION_ID_OFFSET),
        })
    }

    pub fn encode(&self, buf: &mut [u8; RSP_SETUP_HEADER_LENGTH]) {
        let ab = unsafe { AtomicBuffer::from_mut_slice(buf) };
        set_frame_length(ab, 0, RSP_SETUP_HEADER_LENGTH as i32);
        set_frame_version(ab, 0, CURRENT_VERSION);
        set_frame_flags(ab, 0, 0);
        set_frame_type(ab, 0, HDR_TYPE_RSP_SETUP);
        ab.put_int(RSP_SETUP_SESSION_ID_OFFSET, self.session_id);
        ab.put_int(RSP_SETUP_STREAM_ID_OFFSET, self.stream_id);
        ab.put_int(
            RSP_SETUP_RESPONSE_SESSION_ID_OFFSET,
            self.response_session_id,
        );
    }
}

pub const OPT_HDR_ALIGNMENT: usize = 4;
pub const OPT_HDR_PREFIX_LENGTH: usize = 4;
pub const OPTION_HEADER_IGNORE_FLAG: u16 = 0x8000;
pub const OPT_HDR_TYPE_MASK: u16 = 0x7FFF;

pub const OPT_HDR_TYPE_RES: u16 = 0x0000;
pub const OPT_HDR_TYPE_ATS_MIN: u16 = 0x0001;
pub const OPT_HDR_TYPE_ATS_MAX: u16 = 0x02FF;
pub const OPT_HDR_TYPE_ATS_SUITE: u16 = 0x0001;
pub const OPT_HDR_TYPE_ATS_RSA_KEY: u16 = 0x0002;
pub const OPT_HDR_TYPE_ATS_RSA_KEY_ID: u16 = 0x0003;
pub const OPT_HDR_TYPE_ATS_EC_KEY: u16 = 0x0004;
pub const OPT_HDR_TYPE_ATS_EC_SIG: u16 = 0x0005;
pub const OPT_HDR_TYPE_ATS_SECRET: u16 = 0x0006;
pub const OPT_HDR_TYPE_ATS_GROUP_TAG: u16 = 0x0007;
pub const OPT_HDR_TYPE_ATS_PQ_KEY: u16 = 0x0010;
pub const OPT_HDR_TYPE_ATS_PQ_CT: u16 = 0x0011;
pub const OPT_HDR_TYPE_ATS_PQ_SIG: u16 = 0x0012;
pub const OPT_HDR_TYPE_ATS_PQ_IDENTITY_KEY: u16 = 0x0013;
pub const OPT_HDR_TYPE_ATS_INIT_NONCE: u16 = 0x0014;
pub const OPT_HDR_TYPE_ATS_SM_TAG: u16 = 0x0015;
pub const OPT_HDR_TYPE_COMP_MIN: u16 = 0x0300;
pub const OPT_HDR_TYPE_COMP_MAX: u16 = 0x03FF;
pub const OPT_HDR_TYPE_EXT: u16 = 0x7FFF;

/// Zero-copy view of a single wire option header matching `aeron_option_header_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OptionHeaderView<'a> {
    pub option_type: u16,
    pub ignore: bool,
    pub payload: &'a [u8],
    pub total_length: usize,
}

/// Appends one option header (`raw_length` uint16 LE + `flags|type` uint16 LE + payload + 4B padding).
///
/// The wire `option_length` field records `4 + payload.len()` unpadded (matching §5.2–§5.5),
/// while emitted bytes are zero-padded up to a 4-byte boundary so chained headers remain 4-byte aligned.
pub fn encode_option_header(
    out: &mut Vec<u8>,
    option_type: u16,
    ignore: bool,
    payload: &[u8],
) -> Result<usize> {
    if option_type > OPT_HDR_TYPE_MASK {
        return Err(AeronError::IllegalArgument(format!(
            "option header type {option_type:#x} exceeds 15-bit range"
        )));
    }
    let raw_len = OPT_HDR_PREFIX_LENGTH + payload.len();
    let total_len = align(raw_len, OPT_HDR_ALIGNMENT);
    if raw_len > u16::MAX as usize || total_len > u16::MAX as usize {
        return Err(AeronError::IllegalArgument(format!(
            "option header length {total_len} exceeds u16::MAX"
        )));
    }
    let flags_and_type = option_type | if ignore { OPTION_HEADER_IGNORE_FLAG } else { 0 };
    out.extend_from_slice(&(raw_len as u16).to_le_bytes());
    out.extend_from_slice(&flags_and_type.to_le_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len() + (total_len - raw_len), 0);
    Ok(total_len)
}

/// Parses chained option headers up to `buf.len()`, advancing on 4-byte aligned boundaries.
pub fn parse_option_headers(buf: &[u8]) -> Result<Vec<OptionHeaderView<'_>>> {
    let mut headers = Vec::new();
    let mut offset = 0usize;
    while offset < buf.len() {
        if offset + OPT_HDR_PREFIX_LENGTH > buf.len() {
            return Err(AeronError::IllegalArgument(format!(
                "truncated option header prefix at offset {offset}"
            )));
        }
        let option_length = u16::from_le_bytes([buf[offset], buf[offset + 1]]) as usize;
        if option_length < OPT_HDR_PREFIX_LENGTH || offset + option_length > buf.len() {
            return Err(AeronError::IllegalArgument(format!(
                "invalid option header length {option_length} at offset {offset} (remaining={})",
                buf.len() - offset
            )));
        }
        let aligned_len = align(option_length, OPT_HDR_ALIGNMENT);
        if offset + aligned_len > buf.len() && offset + option_length != buf.len() {
            return Err(AeronError::IllegalArgument(format!(
                "truncated option header padding at offset {offset} (aligned_len={aligned_len}, remaining={})",
                buf.len() - offset
            )));
        }
        let type_word = u16::from_le_bytes([buf[offset + 2], buf[offset + 3]]);
        let ignore = (type_word & OPTION_HEADER_IGNORE_FLAG) != 0;
        let option_type = type_word & OPT_HDR_TYPE_MASK;
        let total_length = aligned_len.min(buf.len() - offset);
        if !buf[offset + option_length..offset + total_length]
            .iter()
            .all(|&b| b == 0)
        {
            return Err(AeronError::IllegalArgument(format!(
                "non-zero option header alignment padding at offset {offset}"
            )));
        }
        headers.push(OptionHeaderView {
            option_type,
            ignore,
            payload: &buf[offset + OPT_HDR_PREFIX_LENGTH..offset + option_length],
            total_length,
        });
        offset += total_length;
    }
    Ok(headers)
}

/// Validates parsed option headers: returns `false` if any unknown header has `ignore == false`.
pub fn validate_option_headers<F>(headers: &[OptionHeaderView<'_>], mut is_known: F) -> bool
where
    F: FnMut(u16) -> bool,
{
    headers.iter().all(|h| is_known(h.option_type) || h.ignore)
}

pub fn encode_ip_address_bytes(addr: IpAddr) -> (i16, [u8; 16]) {
    let mut bytes = [0u8; 16];
    match addr {
        IpAddr::V4(v4) => {
            bytes[..4].copy_from_slice(&v4.octets());
            (1, bytes)
        }
        IpAddr::V6(v6) => {
            bytes.copy_from_slice(&v6.octets());
            (2, bytes)
        }
    }
}

pub fn decode_socket_addr(address_type: i16, port: u16, bytes: &[u8; 16]) -> Option<SocketAddr> {
    match address_type {
        1 => Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])),
            port,
        )),
        2 => Some(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from(*bytes)),
            port,
        )),
        _ => None,
    }
}

#[cfg(test)]
mod option_header_tests {
    use super::*;

    #[test]
    fn encode_parse_and_ignore_flag_behavior() {
        let mut buf = Vec::new();
        let len1 = encode_option_header(&mut buf, OPT_HDR_TYPE_ATS_SUITE, false, &[0x13, 0x02, 0x00, 0x01]).unwrap();
        let unaligned_payload = vec![0xAB; 550]; // Exact RSA-4096 DER size example (550 % 4 == 2)
        let len2 = encode_option_header(&mut buf, OPT_HDR_TYPE_ATS_RSA_KEY, false, &unaligned_payload).unwrap();
        let len3 = encode_option_header(&mut buf, 0x0456, true, &[1, 2, 3]).unwrap();
        assert_eq!(len1, 8);
        assert_eq!(len2, 556); // 4 + 550 = 554 aligned to 556
        assert_eq!(len3, 8);   // 4 + 3 = 7 aligned to 8

        let parsed = parse_option_headers(&buf).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].option_type, OPT_HDR_TYPE_ATS_SUITE);
        assert!(!parsed[0].ignore);
        assert_eq!(parsed[1].option_type, OPT_HDR_TYPE_ATS_RSA_KEY);
        assert_eq!(parsed[1].payload.len(), 550);
        assert_eq!(parsed[1].total_length, 556);
        assert_eq!(parsed[2].payload, &[1, 2, 3]);
        assert!(parsed[2].ignore);
        assert!(validate_option_headers(&parsed, |t| {
            t == OPT_HDR_TYPE_ATS_SUITE || t == OPT_HDR_TYPE_ATS_RSA_KEY
        }));

        let mut bad = Vec::new();
        encode_option_header(&mut bad, 0x0456, false, &[1, 2]).unwrap();
        let parsed_bad = parse_option_headers(&bad).unwrap();
        assert!(!validate_option_headers(&parsed_bad, |t| t == OPT_HDR_TYPE_ATS_SUITE));

        assert!(parse_option_headers(&bad[..bad.len() - 1]).is_err());
    }
}
