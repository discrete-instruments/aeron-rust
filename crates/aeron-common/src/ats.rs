use std::fmt;
use std::str::FromStr;

use crate::concurrent::AtomicBuffer;
use crate::error::{AeronError, Result};
use crate::protocol::{
    encode_option_header, parse_option_headers, set_frame_flags, set_frame_length, set_frame_type,
    set_frame_version, validate_option_headers, CURRENT_VERSION, DATA_HEADER_LENGTH,
    DATA_RESERVED_VALUE_OFFSET, DATA_SESSION_ID_FIELD_OFFSET, DATA_STREAM_ID_FIELD_OFFSET,
    DATA_TERM_ID_FIELD_OFFSET, DATA_TERM_OFFSET_FIELD_OFFSET, HDR_TYPE_ATS_DATA,
    OPT_HDR_TYPE_ATS_EC_KEY, OPT_HDR_TYPE_ATS_EC_SIG, OPT_HDR_TYPE_ATS_GROUP_TAG,
    OPT_HDR_TYPE_ATS_INIT_NONCE, OPT_HDR_TYPE_ATS_MAX, OPT_HDR_TYPE_ATS_MIN,
    OPT_HDR_TYPE_ATS_PQ_CT, OPT_HDR_TYPE_ATS_PQ_IDENTITY_KEY, OPT_HDR_TYPE_ATS_PQ_KEY,
    OPT_HDR_TYPE_ATS_PQ_SIG, OPT_HDR_TYPE_ATS_RSA_KEY, OPT_HDR_TYPE_ATS_RSA_KEY_ID,
    OPT_HDR_TYPE_ATS_SECRET, OPT_HDR_TYPE_ATS_SM_TAG, OPT_HDR_TYPE_ATS_SUITE,
};

pub const ATS_INTERCEPTOR_SYMBOL_NAME: &str = "aeron_transport_security_channel_interceptor_load";
pub const ATS_KEY_FINGERPRINT_LEN: usize = 32;
pub const ATS_INIT_NONCE_LEN: usize = 16;
pub const ATS_SM_TAG_LEN: usize = 28;
pub const CIPHER_SUITE_AES_256_GCM_SHA384: u16 = 0x1302;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum CipherSuite {
    Aes256GcmSha384 = CIPHER_SUITE_AES_256_GCM_SHA384,
}

impl CipherSuite {
    pub fn from_be_bytes(bytes: [u8; 2]) -> Option<Self> {
        match u16::from_be_bytes(bytes) {
            CIPHER_SUITE_AES_256_GCM_SHA384 => Some(Self::Aes256GcmSha384),
            _ => None,
        }
    }

    #[inline]
    pub fn to_be_bytes(self) -> [u8; 2] {
        (self as u16).to_be_bytes()
    }

    #[inline]
    pub fn key_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 32,
        }
    }

    #[inline]
    pub fn iv_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 12,
        }
    }

    #[inline]
    pub fn tag_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 16,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum KeyAgreementType {
    Reserved = 0x0000,
    Ecdhe = 0x0001,
    HybridSecP384r1MlKem1024 = 0x0002,
    MlKem1024 = 0x0003,
    Shared = 0x0100,
    HybridShared = 0x0102,
    MlKem1024Shared = 0x0103,
    Ext = 0xFFFF,
}

impl KeyAgreementType {
    pub fn from_be_bytes(bytes: [u8; 2]) -> Option<Self> {
        Self::from_u16(u16::from_be_bytes(bytes))
    }

    pub fn from_u16(val: u16) -> Option<Self> {
        match val {
            0x0000 => Some(Self::Reserved),
            0x0001 => Some(Self::Ecdhe),
            0x0002 => Some(Self::HybridSecP384r1MlKem1024),
            0x0003 => Some(Self::MlKem1024),
            0x0100 => Some(Self::Shared),
            0x0102 => Some(Self::HybridShared),
            0x0103 => Some(Self::MlKem1024Shared),
            0xFFFF => Some(Self::Ext),
            _ => None,
        }
    }

    #[inline]
    pub fn to_be_bytes(self) -> [u8; 2] {
        (self as u16).to_be_bytes()
    }

    #[inline]
    pub fn is_shared(self) -> bool {
        matches!(self, Self::Shared | Self::HybridShared | Self::MlKem1024Shared)
    }

    #[inline]
    pub fn uses_pqc(self) -> bool {
        matches!(
            self,
            Self::HybridSecP384r1MlKem1024 | Self::MlKem1024 | Self::HybridShared | Self::MlKem1024Shared
        )
    }

    #[inline]
    pub fn is_hybrid(self) -> bool {
        matches!(self, Self::HybridSecP384r1MlKem1024 | Self::HybridShared)
    }

    #[inline]
    pub fn is_pure_cnsa2(self) -> bool {
        matches!(self, Self::MlKem1024 | Self::MlKem1024Shared)
    }

    #[inline]
    pub fn is_classical(self) -> bool {
        matches!(self, Self::Ecdhe | Self::Shared)
    }
}

/// Cryptographic agility policy configured via `ats.mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AtsSecurityMode {
    #[default]
    Hybrid,
    Cnsa2,
    Classical,
}

impl AtsSecurityMode {
    pub fn allows_key_agreement(self, ka: KeyAgreementType) -> bool {
        match self {
            Self::Hybrid => ka.is_hybrid(),
            Self::Cnsa2 => ka.is_pure_cnsa2(),
            Self::Classical => ka.is_classical(),
        }
    }

    pub fn key_agreement(self, is_multicast_or_mdc: bool) -> KeyAgreementType {
        match (self, is_multicast_or_mdc) {
            (Self::Hybrid, false) => KeyAgreementType::HybridSecP384r1MlKem1024,
            (Self::Hybrid, true) => KeyAgreementType::HybridShared,
            (Self::Cnsa2, false) => KeyAgreementType::MlKem1024,
            (Self::Cnsa2, true) => KeyAgreementType::MlKem1024Shared,
            (Self::Classical, false) => KeyAgreementType::Ecdhe,
            (Self::Classical, true) => KeyAgreementType::Shared,
        }
    }

    pub fn allows_rsa_identity(self) -> bool {
        !matches!(self, Self::Cnsa2)
    }

    pub fn allows_ml_dsa_identity(self) -> bool {
        !matches!(self, Self::Classical)
    }
}

impl fmt::Display for AtsSecurityMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hybrid => f.write_str("hybrid"),
            Self::Cnsa2 => f.write_str("cnsa2"),
            Self::Classical => f.write_str("classical"),
        }
    }
}

impl FromStr for AtsSecurityMode {
    type Err = AeronError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "hybrid" | "secp384r1mlkem1024" => Ok(Self::Hybrid),
            "cnsa2" | "cnsa-2.0" | "pqc" | "ml-kem-1024" => Ok(Self::Cnsa2),
            "classical" | "ecdhe" | "rsa" => Ok(Self::Classical),
            other => Err(AeronError::Configuration(format!(
                "invalid ats.mode '{other}' (expected hybrid, cnsa2, or classical)"
            ))),
        }
    }
}

/// Collection of ATS wire option headers chained after `SETUP` or `SM`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtsHeaderSet {
    pub cipher_suite: CipherSuite,
    pub key_agreement: KeyAgreementType,
    pub rsa_key: Option<Vec<u8>>,
    pub rsa_key_id: Option<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub ec_key: Option<Vec<u8>>,
    pub ec_sig: Option<Vec<u8>>,
    pub secret: Option<Vec<u8>>,
    pub group_tag: Option<i64>,
    pub pq_key: Option<Vec<u8>>,
    pub pq_ct: Option<Vec<u8>>,
    pub pq_sig: Option<Vec<u8>>,
    pub pq_identity_key: Option<Vec<u8>>,
    pub init_nonce: Option<[u8; ATS_INIT_NONCE_LEN]>,
    pub sm_tag: Option<[u8; ATS_SM_TAG_LEN]>,
}

impl AtsHeaderSet {
    pub fn new(cipher_suite: CipherSuite, key_agreement: KeyAgreementType) -> Self {
        Self {
            cipher_suite,
            key_agreement,
            rsa_key: None,
            rsa_key_id: None,
            ec_key: None,
            ec_sig: None,
            secret: None,
            group_tag: None,
            pq_key: None,
            pq_ct: None,
            pq_sig: None,
            pq_identity_key: None,
            init_nonce: None,
            sm_tag: None,
        }
    }

    #[inline]
    fn canonical_order_rank(option_type: u16) -> Option<usize> {
        match option_type {
            OPT_HDR_TYPE_ATS_SUITE => Some(0),
            OPT_HDR_TYPE_ATS_RSA_KEY => Some(1),
            OPT_HDR_TYPE_ATS_PQ_IDENTITY_KEY => Some(2),
            OPT_HDR_TYPE_ATS_RSA_KEY_ID => Some(3),
            OPT_HDR_TYPE_ATS_EC_KEY => Some(4),
            OPT_HDR_TYPE_ATS_PQ_KEY => Some(5),
            OPT_HDR_TYPE_ATS_PQ_CT => Some(6),
            OPT_HDR_TYPE_ATS_INIT_NONCE => Some(7),
            OPT_HDR_TYPE_ATS_EC_SIG => Some(8),
            OPT_HDR_TYPE_ATS_PQ_SIG => Some(9),
            OPT_HDR_TYPE_ATS_SECRET => Some(10),
            OPT_HDR_TYPE_ATS_GROUP_TAG => Some(11),
            OPT_HDR_TYPE_ATS_SM_TAG => Some(12),
            _ => None,
        }
    }

    #[inline]
    pub fn is_known_ats_option_type(option_type: u16) -> bool {
        Self::canonical_order_rank(option_type).is_some()
    }

    /// Encodes all present ATS option headers in §7.1/§7.2 wire order with `I = 0`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<usize> {
        let start = out.len();
        let mut suite_payload = [0u8; 4];
        suite_payload[..2].copy_from_slice(&self.cipher_suite.to_be_bytes());
        suite_payload[2..4].copy_from_slice(&self.key_agreement.to_be_bytes());
        encode_option_header(out, OPT_HDR_TYPE_ATS_SUITE, false, &suite_payload)?;

        if let Some(rsa_key) = &self.rsa_key {
            encode_option_header(out, OPT_HDR_TYPE_ATS_RSA_KEY, false, rsa_key)?;
        }
        if let Some(pq_id_key) = &self.pq_identity_key {
            encode_option_header(out, OPT_HDR_TYPE_ATS_PQ_IDENTITY_KEY, false, pq_id_key)?;
        }
        if let Some(key_id) = &self.rsa_key_id {
            encode_option_header(out, OPT_HDR_TYPE_ATS_RSA_KEY_ID, false, key_id)?;
        }
        if let Some(ec_key) = &self.ec_key {
            encode_option_header(out, OPT_HDR_TYPE_ATS_EC_KEY, false, ec_key)?;
        }
        if let Some(pq_key) = &self.pq_key {
            encode_option_header(out, OPT_HDR_TYPE_ATS_PQ_KEY, false, pq_key)?;
        }
        if let Some(pq_ct) = &self.pq_ct {
            encode_option_header(out, OPT_HDR_TYPE_ATS_PQ_CT, false, pq_ct)?;
        }
        if let Some(nonce) = &self.init_nonce {
            encode_option_header(out, OPT_HDR_TYPE_ATS_INIT_NONCE, false, nonce)?;
        }
        if let Some(ec_sig) = &self.ec_sig {
            encode_option_header(out, OPT_HDR_TYPE_ATS_EC_SIG, false, ec_sig)?;
        }
        if let Some(pq_sig) = &self.pq_sig {
            encode_option_header(out, OPT_HDR_TYPE_ATS_PQ_SIG, false, pq_sig)?;
        }
        if let Some(secret) = &self.secret {
            encode_option_header(out, OPT_HDR_TYPE_ATS_SECRET, false, secret)?;
        }
        if let Some(tag) = self.group_tag {
            encode_option_header(out, OPT_HDR_TYPE_ATS_GROUP_TAG, false, &tag.to_le_bytes())?;
        }
        if let Some(sm_tag) = &self.sm_tag {
            encode_option_header(out, OPT_HDR_TYPE_ATS_SM_TAG, false, sm_tag)?;
        }
        Ok(out.len() - start)
    }

    /// Parses option headers. Returns `Ok(None)` if the frame must be dropped due to:
    /// - malformed option header framing,
    /// - unknown option header with `I = 0`,
    /// - any ATS option header (`0x0001..=0x02FF`) with `I = 1`, or
    /// - missing/invalid cipher suite header.
    pub fn decode(option_bytes: &[u8]) -> Option<Self> {
        let headers = parse_option_headers(option_bytes).ok()?;
        if !validate_option_headers(&headers, Self::is_known_ats_option_type) {
            return None;
        }
        let mut last_rank: Option<usize> = None;
        for h in &headers {
            if (OPT_HDR_TYPE_ATS_MIN..=OPT_HDR_TYPE_ATS_MAX).contains(&h.option_type) && h.ignore {
                return None;
            }
            if let Some(rank) = Self::canonical_order_rank(h.option_type) {
                if last_rank.is_some_and(|prev| rank <= prev) {
                    return None;
                }
                last_rank = Some(rank);
            }
        }

        let mut suite_opt: Option<(CipherSuite, KeyAgreementType)> = None;
        let mut rsa_key = None;
        let mut rsa_key_id = None;
        let mut ec_key = None;
        let mut ec_sig = None;
        let mut secret = None;
        let mut group_tag = None;
        let mut pq_key = None;
        let mut pq_ct = None;
        let mut pq_sig = None;
        let mut pq_identity_key = None;
        let mut init_nonce = None;
        let mut sm_tag = None;

        for h in headers {
            match h.option_type {
                OPT_HDR_TYPE_ATS_SUITE => {
                    if suite_opt.is_some() || h.payload.len() != 4 {
                        return None;
                    }
                    let cs = CipherSuite::from_be_bytes([h.payload[0], h.payload[1]])?;
                    let ka = KeyAgreementType::from_be_bytes([h.payload[2], h.payload[3]])?;
                    suite_opt = Some((cs, ka));
                }
                OPT_HDR_TYPE_ATS_RSA_KEY => {
                    if rsa_key.is_some() {
                        return None;
                    }
                    rsa_key = Some(h.payload.to_vec());
                }
                OPT_HDR_TYPE_ATS_RSA_KEY_ID => {
                    if rsa_key_id.is_some() {
                        return None;
                    }
                    let arr: [u8; ATS_KEY_FINGERPRINT_LEN] = h.payload.try_into().ok()?;
                    rsa_key_id = Some(arr);
                }
                OPT_HDR_TYPE_ATS_EC_KEY => {
                    if ec_key.is_some() {
                        return None;
                    }
                    ec_key = Some(h.payload.to_vec());
                }
                OPT_HDR_TYPE_ATS_EC_SIG => {
                    if ec_sig.is_some() {
                        return None;
                    }
                    ec_sig = Some(h.payload.to_vec());
                }
                OPT_HDR_TYPE_ATS_SECRET => {
                    if secret.is_some() || h.payload.len() < ATS_KEY_FINGERPRINT_LEN {
                        return None;
                    }
                    secret = Some(h.payload.to_vec());
                }
                OPT_HDR_TYPE_ATS_GROUP_TAG => {
                    if group_tag.is_some() {
                        return None;
                    }
                    let arr: [u8; 8] = h.payload.try_into().ok()?;
                    group_tag = Some(i64::from_le_bytes(arr));
                }
                OPT_HDR_TYPE_ATS_PQ_KEY => {
                    if pq_key.is_some() {
                        return None;
                    }
                    pq_key = Some(h.payload.to_vec());
                }
                OPT_HDR_TYPE_ATS_PQ_CT => {
                    if pq_ct.is_some() {
                        return None;
                    }
                    pq_ct = Some(h.payload.to_vec());
                }
                OPT_HDR_TYPE_ATS_PQ_SIG => {
                    if pq_sig.is_some() {
                        return None;
                    }
                    pq_sig = Some(h.payload.to_vec());
                }
                OPT_HDR_TYPE_ATS_PQ_IDENTITY_KEY => {
                    if pq_identity_key.is_some() {
                        return None;
                    }
                    pq_identity_key = Some(h.payload.to_vec());
                }
                OPT_HDR_TYPE_ATS_INIT_NONCE => {
                    if init_nonce.is_some() {
                        return None;
                    }
                    let arr: [u8; ATS_INIT_NONCE_LEN] = h.payload.try_into().ok()?;
                    init_nonce = Some(arr);
                }
                OPT_HDR_TYPE_ATS_SM_TAG => {
                    if sm_tag.is_some() {
                        return None;
                    }
                    let arr: [u8; ATS_SM_TAG_LEN] = h.payload.try_into().ok()?;
                    sm_tag = Some(arr);
                }
                _ => {} // Unknown header with I = 1 safely skipped.
            }
        }

        let (cipher_suite, key_agreement) = suite_opt?;
        Some(Self {
            cipher_suite,
            key_agreement,
            rsa_key,
            rsa_key_id,
            ec_key,
            ec_sig,
            secret,
            group_tag,
            pq_key,
            pq_ct,
            pq_sig,
            pq_identity_key,
            init_nonce,
            sm_tag,
        })
    }
}

/// Writes an `ATS_DATA` (0x08) header at offset 0 for AEAD AAD (§8: `term_offset = 0`,
/// `term_id = initial_term_id`).
pub fn encode_ats_data_header(
    dst: &mut [u8; DATA_HEADER_LENGTH],
    total_frame_len: usize,
    flags: u8,
    session_id: i32,
    stream_id: i32,
    initial_term_id: i32,
) {
    let ab = unsafe { AtomicBuffer::from_mut_slice(dst) };
    set_frame_length(ab, 0, total_frame_len as i32);
    set_frame_version(ab, 0, CURRENT_VERSION);
    set_frame_flags(ab, 0, flags);
    set_frame_type(ab, 0, HDR_TYPE_ATS_DATA);
    ab.put_int(DATA_TERM_OFFSET_FIELD_OFFSET, 0);
    ab.put_int(DATA_SESSION_ID_FIELD_OFFSET, session_id);
    ab.put_int(DATA_STREAM_ID_FIELD_OFFSET, stream_id);
    ab.put_int(DATA_TERM_ID_FIELD_OFFSET, initial_term_id);
    ab.put_long(DATA_RESERVED_VALUE_OFFSET, 0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{frame_type, DataHeader, StatusMessageFrame, HDR_TYPE_ATS_SM, SM_HEADER_LENGTH};

    #[test]
    fn ats_header_set_roundtrip_and_ignore_enforcement() {
        let mut hs = AtsHeaderSet::new(
            CipherSuite::Aes256GcmSha384,
            KeyAgreementType::HybridSecP384r1MlKem1024,
        );
        hs.rsa_key_id = Some([0x11; 32]);
        hs.ec_key = Some(vec![0x22; 120]);
        hs.pq_key = Some(vec![0x33; 1568]);
        hs.pq_sig = Some(vec![0x44; 4627]);
        hs.group_tag = Some(987_654_321);
        hs.sm_tag = Some([0x77; ATS_SM_TAG_LEN]);

        let mut encoded = Vec::new();
        hs.encode_into(&mut encoded).unwrap();
        assert_eq!(encoded.len() % 4, 0);

        // Append an unknown option header with I = 1; decode must skip it cleanly.
        let mut with_ignorable = encoded.clone();
        encode_option_header(&mut with_ignorable, 0x0500, true, &[1, 2, 3]).unwrap();
        let decoded = AtsHeaderSet::decode(&with_ignorable).expect("valid ATS headers");
        assert_eq!(decoded, hs);

        // Duplicate ATS option header must drop.
        let mut with_dup_id = encoded.clone();
        encode_option_header(&mut with_dup_id, OPT_HDR_TYPE_ATS_RSA_KEY_ID, false, &[0x99; 32]).unwrap();
        assert!(AtsHeaderSet::decode(&with_dup_id).is_none());

        // Append an unknown option header with I = 0; whole frame must drop.
        let mut with_non_ignorable = encoded.clone();
        encode_option_header(&mut with_non_ignorable, 0x0500, false, &[1, 2]).unwrap();
        assert!(AtsHeaderSet::decode(&with_non_ignorable).is_none());

        // ATS option header carrying I = 1 violates §4.1 and must drop.
        let mut bad_ats_ignore = Vec::new();
        encode_option_header(
            &mut bad_ats_ignore,
            OPT_HDR_TYPE_ATS_SUITE,
            true,
            &[0x13, 0x02, 0x00, 0x02],
        )
        .unwrap();
        assert!(AtsHeaderSet::decode(&bad_ats_ignore).is_none());

        // ATS_DATA header zeroed term_offset and uses initial_term_id.
        let mut hdr = [0u8; DATA_HEADER_LENGTH];
        encode_ats_data_header(&mut hdr, 128, 0xC0, 77, 1001, -5);
        let ab = unsafe { AtomicBuffer::from_slice(&hdr) };
        assert_eq!(frame_type(ab, 0), HDR_TYPE_ATS_DATA);
        let dh = DataHeader::decode(ab, 0);
        assert_eq!(dh.term_offset, 0);
        assert_eq!(dh.term_id, -5);
        assert_eq!(dh.session_id, 77);
        assert_eq!(dh.stream_id, 1001);

        // ATS_SM with option headers beyond byte 36 must NOT populate StatusMessageFrame.group_tag.
        let mut sm_pkt = vec![0u8; SM_HEADER_LENGTH];
        StatusMessageFrame {
            flags: 0x80,
            session_id: 1,
            stream_id: 2,
            consumption_term_id: 3,
            consumption_term_offset: 64,
            receiver_window: 4096,
            receiver_id: 9,
            group_tag: None,
        }
        .encode(&mut sm_pkt);
        set_frame_type(
            unsafe { AtomicBuffer::from_mut_slice(&mut sm_pkt) },
            0,
            HDR_TYPE_ATS_SM,
        );
        sm_pkt.extend_from_slice(&encoded);
        let total = sm_pkt.len() as i32;
        set_frame_length(unsafe { AtomicBuffer::from_mut_slice(&mut sm_pkt) }, 0, total);
        let decoded_sm = StatusMessageFrame::decode(&sm_pkt).unwrap();
        assert_eq!(decoded_sm.group_tag, None);
    }

    #[test]
    fn ats_decode_rejects_out_of_order_options_and_nonzero_padding() {
        let mut unordered = Vec::new();
        encode_option_header(&mut unordered, OPT_HDR_TYPE_ATS_RSA_KEY_ID, false, &[0x11; 32])
            .unwrap();
        encode_option_header(
            &mut unordered,
            OPT_HDR_TYPE_ATS_SUITE,
            false,
            &[0x13, 0x02, 0x00, 0x02],
        )
        .unwrap();
        assert!(AtsHeaderSet::decode(&unordered).is_none());

        let mut padded = Vec::new();
        encode_option_header(&mut padded, OPT_HDR_TYPE_ATS_SUITE, false, &[0x13, 0x02, 0x00, 0x02])
            .unwrap();
        encode_option_header(&mut padded, OPT_HDR_TYPE_ATS_EC_KEY, false, &[1, 2, 3]).unwrap();
        // Corrupt alignment padding byte between payload end and 4-byte boundary.
        let last = padded.len() - 1;
        padded[last] = 0xAA;
        assert!(parse_option_headers(&padded).is_err());
        assert!(AtsHeaderSet::decode(&padded).is_none());
    }
}
