use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use aeron_common::ats::{
    encode_ats_data_header, AtsHeaderSet, AtsSecurityMode, CipherSuite, KeyAgreementType,
    ATS_INIT_NONCE_LEN, ATS_KEY_FINGERPRINT_LEN,
};
use aeron_common::concurrent::AtomicBuffer;
use aeron_common::error::{AeronError, Result};
use aeron_common::protocol::{
    frame_flags, frame_length, frame_type, set_frame_length, set_frame_type, SetupFrame,
    StatusMessageFrame, DATA_HEADER_LENGTH, HDR_TYPE_ATS_SETUP, HDR_TYPE_ATS_SM, HDR_TYPE_SM,
    SETUP_HEADER_LENGTH, SM_HEADER_LENGTH, SM_HEADER_LENGTH_WITH_GROUP_TAG, SM_SEND_SETUP_FLAG,
};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::config::AtsConfig;
use crate::crypto::{
    build_auth_transcript, combine_hybrid_ikm, derive_key_32, sha256_fingerprint,
    unwrap_shared_secret, wrap_shared_secret, IdentityPublicKey, MlKem1024Ephemeral,
    P384Ephemeral, SessionCipher, ATS_SESSION_KEY_LABEL, ATS_WRAP_KEY_LABEL,
};

pub const ELICITATION_COOLDOWN_NS: i64 = 25_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EndpointSessionKey {
    pub endpoint_id: u64,
    pub session_id: i32,
    pub stream_id: i32,
}

pub struct PendingPeerReply {
    pub peer_fp: [u8; ATS_KEY_FINGERPRINT_LEN],
    pub peer_eph_fp: [u8; ATS_KEY_FINGERPRINT_LEN],
    pub pq_ct: Option<Vec<u8>>,
    pub wrapped_secret: Option<Vec<u8>>,
}

pub struct SenderSessionState {
    pub is_shared: bool,
    pub initial_term_id: i32,
    pub tx_ec: P384Ephemeral,
    pub init_nonce: [u8; ATS_INIT_NONCE_LEN],
    pub shared_stream_secret: Option<Zeroizing<[u8; 32]>>,
    pub unicast_peer_fp: Option<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub unicast_peer_eph_fp: Option<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub pending_peers: HashMap<SocketAddr, PendingPeerReply>,
    pub latest_peer: Option<PendingPeerReply>,
    pub cipher: Option<Arc<SessionCipher>>,
    pub cached_setup_sig: Option<(KeyAgreementType, [u8; ATS_KEY_FINGERPRINT_LEN], Vec<u8>)>,
}

impl SenderSessionState {
    pub fn new(is_shared: bool, initial_term_id: i32) -> Self {
        let mut init_nonce = [0u8; ATS_INIT_NONCE_LEN];
        OsRng.fill_bytes(&mut init_nonce);
        let shared_stream_secret = if is_shared {
            let mut s = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut *s);
            Some(s)
        } else {
            None
        };
        let cipher = shared_stream_secret
            .as_ref()
            .map(|s| Arc::new(SessionCipher::new(CipherSuite::Aes256GcmSha384, s.clone())));
        Self {
            is_shared,
            initial_term_id,
            tx_ec: P384Ephemeral::generate(),
            init_nonce,
            shared_stream_secret,
            unicast_peer_fp: None,
            unicast_peer_eph_fp: None,
            pending_peers: HashMap::new(),
            latest_peer: None,
            cipher,
            cached_setup_sig: None,
        }
    }

    pub fn rotate_ephemeral(&mut self) {
        self.tx_ec = P384Ephemeral::generate();
        OsRng.fill_bytes(&mut self.init_nonce);
        self.pending_peers.clear();
        self.latest_peer = None;
        self.cached_setup_sig = None;
    }
}

pub struct ReceiverSessionState {
    pub is_shared: bool,
    pub rx_ec: P384Ephemeral,
    pub rx_kem: Option<MlKem1024Ephemeral>,
    pub cipher: Option<Arc<SessionCipher>>,
    pub peer_fp: Option<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub last_sender_eph_fp: Option<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub last_setup_digest: Option<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub pending_elicit_sender_fp: Option<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub last_elicitation_reply_ns: i64,
    pub cached_sm_sig: Option<(KeyAgreementType, Vec<u8>)>,
}

impl ReceiverSessionState {
    pub fn new(is_shared: bool, mode: AtsSecurityMode) -> Self {
        Self {
            is_shared,
            rx_ec: P384Ephemeral::generate(),
            rx_kem: if mode != AtsSecurityMode::Classical {
                Some(MlKem1024Ephemeral::generate())
            } else {
                None
            },
            cipher: None,
            peer_fp: None,
            last_sender_eph_fp: None,
            last_setup_digest: None,
            pending_elicit_sender_fp: None,
            last_elicitation_reply_ns: 0,
            cached_sm_sig: None,
        }
    }

    pub fn receiver_wrap_fp(&self, ka: KeyAgreementType) -> [u8; ATS_KEY_FINGERPRINT_LEN] {
        if ka.is_pure_cnsa2() {
            if let Some(kem) = &self.rx_kem {
                return sha256_fingerprint(&kem.ek_bytes);
            }
        }
        sha256_fingerprint(&self.rx_ec.public_der)
    }
}

pub fn build_ats_setup_packet(
    cfg: &AtsConfig,
    local_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    base_setup_pkt: &[u8],
    sess: &mut SenderSessionState,
    dest: SocketAddr,
) -> Result<Vec<u8>> {
    let ka = cfg.mode.key_agreement(sess.is_shared);
    let peer_reply = sess
        .pending_peers
        .get(&dest)
        .or(if !sess.is_shared { sess.latest_peer.as_ref() } else { None });

    let mut hs = AtsHeaderSet::new(CipherSuite::Aes256GcmSha384, ka);
    match &cfg.public_key {
        IdentityPublicKey::Rsa(der) => hs.rsa_key = Some(der.clone()),
        IdentityPublicKey::MlDsa87(vk) => {
            if cfg.include_pq_identity_key {
                hs.pq_identity_key = Some(vk.clone());
            }
        }
    }
    hs.rsa_key_id = Some(*local_fp);

    let ec_bytes: Vec<u8> = if !ka.is_pure_cnsa2() {
        hs.ec_key = Some(sess.tx_ec.public_der.clone());
        sess.tx_ec.public_der.clone()
    } else {
        Vec::new()
    };

    let (pq_or_ct, init_nonce_opt, reply_eph_fp): (&[u8], Option<&[u8]>, [u8; ATS_KEY_FINGERPRINT_LEN]) =
        if let Some(reply) = peer_reply {
            if let Some(ct) = &reply.pq_ct {
                hs.pq_ct = Some(ct.clone());
            }
            if let Some(sec) = &reply.wrapped_secret {
                hs.secret = Some(sec.clone());
            }
            if ka.uses_pqc() {
                hs.init_nonce = Some(sess.init_nonce);
            }
            (
                hs.pq_ct.as_deref().unwrap_or(&[]),
                hs.init_nonce.as_ref().map(|n| n.as_slice()),
                reply.peer_eph_fp,
            )
        } else {
            if ka.uses_pqc() {
                hs.init_nonce = Some(sess.init_nonce);
            }
            (&[], hs.init_nonce.as_ref().map(|n| n.as_slice()), [0u8; ATS_KEY_FINGERPRINT_LEN])
        };

    let sig = if let Some((c_ka, c_fp, ref c_sig)) = sess.cached_setup_sig {
        if c_ka == ka && c_fp == reply_eph_fp {
            c_sig.clone()
        } else {
            let transcript = build_auth_transcript(ka, &ec_bytes, pq_or_ct, init_nonce_opt);
            let s = cfg.private_key.sign_transcript(&transcript)?;
            sess.cached_setup_sig = Some((ka, reply_eph_fp, s.clone()));
            s
        }
    } else {
        let transcript = build_auth_transcript(ka, &ec_bytes, pq_or_ct, init_nonce_opt);
        let s = cfg.private_key.sign_transcript(&transcript)?;
        sess.cached_setup_sig = Some((ka, reply_eph_fp, s.clone()));
        s
    };
    if cfg.private_key.is_pqc() {
        hs.pq_sig = Some(sig);
    } else {
        hs.ec_sig = Some(sig);
    }

    let mut out = Vec::with_capacity(SETUP_HEADER_LENGTH + 6500);
    out.extend_from_slice(&base_setup_pkt[..SETUP_HEADER_LENGTH]);
    hs.encode_into(&mut out)?;
    let ab = AtomicBuffer::from_mut_slice(&mut out);
    set_frame_type(ab, 0, HDR_TYPE_ATS_SETUP);
    let total_len = out.len() as i32;
    set_frame_length(ab, 0, total_len);
    Ok(out)
}

pub fn build_ats_sm_packet(
    cfg: &AtsConfig,
    local_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    base_sm: &StatusMessageFrame,
    rx_sess: &mut ReceiverSessionState,
    compact_if_established: bool,
) -> Result<Vec<u8>> {
    let ka = cfg.mode.key_agreement(rx_sess.is_shared);
    let mut hs = AtsHeaderSet::new(CipherSuite::Aes256GcmSha384, ka);
    hs.rsa_key_id = Some(*local_fp);
    hs.group_tag = base_sm.group_tag;

    let force_full = (base_sm.flags & SM_SEND_SETUP_FLAG) != 0
        || rx_sess.cipher.is_none()
        || ka.is_classical()
        || !compact_if_established;

    if force_full {
        match &cfg.public_key {
            IdentityPublicKey::Rsa(der) => hs.rsa_key = Some(der.clone()),
            IdentityPublicKey::MlDsa87(vk) => {
                if cfg.include_pq_identity_key {
                    hs.pq_identity_key = Some(vk.clone());
                }
            }
        }
        let ec_bytes: Vec<u8> = if !ka.is_pure_cnsa2() {
            hs.ec_key = Some(rx_sess.rx_ec.public_der.clone());
            rx_sess.rx_ec.public_der.clone()
        } else {
            Vec::new()
        };
        let pq_bytes: Vec<u8> = if ka.uses_pqc() {
            let ek = rx_sess
                .rx_kem
                .as_ref()
                .ok_or_else(|| AeronError::IllegalState("missing receiver ML-KEM keypair".into()))?
                .ek_bytes
                .clone();
            hs.pq_key = Some(ek.clone());
            ek
        } else {
            Vec::new()
        };
        let sig = if let Some((c_ka, ref c_sig)) = rx_sess.cached_sm_sig {
            if c_ka == ka {
                c_sig.clone()
            } else {
                let transcript = build_auth_transcript(ka, &ec_bytes, &pq_bytes, None);
                let s = cfg.private_key.sign_transcript(&transcript)?;
                rx_sess.cached_sm_sig = Some((ka, s.clone()));
                s
            }
        } else {
            let transcript = build_auth_transcript(ka, &ec_bytes, &pq_bytes, None);
            let s = cfg.private_key.sign_transcript(&transcript)?;
            rx_sess.cached_sm_sig = Some((ka, s.clone()));
            s
        };
        if cfg.private_key.is_pqc() {
            hs.pq_sig = Some(sig);
        } else {
            hs.ec_sig = Some(sig);
        }
    }

    let mut plain_sm = *base_sm;
    plain_sm.group_tag = None; // group_tag rides in OPT_HDR_TYPE_ATS_GROUP_TAG on HDR_TYPE_ATS_SM.
    let mut out = vec![0u8; SM_HEADER_LENGTH];
    plain_sm.encode(&mut out);
    hs.encode_into(&mut out)?;
    let total_len = out.len() as i32;
    let ab = AtomicBuffer::from_mut_slice(&mut out);
    set_frame_type(ab, 0, HDR_TYPE_ATS_SM);
    set_frame_length(ab, 0, total_len);
    Ok(out)
}

pub fn build_elicitation_ats_sm(
    cfg: &AtsConfig,
    local_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    session_id: i32,
    stream_id: i32,
    rx_sess: &mut ReceiverSessionState,
) -> Result<Vec<u8>> {
    let sm = StatusMessageFrame {
        flags: SM_SEND_SETUP_FLAG,
        session_id,
        stream_id,
        consumption_term_id: 0,
        consumption_term_offset: 0,
        receiver_window: 0,
        receiver_id: 0,
        group_tag: None,
    };
    build_ats_sm_packet(cfg, local_fp, &sm, rx_sess, false)
}

pub fn decode_plain_sm_from_ats(sm: &StatusMessageFrame, hs: &AtsHeaderSet) -> Vec<u8> {
    let mut plain = *sm;
    plain.group_tag = hs.group_tag;
    let cap = if plain.group_tag.is_some() {
        SM_HEADER_LENGTH_WITH_GROUP_TAG
    } else {
        SM_HEADER_LENGTH
    };
    let mut out = vec![0u8; cap];
    plain.encode(&mut out);
    out
}

pub fn decode_plain_setup_from_ats_into(pkt: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let setup = SetupFrame::decode(pkt)?;
    out.clear();
    out.resize(SETUP_HEADER_LENGTH, 0);
    let raw: &mut [u8; SETUP_HEADER_LENGTH] = (&mut out[..SETUP_HEADER_LENGTH])
        .try_into()
        .expect("SETUP_HEADER_LENGTH");
    setup.encode(raw);
    Some(())
}

pub fn decode_plain_setup_from_ats(pkt: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(SETUP_HEADER_LENGTH);
    decode_plain_setup_from_ats_into(pkt, &mut out)?;
    Some(out)
}

pub fn encode_ats_data_datagram_into(
    cipher: &SessionCipher,
    session_id: i32,
    stream_id: i32,
    initial_term_id: i32,
    plaintext_pkt: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    let ab = AtomicBuffer::from_slice(plaintext_pkt);
    let flags = frame_flags(ab, 0);
    let suite = CipherSuite::Aes256GcmSha384;
    let total_len = DATA_HEADER_LENGTH + suite.iv_len() + suite.tag_len() + plaintext_pkt.len();
    let mut aad = [0u8; DATA_HEADER_LENGTH];
    encode_ats_data_header(
        &mut aad,
        total_len,
        flags,
        session_id,
        stream_id,
        initial_term_id,
    );
    cipher.encrypt_in_place_into(&aad, plaintext_pkt, out)?;
    debug_assert_eq!(out.len(), total_len);
    Ok(())
}

pub fn encode_ats_data_datagram(
    cipher: &SessionCipher,
    session_id: i32,
    stream_id: i32,
    initial_term_id: i32,
    plaintext_pkt: &[u8],
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(DATA_HEADER_LENGTH + 28 + plaintext_pkt.len());
    encode_ats_data_datagram_into(
        cipher,
        session_id,
        stream_id,
        initial_term_id,
        plaintext_pkt,
        &mut out,
    )?;
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAuthFailure {
    UnknownKey,
    BadSignature,
}

pub fn authenticate_peer_headers(
    mode: AtsSecurityMode,
    trusted_by_fp: &HashMap<[u8; ATS_KEY_FINGERPRINT_LEN], IdentityPublicKey>,
    hs: &AtsHeaderSet,
    is_from_sender: bool,
) -> std::result::Result<(IdentityPublicKey, [u8; ATS_KEY_FINGERPRINT_LEN]), PeerAuthFailure> {
    let Some(key_id) = hs.rsa_key_id else {
        return Err(PeerAuthFailure::UnknownKey);
    };
    let Some(peer) = trusted_by_fp.get(&key_id) else {
        return Err(PeerAuthFailure::UnknownKey);
    };
    if (!mode.allows_rsa_identity() && !peer.is_pqc())
        || (!mode.allows_ml_dsa_identity() && peer.is_pqc())
    {
        return Err(PeerAuthFailure::UnknownKey);
    }
    if let Some(rsa_der) = &hs.rsa_key {
        if sha256_fingerprint(rsa_der) != key_id || *peer != IdentityPublicKey::Rsa(rsa_der.clone())
        {
            return Err(PeerAuthFailure::UnknownKey);
        }
    }
    if let Some(pq_vk) = &hs.pq_identity_key {
        if sha256_fingerprint(pq_vk) != key_id
            || *peer != IdentityPublicKey::MlDsa87(pq_vk.clone())
        {
            return Err(PeerAuthFailure::UnknownKey);
        }
    }

    let ec_slice: &[u8] = if hs.key_agreement.is_pure_cnsa2() {
        &[]
    } else {
        match hs.ec_key.as_deref() {
            Some(k) => k,
            None => return Err(PeerAuthFailure::BadSignature),
        }
    };

    let pq_slice: &[u8] = if is_from_sender {
        hs.pq_ct.as_deref().unwrap_or(&[])
    } else if hs.key_agreement.uses_pqc() {
        match hs.pq_key.as_deref() {
            Some(k) => k,
            None => return Err(PeerAuthFailure::BadSignature),
        }
    } else {
        &[]
    };

    let init_nonce = if is_from_sender && hs.key_agreement.uses_pqc() {
        hs.init_nonce.as_ref().map(|n| n.as_slice())
    } else {
        None
    };

    let sig: &[u8] = if peer.is_pqc() {
        match hs.pq_sig.as_deref() {
            Some(s) => s,
            None => return Err(PeerAuthFailure::BadSignature),
        }
    } else {
        match hs.ec_sig.as_deref() {
            Some(s) => s,
            None => return Err(PeerAuthFailure::BadSignature),
        }
    };

    let transcript = build_auth_transcript(hs.key_agreement, ec_slice, pq_slice, init_nonce);
    if !peer.verify_transcript(&transcript, sig) {
        return Err(PeerAuthFailure::BadSignature);
    }

    Ok((peer.clone(), key_id))
}

pub type DerivedSenderMaterial = (Option<Vec<u8>>, Option<Vec<u8>>, Option<Arc<SessionCipher>>);

pub fn sender_derive_for_session(
    mode: AtsSecurityMode,
    session_id: i32,
    stream_id: i32,
    tx_sess: &SenderSessionState,
    hs: &AtsHeaderSet,
) -> Result<DerivedSenderMaterial> {
    let ka = mode.key_agreement(tx_sess.is_shared);
    let ss_ec = if !ka.is_pure_cnsa2() {
        let rx_ec = hs
            .ec_key
            .as_deref()
            .ok_or_else(|| AeronError::IllegalArgument("missing receiver EC key".into()))?;
        Some(tx_sess.tx_ec.diffie_hellman(rx_ec)?)
    } else {
        None
    };

    let (pq_ct_opt, ss_pq_opt) = if ka.uses_pqc() {
        let rx_pq = hs
            .pq_key
            .as_deref()
            .ok_or_else(|| AeronError::IllegalArgument("missing receiver PQ key".into()))?;
        let (ct, ss_pq) = MlKem1024Ephemeral::encapsulate(rx_pq)?;
        (Some(ct), Some(ss_pq))
    } else {
        (None, None)
    };

    let ikm: Zeroizing<Vec<u8>> = match (ss_pq_opt, ss_ec) {
        (Some(pq), Some(ec)) => combine_hybrid_ikm(pq.as_slice(), ec.as_slice()),
        (Some(pq), None) => Zeroizing::new(pq.to_vec()),
        (None, Some(ec)) => ec,
        (None, None) => {
            return Err(AeronError::IllegalState("no key agreement secret derived".into()));
        }
    };

    if tx_sess.is_shared {
        let stream_secret = tx_sess
            .shared_stream_secret
            .as_ref()
            .ok_or_else(|| AeronError::IllegalState("missing shared stream secret".into()))?;
        let wrap_key = derive_key_32(&ikm, ATS_WRAP_KEY_LABEL, session_id, stream_id, ka);
        let rx_eph_fp = if ka.is_pure_cnsa2() {
            sha256_fingerprint(hs.pq_key.as_deref().unwrap_or(&[]))
        } else {
            sha256_fingerprint(hs.ec_key.as_deref().unwrap_or(&[]))
        };
        let wrapped = wrap_shared_secret(hs.cipher_suite, &wrap_key, &rx_eph_fp, stream_secret)?;
        Ok((pq_ct_opt, Some(wrapped), None))
    } else {
        let session_key = derive_key_32(&ikm, ATS_SESSION_KEY_LABEL, session_id, stream_id, ka);
        Ok((
            pq_ct_opt,
            None,
            Some(Arc::new(SessionCipher::new(hs.cipher_suite, session_key))),
        ))
    }
}

pub fn receiver_derive_session_cipher(
    session_id: i32,
    stream_id: i32,
    rx_sess: &ReceiverSessionState,
    hs: &AtsHeaderSet,
) -> Option<Arc<SessionCipher>> {
    let ka = hs.key_agreement;
    let ss_ec = if !ka.is_pure_cnsa2() {
        let tx_ec = hs.ec_key.as_deref()?;
        rx_sess.rx_ec.diffie_hellman(tx_ec).ok()
    } else {
        None
    };

    let ss_pq = if ka.uses_pqc() {
        let pq_ct = hs.pq_ct.as_deref()?;
        let kem = rx_sess.rx_kem.as_ref()?;
        kem.decapsulate(pq_ct).ok()
    } else {
        None
    };

    let ikm: Zeroizing<Vec<u8>> = match (ss_pq, ss_ec) {
        (Some(pq), Some(ec)) => combine_hybrid_ikm(pq.as_slice(), ec.as_slice()),
        (Some(pq), None) => Zeroizing::new(pq.to_vec()),
        (None, Some(ec)) => ec,
        (None, None) => return None,
    };

    if ka.is_shared() {
        let secret_payload = hs.secret.as_deref()?;
        let wrap_key = derive_key_32(&ikm, ATS_WRAP_KEY_LABEL, session_id, stream_id, ka);
        let expected_fp = rx_sess.receiver_wrap_fp(ka);
        let stream_key = unwrap_shared_secret(hs.cipher_suite, &wrap_key, &expected_fp, secret_payload)?;
        Some(Arc::new(SessionCipher::new(hs.cipher_suite, stream_key)))
    } else {
        let session_key = derive_key_32(&ikm, ATS_SESSION_KEY_LABEL, session_id, stream_id, ka);
        Some(Arc::new(SessionCipher::new(hs.cipher_suite, session_key)))
    }
}

pub fn setup_auth_digest(
    hs: &AtsHeaderSet,
    peer_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
) -> [u8; ATS_KEY_FINGERPRINT_LEN] {
    let mut material = Vec::with_capacity(512);
    material.push(hs.key_agreement as u8);
    material.extend_from_slice(peer_fp);
    if let Some(ec) = &hs.ec_key {
        material.extend_from_slice(&(ec.len() as u32).to_le_bytes());
        material.extend_from_slice(ec);
    }
    if let Some(ct) = &hs.pq_ct {
        material.extend_from_slice(&(ct.len() as u32).to_le_bytes());
        material.extend_from_slice(ct);
    }
    if let Some(n) = &hs.init_nonce {
        material.extend_from_slice(n);
    }
    if let Some(sec) = &hs.secret {
        material.extend_from_slice(&(sec.len() as u32).to_le_bytes());
        material.extend_from_slice(sec);
    }
    if let Some(sig) = &hs.pq_sig {
        material.extend_from_slice(&(sig.len() as u32).to_le_bytes());
        material.extend_from_slice(sig);
    }
    if let Some(sig) = &hs.ec_sig {
        material.extend_from_slice(&(sig.len() as u32).to_le_bytes());
        material.extend_from_slice(sig);
    }
    sha256_fingerprint(&material)
}

pub fn peer_ephemeral_fingerprint(hs: &AtsHeaderSet, is_from_sender: bool) -> [u8; ATS_KEY_FINGERPRINT_LEN] {
    let mut material = Vec::with_capacity(256);
    if let Some(ec) = &hs.ec_key {
        material.extend_from_slice(ec);
    }
    if is_from_sender {
        if let Some(nonce) = &hs.init_nonce {
            material.extend_from_slice(nonce);
        }
    } else if let Some(pq) = &hs.pq_key {
        material.extend_from_slice(pq);
    }
    sha256_fingerprint(&material)
}

pub fn validate_sm_frame_bounds(pkt: &[u8]) -> Option<StatusMessageFrame> {
    if pkt.len() < SM_HEADER_LENGTH {
        return None;
    }
    let ab = AtomicBuffer::from_slice(pkt);
    let flen = frame_length(ab, 0);
    if flen < SM_HEADER_LENGTH as i32 || (flen as usize) > pkt.len() {
        return None;
    }
    if frame_type(ab, 0) != HDR_TYPE_ATS_SM && frame_type(ab, 0) != HDR_TYPE_SM {
        return None;
    }
    StatusMessageFrame::decode(&pkt[..flen as usize])
}
