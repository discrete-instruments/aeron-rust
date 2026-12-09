use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use aeron_common::ats::{
    AtsHeaderSet, AtsSecurityMode, ATS_INIT_NONCE_LEN, ATS_INTERCEPTOR_SYMBOL_NAME,
    ATS_KEY_FINGERPRINT_LEN,
};
use aeron_common::concurrent::{AtomicBuffer, CountersManager};
use aeron_common::error::{AeronError, Result};
use aeron_common::interceptor::{
    ChannelInterceptor, IncomingDecision, IncomingIntoDecision, InterceptorEndpointKind,
    NotificationType, OutgoingDecision, OutgoingIntoDecision, TransportMetadata,
};
use aeron_common::protocol::{
    frame_length, frame_type, DataHeader, NakFrame, SetupFrame, DATA_HEADER_LENGTH,
    HDR_TYPE_ATS_DATA, HDR_TYPE_ATS_SETUP, HDR_TYPE_ATS_SM, HDR_TYPE_DATA, HDR_TYPE_NAK,
    HDR_TYPE_PAD, HDR_TYPE_SETUP, HDR_TYPE_SM, NAK_HEADER_LENGTH, SETUP_HEADER_LENGTH,
    SM_HEADER_LENGTH, SM_SEND_SETUP_FLAG,
};

use crate::config::AtsConfig;
use crate::counters::AtsCounters;
use crate::crypto::{
    sha256_fingerprint, IdentityPublicKey, MlKem1024Ephemeral, P384Ephemeral, SessionCipher,
};
use crate::session::{
    authenticate_peer_headers, build_compact_sm_aad, canonical_setup_fields, canonical_sm_fields,
    decode_ats_nak_into, decode_plain_setup_from_ats_into, decode_plain_sm_from_ats,
    encode_ats_data_datagram_into, encode_ats_nak_into, peer_ephemeral_fingerprint,
    prepare_ats_setup_packet, prepare_ats_sm_packet, prepare_elicitation_ats_sm,
    receiver_derive_material, sender_derive_material, setup_auth_digest, validate_sm_frame_bounds,
    EndpointSessionKey, PeerAuthFailure, PendingPeerReply, PreparedAtsSetup, PreparedAtsSm,
    ReceiverSessionState, SenderSessionState, ATS_NAK_TRAILER_LEN, ELICITATION_COOLDOWN_NS,
    UNESTABLISHED_SESSION_TTL_NS,
};
use zeroize::Zeroizing;

const MAX_UNESTABLISHED_RECEIVER_SESSIONS: usize = 1024;
const MAX_PENDING_ELICITATIONS: usize = 256;

type PendingElicitationKey = (u64, i32, SocketAddr);
type PendingElicitationEntry = (AtsHeaderSet, [u8; ATS_KEY_FINGERPRINT_LEN], i64);

/// Aeron Transport Security (`ATS`) channel interceptor supporting hybrid PQC, CNSA 2.0, and classical suites.
pub struct AtsChannelInterceptor {
    counters: AtsCounters,
    config: AtsConfig,
    local_fp: [u8; ATS_KEY_FINGERPRINT_LEN],
    trusted_by_fp: HashMap<[u8; ATS_KEY_FINGERPRINT_LEN], IdentityPublicKey>,
    sender_sessions: RwLock<HashMap<EndpointSessionKey, SenderSessionState>>,
    receiver_sessions: RwLock<HashMap<EndpointSessionKey, ReceiverSessionState>>,
    initial_term_ids: RwLock<HashMap<EndpointSessionKey, i32>>,
    pending_elicitations: Mutex<HashMap<PendingElicitationKey, PendingElicitationEntry>>,
}

impl AtsChannelInterceptor {
    pub fn load(config: AtsConfig, cm: &mut CountersManager) -> Result<Arc<Self>> {
        let local_fp = config.public_key.fingerprint();
        let mut trusted_by_fp = HashMap::new();
        for peer in &config.trusted_peers {
            trusted_by_fp.insert(peer.fingerprint(), peer.clone());
        }
        let counters =
            AtsCounters::allocate(cm, config.mode, config.public_key.algorithm_name())?;
        Ok(Arc::new(Self {
            counters,
            config,
            local_fp,
            trusted_by_fp,
            sender_sessions: RwLock::new(HashMap::new()),
            receiver_sessions: RwLock::new(HashMap::new()),
            initial_term_ids: RwLock::new(HashMap::new()),
            pending_elicitations: Mutex::new(HashMap::new()),
        }))
    }

    pub fn counters(&self) -> &AtsCounters {
        &self.counters
    }

    fn record_auth_failure(&self, err: PeerAuthFailure, is_sm: bool) {
        match err {
            PeerAuthFailure::UnknownKey => {
                self.counters.rsa_key_unknown.increment();
            }
            PeerAuthFailure::BadSignature => {
                self.counters.ec_key_sig_errors.increment();
            }
        }
        if is_sm {
            self.counters.dropped_sm.increment();
        }
    }

    fn finish_and_cache_setup(
        &self,
        key: EndpointSessionKey,
        prepared: PreparedAtsSetup,
    ) -> Result<Vec<u8>> {
        let (pkt, cache_upd) = prepared.finish(&self.config)?;
        if let Some(u) = cache_upd {
            let mut ss = self
                .sender_sessions
                .write()
                .expect("sender_sessions poisoned");
            if let Some(sess) = ss.get_mut(&key) {
                if Arc::ptr_eq(&sess.tx_ec, &u.tx_ec) && sess.init_nonce == u.init_nonce {
                    sess.cached_setup_sig = Some((u.digest, u.sig));
                }
            }
        }
        Ok(pkt)
    }

    fn finish_and_cache_sm(
        &self,
        key: EndpointSessionKey,
        prepared: PreparedAtsSm,
    ) -> Result<Vec<u8>> {
        let (pkt, cache_upd) = prepared.finish(&self.config, &self.local_fp)?;
        if let Some(u) = cache_upd {
            let mut rx_map = self
                .receiver_sessions
                .write()
                .expect("receiver_sessions poisoned");
            if let Some(sess) = rx_map.get_mut(&key) {
                if Arc::ptr_eq(&sess.rx_ec, &u.rx_ec)
                    && sess.last_seen_sender_nonce == u.sender_nonce
                {
                    sess.cached_sm_sig = Some((u.digest, u.sig));
                }
            }
        }
        Ok(pkt)
    }

    fn handle_send_outgoing_into(
        &self,
        transport: &TransportMetadata,
        dest: SocketAddr,
        packet: &[u8],
        now_ns: i64,
        out: &mut Vec<u8>,
    ) -> Result<OutgoingIntoDecision> {
        let ab = unsafe { AtomicBuffer::from_slice(packet) };
        let htype = frame_type(ab, 0);
        let is_shared = transport.is_multicast || transport.is_mdc;

        match htype {
            HDR_TYPE_SETUP => {
                if packet.len() < SETUP_HEADER_LENGTH {
                    return Ok(OutgoingIntoDecision::Drop);
                }
                if frame_length(ab, 0) != SETUP_HEADER_LENGTH as i32 {
                    return Err(AeronError::IllegalState(format!(
                        "normative §9 violation: SETUP frame_length {} != {}",
                        frame_length(ab, 0),
                        SETUP_HEADER_LENGTH
                    )));
                }
                let setup = SetupFrame::decode(packet).expect("SETUP bounds checked");
                let key = EndpointSessionKey {
                    endpoint_id: transport.endpoint_id,
                    session_id: setup.session_id,
                    stream_id: setup.stream_id,
                };
                self.initial_term_ids
                    .write()
                    .expect("initial_term_ids poisoned")
                    .insert(key, setup.initial_term_id);

                // Pick up any already-authenticated dynamic MDC elicitation that arrived before publication setup.
                let pending_for_stream: Vec<(SocketAddr, AtsHeaderSet, [u8; ATS_KEY_FINGERPRINT_LEN])> = {
                    let mut pe = self
                        .pending_elicitations
                        .lock()
                        .expect("pending_elicitations poisoned");
                    pe.retain(|_, (_, _, ts)| {
                        now_ns.saturating_sub(*ts) <= UNESTABLISHED_SESSION_TTL_NS
                    });
                    let matching: Vec<(u64, i32, SocketAddr)> = pe
                        .keys()
                        .filter(|(eid, stid, _)| {
                            *eid == transport.endpoint_id && *stid == setup.stream_id
                        })
                        .copied()
                        .collect();
                    let mut list = Vec::with_capacity(matching.len());
                    for k in matching {
                        if let Some((hs, peer_fp, _)) = pe.remove(&k) {
                            list.push((k.2, hs, peer_fp));
                        }
                    }
                    list
                };

                let mut candidate: Option<SenderSessionState> = None;
                let prepared = loop {
                    let mut ss_guard = self
                        .sender_sessions
                        .write()
                        .expect("sender_sessions poisoned");
                    if !ss_guard.contains_key(&key) {
                        let Some(new_sess) = candidate.take() else {
                            drop(ss_guard);
                            candidate =
                                Some(SenderSessionState::new(is_shared, setup.initial_term_id));
                            continue;
                        };
                        ss_guard.insert(key, new_sess);
                    }
                    let sess = ss_guard.get_mut(&key).unwrap();
                    sess.initial_term_id = setup.initial_term_id;

                    let to_derive: Vec<(SocketAddr, AtsHeaderSet, [u8; ATS_KEY_FINGERPRINT_LEN])> =
                        pending_for_stream
                            .iter()
                            .filter(|(src, _, _)| !sess.pending_peers.contains_key(src))
                            .cloned()
                            .collect();
                    if to_derive.is_empty() {
                        break prepare_ats_setup_packet(
                            &self.config,
                            &self.local_fp,
                            packet,
                            sess,
                            dest,
                            transport.is_multicast,
                        )?;
                    }
                    let snap_shared = sess.is_shared;
                    let snap_secret = sess.shared_stream_secret.clone();
                    let snap_tx_ec = Arc::clone(&sess.tx_ec);
                    let snap_nonce = sess.init_nonce;
                    drop(ss_guard);

                    let mut derived_list = Vec::with_capacity(to_derive.len());
                    for (src, hs, peer_fp) in to_derive {
                        if let Ok(derived) = sender_derive_material(
                            self.config.mode,
                            &self.local_fp,
                            &peer_fp,
                            setup.session_id,
                            setup.stream_id,
                            snap_shared,
                            snap_secret.as_ref(),
                            &snap_tx_ec,
                            &snap_nonce,
                            &hs,
                        ) {
                            let peer_eph_fp = peer_ephemeral_fingerprint(&hs, false);
                            derived_list.push((src, peer_fp, peer_eph_fp, derived));
                        }
                    }

                    let mut ss_guard = self
                        .sender_sessions
                        .write()
                        .expect("sender_sessions poisoned");
                    let Some(sess) = ss_guard.get_mut(&key) else {
                        return Ok(OutgoingIntoDecision::Drop);
                    };
                    if Arc::ptr_eq(&sess.tx_ec, &snap_tx_ec)
                        && sess.init_nonce == snap_nonce
                        && sess.is_shared == snap_shared
                    {
                        for (src, peer_fp, peer_eph_fp, derived) in derived_list {
                            if sess.pending_peers.contains_key(&src) {
                                continue;
                            }
                            if !sess.is_shared && sess.unicast_peer_fp.is_some_and(|p| p != peer_fp)
                            {
                                continue;
                            }
                            if !sess.is_shared && sess.cipher.is_some() {
                                continue;
                            }
                            let reply = PendingPeerReply {
                                peer_fp,
                                peer_eph_fp,
                                pq_ct: derived.pq_ct,
                                wrapped_secret: derived.wrapped_secret,
                            };
                            sess.insert_peer_material(
                                peer_fp,
                                src,
                                reply,
                                derived.sm_cipher,
                                transport.is_multicast,
                            );
                            if !sess.is_shared {
                                sess.unicast_peer_fp = Some(peer_fp);
                                sess.unicast_peer_eph_fp = Some(peer_eph_fp);
                                sess.cipher = derived.unicast_cipher;
                            }
                        }
                    }
                    break prepare_ats_setup_packet(
                        &self.config,
                        &self.local_fp,
                        packet,
                        sess,
                        dest,
                        transport.is_multicast,
                    )?;
                };

                *out = self.finish_and_cache_setup(key, prepared)?;
                Ok(OutgoingIntoDecision::Replaced)
            }
            HDR_TYPE_DATA | HDR_TYPE_PAD => {
                if packet.len() < DATA_HEADER_LENGTH {
                    return Ok(OutgoingIntoDecision::Drop);
                }
                let dh = DataHeader::decode(ab, 0);
                let key = EndpointSessionKey {
                    endpoint_id: transport.endpoint_id,
                    session_id: dh.session_id,
                    stream_id: dh.stream_id,
                };
                let cipher_and_tid: Option<(Arc<SessionCipher>, i32)> = {
                    let ss = self.sender_sessions.read().expect("sender_sessions poisoned");
                    ss.get(&key)
                        .and_then(|s| s.cipher.as_ref().map(|c| (Arc::clone(c), s.initial_term_id)))
                };
                let Some((cipher, init_tid)) = cipher_and_tid else {
                    return Ok(OutgoingIntoDecision::Drop);
                };
                encode_ats_data_datagram_into(
                    &cipher,
                    dh.session_id,
                    dh.stream_id,
                    init_tid,
                    packet,
                    out,
                )?;
                self.counters
                    .bytes_encrypted
                    .get_and_add(packet.len() as i64);
                Ok(OutgoingIntoDecision::Replaced)
            }
            _ => Ok(OutgoingIntoDecision::Drop),
        }
    }

    fn handle_send_incoming_into(
        &self,
        transport: &TransportMetadata,
        src: SocketAddr,
        packet: &[u8],
        now_ns: i64,
        out: &mut Vec<u8>,
    ) -> Result<IncomingIntoDecision> {
        let ab = unsafe { AtomicBuffer::from_slice(packet) };
        let htype = frame_type(ab, 0);
        if htype == HDR_TYPE_SM {
            self.counters.discards_non_ats.increment();
            self.counters.dropped_sm.increment();
            return Ok(IncomingIntoDecision::Drop { reply: None });
        }
        if htype == HDR_TYPE_NAK {
            let expected_len = NAK_HEADER_LENGTH + ATS_NAK_TRAILER_LEN;
            if packet.len() < expected_len || frame_length(ab, 0) != expected_len as i32 {
                self.counters.discards_non_ats.increment();
                return Ok(IncomingIntoDecision::Drop { reply: None });
            }
            let Some(nak) = NakFrame::decode(packet) else {
                self.counters.discards_non_ats.increment();
                return Ok(IncomingIntoDecision::Drop { reply: None });
            };
            let mut peer_fp = [0u8; ATS_KEY_FINGERPRINT_LEN];
            peer_fp.copy_from_slice(
                &packet[NAK_HEADER_LENGTH..NAK_HEADER_LENGTH + ATS_KEY_FINGERPRINT_LEN],
            );
            let key = EndpointSessionKey {
                endpoint_id: transport.endpoint_id,
                session_id: nak.session_id,
                stream_id: nak.stream_id,
            };
            let sm_cipher_opt = {
                let ss = self.sender_sessions.read().expect("sender_sessions poisoned");
                ss.get(&key).and_then(|s| s.lookup_sm_cipher(&peer_fp, src))
            };
            let Some(sm_cipher) = sm_cipher_opt else {
                self.counters.aead_errors.increment();
                return Ok(IncomingIntoDecision::Drop { reply: None });
            };
            if !decode_ats_nak_into(&sm_cipher, &peer_fp, &packet[..expected_len], out) {
                self.counters.aead_errors.increment();
                return Ok(IncomingIntoDecision::Drop { reply: None });
            }
            return Ok(IncomingIntoDecision::Replaced);
        }
        if htype != HDR_TYPE_ATS_SM {
            self.counters.discards_non_ats.increment();
            return Ok(IncomingIntoDecision::Drop { reply: None });
        }

        let Some(sm) = validate_sm_frame_bounds(packet) else {
            self.counters.dropped_sm.increment();
            return Ok(IncomingIntoDecision::Drop { reply: None });
        };
        let flen = frame_length(ab, 0) as usize;
        let opt_bytes = &packet[SM_HEADER_LENGTH..flen];
        let Some(hs) = AtsHeaderSet::decode(opt_bytes) else {
            self.counters.dropped_sm.increment();
            return Ok(IncomingIntoDecision::Drop { reply: None });
        };

        if !self.config.mode.allows_key_agreement(hs.key_agreement) {
            self.counters.dropped_sm.increment();
            return Ok(IncomingIntoDecision::Drop { reply: None });
        }

        let is_shared = transport.is_multicast || transport.is_mdc;
        let is_elicitation = (sm.flags & SM_SEND_SETUP_FLAG) != 0 && sm.session_id == 0;
        let is_compact = (sm.flags & SM_SEND_SETUP_FLAG) == 0
            && hs.ec_key.is_none()
            && hs.pq_key.is_none()
            && hs.ec_sig.is_none()
            && hs.pq_sig.is_none();

        let key = EndpointSessionKey {
            endpoint_id: transport.endpoint_id,
            session_id: sm.session_id,
            stream_id: sm.stream_id,
        };

        if is_compact {
            let Some(sm_tag) = hs.sm_tag else {
                self.counters.dropped_sm.increment();
                return Ok(IncomingIntoDecision::Drop { reply: None });
            };
            let Some(key_id) = hs.rsa_key_id else {
                self.counters.dropped_sm.increment();
                return Ok(IncomingIntoDecision::Drop { reply: None });
            };
            let (sm_cipher_opt, need_mcast_cleanup) = {
                let ss = self.sender_sessions.read().expect("sender_sessions poisoned");
                let Some(sess) = ss.get(&key) else {
                    self.counters.dropped_sm.increment();
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                };
                if !sess.is_shared && sess.unicast_peer_fp != Some(key_id) {
                    self.counters.dropped_sm.increment();
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }
                let cipher = sess.lookup_sm_cipher(&key_id, src);
                let cleanup = transport.is_multicast && sess.pending_mcast_peers.contains(&src);
                (cipher, cleanup)
            };
            let Some(sm_cipher) = sm_cipher_opt else {
                self.counters.aead_errors.increment();
                self.counters.dropped_sm.increment();
                return Ok(IncomingIntoDecision::Drop { reply: None });
            };
            let aad = build_compact_sm_aad(&sm, &hs, &key_id);
            let mut scratch = Vec::new();
            if !sm_cipher.decrypt_datagram_into(&aad, &sm_tag, &mut scratch) {
                self.counters.aead_errors.increment();
                self.counters.dropped_sm.increment();
                return Ok(IncomingIntoDecision::Drop { reply: None });
            }
            if need_mcast_cleanup {
                let mut ss = self.sender_sessions.write().expect("sender_sessions poisoned");
                if let Some(sess) = ss.get_mut(&key) {
                    sess.pending_mcast_peers.retain(|a| *a != src);
                }
            }
            *out = decode_plain_sm_from_ats(&sm, &hs);
            return Ok(IncomingIntoDecision::Replaced);
        }

        // Authenticate peer signature outside all locks.
        let sm_hdr_bytes = canonical_sm_fields(&sm, hs.group_tag);
        let (_peer, peer_fp) = match authenticate_peer_headers(
            self.config.mode,
            &self.trusted_by_fp,
            &hs,
            false,
            &sm_hdr_bytes,
        ) {
            Ok(v) => v,
            Err(fail) => {
                self.record_auth_failure(fail, true);
                return Ok(IncomingIntoDecision::Drop { reply: None });
            }
        };

        struct SenderDeriveJob {
            skey: EndpointSessionKey,
            is_shared: bool,
            shared_stream_secret: Option<Zeroizing<[u8; 32]>>,
            expected_tx_ec: Arc<P384Ephemeral>,
            expected_init_nonce: [u8; ATS_INIT_NONCE_LEN],
            expected_unicast_peer_eph_fp: Option<[u8; ATS_KEY_FINGERPRINT_LEN]>,
            is_unicast_rekey: bool,
        }

        let peer_eph_fp = peer_ephemeral_fingerprint(&hs, false);
        let mode = self.config.mode;
        let mut did_rekey = false;
        let mut mismatch = false;
        let mut derive_error = false;
        let mut accepted_any = false;
        let mut prebuilt: HashMap<EndpointSessionKey, SenderSessionState> = HashMap::new();

        let jobs: Vec<SenderDeriveJob> = loop {
            let tids_snapshot = self
                .initial_term_ids
                .read()
                .expect("initial_term_ids poisoned");
            let mut ss = self
                .sender_sessions
                .write()
                .expect("sender_sessions poisoned");

            let matching_keys: Vec<EndpointSessionKey> = if is_elicitation {
                let mut ks: Vec<EndpointSessionKey> = ss
                    .keys()
                    .filter(|k| {
                        k.endpoint_id == transport.endpoint_id && k.stream_id == sm.stream_id
                    })
                    .copied()
                    .collect();
                if ks.is_empty() {
                    for k in tids_snapshot.keys() {
                        if k.endpoint_id == transport.endpoint_id && k.stream_id == sm.stream_id {
                            ks.push(*k);
                        }
                    }
                }
                ks
            } else if ss.contains_key(&key)
                || tids_snapshot.contains_key(&key)
                || prebuilt.contains_key(&key)
            {
                vec![key]
            } else {
                Vec::new()
            };

            if matching_keys.is_empty() && is_elicitation {
                {
                    let mut pe = self
                        .pending_elicitations
                        .lock()
                        .expect("pending_elicitations poisoned");
                    pe.retain(|_, (_, _, ts)| {
                        now_ns.saturating_sub(*ts) <= UNESTABLISHED_SESSION_TTL_NS
                    });
                    let pkey = (transport.endpoint_id, sm.stream_id, src);
                    if pe.contains_key(&pkey) || pe.len() < MAX_PENDING_ELICITATIONS {
                        pe.insert(pkey, (hs.clone(), peer_fp, now_ns));
                    }
                }
                drop(ss);
                drop(tids_snapshot);
                *out = decode_plain_sm_from_ats(&sm, &hs);
                return Ok(IncomingIntoDecision::Replaced);
            }
            if matching_keys.is_empty() {
                drop(ss);
                drop(tids_snapshot);
                self.counters.dropped_sm.increment();
                return Ok(IncomingIntoDecision::Drop { reply: None });
            }

            let missing: Vec<(EndpointSessionKey, i32)> = matching_keys
                .iter()
                .filter(|k| !ss.contains_key(k) && !prebuilt.contains_key(k))
                .map(|k| (*k, tids_snapshot.get(k).copied().unwrap_or(0)))
                .collect();
            if !missing.is_empty() {
                drop(ss);
                drop(tids_snapshot);
                for (mk, init_tid) in missing {
                    prebuilt.insert(mk, SenderSessionState::new(is_shared, init_tid));
                }
                continue;
            }

            let mut jobs = Vec::with_capacity(matching_keys.len());
            for skey in &matching_keys {
                if !ss.contains_key(skey) {
                    if let Some(new_sess) = prebuilt.remove(skey) {
                        ss.insert(*skey, new_sess);
                    }
                }
                let sess = ss.get(skey).unwrap();

                if !sess.is_shared {
                    if let Some(pinned) = sess.unicast_peer_fp {
                        if pinned != peer_fp {
                            mismatch = true;
                            continue;
                        }
                    }
                    if sess.unicast_peer_eph_fp != Some(peer_eph_fp)
                        && sess.seen_peer_eph_fps.contains(&peer_eph_fp)
                    {
                        continue;
                    }
                }

                let unchanged = sess
                    .pending_peers
                    .get(&src)
                    .is_some_and(|p| p.peer_eph_fp == peer_eph_fp)
                    && (sess.is_shared || sess.cipher.is_some());
                if unchanged {
                    accepted_any = true;
                    continue;
                }

                let is_unicast_rekey = !sess.is_shared
                    && sess.cipher.is_some()
                    && sess.unicast_peer_eph_fp != Some(peer_eph_fp);
                if is_unicast_rekey
                    && !hs
                        .init_nonce
                        .is_some_and(|n| n == sess.init_nonce || sess.prev_init_nonce == Some(n))
                {
                    continue;
                }

                jobs.push(SenderDeriveJob {
                    skey: *skey,
                    is_shared: sess.is_shared,
                    shared_stream_secret: sess.shared_stream_secret.clone(),
                    expected_tx_ec: Arc::clone(&sess.tx_ec),
                    expected_init_nonce: sess.init_nonce,
                    expected_unicast_peer_eph_fp: sess.unicast_peer_eph_fp,
                    is_unicast_rekey,
                });
            }
            break jobs;
        };

        let mut results = Vec::with_capacity(jobs.len());
        for job in jobs {
            let pending_rotation = if job.is_unicast_rekey {
                let (ec, nonce) = SenderSessionState::generate_ephemeral();
                Some((Arc::new(ec), nonce))
            } else {
                None
            };
            let (cand_ec, cand_nonce) = match &pending_rotation {
                Some((ec, nonce)) => (ec.as_ref(), nonce),
                None => (job.expected_tx_ec.as_ref(), &job.expected_init_nonce),
            };
            let Ok(derived) = sender_derive_material(
                mode,
                &self.local_fp,
                &peer_fp,
                job.skey.session_id,
                job.skey.stream_id,
                job.is_shared,
                job.shared_stream_secret.as_ref(),
                cand_ec,
                cand_nonce,
                &hs,
            ) else {
                derive_error = true;
                continue;
            };
            results.push((job, pending_rotation, derived));
        }

        if !results.is_empty() {
            let mut ss = self
                .sender_sessions
                .write()
                .expect("sender_sessions poisoned");
            for (job, pending_rotation, derived) in results {
                let Some(sess) = ss.get_mut(&job.skey) else {
                    continue;
                };
                if !sess.is_shared {
                    if let Some(pinned) = sess.unicast_peer_fp {
                        if pinned != peer_fp {
                            mismatch = true;
                            continue;
                        }
                    }
                    if sess.unicast_peer_eph_fp != Some(peer_eph_fp)
                        && sess.seen_peer_eph_fps.contains(&peer_eph_fp)
                    {
                        continue;
                    }
                }
                let unchanged = sess
                    .pending_peers
                    .get(&src)
                    .is_some_and(|p| p.peer_eph_fp == peer_eph_fp)
                    && (sess.is_shared || sess.cipher.is_some());
                if unchanged {
                    accepted_any = true;
                    continue;
                }
                if !Arc::ptr_eq(&sess.tx_ec, &job.expected_tx_ec)
                    || sess.init_nonce != job.expected_init_nonce
                    || sess.is_shared != job.is_shared
                    || (!sess.is_shared
                        && sess.unicast_peer_eph_fp != job.expected_unicast_peer_eph_fp)
                {
                    continue;
                }
                if !job.is_unicast_rekey
                    && !sess.is_shared
                    && sess.cipher.is_some()
                    && sess.unicast_peer_eph_fp != Some(peer_eph_fp)
                {
                    continue;
                }
                if let Some((new_ec, new_nonce)) = pending_rotation {
                    if let Some(old_eph) = sess.unicast_peer_eph_fp {
                        sess.record_seen_peer_eph(old_eph);
                    }
                    sess.commit_rotated_ephemeral_arc(new_ec, new_nonce);
                    did_rekey = true;
                }

                let reply = PendingPeerReply {
                    peer_fp,
                    peer_eph_fp,
                    pq_ct: derived.pq_ct,
                    wrapped_secret: derived.wrapped_secret,
                };
                if !sess.is_shared {
                    sess.unicast_peer_fp = Some(peer_fp);
                    sess.unicast_peer_eph_fp = Some(peer_eph_fp);
                    sess.cipher = derived.unicast_cipher;
                    sess.latest_peer = Some(reply.clone());
                }
                sess.insert_peer_material(
                    peer_fp,
                    src,
                    reply,
                    derived.sm_cipher,
                    transport.is_multicast,
                );
                accepted_any = true;
            }
        }

        if mismatch && !accepted_any {
            self.counters.unicast_rekeying_rsa_key_mismatch.increment();
            self.counters.dropped_sm.increment();
            return Ok(IncomingIntoDecision::Drop { reply: None });
        }
        if derive_error && !accepted_any {
            self.counters.ec_key_sig_errors.increment();
            self.counters.dropped_sm.increment();
            return Ok(IncomingIntoDecision::Drop { reply: None });
        }
        if !accepted_any {
            self.counters.dropped_sm.increment();
            return Ok(IncomingIntoDecision::Drop { reply: None });
        }
        if did_rekey {
            self.counters.unicast_rekeyings.increment();
        }
        let mut plain_sm = sm;
        if did_rekey {
            plain_sm.flags |= SM_SEND_SETUP_FLAG;
        }
        *out = decode_plain_sm_from_ats(&plain_sm, &hs);
        Ok(IncomingIntoDecision::Replaced)
    }

    fn handle_receive_outgoing_into(
        &self,
        transport: &TransportMetadata,
        packet: &[u8],
        now_ns: i64,
        out: &mut Vec<u8>,
    ) -> Result<OutgoingIntoDecision> {
        let ab = unsafe { AtomicBuffer::from_slice(packet) };
        match frame_type(ab, 0) {
            HDR_TYPE_SM => {
                let Some(sm) = validate_sm_frame_bounds(packet) else {
                    return Ok(OutgoingIntoDecision::Drop);
                };
                let is_shared = transport.is_multicast || transport.is_mdc;
                let key = EndpointSessionKey {
                    endpoint_id: transport.endpoint_id,
                    session_id: sm.session_id,
                    stream_id: sm.stream_id,
                };
                let prepared_read = {
                    let rx_read = self
                        .receiver_sessions
                        .read()
                        .expect("receiver_sessions poisoned");
                    match rx_read.get(&key) {
                        Some(rx_sess) => Some(prepare_ats_sm_packet(
                            &self.config,
                            &self.local_fp,
                            &sm,
                            rx_sess,
                            true,
                        )?),
                        None => None,
                    }
                };
                let prepared = match prepared_read {
                    Some(p) => p,
                    None => {
                        let mode = self.config.mode;
                        let mut pre_session = None;
                        loop {
                            let mut rx_map = self
                                .receiver_sessions
                                .write()
                                .expect("receiver_sessions poisoned");
                            if !rx_map.contains_key(&key) {
                                rx_map.retain(|_, s| {
                                    s.cipher.is_some()
                                        || now_ns.saturating_sub(s.created_ns)
                                            <= UNESTABLISHED_SESSION_TTL_NS
                                });
                                let unestablished =
                                    rx_map.values().filter(|s| s.cipher.is_none()).count();
                                if unestablished >= MAX_UNESTABLISHED_RECEIVER_SESSIONS {
                                    return Ok(OutgoingIntoDecision::Drop);
                                }
                                let Some(new_sess) = pre_session.take() else {
                                    drop(rx_map);
                                    pre_session =
                                        Some(ReceiverSessionState::new(is_shared, mode, now_ns));
                                    continue;
                                };
                                rx_map.insert(key, new_sess);
                            }
                            let rx_sess = rx_map.get(&key).unwrap();
                            break prepare_ats_sm_packet(
                                &self.config,
                                &self.local_fp,
                                &sm,
                                rx_sess,
                                true,
                            )?;
                        }
                    }
                };
                *out = self.finish_and_cache_sm(key, prepared)?;
                Ok(OutgoingIntoDecision::Replaced)
            }
            HDR_TYPE_NAK => {
                if packet.len() < NAK_HEADER_LENGTH
                    || frame_length(ab, 0) != NAK_HEADER_LENGTH as i32
                {
                    return Ok(OutgoingIntoDecision::Drop);
                }
                let Some(nak) = NakFrame::decode(packet) else {
                    return Ok(OutgoingIntoDecision::Drop);
                };
                let key = EndpointSessionKey {
                    endpoint_id: transport.endpoint_id,
                    session_id: nak.session_id,
                    stream_id: nak.stream_id,
                };
                let sm_cipher_opt = {
                    let rx_read = self
                        .receiver_sessions
                        .read()
                        .expect("receiver_sessions poisoned");
                    rx_read.get(&key).and_then(|s| {
                        s.peer_confirmed
                            .load(Ordering::Acquire)
                            .then(|| s.sm_cipher.as_ref().map(Arc::clone))
                            .flatten()
                    })
                };
                let Some(sm_cipher) = sm_cipher_opt else {
                    return Ok(OutgoingIntoDecision::Drop);
                };
                encode_ats_nak_into(
                    &sm_cipher,
                    &self.local_fp,
                    &packet[..NAK_HEADER_LENGTH],
                    out,
                )?;
                Ok(OutgoingIntoDecision::Replaced)
            }
            _ => Ok(OutgoingIntoDecision::Drop),
        }
    }

    fn handle_receive_incoming_into(
        &self,
        transport: &TransportMetadata,
        src: SocketAddr,
        packet: &[u8],
        now_ns: i64,
        out: &mut Vec<u8>,
    ) -> Result<IncomingIntoDecision> {
        let ab = unsafe { AtomicBuffer::from_slice(packet) };
        let htype = frame_type(ab, 0);
        let control_addr = if transport.is_multicast || transport.has_explicit_control {
            transport.remote_control
        } else {
            src
        };

        match htype {
            HDR_TYPE_DATA | HDR_TYPE_PAD | HDR_TYPE_SETUP => {
                self.counters.discards_non_ats.increment();
                Ok(IncomingIntoDecision::Drop { reply: None })
            }
            HDR_TYPE_ATS_SETUP => {
                if packet.len() < SETUP_HEADER_LENGTH {
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }
                let flen = frame_length(ab, 0) as usize;
                if flen < SETUP_HEADER_LENGTH || flen > packet.len() {
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }
                let Some(setup) = SetupFrame::decode(packet) else {
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                };
                let Some(hs) = AtsHeaderSet::decode(&packet[SETUP_HEADER_LENGTH..flen]) else {
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                };
                if !self.config.mode.allows_key_agreement(hs.key_agreement) {
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }
                let is_shared = hs.key_agreement.is_shared();
                if (transport.is_multicast || transport.is_mdc) && !is_shared {
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }

                let key = EndpointSessionKey {
                    endpoint_id: transport.endpoint_id,
                    session_id: setup.session_id,
                    stream_id: setup.stream_id,
                };
                let sender_eph_fp = peer_ephemeral_fingerprint(&hs, true);

                // Fast-path repeat ATS_SETUP from an already-established identical handshake.
                if let Some(hdr_fp) = hs.rsa_key_id {
                    let digest = setup_auth_digest(&setup, &hs, &hdr_fp);
                    let rx_read = self
                        .receiver_sessions
                        .read()
                        .expect("receiver_sessions poisoned");
                    if let Some(sess) = rx_read.get(&key) {
                        if sess.cipher.is_some()
                            && sess.is_shared == is_shared
                            && sess.peer_fp == Some(hdr_fp)
                            && sess.last_sender_eph_fp == Some(sender_eph_fp)
                            && sess.last_setup_digest == Some(digest)
                        {
                            drop(rx_read);
                            let _ = decode_plain_setup_from_ats_into(packet, out);
                            return Ok(IncomingIntoDecision::Replaced);
                        }
                    }
                }

                // Authenticate sender certificate/signature outside all locks.
                let setup_hdr_bytes = canonical_setup_fields(&setup);
                let (_peer, peer_fp) = match authenticate_peer_headers(
                    self.config.mode,
                    &self.trusted_by_fp,
                    &hs,
                    true,
                    &setup_hdr_bytes,
                ) {
                    Ok(v) => v,
                    Err(fail) => {
                        self.record_auth_failure(fail, false);
                        return Ok(IncomingIntoDecision::Drop { reply: None });
                    }
                };
                let digest = setup_auth_digest(&setup, &hs, &peer_fp);

                let mode = self.config.mode;
                let has_key_payload = if hs.key_agreement.uses_pqc() {
                    hs.pq_ct.is_some() && (!is_shared || hs.secret.is_some())
                } else if is_shared {
                    hs.secret.is_some()
                } else {
                    hs.ec_key.is_some()
                };
                let pq_ct_fp = hs.pq_ct.as_deref().map(sha256_fingerprint);

                let (
                    snap_rx_ec,
                    snap_rx_kem,
                    snap_is_shared,
                    snap_last_sender_eph_fp,
                    snap_cipher_present,
                ) = {
                    let mut pre_session: Option<ReceiverSessionState> = None;
                    let mut pre_rotation: Option<(
                        Arc<P384Ephemeral>,
                        Option<Arc<MlKem1024Ephemeral>>,
                    )> = None;
                    loop {
                        let mut rx_map = self
                            .receiver_sessions
                            .write()
                            .expect("receiver_sessions poisoned");
                        if !rx_map.contains_key(&key) {
                            rx_map.retain(|_, s| {
                                s.cipher.is_some()
                                    || now_ns.saturating_sub(s.created_ns)
                                        <= UNESTABLISHED_SESSION_TTL_NS
                            });
                            let elicit_key = EndpointSessionKey {
                                endpoint_id: transport.endpoint_id,
                                session_id: 0,
                                stream_id: setup.stream_id,
                            };
                            if let Some(mut elicit_sess) = rx_map.remove(&elicit_key) {
                                if elicit_sess.cipher.is_none() {
                                    elicit_sess.is_shared = is_shared;
                                }
                                rx_map.insert(key, elicit_sess);
                            } else {
                                let unestablished =
                                    rx_map.values().filter(|s| s.cipher.is_none()).count();
                                if unestablished >= MAX_UNESTABLISHED_RECEIVER_SESSIONS {
                                    return Ok(IncomingIntoDecision::Drop { reply: None });
                                }
                                let Some(new_sess) = pre_session.take() else {
                                    drop(rx_map);
                                    pre_session = Some(ReceiverSessionState::new(
                                        is_shared, mode, now_ns,
                                    ));
                                    continue;
                                };
                                rx_map.insert(key, new_sess);
                            }
                        }

                        let sess = rx_map.get_mut(&key).unwrap();
                        if sess.peer_fp.is_some() && sess.is_shared != is_shared {
                            return Ok(IncomingIntoDecision::Drop { reply: None });
                        }
                        if sess.peer_fp.is_none() && sess.cipher.is_none() {
                            sess.is_shared = is_shared;
                        }
                        if !sess.is_shared {
                            if let Some(pinned) = sess.peer_fp {
                                if pinned != peer_fp {
                                    drop(rx_map);
                                    self.counters.unicast_rekeying_rsa_key_mismatch.increment();
                                    return Ok(IncomingIntoDecision::Drop { reply: None });
                                }
                            }
                            if sess.last_sender_eph_fp != Some(sender_eph_fp)
                                && sess.seen_sender_eph_fps.contains(&sender_eph_fp)
                            {
                                return Ok(IncomingIntoDecision::Drop { reply: None });
                            }
                        }
                        if sess.last_seen_sender_nonce != hs.init_nonce {
                            sess.last_seen_sender_nonce = hs.init_nonce;
                            sess.cached_sm_sig = None;
                        }

                        let pre_elicit_pqc = has_key_payload
                            && hs.key_agreement.uses_pqc()
                            && !sess.sent_public_key.load(Ordering::Acquire);
                        let stale_pqc_ct = has_key_payload
                            && hs.key_agreement.uses_pqc()
                            && pq_ct_fp.is_some()
                            && sess.rejected_pq_ct_fp == pq_ct_fp;
                        let needs_elicitation = !has_key_payload || pre_elicit_pqc || stale_pqc_ct;

                        if needs_elicitation {
                            if sess.cipher.is_some() && sess.last_sender_eph_fp == Some(sender_eph_fp)
                            {
                                return Ok(IncomingIntoDecision::Drop { reply: None });
                            }
                            if sess.pending_elicit_sender_fp != Some(sender_eph_fp) {
                                if sess.cipher.is_some() {
                                    let Some((new_ec, new_kem)) = pre_rotation.take() else {
                                        drop(rx_map);
                                        let ec = Arc::new(P384Ephemeral::generate());
                                        let kem = (mode != AtsSecurityMode::Classical)
                                            .then(|| Arc::new(MlKem1024Ephemeral::generate()));
                                        pre_rotation = Some((ec, kem));
                                        continue;
                                    };
                                    sess.rx_ec = new_ec;
                                    if let Some(kem) = new_kem {
                                        sess.rx_kem = Some(kem);
                                    }
                                    sess.cached_sm_sig = None;
                                    sess.sent_public_key = Arc::new(AtomicBool::new(false));
                                    sess.rejected_pq_ct_fp = None;
                                }
                                sess.pending_elicit_sender_fp = Some(sender_eph_fp);
                                sess.last_elicitation_reply_ns = 0;
                            }
                            if pre_elicit_pqc {
                                sess.rejected_pq_ct_fp = pq_ct_fp;
                            }
                            let prepared = if now_ns.saturating_sub(sess.last_elicitation_reply_ns)
                                >= ELICITATION_COOLDOWN_NS
                            {
                                sess.last_elicitation_reply_ns = now_ns;
                                Some(prepare_elicitation_ats_sm(
                                    &self.config,
                                    &self.local_fp,
                                    setup.session_id,
                                    setup.stream_id,
                                    sess,
                                )?)
                            } else {
                                None
                            };
                            drop(rx_map);
                            let reply = match prepared {
                                Some(p) => {
                                    Some((control_addr, self.finish_and_cache_sm(key, p)?))
                                }
                                None => None,
                            };
                            return Ok(IncomingIntoDecision::Drop { reply });
                        }

                        break (
                            Arc::clone(&sess.rx_ec),
                            sess.rx_kem.as_ref().map(Arc::clone),
                            sess.is_shared,
                            sess.last_sender_eph_fp,
                            sess.cipher.is_some(),
                        );
                    }
                };

                // Derive session cipher unlocked using the snapshotted immutable ephemeral keys.
                let rx_derived_opt = receiver_derive_material(
                    &peer_fp,
                    &self.local_fp,
                    setup.session_id,
                    setup.stream_id,
                    &snap_rx_ec,
                    snap_rx_kem.as_deref(),
                    &hs,
                );

                let Some((new_cipher, new_sm_cipher)) = rx_derived_opt else {
                    let prepared = {
                        let mut rx_map = self
                            .receiver_sessions
                            .write()
                            .expect("receiver_sessions poisoned");
                        let Some(sess) = rx_map.get_mut(&key) else {
                            return Ok(IncomingIntoDecision::Drop { reply: None });
                        };
                        if sess.is_shared
                            && sess.cipher.is_some()
                            && sess.last_sender_eph_fp == Some(sender_eph_fp)
                        {
                            return Ok(IncomingIntoDecision::Drop { reply: None });
                        }
                        if now_ns.saturating_sub(sess.last_elicitation_reply_ns)
                            >= ELICITATION_COOLDOWN_NS
                        {
                            sess.last_elicitation_reply_ns = now_ns;
                            Some(prepare_elicitation_ats_sm(
                                &self.config,
                                &self.local_fp,
                                setup.session_id,
                                setup.stream_id,
                                sess,
                            )?)
                        } else {
                            None
                        }
                    };
                    let reply = match prepared {
                        Some(p) => Some((control_addr, self.finish_and_cache_sm(key, p)?)),
                        None => None,
                    };
                    return Ok(IncomingIntoDecision::Drop { reply });
                };

                let mut did_rekey = false;
                {
                    let mut rx_map = self
                        .receiver_sessions
                        .write()
                        .expect("receiver_sessions poisoned");
                    let Some(sess) = rx_map.get_mut(&key) else {
                        return Ok(IncomingIntoDecision::Drop { reply: None });
                    };
                    if !sess.is_shared && sess.peer_fp.is_some_and(|p| p != peer_fp) {
                        drop(rx_map);
                        self.counters.unicast_rekeying_rsa_key_mismatch.increment();
                        return Ok(IncomingIntoDecision::Drop { reply: None });
                    }
                    if (sess.peer_fp.is_some() && sess.is_shared != is_shared)
                        || sess.is_shared != snap_is_shared
                    {
                        return Ok(IncomingIntoDecision::Drop { reply: None });
                    }
                    if !sess.is_shared
                        && sess.last_sender_eph_fp != Some(sender_eph_fp)
                        && sess.seen_sender_eph_fps.contains(&sender_eph_fp)
                    {
                        return Ok(IncomingIntoDecision::Drop { reply: None });
                    }
                    let kem_matches = match (&sess.rx_kem, &snap_rx_kem) {
                        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                        (None, None) => true,
                        _ => false,
                    };
                    if !Arc::ptr_eq(&sess.rx_ec, &snap_rx_ec)
                        || !kem_matches
                        || sess.last_sender_eph_fp != snap_last_sender_eph_fp
                        || sess.cipher.is_some() != snap_cipher_present
                    {
                        return Ok(IncomingIntoDecision::Drop { reply: None });
                    }
                    if sess.last_sender_eph_fp != Some(sender_eph_fp) || sess.cipher.is_none() {
                        if let Some(old_eph) = sess.last_sender_eph_fp {
                            if old_eph != sender_eph_fp {
                                sess.record_seen_sender_eph(old_eph);
                            }
                        }
                        if !sess.is_shared
                            && sess.peer_confirmed.load(Ordering::Acquire)
                            && sess.last_sender_eph_fp != Some(sender_eph_fp)
                        {
                            did_rekey = true;
                        }
                        sess.cipher = Some(new_cipher);
                        sess.sm_cipher = Some(new_sm_cipher);
                        sess.peer_confirmed = Arc::new(AtomicBool::new(is_shared));
                        sess.peer_fp = Some(peer_fp);
                        sess.last_sender_eph_fp = Some(sender_eph_fp);
                        sess.last_setup_digest = Some(digest);
                        sess.pending_elicit_sender_fp = None;
                        sess.rejected_pq_ct_fp = None;
                    } else if sess.pending_elicit_sender_fp == Some(sender_eph_fp) {
                        sess.sm_cipher = Some(new_sm_cipher);
                        sess.last_setup_digest = Some(digest);
                        sess.pending_elicit_sender_fp = None;
                        sess.rejected_pq_ct_fp = None;
                    }
                }
                if did_rekey {
                    self.counters.unicast_rekeyings.increment();
                }

                let _ = decode_plain_setup_from_ats_into(packet, out);
                Ok(IncomingIntoDecision::Replaced)
            }
            HDR_TYPE_ATS_DATA => {
                if packet.len() < DATA_HEADER_LENGTH {
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }
                let dh = DataHeader::decode(ab, 0);
                // Normative §8 / §11 item 9: wire ATS_DATA must carry zeroed term_offset.
                if dh.term_offset != 0 {
                    self.counters.aead_errors.increment();
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }
                let key = EndpointSessionKey {
                    endpoint_id: transport.endpoint_id,
                    session_id: dh.session_id,
                    stream_id: dh.stream_id,
                };

                // Drop unestablished ATS_DATA silently (no session allocation, keygen, or SM reflection).
                let cipher_and_confirmed: Option<(Arc<SessionCipher>, Arc<AtomicBool>)> = {
                    let rx_read = self
                        .receiver_sessions
                        .read()
                        .expect("receiver_sessions poisoned");
                    rx_read.get(&key).and_then(|s| {
                        s.cipher
                            .as_ref()
                            .map(|c| (Arc::clone(c), Arc::clone(&s.peer_confirmed)))
                    })
                };

                let Some((cipher, peer_confirmed)) = cipher_and_confirmed else {
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                };

                if !cipher.decrypt_datagram_into(
                    &packet[..DATA_HEADER_LENGTH],
                    &packet[DATA_HEADER_LENGTH..],
                    out,
                ) {
                    self.counters.aead_errors.increment();
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }

                if !peer_confirmed.load(Ordering::Relaxed) {
                    peer_confirmed.store(true, Ordering::Release);
                }

                self.counters
                    .bytes_decrypted
                    .get_and_add(out.len() as i64);
                Ok(IncomingIntoDecision::Replaced)
            }
            _ => {
                self.counters.discards_non_ats.increment();
                Ok(IncomingIntoDecision::Drop { reply: None })
            }
        }
    }
}

impl ChannelInterceptor for AtsChannelInterceptor {
    fn name(&self) -> &str {
        ATS_INTERCEPTOR_SYMBOL_NAME
    }

    fn is_ats(&self) -> bool {
        true
    }

    fn on_outgoing_into(
        &self,
        transport: &TransportMetadata,
        dest: SocketAddr,
        packet: &[u8],
        now_ns: i64,
        out: &mut Vec<u8>,
    ) -> Result<OutgoingIntoDecision> {
        if !transport.ats_enabled {
            return Ok(OutgoingIntoDecision::PassThrough);
        }
        if packet.len() < aeron_common::protocol::MIN_HEADER_LENGTH {
            return Ok(OutgoingIntoDecision::Drop);
        }
        match transport.kind {
            InterceptorEndpointKind::Send => {
                self.handle_send_outgoing_into(transport, dest, packet, now_ns, out)
            }
            InterceptorEndpointKind::Receive => {
                self.handle_receive_outgoing_into(transport, packet, now_ns, out)
            }
        }
    }

    fn on_incoming_into(
        &self,
        transport: &TransportMetadata,
        src: SocketAddr,
        packet: &[u8],
        now_ns: i64,
        out: &mut Vec<u8>,
    ) -> Result<IncomingIntoDecision> {
        if !transport.ats_enabled {
            return Ok(IncomingIntoDecision::PassThrough);
        }
        if packet.len() < aeron_common::protocol::MIN_HEADER_LENGTH {
            return Ok(IncomingIntoDecision::Drop { reply: None });
        }
        match transport.kind {
            InterceptorEndpointKind::Send => {
                self.handle_send_incoming_into(transport, src, packet, now_ns, out)
            }
            InterceptorEndpointKind::Receive => {
                self.handle_receive_incoming_into(transport, src, packet, now_ns, out)
            }
        }
    }

    fn on_outgoing(
        &self,
        transport: &TransportMetadata,
        dest: SocketAddr,
        packet: &[u8],
        now_ns: i64,
    ) -> Result<OutgoingDecision> {
        let mut out = Vec::new();
        match self.on_outgoing_into(transport, dest, packet, now_ns, &mut out)? {
            OutgoingIntoDecision::PassThrough => Ok(OutgoingDecision::PassThrough),
            OutgoingIntoDecision::Replaced => Ok(OutgoingDecision::Replace(out)),
            OutgoingIntoDecision::Drop => Ok(OutgoingDecision::Drop),
        }
    }

    fn on_incoming(
        &self,
        transport: &TransportMetadata,
        src: SocketAddr,
        packet: &[u8],
        now_ns: i64,
    ) -> Result<IncomingDecision> {
        let mut out = Vec::new();
        match self.on_incoming_into(transport, src, packet, now_ns, &mut out)? {
            IncomingIntoDecision::PassThrough => Ok(IncomingDecision::PassThrough),
            IncomingIntoDecision::Replaced => Ok(IncomingDecision::Replace(out)),
            IncomingIntoDecision::Drop { reply } => Ok(IncomingDecision::Drop { reply }),
        }
    }

    fn on_transport_notification(
        &self,
        transport: &TransportMetadata,
        event: NotificationType,
    ) {
        if !transport.ats_enabled {
            return;
        }
        match event {
            NotificationType::Add => {
                self.counters.transports.increment();
            }
            NotificationType::Remove => {
                self.counters.transports.decrement();
                self.sender_sessions
                    .write()
                    .expect("sender_sessions poisoned")
                    .retain(|k, _| k.endpoint_id != transport.endpoint_id);
                self.receiver_sessions
                    .write()
                    .expect("receiver_sessions poisoned")
                    .retain(|k, _| k.endpoint_id != transport.endpoint_id);
                self.initial_term_ids
                    .write()
                    .expect("initial_term_ids poisoned")
                    .retain(|k, _| k.endpoint_id != transport.endpoint_id);
                self.pending_elicitations
                    .lock()
                    .expect("pending_elicitations poisoned")
                    .retain(|(eid, _, _), _| *eid != transport.endpoint_id);
            }
        }
    }

    fn on_publication_notification(
        &self,
        transport: &TransportMetadata,
        session_id: i32,
        stream_id: i32,
        initial_term_id: i32,
        event: NotificationType,
    ) {
        if !transport.ats_enabled {
            return;
        }
        let key = EndpointSessionKey {
            endpoint_id: transport.endpoint_id,
            session_id,
            stream_id,
        };
        match event {
            NotificationType::Add => {
                let is_shared = transport.is_multicast || transport.is_mdc;
                let mut candidate: Option<SenderSessionState> = None;
                loop {
                    let mut tids = self
                        .initial_term_ids
                        .write()
                        .expect("initial_term_ids poisoned");
                    let mut ss = self
                        .sender_sessions
                        .write()
                        .expect("sender_sessions poisoned");
                    if !ss.contains_key(&key) {
                        let Some(new_sess) = candidate.take() else {
                            drop(ss);
                            drop(tids);
                            candidate = Some(SenderSessionState::new(is_shared, initial_term_id));
                            continue;
                        };
                        tids.insert(key, initial_term_id);
                        ss.insert(key, new_sess);
                    } else {
                        tids.insert(key, initial_term_id);
                    }
                    break;
                }
            }
            NotificationType::Remove => {
                let mut tids = self
                    .initial_term_ids
                    .write()
                    .expect("initial_term_ids poisoned");
                let mut ss = self
                    .sender_sessions
                    .write()
                    .expect("sender_sessions poisoned");
                ss.remove(&key);
                tids.remove(&key);
            }
        }
    }

    fn on_image_notification(
        &self,
        transport: &TransportMetadata,
        session_id: i32,
        stream_id: i32,
        event: NotificationType,
    ) {
        if !transport.ats_enabled {
            return;
        }
        let key = EndpointSessionKey {
            endpoint_id: transport.endpoint_id,
            session_id,
            stream_id,
        };
        if event == NotificationType::Remove {
            self.receiver_sessions
                .write()
                .expect("receiver_sessions poisoned")
                .remove(&key);
        }
    }

    fn close(&self) {
        self.sender_sessions
            .write()
            .expect("sender_sessions poisoned")
            .clear();
        self.receiver_sessions
            .write()
            .expect("receiver_sessions poisoned")
            .clear();
        self.initial_term_ids
            .write()
            .expect("initial_term_ids poisoned")
            .clear();
        self.pending_elicitations
            .lock()
            .expect("pending_elicitations poisoned")
            .clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::IdentityPrivateKey;
    use aeron_common::clock::SystemEpochClock;
    use aeron_common::concurrent::{AlignedBuffer, CountersManager};
    use aeron_common::protocol::{
        set_frame_length, set_frame_type, CURRENT_VERSION, DATA_UNFRAGMENTED, HDR_TYPE_ERR,
        HDR_TYPE_RTTM, SM_HEADER_LENGTH_WITH_GROUP_TAG,
    };
    use aeron_common::protocol::{DataHeader as PlainDataHeader, StatusMessageFrame};
    use std::net::{IpAddr, Ipv4Addr};

    fn test_counters_manager() -> (AlignedBuffer, AlignedBuffer, CountersManager) {
        let meta = AlignedBuffer::with_capacity(64 * 1024);
        let vals = AlignedBuffer::with_capacity(16 * 1024);
        let cm = CountersManager::new(
            unsafe { meta.as_atomic_buffer() },
            unsafe { vals.as_atomic_buffer() },
            Arc::new(SystemEpochClock),
            0,
        )
        .unwrap();
        (meta, vals, cm)
    }

    fn test_meta(endpoint_id: u64, kind: InterceptorEndpointKind, is_multicast: bool) -> TransportMetadata {
        TransportMetadata {
            endpoint_id,
            kind,
            channel_uri: "aeron:udp?endpoint=127.0.0.1:40100".to_string(),
            is_multicast,
            is_mdc: false,
            ats_enabled: true,
            has_explicit_control: false,
            remote_control: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40100),
            local_address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40101),
        }
    }

    fn make_setup(session_id: i32, stream_id: i32, initial_term_id: i32) -> [u8; SETUP_HEADER_LENGTH] {
        let mut buf = [0u8; SETUP_HEADER_LENGTH];
        SetupFrame {
            flags: 0,
            term_offset: 0,
            session_id,
            stream_id,
            initial_term_id,
            active_term_id: initial_term_id,
            term_length: 65536,
            mtu_length: 1408,
            ttl: 0,
        }
        .encode(&mut buf);
        buf
    }

    fn make_sm(
        flags: u8,
        session_id: i32,
        stream_id: i32,
        window: i32,
        receiver_id: i64,
        group_tag: Option<i64>,
    ) -> Vec<u8> {
        let len = if group_tag.is_some() {
            SM_HEADER_LENGTH_WITH_GROUP_TAG
        } else {
            SM_HEADER_LENGTH
        };
        let mut buf = vec![0u8; len];
        StatusMessageFrame {
            flags,
            session_id,
            stream_id,
            consumption_term_id: 1,
            consumption_term_offset: 0,
            receiver_window: window,
            receiver_id,
            group_tag,
        }
        .encode(&mut buf);
        buf
    }

    fn make_data(session_id: i32, stream_id: i32, term_id: i32, payload: &[u8]) -> Vec<u8> {
        let total = DATA_HEADER_LENGTH + payload.len();
        let mut buf = vec![0u8; total];
        let ab = unsafe { AtomicBuffer::from_mut_slice(&mut buf) };
        PlainDataHeader {
            frame_length: total as i32,
            version: CURRENT_VERSION,
            flags: DATA_UNFRAGMENTED,
            header_type: HDR_TYPE_DATA,
            term_offset: 0,
            session_id,
            stream_id,
            term_id,
            reserved_value: 0,
        }
        .encode(ab, 0);
        buf[DATA_HEADER_LENGTH..].copy_from_slice(payload);
        buf
    }

    #[allow(clippy::type_complexity)]
    fn perform_unicast_handshake(
        mode: AtsSecurityMode,
    ) -> (
        (AlignedBuffer, AlignedBuffer),
        (AlignedBuffer, AlignedBuffer),
        Arc<AtsChannelInterceptor>,
        Arc<AtsChannelInterceptor>,
        TransportMetadata,
        TransportMetadata,
        SocketAddr,
        SocketAddr,
    ) {
        let (sk_tx, sk_rx) = match mode {
            AtsSecurityMode::Classical => (
                IdentityPrivateKey::generate_rsa(2048).unwrap(),
                IdentityPrivateKey::generate_rsa(2048).unwrap(),
            ),
            AtsSecurityMode::Hybrid | AtsSecurityMode::Cnsa2 => (
                IdentityPrivateKey::generate_ml_dsa_87(),
                IdentityPrivateKey::generate_ml_dsa_87(),
            ),
        };
        let pk_tx = sk_tx.public_key();
        let pk_rx = sk_rx.public_key();
        let cfg_tx = AtsConfig::from_keys(mode, sk_tx, vec![pk_rx]).unwrap();
        let cfg_rx = AtsConfig::from_keys(mode, sk_rx, vec![pk_tx]).unwrap();

        let (m1, v1, mut cm1) = test_counters_manager();
        let (m2, v2, mut cm2) = test_counters_manager();
        let tx = AtsChannelInterceptor::load(cfg_tx, &mut cm1).unwrap();
        let rx = AtsChannelInterceptor::load(cfg_rx, &mut cm2).unwrap();
        let tx_meta = test_meta(1, InterceptorEndpointKind::Send, false);
        let rx_meta = test_meta(2, InterceptorEndpointKind::Receive, false);
        let tx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40001);
        let rx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40002);

        let setup = make_setup(7, 1001, 1);
        let ats_setup1 = match tx.on_outgoing(&tx_meta, rx_addr, &setup, 100_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected ATS_SETUP replace, got {other:?}"),
        };
        match rx
            .on_incoming(&rx_meta, tx_addr, &ats_setup1, 101_000_000)
            .unwrap()
        {
            IncomingDecision::Replace(p) => assert_eq!(&p[..], &setup[..]),
            IncomingDecision::Drop {
                reply: Some((_, elicit_sm)),
            } => {
                // PQC/Hybrid SETUP1 lacks pq_ct; receiver elicits and sender replies with full SETUP2.
                match tx
                    .on_incoming(&tx_meta, rx_addr, &elicit_sm, 102_000_000)
                    .unwrap()
                {
                    IncomingDecision::Replace(_) => {}
                    other => panic!("expected accepted elicitation SM, got {other:?}"),
                }
            }
            other => panic!("unexpected rx response to SETUP1: {other:?}"),
        }

        if mode == AtsSecurityMode::Classical {
            let sm = make_sm(0, 7, 1001, 65536, 11, None);
            let ats_sm1 = match rx
                .on_outgoing(&rx_meta, tx_addr, &sm, 103_000_000)
                .unwrap()
            {
                OutgoingDecision::Replace(p) => p,
                other => panic!("expected ATS_SM replace, got {other:?}"),
            };
            match tx
                .on_incoming(&tx_meta, rx_addr, &ats_sm1, 104_000_000)
                .unwrap()
            {
                IncomingDecision::Replace(p) => assert_eq!(&p[..], &sm[..]),
                other => panic!("expected plain SM replace, got {other:?}"),
            }
        }

        let ats_setup2 = match tx
            .on_outgoing(&tx_meta, rx_addr, &setup, 105_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected second ATS_SETUP replace, got {other:?}"),
        };
        match rx
            .on_incoming(&rx_meta, tx_addr, &ats_setup2, 106_000_000)
            .unwrap()
        {
            IncomingDecision::Replace(p) => assert_eq!(&p[..], &setup[..]),
            other => panic!("expected second plain SETUP replace, got {other:?}"),
        }

        // Before any ATS_DATA decrypts on unicast, peer_confirmed is false so SM stays full.
        assert!(!rx
            .receiver_sessions
            .read()
            .unwrap()
            .get(&EndpointSessionKey {
                endpoint_id: 2,
                session_id: 7,
                stream_id: 1001,
            })
            .unwrap()
            .peer_confirmed
            .load(Ordering::Acquire));

        let data = make_data(7, 1001, 1, b"hello-ats");
        let ats_data = match tx
            .on_outgoing(&tx_meta, rx_addr, &data, 107_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected ATS_DATA replace, got {other:?}"),
        };
        match rx
            .on_incoming(&rx_meta, tx_addr, &ats_data, 108_000_000)
            .unwrap()
        {
            IncomingDecision::Replace(p) => assert_eq!(p, data),
            other => panic!("expected plain DATA replace, got {other:?}"),
        }

        assert!(rx
            .receiver_sessions
            .read()
            .unwrap()
            .get(&EndpointSessionKey {
                endpoint_id: 2,
                session_id: 7,
                stream_id: 1001,
            })
            .unwrap()
            .peer_confirmed
            .load(Ordering::Acquire));

        ((m1, v1), (m2, v2), tx, rx, tx_meta, rx_meta, tx_addr, rx_addr)
    }

    #[test]
    fn ats_phase3_handshakes_compact_sm_and_nak_all_modes() {
        for mode in [
            AtsSecurityMode::Hybrid,
            AtsSecurityMode::Cnsa2,
            AtsSecurityMode::Classical,
        ] {
            let (_b1, _b2, tx, rx, tx_meta, rx_meta, tx_addr, rx_addr) =
                perform_unicast_handshake(mode);

            // Compact SM uses AEAD SM_TAG across all modes once confirmed.
            let sm = make_sm(0, 7, 1001, 32768, 11, None);
            let compact_sm = match rx.on_outgoing(&rx_meta, tx_addr, &sm, 9_000).unwrap() {
                OutgoingDecision::Replace(p) => p,
                other => panic!("expected compact ATS_SM, got {other:?}"),
            };
            assert!(
                compact_sm.len() < 128,
                "expected compact SM for {mode}, got {}B",
                compact_sm.len()
            );
            match tx.on_incoming(&tx_meta, rx_addr, &compact_sm, 10_000).unwrap() {
                IncomingDecision::Replace(p) => assert_eq!(&p[..], &sm[..]),
                other => panic!("expected accepted compact SM, got {other:?}"),
            }

            // Authenticated NAK roundtrip works; raw unauthenticated NAK/ERR/RTTM are dropped.
            let mut plain_nak = [0u8; NAK_HEADER_LENGTH];
            NakFrame {
                session_id: 7,
                stream_id: 1001,
                term_id: 1,
                term_offset: 0,
                length: 64,
            }
            .encode(&mut plain_nak);
            let wire_nak = match rx.on_outgoing(&rx_meta, tx_addr, &plain_nak, 11_000).unwrap() {
                OutgoingDecision::Replace(p) => p,
                other => panic!("expected authenticated NAK, got {other:?}"),
            };
            assert_eq!(wire_nak.len(), NAK_HEADER_LENGTH + ATS_NAK_TRAILER_LEN);
            match tx.on_incoming(&tx_meta, rx_addr, &wire_nak, 12_000).unwrap() {
                IncomingDecision::Replace(p) => assert_eq!(&p[..], &plain_nak[..]),
                other => panic!("expected verified plain NAK, got {other:?}"),
            }
            assert!(matches!(
                tx.on_incoming(&tx_meta, rx_addr, &plain_nak, 13_000).unwrap(),
                IncomingDecision::Drop { reply: None }
            ));

            let mut rttm = [0u8; 40];
            set_frame_length(unsafe { AtomicBuffer::from_mut_slice(&mut rttm) }, 0, 40);
            set_frame_type(unsafe { AtomicBuffer::from_mut_slice(&mut rttm) }, 0, HDR_TYPE_RTTM);
            assert!(matches!(
                tx.on_outgoing(&tx_meta, rx_addr, &rttm, 14_000).unwrap(),
                OutgoingDecision::Drop
            ));
            let mut err_pkt = [0u8; 32];
            set_frame_length(unsafe { AtomicBuffer::from_mut_slice(&mut err_pkt) }, 0, 32);
            set_frame_type(unsafe { AtomicBuffer::from_mut_slice(&mut err_pkt) }, 0, HDR_TYPE_ERR);
            assert!(matches!(
                tx.on_incoming(&tx_meta, rx_addr, &err_pkt, 15_000).unwrap(),
                IncomingDecision::Drop { reply: None }
            ));
            assert!(tx.counters.discards_non_ats.get() >= 2);
        }
    }

    #[test]
    fn ats_phase3_rejects_compact_sm_forgery_and_replay() {
        let (_b1, _b2, tx, rx, tx_meta, rx_meta, tx_addr, rx_addr) =
            perform_unicast_handshake(AtsSecurityMode::Hybrid);

        // 1. Forged compact SM without SM_TAG is dropped.
        let sm = make_sm(0, 7, 1001, 4096, 11, None);
        let mut hs_notag = AtsHeaderSet::new(
            aeron_common::ats::CipherSuite::Aes256GcmSha384,
            aeron_common::ats::KeyAgreementType::HybridSecP384r1MlKem1024,
        );
        hs_notag.rsa_key_id = Some(rx.local_fp);
        let mut forged = sm.clone();
        hs_notag.encode_into(&mut forged).unwrap();
        let ab = unsafe { AtomicBuffer::from_mut_slice(&mut forged) };
        set_frame_type(ab, 0, HDR_TYPE_ATS_SM);
        set_frame_length(ab, 0, forged.len() as i32);
        assert!(matches!(
            tx.on_incoming(&tx_meta, rx_addr, &forged, 9_000).unwrap(),
            IncomingDecision::Drop { reply: None }
        ));
        assert_eq!(tx.counters.dropped_sm.get(), 1);

        // 2. Valid compact SM accepted, then tampered receiver_window and replay both fail.
        let valid = match rx.on_outgoing(&rx_meta, tx_addr, &sm, 9_100).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected compact SM, got {other:?}"),
        };
        let mut tampered_win = valid.clone();
        tampered_win[24..28].copy_from_slice(&0i32.to_le_bytes());
        assert!(matches!(
            tx.on_incoming(&tx_meta, rx_addr, &tampered_win, 9_200).unwrap(),
            IncomingDecision::Drop { reply: None }
        ));
        assert!(matches!(
            tx.on_incoming(&tx_meta, rx_addr, &valid, 9_300).unwrap(),
            IncomingDecision::Replace(_)
        ));
        // Replay of exact same compact SM must be rejected by AEAD replay window.
        assert!(matches!(
            tx.on_incoming(&tx_meta, rx_addr, &valid, 9_400).unwrap(),
            IncomingDecision::Drop { reply: None }
        ));
    }

    #[test]
    fn ats_phase3_rejects_setup_tamper_reflection_and_unauthed_data_amp() {
        use crate::crypto::build_auth_transcript;
        use aeron_common::ats::CipherSuite;

        let (_b1, _b2, tx, rx, tx_meta, _rx_meta, tx_addr, rx_addr) =
            perform_unicast_handshake(AtsSecurityMode::Classical);

        // 1. Unknown ATS_DATA drops silently with zero allocations and zero reply.
        let mut spoof = vec![0u8; DATA_HEADER_LENGTH + 40];
        let mut aad = [0u8; DATA_HEADER_LENGTH];
        aeron_common::ats::encode_ats_data_header(
            &mut aad,
            spoof.len(),
            DATA_UNFRAGMENTED,
            999,
            888,
            0,
        );
        spoof[..DATA_HEADER_LENGTH].copy_from_slice(&aad);
        assert!(matches!(
            rx.on_incoming(
                &test_meta(2, InterceptorEndpointKind::Receive, false),
                tx_addr,
                &spoof,
                109_000_000,
            )
            .unwrap(),
            IncomingDecision::Drop { reply: None }
        ));
        assert!(!rx.receiver_sessions.read().unwrap().contains_key(&EndpointSessionKey {
            endpoint_id: 2,
            session_id: 999,
            stream_id: 888,
        }));

        // 2. Tampering SetupFrame fields on ATS_SETUP fails transcript verification (even in Classical).
        let setup = make_setup(7, 1001, 1);
        let mut ats_setup = match tx
            .on_outgoing(&tx_meta, rx_addr, &setup, 110_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected ATS_SETUP, got {other:?}"),
        };
        let unmutated_ats_setup = ats_setup.clone();
        // Mutate ttl bytes [36..40] inside SetupFrame header.
        ats_setup[36..40].copy_from_slice(&99i32.to_le_bytes());
        assert!(matches!(
            rx.on_incoming(
                &test_meta(2, InterceptorEndpointKind::Receive, false),
                tx_addr,
                &ats_setup,
                111_000_000,
            )
            .unwrap(),
            IncomingDecision::Drop { reply: None }
        ));
        assert!(rx.counters.ec_key_sig_errors.get() >= 1);

        // 3. Replaying an unmutated ATS_SETUP as ATS_SM fails direction domain separation.
        assert_ne!(
            build_auth_transcript(
                true,
                CipherSuite::Aes256GcmSha384,
                AtsSecurityMode::Classical.key_agreement(false),
                &tx.local_fp,
                &setup,
                b"ec-key",
                b"pq",
                b"sec",
                Some(&[7u8; 16]),
            ),
            build_auth_transcript(
                false,
                CipherSuite::Aes256GcmSha384,
                AtsSecurityMode::Classical.key_agreement(false),
                &tx.local_fp,
                &setup,
                b"ec-key",
                b"pq",
                b"sec",
                Some(&[7u8; 16]),
            )
        );
        let mut sm_reflected = unmutated_ats_setup;
        let ab = unsafe { AtomicBuffer::from_mut_slice(&mut sm_reflected) };
        set_frame_type(ab, 0, HDR_TYPE_ATS_SM);
        assert!(matches!(
            tx.on_incoming(&tx_meta, rx_addr, &sm_reflected, 112_000_000)
                .unwrap(),
            IncomingDecision::Drop { reply: None }
        ));
    }

    #[test]
    fn ats_phase3_rejects_retired_sm_replay_and_handles_multicast_round_robin() {
        // 1. Unicast rekeying + rejecting rekey missing init_nonce + retired SM replay rejection.
        let (_b1, _b2, tx, rx, tx_meta, rx_meta, tx_addr, rx_addr) =
            perform_unicast_handshake(AtsSecurityMode::Hybrid);

        let rx_skey = EndpointSessionKey {
            endpoint_id: 2,
            session_id: 7,
            stream_id: 1001,
        };
        let old_sm = make_sm(SM_SEND_SETUP_FLAG, 7, 1001, 65536, 11, None);
        let old_wire_sm = match rx.on_outgoing(&rx_meta, tx_addr, &old_sm, 109_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected old wire SM, got {other:?}"),
        };

        // Signed rekey SM without init_nonce must be dropped without disturbing live peer_sm_ciphers.
        let missing_nonce_rekey_sm = {
            let (saved_ec, saved_kem, saved_nonce, saved_sig, saved_conf);
            {
                let mut rx_map = rx.receiver_sessions.write().unwrap();
                let s = rx_map.get_mut(&rx_skey).unwrap();
                saved_ec = std::mem::replace(&mut s.rx_ec, Arc::new(P384Ephemeral::generate()));
                saved_kem = s.rx_kem.replace(Arc::new(MlKem1024Ephemeral::generate()));
                saved_nonce = s.last_seen_sender_nonce.take();
                saved_sig = s.cached_sm_sig.take();
                saved_conf = s.peer_confirmed.swap(false, Ordering::AcqRel);
            }
            let pkt = match rx.on_outgoing(&rx_meta, tx_addr, &old_sm, 110_000_000).unwrap() {
                OutgoingDecision::Replace(p) => p,
                other => panic!("expected missing-nonce rekey SM, got {other:?}"),
            };
            {
                let mut rx_map = rx.receiver_sessions.write().unwrap();
                let s = rx_map.get_mut(&rx_skey).unwrap();
                s.rx_ec = saved_ec;
                s.rx_kem = saved_kem;
                s.last_seen_sender_nonce = saved_nonce;
                s.cached_sm_sig = saved_sig;
                s.peer_confirmed.store(saved_conf, Ordering::Release);
            }
            pkt
        };
        assert!(matches!(
            tx.on_incoming(&tx_meta, rx_addr, &missing_nonce_rekey_sm, 111_000_000)
                .unwrap(),
            IncomingDecision::Drop { reply: None }
        ));
        assert_eq!(tx.counters.unicast_rekeyings.get(), 0);
        // Existing live session remains intact: compact SM still passes.
        let compact_sm = make_sm(0, 7, 1001, 65536, 11, None);
        let wire_compact = match rx.on_outgoing(&rx_meta, tx_addr, &compact_sm, 112_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected compact SM, got {other:?}"),
        };
        assert!(matches!(
            tx.on_incoming(&tx_meta, rx_addr, &wire_compact, 113_000_000)
                .unwrap(),
            IncomingDecision::Replace(_)
        ));

        // Rotate receiver's own keys to trigger a valid rekey with echoed init_nonce.
        {
            let mut rx_map = rx.receiver_sessions.write().unwrap();
            let s = rx_map.get_mut(&rx_skey).unwrap();
            s.rx_ec = Arc::new(P384Ephemeral::generate());
            s.rx_kem = Some(Arc::new(MlKem1024Ephemeral::generate()));
            s.cached_sm_sig = None;
            s.peer_confirmed.store(false, Ordering::Release);
        }
        let new_wire_sm = match rx.on_outgoing(&rx_meta, tx_addr, &old_sm, 114_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected new wire SM, got {other:?}"),
        };
        assert!(matches!(
            tx.on_incoming(&tx_meta, rx_addr, &new_wire_sm, 115_000_000)
                .unwrap(),
            IncomingDecision::Replace(_)
        ));
        assert_eq!(tx.counters.unicast_rekeyings.get(), 1);
        // Replaying old_wire_sm must be dropped and must NOT trigger a second rekey.
        assert!(matches!(
            tx.on_incoming(&tx_meta, rx_addr, &old_wire_sm, 116_000_000)
                .unwrap(),
            IncomingDecision::Drop { reply: None }
        ));
        assert_eq!(tx.counters.unicast_rekeyings.get(), 1);

        // 2. Multicast round-robin delivers wrapped_secret for both receivers despite shared group dest.
        let sk_s = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_r1 = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_r2 = IdentityPrivateKey::generate_ml_dsa_87();
        let pk_s = sk_s.public_key();
        let pk_r1 = sk_r1.public_key();
        let pk_r2 = sk_r2.public_key();

        let (_m0, _v0, mut c0) = test_counters_manager();
        let (_m1, _v1, mut c1) = test_counters_manager();
        let (_m2, _v2, mut c2) = test_counters_manager();
        let sender = AtsChannelInterceptor::load(
            AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_s, vec![pk_r1, pk_r2]).unwrap(),
            &mut c0,
        )
        .unwrap();
        let recv1 = AtsChannelInterceptor::load(
            AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_r1, vec![pk_s.clone()]).unwrap(),
            &mut c1,
        )
        .unwrap();
        let recv2 = AtsChannelInterceptor::load(
            AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_r2, vec![pk_s]).unwrap(),
            &mut c2,
        )
        .unwrap();

        let s_meta = test_meta(10, InterceptorEndpointKind::Send, true);
        let r1_meta = test_meta(11, InterceptorEndpointKind::Receive, true);
        let r2_meta = test_meta(12, InterceptorEndpointKind::Receive, true);
        let mcast_group = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 1, 1)), 40500);
        let s_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40501);
        let r1_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40502);
        let r2_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40503);

        let setup = make_setup(99, 2001, 1);
        let init_setup = match sender
            .on_outgoing(&s_meta, mcast_group, &setup, 100_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected mcast setup, got {other:?}"),
        };
        let w_sm1 = match recv1
            .on_incoming(&r1_meta, s_addr, &init_setup, 101_000_000)
            .unwrap()
        {
            IncomingDecision::Drop { reply: Some((_, p)) } => p,
            other => panic!("expected mcast elicit sm1, got {other:?}"),
        };
        let w_sm2 = match recv2
            .on_incoming(&r2_meta, s_addr, &init_setup, 101_000_000)
            .unwrap()
        {
            IncomingDecision::Drop { reply: Some((_, p)) } => p,
            other => panic!("expected mcast elicit sm2, got {other:?}"),
        };
        assert!(matches!(
            sender
                .on_incoming(&s_meta, r1_addr, &w_sm1, 102_000_000)
                .unwrap(),
            IncomingDecision::Replace(_)
        ));
        assert!(matches!(
            sender
                .on_incoming(&s_meta, r2_addr, &w_sm2, 102_000_000)
                .unwrap(),
            IncomingDecision::Replace(_)
        ));

        // Round-robin: first SETUP carries recv1's wrap, second carries recv2's wrap!
        let m_setup1 = match sender
            .on_outgoing(&s_meta, mcast_group, &setup, 103_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected m_setup1, got {other:?}"),
        };
        let m_setup2 = match sender
            .on_outgoing(&s_meta, mcast_group, &setup, 104_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected m_setup2, got {other:?}"),
        };
        let _ = recv1
            .on_incoming(&r1_meta, s_addr, &m_setup1, 105_000_000)
            .unwrap();
        let _ = recv2
            .on_incoming(&r2_meta, s_addr, &m_setup1, 105_000_000)
            .unwrap();
        let _ = recv1
            .on_incoming(&r1_meta, s_addr, &m_setup2, 106_000_000)
            .unwrap();
        let _ = recv2
            .on_incoming(&r2_meta, s_addr, &m_setup2, 106_000_000)
            .unwrap();

        let data = make_data(99, 2001, 1, b"mcast-secret");
        let w_data = match sender
            .on_outgoing(&s_meta, mcast_group, &data, 107_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected mcast data, got {other:?}"),
        };
        match recv1
            .on_incoming(&r1_meta, s_addr, &w_data, 108_000_000)
            .unwrap()
        {
            IncomingDecision::Replace(p) => assert_eq!(p, data),
            other => panic!("recv1 failed decrypt: {other:?}"),
        }
        match recv2
            .on_incoming(&r2_meta, s_addr, &w_data, 108_000_000)
            .unwrap()
        {
            IncomingDecision::Replace(p) => assert_eq!(p, data),
            other => panic!("recv2 failed decrypt: {other:?}"),
        }

        // Compact SMs from both receivers succeed, and a subsequent bare periodic ATS_SETUP
        // must be silently ignored without desynchronizing sm_cipher.
        let m_sm1 = make_sm(0, 99, 2001, 4096, 21, None);
        let m_sm2 = make_sm(0, 99, 2001, 4096, 22, None);
        let c_sm1 = match recv1
            .on_outgoing(&r1_meta, s_addr, &m_sm1, 109_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected compact mcast sm1, got {other:?}"),
        };
        let c_sm2 = match recv2
            .on_outgoing(&r2_meta, s_addr, &m_sm2, 109_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected compact mcast sm2, got {other:?}"),
        };
        assert!(matches!(
            sender
                .on_incoming(&s_meta, r1_addr, &c_sm1, 110_000_000)
                .unwrap(),
            IncomingDecision::Replace(_)
        ));
        assert!(matches!(
            sender
                .on_incoming(&s_meta, r2_addr, &c_sm2, 110_000_000)
                .unwrap(),
            IncomingDecision::Replace(_)
        ));

        let bare_setup3 = match sender
            .on_outgoing(&s_meta, mcast_group, &setup, 400_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected periodic bare mcast setup, got {other:?}"),
        };
        assert!(matches!(
            recv1
                .on_incoming(&r1_meta, s_addr, &bare_setup3, 401_000_000)
                .unwrap(),
            IncomingDecision::Drop { reply: None }
        ));
        assert!(matches!(
            recv2
                .on_incoming(&r2_meta, s_addr, &bare_setup3, 401_000_000)
                .unwrap(),
            IncomingDecision::Drop { reply: None }
        ));

        let c_sm1_after = match recv1
            .on_outgoing(&r1_meta, s_addr, &m_sm1, 402_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected compact mcast sm1 after bare setup, got {other:?}"),
        };
        let c_sm2_after = match recv2
            .on_outgoing(&r2_meta, s_addr, &m_sm2, 402_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected compact mcast sm2 after bare setup, got {other:?}"),
        };
        assert!(matches!(
            sender
                .on_incoming(&s_meta, r1_addr, &c_sm1_after, 403_000_000)
                .unwrap(),
            IncomingDecision::Replace(_)
        ));
        assert!(matches!(
            sender
                .on_incoming(&s_meta, r2_addr, &c_sm2_after, 403_000_000)
                .unwrap(),
            IncomingDecision::Replace(_)
        ));
    }
}
