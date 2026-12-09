use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};

use aeron_common::ats::{
    AtsHeaderSet, AtsSecurityMode, ATS_INTERCEPTOR_SYMBOL_NAME, ATS_KEY_FINGERPRINT_LEN,
};
use aeron_common::concurrent::{AtomicBuffer, CountersManager};
use aeron_common::error::{AeronError, Result};
use aeron_common::interceptor::{
    ChannelInterceptor, IncomingDecision, IncomingIntoDecision, InterceptorEndpointKind,
    NotificationType, OutgoingDecision, OutgoingIntoDecision, TransportMetadata,
};
use aeron_common::protocol::{
    frame_length, frame_type, DataHeader, SetupFrame, DATA_HEADER_LENGTH, HDR_TYPE_ATS_DATA,
    HDR_TYPE_ATS_SETUP, HDR_TYPE_ATS_SM, HDR_TYPE_DATA, HDR_TYPE_PAD, HDR_TYPE_SETUP, HDR_TYPE_SM,
    SETUP_HEADER_LENGTH, SM_HEADER_LENGTH, SM_SEND_SETUP_FLAG,
};

use crate::config::AtsConfig;
use crate::counters::AtsCounters;
use crate::crypto::{
    IdentityPublicKey, MlKem1024Ephemeral, P384Ephemeral, SessionCipher,
};
use crate::session::{
    authenticate_peer_headers, build_ats_setup_packet, build_ats_sm_packet,
    build_elicitation_ats_sm, decode_plain_setup_from_ats_into, decode_plain_sm_from_ats,
    encode_ats_data_datagram_into, peer_ephemeral_fingerprint, receiver_derive_session_cipher,
    sender_derive_for_session, setup_auth_digest, validate_sm_frame_bounds, EndpointSessionKey,
    PeerAuthFailure, PendingPeerReply, ReceiverSessionState, SenderSessionState,
    ELICITATION_COOLDOWN_NS,
};

const MAX_UNESTABLISHED_RECEIVER_SESSIONS: usize = 1024;

/// Aeron Transport Security (`ATS`) channel interceptor supporting hybrid PQC, CNSA 2.0, and classical suites.
pub struct AtsChannelInterceptor {
    counters: AtsCounters,
    config: AtsConfig,
    local_fp: [u8; ATS_KEY_FINGERPRINT_LEN],
    trusted_by_fp: HashMap<[u8; ATS_KEY_FINGERPRINT_LEN], IdentityPublicKey>,
    sender_sessions: RwLock<HashMap<EndpointSessionKey, SenderSessionState>>,
    receiver_sessions: RwLock<HashMap<EndpointSessionKey, ReceiverSessionState>>,
    initial_term_ids: RwLock<HashMap<EndpointSessionKey, i32>>,
    pending_elicitations: Mutex<HashMap<(u64, i32, SocketAddr), AtsHeaderSet>>,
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

    fn handle_send_outgoing_into(
        &self,
        transport: &TransportMetadata,
        dest: SocketAddr,
        packet: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<OutgoingIntoDecision> {
        let ab = AtomicBuffer::from_slice(packet);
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

                // Pick up any dynamic MDC elicitation that arrived before publication created its session entry.
                let pending_for_stream: Vec<(SocketAddr, AtsHeaderSet)> = {
                    let mut pe = self
                        .pending_elicitations
                        .lock()
                        .expect("pending_elicitations poisoned");
                    let matching: Vec<(u64, i32, SocketAddr)> = pe
                        .keys()
                        .filter(|(eid, stid, _)| {
                            *eid == transport.endpoint_id && *stid == setup.stream_id
                        })
                        .copied()
                        .collect();
                    let mut list = Vec::with_capacity(matching.len());
                    for k in matching {
                        if let Some(hs) = pe.remove(&k) {
                            list.push((k.2, hs));
                        }
                    }
                    list
                };

                let mut authed_pending = Vec::with_capacity(pending_for_stream.len());
                for (src, hs) in pending_for_stream {
                    if let Ok((_peer, peer_fp)) = authenticate_peer_headers(
                        self.config.mode,
                        &self.trusted_by_fp,
                        &hs,
                        false,
                    ) {
                        authed_pending.push((src, hs, peer_fp));
                    }
                }

                let mut ss_guard = self
                    .sender_sessions
                    .write()
                    .expect("sender_sessions poisoned");
                use std::collections::hash_map::Entry;
                match ss_guard.entry(key) {
                    Entry::Vacant(e) => {
                        e.insert(SenderSessionState::new(is_shared, setup.initial_term_id));
                    }
                    Entry::Occupied(mut e) => {
                        e.get_mut().initial_term_id = setup.initial_term_id;
                    }
                }

                let sess = ss_guard.get_mut(&key).unwrap();
                for (src, hs, peer_fp) in authed_pending {
                    if !sess.pending_peers.contains_key(&src) {
                        if let Ok((pq_ct, wrapped_secret, unicast_cipher)) =
                            sender_derive_for_session(
                                self.config.mode,
                                setup.session_id,
                                setup.stream_id,
                                sess,
                                &hs,
                            )
                        {
                            let peer_eph_fp = peer_ephemeral_fingerprint(&hs, false);
                            let reply = PendingPeerReply {
                                peer_fp,
                                peer_eph_fp,
                                pq_ct,
                                wrapped_secret,
                            };
                            sess.pending_peers.insert(src, reply);
                            if !sess.is_shared {
                                sess.unicast_peer_fp = Some(peer_fp);
                                sess.unicast_peer_eph_fp = Some(peer_eph_fp);
                                sess.cipher = unicast_cipher;
                            }
                        }
                    }
                }

                *out = build_ats_setup_packet(&self.config, &self.local_fp, packet, sess, dest)?;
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
                let (cipher, init_tid) = match cipher_and_tid {
                    Some(v) => v,
                    None => {
                        let _ = self
                            .initial_term_ids
                            .read()
                            .expect("initial_term_ids poisoned")
                            .get(&key);
                        return Ok(OutgoingIntoDecision::Drop);
                    }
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
            _ => Ok(OutgoingIntoDecision::PassThrough),
        }
    }

    fn handle_send_incoming_into(
        &self,
        transport: &TransportMetadata,
        src: SocketAddr,
        packet: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<IncomingIntoDecision> {
        let ab = AtomicBuffer::from_slice(packet);
        let htype = frame_type(ab, 0);
        if htype == HDR_TYPE_SM {
            self.counters.discards_non_ats.increment();
            self.counters.dropped_sm.increment();
            return Ok(IncomingIntoDecision::Drop { reply: None });
        }
        if htype != HDR_TYPE_ATS_SM {
            return Ok(IncomingIntoDecision::PassThrough);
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
            let ss = self.sender_sessions.read().expect("sender_sessions poisoned");
            if let Some(sess) = ss.get(&key) {
                let peer_trusted = if sess.is_shared {
                    hs.rsa_key_id
                        .is_some_and(|fp| self.trusted_by_fp.contains_key(&fp))
                } else {
                    hs.rsa_key_id == sess.unicast_peer_fp
                };
                if sess.cipher.is_some() && peer_trusted {
                    *out = decode_plain_sm_from_ats(&sm, &hs);
                    return Ok(IncomingIntoDecision::Replaced);
                }
            }
            self.counters.dropped_sm.increment();
            return Ok(IncomingIntoDecision::Drop { reply: None });
        }

        // Authenticate peer signature outside all locks.
        let (_peer, peer_fp) = match authenticate_peer_headers(
            self.config.mode,
            &self.trusted_by_fp,
            &hs,
            false,
        ) {
            Ok(v) => v,
            Err(fail) => {
                self.record_auth_failure(fail, true);
                return Ok(IncomingIntoDecision::Drop { reply: None });
            }
        };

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
                .filter(|k| k.endpoint_id == transport.endpoint_id && k.stream_id == sm.stream_id)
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
        } else {
            if let std::collections::hash_map::Entry::Vacant(e) = ss.entry(key) {
                if let Some(&init_tid) = tids_snapshot.get(&key) {
                    e.insert(SenderSessionState::new(is_shared, init_tid));
                }
            }
            if ss.contains_key(&key) {
                vec![key]
            } else {
                Vec::new()
            }
        };

        if matching_keys.is_empty() && is_elicitation {
            self.pending_elicitations
                .lock()
                .expect("pending_elicitations poisoned")
                .insert((transport.endpoint_id, sm.stream_id, src), hs.clone());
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

        let peer_eph_fp = peer_ephemeral_fingerprint(&hs, false);
        let mode = self.config.mode;
        let mut did_rekey = false;
        let mut mismatch = false;
        let mut derive_error = false;
        let mut accepted_any = false;

        for skey in &matching_keys {
            if !ss.contains_key(skey) {
                let init_tid = tids_snapshot.get(skey).copied().unwrap_or(0);
                ss.insert(*skey, SenderSessionState::new(is_shared, init_tid));
            }
            let sess = ss.get_mut(skey).unwrap();

            if !sess.is_shared {
                if let Some(pinned) = sess.unicast_peer_fp {
                    if pinned != peer_fp {
                        mismatch = true;
                        continue;
                    }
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

            if !sess.is_shared
                && sess.cipher.is_some()
                && sess.unicast_peer_eph_fp != Some(peer_eph_fp)
            {
                sess.rotate_ephemeral();
                did_rekey = true;
            }

            let Ok((pq_ct, wrapped_secret, unicast_cipher)) =
                sender_derive_for_session(mode, skey.session_id, skey.stream_id, sess, &hs)
            else {
                derive_error = true;
                continue;
            };

            let reply = PendingPeerReply {
                peer_fp,
                peer_eph_fp,
                pq_ct,
                wrapped_secret,
            };
            if !sess.is_shared {
                sess.unicast_peer_fp = Some(peer_fp);
                sess.unicast_peer_eph_fp = Some(peer_eph_fp);
                sess.cipher = unicast_cipher;
                sess.latest_peer = Some(PendingPeerReply {
                    peer_fp,
                    peer_eph_fp,
                    pq_ct: reply.pq_ct.clone(),
                    wrapped_secret: reply.wrapped_secret.clone(),
                });
            }
            sess.pending_peers.insert(src, reply);
            accepted_any = true;
        }

        drop(ss);
        drop(tids_snapshot);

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
        if did_rekey {
            self.counters.unicast_rekeyings.increment();
        }
        *out = decode_plain_sm_from_ats(&sm, &hs);
        Ok(IncomingIntoDecision::Replaced)
    }

    fn handle_receive_outgoing_into(
        &self,
        transport: &TransportMetadata,
        packet: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<OutgoingIntoDecision> {
        let ab = AtomicBuffer::from_slice(packet);
        if frame_type(ab, 0) != HDR_TYPE_SM {
            return Ok(OutgoingIntoDecision::PassThrough);
        }
        let Some(sm) = validate_sm_frame_bounds(packet) else {
            return Ok(OutgoingIntoDecision::PassThrough);
        };
        let is_shared = transport.is_multicast || transport.is_mdc;
        let key = EndpointSessionKey {
            endpoint_id: transport.endpoint_id,
            session_id: sm.session_id,
            stream_id: sm.stream_id,
        };
        let mut rx_map = self
            .receiver_sessions
            .write()
            .expect("receiver_sessions poisoned");
        let mode = self.config.mode;
        if !rx_map.contains_key(&key) {
            let unestablished = rx_map.values().filter(|s| s.cipher.is_none()).count();
            if unestablished >= MAX_UNESTABLISHED_RECEIVER_SESSIONS {
                return Ok(OutgoingIntoDecision::Drop);
            }
            rx_map.insert(key, ReceiverSessionState::new(is_shared, mode));
        }
        let rx_sess = rx_map.get_mut(&key).unwrap();
        *out = build_ats_sm_packet(&self.config, &self.local_fp, &sm, rx_sess, true)?;
        Ok(OutgoingIntoDecision::Replaced)
    }

    fn handle_receive_incoming_into(
        &self,
        transport: &TransportMetadata,
        src: SocketAddr,
        packet: &[u8],
        now_ns: i64,
        out: &mut Vec<u8>,
    ) -> Result<IncomingIntoDecision> {
        let ab = AtomicBuffer::from_slice(packet);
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
                let key = EndpointSessionKey {
                    endpoint_id: transport.endpoint_id,
                    session_id: setup.session_id,
                    stream_id: setup.stream_id,
                };
                let sender_eph_fp = peer_ephemeral_fingerprint(&hs, true);

                // Fast-path repeat ATS_SETUP from an already-established identical handshake.
                if let Some(hdr_fp) = hs.rsa_key_id {
                    let digest = setup_auth_digest(&hs, &hdr_fp);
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
                let (_peer, peer_fp) = match authenticate_peer_headers(
                    self.config.mode,
                    &self.trusted_by_fp,
                    &hs,
                    true,
                ) {
                    Ok(v) => v,
                    Err(fail) => {
                        self.record_auth_failure(fail, false);
                        return Ok(IncomingIntoDecision::Drop { reply: None });
                    }
                };
                let digest = setup_auth_digest(&hs, &peer_fp);

                let mode = self.config.mode;
                let has_key_payload = if hs.key_agreement.uses_pqc() {
                    hs.pq_ct.is_some() && (!is_shared || hs.secret.is_some())
                } else if is_shared {
                    hs.secret.is_some()
                } else {
                    hs.ec_key.is_some()
                };

                {
                    let mut rx_map = self
                        .receiver_sessions
                        .write()
                        .expect("receiver_sessions poisoned");
                    if !rx_map.contains_key(&key) {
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
                            rx_map.insert(key, ReceiverSessionState::new(is_shared, mode));
                        }
                    }

                    let sess = rx_map.get_mut(&key).unwrap();
                    if sess.cipher.is_some() && sess.is_shared != is_shared {
                        return Ok(IncomingIntoDecision::Drop { reply: None });
                    }
                    if !sess.is_shared {
                        if let Some(pinned) = sess.peer_fp {
                            if pinned != peer_fp {
                                drop(rx_map);
                                self.counters.unicast_rekeying_rsa_key_mismatch.increment();
                                return Ok(IncomingIntoDecision::Drop { reply: None });
                            }
                        }
                    }

                    if !has_key_payload {
                        if sess.pending_elicit_sender_fp != Some(sender_eph_fp) {
                            if sess.cipher.is_some() {
                                sess.rx_ec = P384Ephemeral::generate();
                                if mode != AtsSecurityMode::Classical {
                                    sess.rx_kem = Some(MlKem1024Ephemeral::generate());
                                }
                                sess.cached_sm_sig = None;
                            }
                            sess.pending_elicit_sender_fp = Some(sender_eph_fp);
                            sess.last_elicitation_reply_ns = 0;
                        }
                        let reply = if now_ns.saturating_sub(sess.last_elicitation_reply_ns)
                            >= ELICITATION_COOLDOWN_NS
                        {
                            sess.last_elicitation_reply_ns = now_ns;
                            let pkt = build_elicitation_ats_sm(
                                &self.config,
                                &self.local_fp,
                                setup.session_id,
                                setup.stream_id,
                                sess,
                            )?;
                            Some((control_addr, pkt))
                        } else {
                            None
                        };
                        return Ok(IncomingIntoDecision::Drop { reply });
                    }
                }

                // Derive session cipher under read lock (rx_ec/rx_kem are immutable unless rotated).
                let rx_cipher_opt = {
                    let rx_read = self
                        .receiver_sessions
                        .read()
                        .expect("receiver_sessions poisoned");
                    rx_read
                        .get(&key)
                        .and_then(|sess| {
                            receiver_derive_session_cipher(setup.session_id, setup.stream_id, sess, &hs)
                        })
                };

                let Some(new_cipher) = rx_cipher_opt else {
                    let mut rx_map = self
                        .receiver_sessions
                        .write()
                        .expect("receiver_sessions poisoned");
                    if let Some(sess) = rx_map.get_mut(&key) {
                        let reply = if now_ns.saturating_sub(sess.last_elicitation_reply_ns)
                            >= ELICITATION_COOLDOWN_NS
                        {
                            sess.last_elicitation_reply_ns = now_ns;
                            let pkt = build_elicitation_ats_sm(
                                &self.config,
                                &self.local_fp,
                                setup.session_id,
                                setup.stream_id,
                                sess,
                            )?;
                            Some((control_addr, pkt))
                        } else {
                            None
                        };
                        return Ok(IncomingIntoDecision::Drop { reply });
                    }
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                };

                let mut did_rekey = false;
                {
                    let mut rx_map = self
                        .receiver_sessions
                        .write()
                        .expect("receiver_sessions poisoned");
                    if let Some(sess) = rx_map.get_mut(&key) {
                        if !sess.is_shared
                            && sess.cipher.is_some()
                            && sess.last_sender_eph_fp != Some(sender_eph_fp)
                        {
                            did_rekey = true;
                        }
                        if sess.last_sender_eph_fp != Some(sender_eph_fp) || sess.cipher.is_none() {
                            sess.cipher = Some(new_cipher);
                            sess.peer_fp = Some(peer_fp);
                            sess.last_sender_eph_fp = Some(sender_eph_fp);
                            sess.last_setup_digest = Some(digest);
                            sess.pending_elicit_sender_fp = None;
                        }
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

                // Fast read-only lookup for established sessions.
                let fast_cipher: Option<Arc<SessionCipher>> = {
                    let rx_read = self
                        .receiver_sessions
                        .read()
                        .expect("receiver_sessions poisoned");
                    rx_read
                        .get(&key)
                        .and_then(|s| s.cipher.as_ref().map(Arc::clone))
                };

                let cipher = if let Some(c) = fast_cipher {
                    c
                } else {
                    let is_shared = transport.is_multicast || transport.is_mdc;
                    let mut rx_map = self
                        .receiver_sessions
                        .write()
                        .expect("receiver_sessions poisoned");
                    if !rx_map.contains_key(&key) {
                        let unestablished =
                            rx_map.values().filter(|s| s.cipher.is_none()).count();
                        if unestablished >= MAX_UNESTABLISHED_RECEIVER_SESSIONS {
                            return Ok(IncomingIntoDecision::Drop { reply: None });
                        }
                        rx_map.insert(key, ReceiverSessionState::new(is_shared, self.config.mode));
                    }
                    let sess = rx_map.get_mut(&key).unwrap();
                    if let Some(ref c) = sess.cipher {
                        Arc::clone(c)
                    } else {
                        let reply = if now_ns.saturating_sub(sess.last_elicitation_reply_ns)
                            >= ELICITATION_COOLDOWN_NS
                        {
                            sess.last_elicitation_reply_ns = now_ns;
                            Some((
                                control_addr,
                                build_elicitation_ats_sm(
                                    &self.config,
                                    &self.local_fp,
                                    dh.session_id,
                                    dh.stream_id,
                                    sess,
                                )?,
                            ))
                        } else {
                            None
                        };
                        return Ok(IncomingIntoDecision::Drop { reply });
                    }
                };

                if !cipher.decrypt_datagram_into(
                    &packet[..DATA_HEADER_LENGTH],
                    &packet[DATA_HEADER_LENGTH..],
                    out,
                ) {
                    self.counters.aead_errors.increment();
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }

                self.counters
                    .bytes_decrypted
                    .get_and_add(out.len() as i64);
                Ok(IncomingIntoDecision::Replaced)
            }
            _ => Ok(IncomingIntoDecision::PassThrough),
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
        _now_ns: i64,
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
                self.handle_send_outgoing_into(transport, dest, packet, out)
            }
            InterceptorEndpointKind::Receive => {
                self.handle_receive_outgoing_into(transport, packet, out)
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
                self.handle_send_incoming_into(transport, src, packet, out)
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
        let mut tids = self
            .initial_term_ids
            .write()
            .expect("initial_term_ids poisoned");
        let mut ss = self
            .sender_sessions
            .write()
            .expect("sender_sessions poisoned");
        match event {
            NotificationType::Add => {
                tids.insert(key, initial_term_id);
                ss.entry(key).or_insert_with(|| {
                    let is_shared = transport.is_multicast || transport.is_mdc;
                    SenderSessionState::new(is_shared, initial_term_id)
                });
            }
            NotificationType::Remove => {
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
