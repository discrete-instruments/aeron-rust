use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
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
    frame_flags, frame_length, frame_type, frame_version, DataHeader, ErrorFrame, NakFrame,
    ResponseSetupFrame, RttMeasurementFrame, SetupFrame, CURRENT_VERSION, DATA_HEADER_LENGTH,
    ERROR_MAX_FRAME_LENGTH, ERR_HEADER_LENGTH, HDR_TYPE_ATS_DATA, HDR_TYPE_ATS_SETUP,
    HDR_TYPE_ATS_SM, HDR_TYPE_DATA, HDR_TYPE_ERR, HDR_TYPE_NAK, HDR_TYPE_PAD, HDR_TYPE_RSP_SETUP,
    HDR_TYPE_RTTM, HDR_TYPE_SETUP, HDR_TYPE_SM, NAK_HEADER_LENGTH, RSP_SETUP_HEADER_LENGTH,
    RTTM_HEADER_LENGTH, SETUP_HEADER_LENGTH, SM_HEADER_LENGTH, SM_SEND_SETUP_FLAG,
};
use rand::rngs::OsRng;
use rand::RngCore;

use crate::config::{read_public_keys_file, AtsConfig};
use crate::counters::AtsCounters;
use crate::crypto::{
    sha256_fingerprint, CachedSigningKey, CachedVerifyingKey, IdentityPublicKey,
    MlKem1024Ephemeral, P384Ephemeral, SessionCipher,
};
use crate::session::{
    authenticate_peer_headers_cached, build_compact_sm_aad, canonical_setup_fields,
    canonical_sm_fields, decode_ats_ctrl_frame_into, decode_ats_nak_into,
    decode_plain_setup_from_ats_into, decode_plain_sm_from_ats, encode_ats_ctrl_frame_into,
    encode_ats_data_datagram_into, encode_ats_nak_into, opt_arc_ptr_eq,
    peer_ephemeral_fingerprint, precheck_trusted_peer_headers, prepare_ats_setup_packet,
    prepare_ats_sm_packet, prepare_elicitation_ats_sm, prepare_elicitation_ats_sm_with_keys,
    receiver_derive_material, sender_derive_material, setup_auth_digest,
    validate_compact_sm_headers, validate_signed_headers, validate_sm_frame_bounds,
    EndpointSessionKey, PeerAuthFailure, PendingPeerReply, PendingReceiverCandidate,
    PreparedAtsSetup, PreparedAtsSm, ReceiverSessionState, SenderSessionState,
    ATS_CTRL_TRAILER_LEN, ATS_ERR_RX_AAD_LABEL, ATS_ERR_TX_AAD_LABEL, ATS_NAK_TRAILER_LEN,
    ATS_RSP_SETUP_RX_AAD_LABEL, ATS_RSP_SETUP_TX_AAD_LABEL, ATS_RTTM_RX_AAD_LABEL,
    ATS_RTTM_TX_AAD_LABEL, ELICITATION_COOLDOWN_NS, PROACTIVE_REKEY_RETRY_NS,
    RETIRED_CIPHER_GRACE_NS, UNESTABLISHED_SESSION_TTL_NS,
};
use zeroize::{Zeroize, Zeroizing};

const MAX_UNESTABLISHED_RECEIVER_SESSIONS: usize = 1024;
const MAX_PENDING_ELICITATIONS: usize = 256;
const MAX_PENDING_ELICITATIONS_PER_PEER: usize = 16;
const MAX_AUTH_RATE_LIMIT_PEERS: usize = 4096;
const MAX_AUTH_RATE_LIMIT_IPS_PER_KEY: usize = 64;
const AUTH_RATE_SCALE: u128 = 1_000_000_000;
const GLOBAL_AUTH_BURST: u128 = 512 * AUTH_RATE_SCALE;
const GLOBAL_AUTH_RATE_PER_NS: u128 = 2_000; // 2,000 tokens/s
const PEER_AUTH_BURST: u128 = 64 * AUTH_RATE_SCALE;
const PEER_AUTH_RATE_PER_NS: u128 = 200; // 200 tokens/s
const KEY_AUTH_BURST: u128 = 128 * AUTH_RATE_SCALE;
const KEY_AUTH_RATE_PER_NS: u128 = 400; // 400 tokens/s
const AUTH_PEER_STALE_NS: i64 = 60_000_000_000;

struct TokenBucket {
    tokens: u128,
    last_ns: Option<i64>,
}

impl TokenBucket {
    fn new(cap: u128, now_ns: i64) -> Self {
        Self {
            tokens: cap,
            last_ns: Some(now_ns),
        }
    }

    fn refill(&mut self, cap: u128, rate_per_ns: u128, now_ns: i64) {
        if let Some(prev) = self.last_ns {
            let elapsed = now_ns.saturating_sub(prev).max(0) as u128;
            self.tokens = cap.min(self.tokens.saturating_add(elapsed.saturating_mul(rate_per_ns)));
            self.last_ns = Some(now_ns.max(prev));
        } else {
            self.tokens = cap;
            self.last_ns = Some(now_ns);
        }
    }
}

struct KeyRateLimitState {
    bucket: TokenBucket,
    peers: HashMap<IpAddr, TokenBucket>,
}

struct AuthRateLimiter {
    global: TokenBucket,
    by_key: HashMap<[u8; ATS_KEY_FINGERPRINT_LEN], KeyRateLimitState>,
}

impl AuthRateLimiter {
    fn new() -> Self {
        Self {
            global: TokenBucket {
                tokens: GLOBAL_AUTH_BURST,
                last_ns: None,
            },
            by_key: HashMap::new(),
        }
    }

    fn allow_trusted(
        &mut self,
        key_id: [u8; ATS_KEY_FINGERPRINT_LEN],
        src_ip: IpAddr,
        now_ns: i64,
    ) -> bool {
        self.global
            .refill(GLOBAL_AUTH_BURST, GLOBAL_AUTH_RATE_PER_NS, now_ns);
        if self.global.tokens < AUTH_RATE_SCALE {
            return false;
        }

        if let Some(ks) = self.by_key.get_mut(&key_id) {
            ks.bucket.refill(KEY_AUTH_BURST, KEY_AUTH_RATE_PER_NS, now_ns);
            if ks.bucket.tokens < AUTH_RATE_SCALE {
                return false;
            }
        } else {
            if KEY_AUTH_BURST < AUTH_RATE_SCALE || PEER_AUTH_BURST < AUTH_RATE_SCALE {
                return false;
            }
            if self.by_key.len() >= MAX_AUTH_RATE_LIMIT_PEERS {
                self.by_key.retain(|_, ks| {
                    ks.bucket
                        .last_ns
                        .is_some_and(|t| now_ns.saturating_sub(t) <= AUTH_PEER_STALE_NS)
                });
                if self.by_key.len() >= MAX_AUTH_RATE_LIMIT_PEERS {
                    return false;
                }
            }
        }

        let ks = self.by_key.entry(key_id).or_insert_with(|| KeyRateLimitState {
            bucket: TokenBucket::new(KEY_AUTH_BURST, now_ns),
            peers: HashMap::new(),
        });
        // Re-check after entry lookup in case we just inserted above (guaranteed >= AUTH_RATE_SCALE).
        if ks.bucket.tokens < AUTH_RATE_SCALE {
            return false;
        }

        if !ks.peers.contains_key(&src_ip) {
            if PEER_AUTH_BURST < AUTH_RATE_SCALE {
                return false;
            }
            if ks.peers.len() >= MAX_AUTH_RATE_LIMIT_IPS_PER_KEY {
                ks.peers.retain(|_, b| {
                    b.last_ns
                        .is_some_and(|t| now_ns.saturating_sub(t) <= AUTH_PEER_STALE_NS)
                });
                if ks.peers.len() >= MAX_AUTH_RATE_LIMIT_IPS_PER_KEY {
                    return false;
                }
            }
        }

        let peer = ks
            .peers
            .entry(src_ip)
            .or_insert_with(|| TokenBucket::new(PEER_AUTH_BURST, now_ns));
        peer.refill(PEER_AUTH_BURST, PEER_AUTH_RATE_PER_NS, now_ns);

        if peer.tokens >= AUTH_RATE_SCALE {
            self.global.tokens -= AUTH_RATE_SCALE;
            ks.bucket.tokens -= AUTH_RATE_SCALE;
            peer.tokens -= AUTH_RATE_SCALE;
            true
        } else {
            false
        }
    }
}

fn new_untrusted_bucket() -> TokenBucket {
    TokenBucket {
        tokens: GLOBAL_AUTH_BURST,
        last_ns: None,
    }
}

#[inline]
fn cooldown_elapsed(last_ns: Option<i64>, now_ns: i64) -> bool {
    last_ns.is_none_or(|prev| now_ns.saturating_sub(prev) >= ELICITATION_COOLDOWN_NS)
}

struct CtrlFrameBounds {
    min_len: usize,
    max_len: usize,
    aad_label: &'static [u8],
}

fn ctrl_frame_bounds(htype: i16, is_tx_dir: bool) -> Option<CtrlFrameBounds> {
    match htype {
        HDR_TYPE_RTTM => Some(CtrlFrameBounds {
            min_len: RTTM_HEADER_LENGTH,
            max_len: RTTM_HEADER_LENGTH,
            aad_label: if is_tx_dir {
                ATS_RTTM_TX_AAD_LABEL
            } else {
                ATS_RTTM_RX_AAD_LABEL
            },
        }),
        HDR_TYPE_ERR => Some(CtrlFrameBounds {
            min_len: ERR_HEADER_LENGTH,
            max_len: ERROR_MAX_FRAME_LENGTH,
            aad_label: if is_tx_dir {
                ATS_ERR_TX_AAD_LABEL
            } else {
                ATS_ERR_RX_AAD_LABEL
            },
        }),
        HDR_TYPE_RSP_SETUP => Some(CtrlFrameBounds {
            min_len: RSP_SETUP_HEADER_LENGTH,
            max_len: RSP_SETUP_HEADER_LENGTH,
            aad_label: if is_tx_dir {
                ATS_RSP_SETUP_TX_AAD_LABEL
            } else {
                ATS_RSP_SETUP_RX_AAD_LABEL
            },
        }),
        _ => None,
    }
}

fn ctrl_frame_ids(htype: i16, plain_slice: &[u8]) -> Option<(i32, i32)> {
    match htype {
        HDR_TYPE_RTTM => RttMeasurementFrame::decode(plain_slice).map(|f| (f.session_id, f.stream_id)),
        HDR_TYPE_ERR => ErrorFrame::decode(plain_slice).map(|f| (f.session_id, f.stream_id)),
        HDR_TYPE_RSP_SETUP => {
            ResponseSetupFrame::decode(plain_slice).map(|f| (f.session_id, f.stream_id))
        }
        _ => None,
    }
}

type PendingElicitationKey = (u64, i32, SocketAddr);
type PendingElicitationEntry = (AtsHeaderSet, [u8; ATS_KEY_FINGERPRINT_LEN], i64);

/// Aeron Transport Security (`ATS`) channel interceptor supporting hybrid PQC, CNSA 2.0, and classical suites.
pub struct AtsChannelInterceptor {
    counters: AtsCounters,
    config: AtsConfig,
    local_fp: [u8; ATS_KEY_FINGERPRINT_LEN],
    local_signer: CachedSigningKey,
    trusted_by_fp: RwLock<Arc<HashMap<[u8; ATS_KEY_FINGERPRINT_LEN], CachedVerifyingKey>>>,
    sender_sessions: RwLock<HashMap<EndpointSessionKey, SenderSessionState>>,
    receiver_sessions: RwLock<HashMap<EndpointSessionKey, ReceiverSessionState>>,
    initial_term_ids: RwLock<HashMap<EndpointSessionKey, i32>>,
    pending_elicitations: Mutex<HashMap<PendingElicitationKey, PendingElicitationEntry>>,
    auth_rate_limiter: Mutex<AuthRateLimiter>,
    untrusted_auth_rate_limiter: Mutex<TokenBucket>,
}

impl AtsChannelInterceptor {
    fn allow_untrusted_auth(&self, now_ns: i64) -> bool {
        let mut bucket = self
            .untrusted_auth_rate_limiter
            .lock()
            .expect("untrusted_auth_rate_limiter poisoned");
        bucket.refill(GLOBAL_AUTH_BURST, GLOBAL_AUTH_RATE_PER_NS, now_ns);
        if bucket.tokens >= AUTH_RATE_SCALE {
            bucket.tokens -= AUTH_RATE_SCALE;
            true
        } else {
            false
        }
    }
    pub fn load(config: AtsConfig, cm: &mut CountersManager) -> Result<Arc<Self>> {
        let local_fp = config.public_key.fingerprint();
        let local_signer = CachedSigningKey::from_private_key(&config.private_key);
        let mut trusted_by_fp = HashMap::new();
        for peer in &config.trusted_peers {
            let cached = CachedVerifyingKey::from_public_key(peer)?;
            trusted_by_fp.insert(peer.fingerprint(), cached);
        }
        let counters =
            AtsCounters::allocate(cm, config.mode, config.public_key.algorithm_name())?;
        Ok(Arc::new(Self {
            counters,
            config,
            local_fp,
            local_signer,
            trusted_by_fp: RwLock::new(Arc::new(trusted_by_fp)),
            sender_sessions: RwLock::new(HashMap::new()),
            receiver_sessions: RwLock::new(HashMap::new()),
            initial_term_ids: RwLock::new(HashMap::new()),
            pending_elicitations: Mutex::new(HashMap::new()),
            auth_rate_limiter: Mutex::new(AuthRateLimiter::new()),
            untrusted_auth_rate_limiter: Mutex::new(new_untrusted_bucket()),
        }))
    }

    pub fn counters(&self) -> &AtsCounters {
        &self.counters
    }

    fn maybe_start_proactive_rekey(
        &self,
        key: EndpointSessionKey,
        setup: SetupFrame,
        dest: SocketAddr,
        is_multicast: bool,
        now_ns: i64,
    ) {
        let proactive_snap: Option<(
            bool,
            Option<[u8; ATS_KEY_FINGERPRINT_LEN]>,
            Option<AtsHeaderSet>,
        )> = {
            let ss_guard = self.sender_sessions.read().expect("sender_sessions poisoned");
            ss_guard.get(&key).and_then(|sess| {
                let requested = sess.rekey_requested.load(Ordering::Acquire);
                let retry_due = !sess.is_shared
                    && sess.rekey_in_progress.load(Ordering::Acquire)
                    && sess
                        .rekey_started_ns
                        .is_none_or(|t| now_ns.saturating_sub(t) >= PROACTIVE_REKEY_RETRY_NS);
                (sess.cipher.is_some() && (requested || retry_due)).then(|| {
                    (
                        sess.is_shared,
                        sess.unicast_peer_fp,
                        sess.unicast_last_hs.clone(),
                    )
                })
            })
        };
        let Some((sess_is_shared, peer_fp_opt, last_hs_opt)) = proactive_snap else {
            return;
        };
        let (new_ec, new_nonce) = SenderSessionState::generate_ephemeral_for_mode(self.config.mode);
        let new_ec_arc = new_ec.map(Arc::new);
        if sess_is_shared {
            let mut new_stream_secret = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut *new_stream_secret);
            let mut ss_guard = self.sender_sessions.write().expect("sender_sessions poisoned");
            if let Some(sess) = ss_guard.get_mut(&key) {
                if sess.is_shared && sess.cipher.is_some() {
                    sess.begin_proactive_shared_rekey(new_ec_arc, new_nonce, new_stream_secret);
                }
            }
            return;
        }
        let classical_derived = if self.config.mode == AtsSecurityMode::Classical {
            if let (Some(peer_fp), Some(last_hs)) = (peer_fp_opt, last_hs_opt) {
                sender_derive_material(
                    self.config.mode,
                    &self.local_fp,
                    &peer_fp,
                    setup.session_id,
                    setup.stream_id,
                    false,
                    None,
                    new_ec_arc.as_deref(),
                    &new_nonce,
                    &last_hs,
                )
                .ok()
                .map(|d| (peer_fp, last_hs, d))
            } else {
                None
            }
        } else {
            None
        };
        let mut did_classical_swap = false;
        {
            let mut ss_guard = self.sender_sessions.write().expect("sender_sessions poisoned");
            if let Some(sess) = ss_guard.get_mut(&key) {
                if !sess.is_shared && sess.cipher.is_some() {
                    sess.begin_proactive_unicast_rekey(new_ec_arc, new_nonce, now_ns);
                    if let Some((peer_fp, last_hs, derived)) = classical_derived {
                        let peer_eph_fp = peer_ephemeral_fingerprint(&last_hs, false);
                        let reply = PendingPeerReply {
                            peer_fp,
                            peer_eph_fp,
                            pq_ct: derived.pq_ct,
                            wrapped_secret: derived.wrapped_secret,
                        };
                        sess.cipher = derived.unicast_cipher;
                        sess.rekey_in_progress.store(false, Ordering::Release);
                        sess.rekey_started_ns = None;
                        sess.latest_peer = Some(reply.clone());
                        sess.insert_peer_material(
                            peer_fp,
                            dest,
                            reply,
                            derived.sm_cipher,
                            derived.tx_ctrl_cipher,
                            is_multicast,
                            now_ns,
                        );
                        did_classical_swap = true;
                    }
                }
            }
        }
        if did_classical_swap {
            self.counters.unicast_rekeyings.increment();
        }
    }

    fn encode_outgoing_ctrl_frame(
        &self,
        ab: AtomicBuffer,
        htype: i16,
        is_tx_dir: bool,
        packet: &[u8],
        out: &mut Vec<u8>,
        lookup_cipher: impl FnOnce(i32, i32) -> Option<Arc<SessionCipher>>,
    ) -> Result<OutgoingIntoDecision> {
        let Some(bounds) = ctrl_frame_bounds(htype, is_tx_dir) else {
            return Ok(OutgoingIntoDecision::Drop);
        };
        let plen = packet.len();
        if plen < bounds.min_len || plen > bounds.max_len || frame_length(ab, 0) as usize != plen {
            return Ok(OutgoingIntoDecision::Drop);
        }
        let Some((session_id, stream_id)) = ctrl_frame_ids(htype, packet) else {
            return Ok(OutgoingIntoDecision::Drop);
        };
        let Some(cipher) = lookup_cipher(session_id, stream_id) else {
            return Ok(OutgoingIntoDecision::Drop);
        };
        encode_ats_ctrl_frame_into(
            &cipher,
            &self.local_fp,
            htype,
            bounds.min_len,
            bounds.max_len,
            bounds.aad_label,
            packet,
            out,
        )?;
        Ok(OutgoingIntoDecision::Replaced)
    }

    fn parse_incoming_ctrl_frame(
        &self,
        ab: AtomicBuffer,
        htype: i16,
        is_tx_dir: bool,
        packet: &[u8],
    ) -> Option<(CtrlFrameBounds, [u8; ATS_KEY_FINGERPRINT_LEN], i32, i32)> {
        let bounds = ctrl_frame_bounds(htype, is_tx_dir)?;
        let min_wire = bounds.min_len.checked_add(ATS_CTRL_TRAILER_LEN)?;
        let wire_flen = frame_length(ab, 0);
        if packet.len() < min_wire || wire_flen <= 0 || (wire_flen as usize) != packet.len() {
            return None;
        }
        let plain_len = packet.len() - ATS_CTRL_TRAILER_LEN;
        if plain_len > bounds.max_len {
            return None;
        }
        let (session_id, stream_id) = ctrl_frame_ids(htype, &packet[..plain_len])?;
        let mut peer_fp = [0u8; ATS_KEY_FINGERPRINT_LEN];
        peer_fp.copy_from_slice(&packet[plain_len..plain_len + ATS_KEY_FINGERPRINT_LEN]);
        Some((bounds, peer_fp, session_id, stream_id))
    }

    fn decode_sender_ctrl_with_candidates(
        &self,
        key: EndpointSessionKey,
        peer_fp: [u8; ATS_KEY_FINGERPRINT_LEN],
        src: SocketAddr,
        now_ns: i64,
        mut try_decode: impl FnMut(&Arc<SessionCipher>) -> bool,
    ) -> IncomingIntoDecision {
        let (confirmed_opt, pending_list) = {
            let ss = self.sender_sessions.read().expect("sender_sessions poisoned");
            ss.get(&key)
                .map(|s| s.lookup_sm_cipher_candidates(&peer_fp, src))
                .unwrap_or((None, Vec::new()))
        };
        if let Some(confirmed) = confirmed_opt {
            if try_decode(&confirmed) {
                let mut ss = self.sender_sessions.write().expect("sender_sessions poisoned");
                if let Some(sess) = ss.get_mut(&key) {
                    sess.touch_confirmed_peer(peer_fp, src, now_ns);
                }
                return IncomingIntoDecision::Replaced;
            }
        }
        for pending in pending_list {
            if try_decode(&pending) {
                let mut ss = self.sender_sessions.write().expect("sender_sessions poisoned");
                if let Some(sess) = ss.get_mut(&key) {
                    sess.confirm_peer_sm_cipher(peer_fp, src, &pending, now_ns);
                }
                return IncomingIntoDecision::Replaced;
            }
        }
        self.counters.aead_errors.increment();
        IncomingIntoDecision::Drop { reply: None }
    }

    fn maybe_prepare_elicitation(
        &self,
        sess: &mut ReceiverSessionState,
        session_id: i32,
        stream_id: i32,
        hs_init_nonce: Option<[u8; ATS_INIT_NONCE_LEN]>,
        require_pending_keys: bool,
        now_ns: i64,
    ) -> Result<Option<PreparedAtsSm>> {
        if !cooldown_elapsed(sess.last_elicitation_reply_ns, now_ns) {
            return Ok(None);
        }
        sess.last_elicitation_reply_ns = Some(now_ns);
        let use_pending = sess.cipher.is_some()
            && (!require_pending_keys
                || sess.pending_rx_ec.is_some()
                || sess.pending_rx_kem.is_some());
        if use_pending {
            prepare_elicitation_ats_sm_with_keys(
                &self.config,
                &self.local_fp,
                session_id,
                stream_id,
                sess.is_shared,
                sess.pending_rx_ec.as_ref(),
                sess.pending_rx_kem.as_ref(),
                &sess.pending_sent_public_key,
                hs_init_nonce,
            )
            .map(Some)
        } else {
            prepare_elicitation_ats_sm(&self.config, &self.local_fp, session_id, stream_id, sess)
                .map(Some)
        }
    }

    fn promote_pending_candidate(
        &self,
        key: EndpointSessionKey,
        cand_eph_fp: [u8; ATS_KEY_FINGERPRINT_LEN],
        cand_digest: [u8; ATS_KEY_FINGERPRINT_LEN],
        now_ns: i64,
    ) {
        let mut promoted_rekey = false;
        {
            let mut rx_map = self
                .receiver_sessions
                .write()
                .expect("receiver_sessions poisoned");
            if let Some(sess) = rx_map.get_mut(&key) {
                if sess.pending_candidate.as_ref().is_some_and(|c| {
                    c.sender_eph_fp == cand_eph_fp && c.setup_digest == cand_digest
                }) {
                    let cand = sess.pending_candidate.take().unwrap();
                    if let Some(old_c) = sess.cipher.replace(cand.cipher) {
                        sess.prev_cipher = Some((old_c, now_ns));
                    }
                    if let Some(old_eph) = sess.last_sender_eph_fp {
                        if old_eph != cand.sender_eph_fp {
                            sess.record_seen_sender_eph(old_eph);
                        }
                    }
                    if !sess.is_shared && sess.last_sender_eph_fp != Some(cand.sender_eph_fp) {
                        promoted_rekey = true;
                    }
                    sess.sm_cipher = Some(cand.sm_cipher);
                    if let Some(old_tc) = sess.tx_ctrl_cipher.replace(cand.tx_ctrl_cipher) {
                        sess.prev_tx_ctrl_cipher = Some((old_tc, now_ns));
                    }
                    sess.peer_confirmed = Arc::new(AtomicBool::new(true));
                    sess.peer_fp = Some(cand.peer_fp);
                    sess.last_sender_eph_fp = Some(cand.sender_eph_fp);
                    sess.last_setup_digest = Some(cand.setup_digest);
                    if sess.last_seen_sender_nonce != cand.init_nonce {
                        sess.last_seen_sender_nonce = cand.init_nonce;
                        sess.cached_sm_sig = None;
                    }
                    if cand.used_pending_ephemeral {
                        sess.rx_ec = cand.rx_ec;
                        sess.rx_kem = cand.rx_kem;
                        sess.sent_public_key = Arc::new(AtomicBool::new(true));
                        sess.pending_rx_ec = None;
                        sess.pending_rx_kem = None;
                        sess.pending_sent_public_key = Arc::new(AtomicBool::new(false));
                    }
                    sess.pending_elicit_sender_fp = None;
                    sess.rejected_pq_ct_fp = None;
                }
            }
        }
        if promoted_rekey {
            self.counters.unicast_rekeyings.increment();
        }
    }

    fn trusted_snapshot(
        &self,
    ) -> Arc<HashMap<[u8; ATS_KEY_FINGERPRINT_LEN], CachedVerifyingKey>> {
        Arc::clone(&*self.trusted_by_fp.read().expect("trusted_by_fp poisoned"))
    }

    pub fn reload_trusted_keys(&self, trusted_peers: Vec<IdentityPublicKey>) -> Result<()> {
        let mut next_map = HashMap::with_capacity(trusted_peers.len());
        for peer in &trusted_peers {
            let cached = CachedVerifyingKey::from_public_key(peer)?;
            next_map.insert(peer.fingerprint(), cached);
        }
        let next_arc = Arc::new(next_map);
        let any_revoked = {
            let mut guard = self.trusted_by_fp.write().expect("trusted_by_fp poisoned");
            let prev_arc = Arc::clone(&*guard);
            let revoked = prev_arc.keys().any(|fp| !next_arc.contains_key(fp));
            *guard = Arc::clone(&next_arc);
            revoked
        };

        let shared_rekey_keys: Vec<EndpointSessionKey> = {
            let mut ss = self
                .sender_sessions
                .write()
                .expect("sender_sessions poisoned");
            ss.retain(|_, sess| !sess.purge_revoked_peers(&next_arc));
            if any_revoked {
                ss.iter()
                    .filter(|(_, sess)| sess.is_shared && sess.cipher.is_some())
                    .map(|(k, _)| *k)
                    .collect()
            } else {
                Vec::new()
            }
        };
        if !shared_rekey_keys.is_empty() {
            let mut rotations = Vec::with_capacity(shared_rekey_keys.len());
            for k in shared_rekey_keys {
                let (new_ec, new_nonce) =
                    SenderSessionState::generate_ephemeral_for_mode(self.config.mode);
                let mut new_stream_secret = Zeroizing::new([0u8; 32]);
                OsRng.fill_bytes(&mut *new_stream_secret);
                rotations.push((k, new_ec.map(Arc::new), new_nonce, new_stream_secret));
            }
            let mut ss = self
                .sender_sessions
                .write()
                .expect("sender_sessions poisoned");
            for (k, new_ec_arc, new_nonce, new_stream_secret) in rotations {
                if let Some(sess) = ss.get_mut(&k) {
                    if sess.is_shared && sess.cipher.is_some() {
                        sess.begin_proactive_shared_rekey(
                            new_ec_arc,
                            new_nonce,
                            new_stream_secret,
                        );
                        sess.setup_urgent.store(true, Ordering::Release);
                    }
                }
            }
        }
        {
            let mut rx_map = self
                .receiver_sessions
                .write()
                .expect("receiver_sessions poisoned");
            rx_map.retain(|_, sess| match sess.peer_fp {
                None => true,
                Some(fp) => next_arc.contains_key(&fp),
            });
            for sess in rx_map.values_mut() {
                if sess
                    .pending_candidate
                    .as_ref()
                    .is_some_and(|cand| !next_arc.contains_key(&cand.peer_fp))
                {
                    sess.pending_candidate = None;
                }
            }
        }
        {
            let mut pe = self
                .pending_elicitations
                .lock()
                .expect("pending_elicitations poisoned");
            pe.retain(|_, (_, fp, _)| next_arc.contains_key(fp));
        }
        Ok(())
    }

    pub fn reload_trusted_keys_from_file(&self, path: &std::path::Path) -> Result<()> {
        let keys = read_public_keys_file(path)?;
        self.reload_trusted_keys(keys)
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
        let (pkt, cache_upd) = prepared.finish_with_signer(&self.config, &self.local_signer)?;
        if let Some(u) = cache_upd {
            let mut ss = self
                .sender_sessions
                .write()
                .expect("sender_sessions poisoned");
            if let Some(sess) = ss.get_mut(&key) {
                if opt_arc_ptr_eq(&sess.tx_ec, &u.tx_ec) && sess.init_nonce == u.init_nonce {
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
        let (pkt, cache_upd) =
            prepared.finish_with_signer(&self.config, &self.local_signer, &self.local_fp)?;
        if let Some(u) = cache_upd {
            let mut rx_map = self
                .receiver_sessions
                .write()
                .expect("receiver_sessions poisoned");
            if let Some(sess) = rx_map.get_mut(&key) {
                if opt_arc_ptr_eq(&sess.rx_ec, &u.rx_ec)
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
                if packet.len() != SETUP_HEADER_LENGTH {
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

                // Pick up any already-authenticated dynamic MDC/multicast elicitation that arrived before publication setup.
                let pending_for_stream: Vec<(SocketAddr, AtsHeaderSet, [u8; ATS_KEY_FINGERPRINT_LEN])> =
                    if is_shared {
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
                    } else {
                        Vec::new()
                    };

                // Proactive unicast / shared rekeying if tx_counter crossed soft threshold.
                self.maybe_start_proactive_rekey(key, setup, dest, transport.is_multicast, now_ns);

                let mut candidate: Option<SenderSessionState> = None;
                let prepared = loop {
                    let mut ss_guard = self
                        .sender_sessions
                        .write()
                        .expect("sender_sessions poisoned");
                    if !ss_guard.contains_key(&key) {
                        let Some(new_sess) = candidate.take() else {
                            drop(ss_guard);
                            candidate = Some(SenderSessionState::new_for_mode(
                                is_shared,
                                self.config.mode,
                                setup.initial_term_id,
                            ));
                            continue;
                        };
                        ss_guard.insert(key, new_sess);
                    }
                    let sess = ss_guard.get_mut(&key).unwrap();
                    sess.initial_term_id = setup.initial_term_id;

                    let to_derive: Vec<(SocketAddr, AtsHeaderSet, [u8; ATS_KEY_FINGERPRINT_LEN])> =
                        if sess.is_shared {
                            pending_for_stream
                                .iter()
                                .filter(|(src, _, _)| !sess.pending_peers.contains_key(src))
                                .cloned()
                                .collect()
                        } else {
                            Vec::new()
                        };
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
                    let snap_secret = sess.shared_stream_secret.clone();
                    let snap_tx_ec = sess.tx_ec.as_ref().map(Arc::clone);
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
                            true,
                            snap_secret.as_ref(),
                            snap_tx_ec.as_deref(),
                            &snap_nonce,
                            &hs,
                        ) {
                            let peer_eph_fp = peer_ephemeral_fingerprint(&hs, false);
                            derived_list.push((src, peer_fp, peer_eph_fp, derived));
                        }
                    }

                    let trusted_snap = self.trusted_snapshot();
                    let mut ss_guard = self
                        .sender_sessions
                        .write()
                        .expect("sender_sessions poisoned");
                    let Some(sess) = ss_guard.get_mut(&key) else {
                        return Ok(OutgoingIntoDecision::Drop);
                    };
                    if opt_arc_ptr_eq(&sess.tx_ec, &snap_tx_ec)
                        && sess.init_nonce == snap_nonce
                        && sess.is_shared
                    {
                        sess.expire_pending_peers(now_ns);
                        for (src, peer_fp, peer_eph_fp, derived) in derived_list {
                            if !trusted_snap.contains_key(&peer_fp)
                                || sess.pending_peers.contains_key(&src)
                                || sess.is_peer_eph_confirmed(&peer_fp, &peer_eph_fp)
                            {
                                continue;
                            }
                            if let Some(existing_src) =
                                sess.find_pending_src_for_eph(&peer_fp, &peer_eph_fp)
                            {
                                if !transport.is_multicast && existing_src != src {
                                    if let (Some(rep), Some(sm_c), Some(ctrl_c)) = (
                                        sess.pending_peers.get(&existing_src).cloned(),
                                        sess.pending_sm_ciphers.get(&(peer_fp, existing_src)).cloned(),
                                        sess.pending_tx_ctrl_ciphers
                                            .get(&(peer_fp, existing_src))
                                            .cloned(),
                                    ) {
                                        let _ = sess.insert_peer_material_alias(
                                            peer_fp,
                                            src,
                                            rep,
                                            sm_c,
                                            ctrl_c,
                                            now_ns,
                                        );
                                    }
                                }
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
                                derived.tx_ctrl_cipher,
                                transport.is_multicast,
                                now_ns,
                            );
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
                if let Some(sess) = self
                    .sender_sessions
                    .read()
                    .expect("sender_sessions poisoned")
                    .get(&key)
                {
                    sess.setup_urgent.store(false, Ordering::Release);
                }
                Ok(OutgoingIntoDecision::Replaced)
            }
            HDR_TYPE_DATA | HDR_TYPE_PAD => {
                if packet.len() < DATA_HEADER_LENGTH {
                    return Ok(OutgoingIntoDecision::Drop);
                }
                let flen = frame_length(ab, 0);
                if (flen != 0 || packet.len() != DATA_HEADER_LENGTH)
                    && (flen < DATA_HEADER_LENGTH as i32 || (flen as usize) > packet.len())
                {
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
                    ss.get(&key).and_then(|s| {
                        s.cipher.as_ref().map(|c| {
                            if c.needs_rekey() && !s.rekey_in_progress.load(Ordering::Acquire) {
                                s.rekey_requested.store(true, Ordering::Release);
                            }
                            (Arc::clone(c), s.initial_term_id)
                        })
                    })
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
            HDR_TYPE_RTTM | HDR_TYPE_ERR | HDR_TYPE_RSP_SETUP => {
                self.encode_outgoing_ctrl_frame(ab, htype, true, packet, out, |session_id, stream_id| {
                    let key = EndpointSessionKey {
                        endpoint_id: transport.endpoint_id,
                        session_id,
                        stream_id,
                    };
                    let ss = self.sender_sessions.read().expect("sender_sessions poisoned");
                    ss.get(&key).and_then(|s| s.lookup_tx_ctrl_cipher(dest))
                })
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
            if packet.len() != expected_len || frame_length(ab, 0) != expected_len as i32 {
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
            return Ok(self.decode_sender_ctrl_with_candidates(
                key,
                peer_fp,
                src,
                now_ns,
                |c| decode_ats_nak_into(c, &peer_fp, &packet[..expected_len], out),
            ));
        }
        if matches!(htype, HDR_TYPE_RTTM | HDR_TYPE_ERR | HDR_TYPE_RSP_SETUP) {
            let Some((bounds, peer_fp, session_id, stream_id)) =
                self.parse_incoming_ctrl_frame(ab, htype, false, packet)
            else {
                self.counters.discards_non_ats.increment();
                return Ok(IncomingIntoDecision::Drop { reply: None });
            };
            let key = EndpointSessionKey {
                endpoint_id: transport.endpoint_id,
                session_id,
                stream_id,
            };
            return Ok(self.decode_sender_ctrl_with_candidates(
                key,
                peer_fp,
                src,
                now_ns,
                |c| {
                    decode_ats_ctrl_frame_into(
                        c,
                        &peer_fp,
                        htype,
                        bounds.min_len,
                        bounds.max_len,
                        bounds.aad_label,
                        packet,
                        out,
                    )
                },
            ));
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
        let is_elicitation =
            (sm.flags & SM_SEND_SETUP_FLAG) != 0 && sm.session_id == 0 && hs.init_nonce.is_none();
        let is_compact = (sm.flags & SM_SEND_SETUP_FLAG) == 0 && hs.sm_tag.is_some();

        let key = EndpointSessionKey {
            endpoint_id: transport.endpoint_id,
            session_id: sm.session_id,
            stream_id: sm.stream_id,
        };

        if is_compact {
            if !validate_compact_sm_headers(&hs) {
                self.counters.dropped_sm.increment();
                return Ok(IncomingIntoDecision::Drop { reply: None });
            }
            let Some(sm_tag) = hs.sm_tag else {
                self.counters.dropped_sm.increment();
                return Ok(IncomingIntoDecision::Drop { reply: None });
            };
            let Some(key_id) = hs.rsa_key_id else {
                self.counters.dropped_sm.increment();
                return Ok(IncomingIntoDecision::Drop { reply: None });
            };
            let (confirmed_opt, pending_list, need_mcast_cleanup, need_unicast_mark, need_touch) = {
                let ss = self.sender_sessions.read().expect("sender_sessions poisoned");
                let Some(sess) = ss.get(&key) else {
                    self.counters.dropped_sm.increment();
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                };
                if !sess.is_shared && sess.unicast_peer_fp != Some(key_id) {
                    self.counters.dropped_sm.increment();
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }
                let (conf, pend) = sess.lookup_sm_cipher_candidates(&key_id, src);
                let cleanup = transport.is_multicast && sess.pending_mcast_peers.contains(&src);
                let u_mark = !sess.is_shared && !sess.unicast_compact_verified;
                let touch = sess.peer_last_seen_ns.get(&(key_id, src)).copied() != Some(now_ns);
                (conf, pend, cleanup, u_mark, touch)
            };
            if confirmed_opt.is_none() && pending_list.is_empty() {
                self.counters.aead_errors.increment();
                self.counters.dropped_sm.increment();
                return Ok(IncomingIntoDecision::Drop { reply: None });
            }
            let aad = build_compact_sm_aad(&sm, &hs, &key_id);
            let mut scratch = Vec::new();
            let verified_pending = if confirmed_opt
                .as_ref()
                .is_some_and(|c| c.decrypt_datagram_into(&aad, &sm_tag, &mut scratch))
            {
                None
            } else if let Some(pend) = pending_list
                .into_iter()
                .find(|p| p.decrypt_datagram_into(&aad, &sm_tag, &mut scratch))
            {
                Some(pend)
            } else {
                scratch.zeroize();
                self.counters.aead_errors.increment();
                self.counters.dropped_sm.increment();
                return Ok(IncomingIntoDecision::Drop { reply: None });
            };
            scratch.zeroize();
            if verified_pending.is_some() || need_mcast_cleanup || need_unicast_mark || need_touch {
                let mut ss = self.sender_sessions.write().expect("sender_sessions poisoned");
                if let Some(sess) = ss.get_mut(&key) {
                    if let Some(pend) = verified_pending {
                        sess.confirm_peer_sm_cipher(key_id, src, &pend, now_ns);
                    } else {
                        sess.touch_confirmed_peer(key_id, src, now_ns);
                        if !sess.is_shared {
                            sess.unicast_compact_verified = true;
                        }
                    }
                    if transport.is_multicast {
                        sess.pending_mcast_peers.retain(|a| *a != src);
                    }
                }
            }
            *out = decode_plain_sm_from_ats(&sm, &hs);
            return Ok(IncomingIntoDecision::Replaced);
        }

        if hs.rsa_key_id.is_none() {
            if self.allow_untrusted_auth(now_ns) {
                self.record_auth_failure(PeerAuthFailure::UnknownKey, true);
            } else {
                self.counters.dropped_sm.increment();
            }
            return Ok(IncomingIntoDecision::Drop { reply: None });
        }
        if !validate_signed_headers(self.config.mode, &hs, false) {
            if self.allow_untrusted_auth(now_ns) {
                self.record_auth_failure(PeerAuthFailure::BadSignature, true);
            } else {
                self.counters.dropped_sm.increment();
            }
            return Ok(IncomingIntoDecision::Drop { reply: None });
        }
        let trusted = self.trusted_snapshot();
        let key_id = match precheck_trusted_peer_headers(self.config.mode, &trusted, &hs) {
            Ok(id) => id,
            Err(fail) => {
                if self.allow_untrusted_auth(now_ns) {
                    self.record_auth_failure(fail, true);
                } else {
                    self.counters.dropped_sm.increment();
                }
                return Ok(IncomingIntoDecision::Drop { reply: None });
            }
        };
        if !self
            .auth_rate_limiter
            .lock()
            .expect("auth_rate_limiter poisoned")
            .allow_trusted(key_id, src.ip(), now_ns)
        {
            self.counters.dropped_sm.increment();
            return Ok(IncomingIntoDecision::Drop { reply: None });
        }

        // Authenticate peer signature outside all locks.
        let sm_hdr_bytes = canonical_sm_fields(&sm, hs.group_tag);
        let peer_fp = match authenticate_peer_headers_cached(
            self.config.mode,
            &trusted,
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
            expected_tx_ec: Option<Arc<P384Ephemeral>>,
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
                if is_shared {
                    let mut pe = self
                        .pending_elicitations
                        .lock()
                        .expect("pending_elicitations poisoned");
                    pe.retain(|_, (_, _, ts)| {
                        now_ns.saturating_sub(*ts) <= UNESTABLISHED_SESSION_TTL_NS
                    });
                    let pkey = (transport.endpoint_id, sm.stream_id, src);
                    if pe.contains_key(&pkey) {
                        pe.insert(pkey, (hs.clone(), peer_fp, now_ns));
                    } else {
                        let mut per_peer: Vec<(PendingElicitationKey, i64)> = pe
                            .iter()
                            .filter(|(_, (_, fp, _))| *fp == peer_fp)
                            .map(|(k, (_, _, ts))| (*k, *ts))
                            .collect();
                        while per_peer.len() >= MAX_PENDING_ELICITATIONS_PER_PEER {
                            if let Some(pos) = per_peer
                                .iter()
                                .enumerate()
                                .min_by_key(|(_, (_, ts))| *ts)
                                .map(|(idx, _)| idx)
                            {
                                let (evict_k, _) = per_peer.swap_remove(pos);
                                pe.remove(&evict_k);
                            } else {
                                break;
                            }
                        }
                        if pe.len() < MAX_PENDING_ELICITATIONS {
                            pe.insert(pkey, (hs.clone(), peer_fp, now_ns));
                        }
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
                    prebuilt.insert(mk, SenderSessionState::new_for_mode(is_shared, mode, init_tid));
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
                let sess = ss.get_mut(skey).unwrap();

                if !sess.is_shared && is_elicitation {
                    if cooldown_elapsed(sess.last_dup_sm_forward_ns, now_ns) {
                        sess.last_dup_sm_forward_ns = Some(now_ns);
                        accepted_any = true;
                    }
                    continue;
                }

                if !is_elicitation
                    && !hs
                        .init_nonce
                        .is_some_and(|n| n == sess.init_nonce || sess.prev_init_nonce == Some(n))
                {
                    continue;
                }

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
                    if sess.cipher.is_some() && sess.unicast_peer_eph_fp == Some(peer_eph_fp) {
                        if !sess.unicast_compact_verified
                            && sess
                                .pending_peers
                                .get(&src)
                                .is_some_and(|p| p.peer_eph_fp == peer_eph_fp)
                            && cooldown_elapsed(sess.last_dup_sm_forward_ns, now_ns)
                        {
                            sess.last_dup_sm_forward_ns = Some(now_ns);
                            accepted_any = true;
                        }
                        continue;
                    }
                } else {
                    sess.expire_pending_peers(now_ns);
                    if sess.is_peer_eph_confirmed(&peer_fp, &peer_eph_fp) {
                        continue;
                    }
                    if !sess.peer_sm_ciphers.contains_key(&(peer_fp, src))
                        && sess
                            .pending_peers
                            .get(&src)
                            .is_some_and(|p| p.peer_fp == peer_fp && p.peer_eph_fp == peer_eph_fp)
                    {
                        if cooldown_elapsed(sess.last_dup_sm_forward_ns, now_ns) {
                            sess.last_dup_sm_forward_ns = Some(now_ns);
                            accepted_any = true;
                        }
                        continue;
                    }
                    if let Some(existing_src) =
                        sess.find_pending_src_for_eph(&peer_fp, &peer_eph_fp)
                    {
                        if !transport.is_multicast
                            && existing_src != src
                            && cooldown_elapsed(sess.last_dup_sm_forward_ns, now_ns)
                        {
                            if let (Some(rep), Some(sm_c), Some(ctrl_c)) = (
                                sess.pending_peers.get(&existing_src).cloned(),
                                sess.pending_sm_ciphers.get(&(peer_fp, existing_src)).cloned(),
                                sess.pending_tx_ctrl_ciphers
                                    .get(&(peer_fp, existing_src))
                                    .cloned(),
                            ) {
                                if sess.insert_peer_material_alias(
                                    peer_fp,
                                    src,
                                    rep,
                                    sm_c,
                                    ctrl_c,
                                    now_ns,
                                ) {
                                    sess.last_dup_sm_forward_ns = Some(now_ns);
                                    accepted_any = true;
                                }
                            }
                        }
                        continue;
                    }
                }

                let is_unicast_rekey = !sess.is_shared
                    && sess.cipher.is_some()
                    && sess.unicast_peer_eph_fp != Some(peer_eph_fp);

                jobs.push(SenderDeriveJob {
                    skey: *skey,
                    is_shared: sess.is_shared,
                    shared_stream_secret: sess.shared_stream_secret.clone(),
                    expected_tx_ec: sess.tx_ec.as_ref().map(Arc::clone),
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
                let (ec, nonce) = SenderSessionState::generate_ephemeral_for_mode(mode);
                Some((ec.map(Arc::new), nonce))
            } else {
                None
            };
            let (cand_ec, cand_nonce) = match &pending_rotation {
                Some((ec, nonce)) => (ec.as_deref(), nonce),
                None => (job.expected_tx_ec.as_deref(), &job.expected_init_nonce),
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
            if !self.trusted_snapshot().contains_key(&peer_fp) {
                drop(ss);
                self.record_auth_failure(PeerAuthFailure::UnknownKey, true);
                return Ok(IncomingIntoDecision::Drop { reply: None });
            }
            for (job, pending_rotation, derived) in results {
                let Some(sess) = ss.get_mut(&job.skey) else {
                    continue;
                };
                if !is_elicitation
                    && !hs
                        .init_nonce
                        .is_some_and(|n| n == sess.init_nonce || sess.prev_init_nonce == Some(n))
                {
                    continue;
                }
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
                    if sess.cipher.is_some() && sess.unicast_peer_eph_fp == Some(peer_eph_fp) {
                        continue;
                    }
                } else if sess.is_peer_eph_confirmed(&peer_fp, &peer_eph_fp) {
                    continue;
                } else if let Some(existing_src) =
                    sess.find_pending_src_for_eph(&peer_fp, &peer_eph_fp)
                {
                    if !transport.is_multicast
                        && existing_src != src
                        && cooldown_elapsed(sess.last_dup_sm_forward_ns, now_ns)
                    {
                        if let (Some(rep), Some(sm_c), Some(ctrl_c)) = (
                            sess.pending_peers.get(&existing_src).cloned(),
                            sess.pending_sm_ciphers.get(&(peer_fp, existing_src)).cloned(),
                            sess.pending_tx_ctrl_ciphers
                                .get(&(peer_fp, existing_src))
                                .cloned(),
                        ) {
                            if sess.insert_peer_material_alias(
                                peer_fp,
                                src,
                                rep,
                                sm_c,
                                ctrl_c,
                                now_ns,
                            ) {
                                sess.last_dup_sm_forward_ns = Some(now_ns);
                                accepted_any = true;
                            }
                        }
                    }
                    continue;
                }
                if !opt_arc_ptr_eq(&sess.tx_ec, &job.expected_tx_ec)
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
                    sess.unicast_last_hs = Some(hs.clone());
                    sess.cipher = derived.unicast_cipher;
                    sess.rekey_in_progress.store(false, Ordering::Release);
                    sess.rekey_started_ns = None;
                    sess.latest_peer = Some(reply.clone());
                }
                sess.insert_peer_material(
                    peer_fp,
                    src,
                    reply,
                    derived.sm_cipher,
                    derived.tx_ctrl_cipher,
                    transport.is_multicast,
                    now_ns,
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
                if packet.len() != NAK_HEADER_LENGTH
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
            HDR_TYPE_RTTM | HDR_TYPE_ERR | HDR_TYPE_RSP_SETUP => {
                let htype = frame_type(ab, 0);
                self.encode_outgoing_ctrl_frame(ab, htype, false, packet, out, |session_id, stream_id| {
                    let key = EndpointSessionKey {
                        endpoint_id: transport.endpoint_id,
                        session_id,
                        stream_id,
                    };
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
                })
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
            HDR_TYPE_RTTM | HDR_TYPE_ERR | HDR_TYPE_RSP_SETUP => {
                let Some((bounds, peer_fp, session_id, stream_id)) =
                    self.parse_incoming_ctrl_frame(ab, htype, true, packet)
                else {
                    self.counters.discards_non_ats.increment();
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                };
                let key = EndpointSessionKey {
                    endpoint_id: transport.endpoint_id,
                    session_id,
                    stream_id,
                };
                let (cur_ctrl, prev_ctrl) = {
                    let rx_read = self
                        .receiver_sessions
                        .read()
                        .expect("receiver_sessions poisoned");
                    let Some(s) = rx_read.get(&key) else {
                        return Ok(IncomingIntoDecision::Drop { reply: None });
                    };
                    if s.peer_fp != Some(peer_fp) {
                        self.counters.aead_errors.increment();
                        return Ok(IncomingIntoDecision::Drop { reply: None });
                    }
                    let cur = s.tx_ctrl_cipher.as_ref().map(Arc::clone);
                    let prev = s
                        .prev_tx_ctrl_cipher
                        .as_ref()
                        .filter(|(_, ts)| now_ns.saturating_sub(*ts) <= RETIRED_CIPHER_GRACE_NS)
                        .map(|(c, _)| Arc::clone(c));
                    (cur, prev)
                };
                if let Some(c) = cur_ctrl {
                    if decode_ats_ctrl_frame_into(
                        &c,
                        &peer_fp,
                        htype,
                        bounds.min_len,
                        bounds.max_len,
                        bounds.aad_label,
                        packet,
                        out,
                    ) {
                        return Ok(IncomingIntoDecision::Replaced);
                    }
                }
                if let Some(prev_c) = prev_ctrl {
                    if decode_ats_ctrl_frame_into(
                        &prev_c,
                        &peer_fp,
                        htype,
                        bounds.min_len,
                        bounds.max_len,
                        bounds.aad_label,
                        packet,
                        out,
                    ) {
                        return Ok(IncomingIntoDecision::Replaced);
                    }
                }
                self.counters.aead_errors.increment();
                Ok(IncomingIntoDecision::Drop { reply: None })
            }
            HDR_TYPE_ATS_SETUP => {
                if packet.len() < SETUP_HEADER_LENGTH {
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }
                let flen = frame_length(ab, 0) as usize;
                if flen < SETUP_HEADER_LENGTH || flen != packet.len() {
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }
                let Some(setup) = SetupFrame::decode(packet) else {
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                };
                let Some(hs) = AtsHeaderSet::decode(&packet[SETUP_HEADER_LENGTH..flen]) else {
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                };
                if hs.rsa_key_id.is_none() {
                    if self.allow_untrusted_auth(now_ns) {
                        self.record_auth_failure(PeerAuthFailure::UnknownKey, false);
                    }
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }
                if !validate_signed_headers(self.config.mode, &hs, true) {
                    if self.allow_untrusted_auth(now_ns) {
                        self.record_auth_failure(PeerAuthFailure::BadSignature, false);
                    }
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

                let trusted = self.trusted_snapshot();
                let key_id = match precheck_trusted_peer_headers(self.config.mode, &trusted, &hs) {
                    Ok(id) => id,
                    Err(fail) => {
                        if self.allow_untrusted_auth(now_ns) {
                            self.record_auth_failure(fail, false);
                        }
                        return Ok(IncomingIntoDecision::Drop { reply: None });
                    }
                };
                if !self
                    .auth_rate_limiter
                    .lock()
                    .expect("auth_rate_limiter poisoned")
                    .allow_trusted(key_id, src.ip(), now_ns)
                {
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }

                // Authenticate sender certificate/signature outside all locks.
                let setup_hdr_bytes = canonical_setup_fields(&setup);
                let peer_fp = match authenticate_peer_headers_cached(
                    self.config.mode,
                    &trusted,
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
                    snap_used_pending_eph,
                ) = {
                    type EphemeralPair = (
                        Option<Arc<P384Ephemeral>>,
                        Option<Arc<MlKem1024Ephemeral>>,
                    );
                    let mut pre_session: Option<ReceiverSessionState> = None;
                    let mut pre_rotation: Option<EphemeralPair> = None;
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
                        if let Some(pinned) = sess.peer_fp {
                            if pinned != peer_fp {
                                drop(rx_map);
                                self.counters.unicast_rekeying_rsa_key_mismatch.increment();
                                return Ok(IncomingIntoDecision::Drop { reply: None });
                            }
                        }
                        if !sess.is_shared
                            && sess.last_sender_eph_fp != Some(sender_eph_fp)
                            && sess.seen_sender_eph_fps.contains(&sender_eph_fp)
                        {
                            return Ok(IncomingIntoDecision::Drop { reply: None });
                        }

                        let is_candidate_epoch =
                            sess.cipher.is_some() && sess.last_sender_eph_fp != Some(sender_eph_fp);
                        if !is_candidate_epoch && sess.last_seen_sender_nonce != hs.init_nonce {
                            sess.last_seen_sender_nonce = hs.init_nonce;
                            sess.cached_sm_sig = None;
                        }

                        let elicit_matches = sess.pending_elicit_sender_fp == Some(sender_eph_fp);
                        let sent_pub_flag = if is_candidate_epoch && elicit_matches {
                            sess.pending_sent_public_key.load(Ordering::Acquire)
                        } else {
                            sess.sent_public_key.load(Ordering::Acquire)
                        };
                        let pre_elicit_pqc =
                            has_key_payload && hs.key_agreement.uses_pqc() && !sent_pub_flag;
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
                                        let ec = (mode != AtsSecurityMode::Cnsa2)
                                            .then(|| Arc::new(P384Ephemeral::generate()));
                                        let kem = (mode != AtsSecurityMode::Classical)
                                            .then(|| Arc::new(MlKem1024Ephemeral::generate()));
                                        pre_rotation = Some((ec, kem));
                                        continue;
                                    };
                                    sess.pending_rx_ec = new_ec;
                                    sess.pending_rx_kem = new_kem;
                                    sess.pending_sent_public_key = Arc::new(AtomicBool::new(false));
                                }
                                sess.rejected_pq_ct_fp = None;
                                sess.pending_elicit_sender_fp = Some(sender_eph_fp);
                            }
                            if pre_elicit_pqc {
                                sess.rejected_pq_ct_fp = pq_ct_fp;
                            }
                            let prepared = self.maybe_prepare_elicitation(
                                sess,
                                setup.session_id,
                                setup.stream_id,
                                hs.init_nonce,
                                false,
                                now_ns,
                            )?;
                            drop(rx_map);
                            let reply = match prepared {
                                Some(p) => {
                                    Some((control_addr, self.finish_and_cache_sm(key, p)?))
                                }
                                None => None,
                            };
                            return Ok(IncomingIntoDecision::Drop { reply });
                        }

                        if is_candidate_epoch
                            && sess.pending_sent_public_key.load(Ordering::Acquire)
                        {
                            break (
                                sess.pending_rx_ec.as_ref().map(Arc::clone),
                                sess.pending_rx_kem.as_ref().map(Arc::clone),
                                sess.is_shared,
                                sess.last_sender_eph_fp,
                                sess.cipher.is_some(),
                                true,
                            );
                        }
                        break (
                            sess.rx_ec.as_ref().map(Arc::clone),
                            sess.rx_kem.as_ref().map(Arc::clone),
                            sess.is_shared,
                            sess.last_sender_eph_fp,
                            sess.cipher.is_some(),
                            false,
                        );
                    }
                };

                // Derive session cipher unlocked using the snapshotted immutable ephemeral keys.
                let rx_derived_opt = receiver_derive_material(
                    &peer_fp,
                    &self.local_fp,
                    setup.session_id,
                    setup.stream_id,
                    snap_rx_ec.as_deref(),
                    snap_rx_kem.as_deref(),
                    &hs,
                );

                let Some((new_cipher, new_sm_cipher, new_tx_ctrl_cipher)) = rx_derived_opt else {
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
                        self.maybe_prepare_elicitation(
                            sess,
                            setup.session_id,
                            setup.stream_id,
                            hs.init_nonce,
                            true,
                            now_ns,
                        )?
                    };
                    let reply = match prepared {
                        Some(p) => Some((control_addr, self.finish_and_cache_sm(key, p)?)),
                        None => None,
                    };
                    return Ok(IncomingIntoDecision::Drop { reply });
                };

                let mut forward_setup = true;
                {
                    let mut rx_map = self
                        .receiver_sessions
                        .write()
                        .expect("receiver_sessions poisoned");
                    if !self.trusted_snapshot().contains_key(&peer_fp) {
                        drop(rx_map);
                        self.record_auth_failure(PeerAuthFailure::UnknownKey, false);
                        return Ok(IncomingIntoDecision::Drop { reply: None });
                    }
                    let Some(sess) = rx_map.get_mut(&key) else {
                        return Ok(IncomingIntoDecision::Drop { reply: None });
                    };
                    if sess.peer_fp.is_some_and(|p| p != peer_fp) {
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
                    let (cur_ec, cur_kem) = if snap_used_pending_eph {
                        (&sess.pending_rx_ec, &sess.pending_rx_kem)
                    } else {
                        (&sess.rx_ec, &sess.rx_kem)
                    };
                    if !opt_arc_ptr_eq(cur_ec, &snap_rx_ec)
                        || !opt_arc_ptr_eq(cur_kem, &snap_rx_kem)
                        || sess.last_sender_eph_fp != snap_last_sender_eph_fp
                        || sess.cipher.is_some() != snap_cipher_present
                    {
                        return Ok(IncomingIntoDecision::Drop { reply: None });
                    }
                    if sess.cipher.is_none() {
                        sess.cipher = Some(new_cipher);
                        sess.sm_cipher = Some(new_sm_cipher);
                        sess.tx_ctrl_cipher = Some(new_tx_ctrl_cipher);
                        sess.peer_confirmed = Arc::new(AtomicBool::new(is_shared));
                        sess.peer_fp = Some(peer_fp);
                        sess.last_sender_eph_fp = Some(sender_eph_fp);
                        sess.last_setup_digest = Some(digest);
                        sess.pending_elicit_sender_fp = None;
                        sess.rejected_pq_ct_fp = None;
                    } else if sess.last_sender_eph_fp != Some(sender_eph_fp) {
                        // Stage candidate cipher until AEAD confirmation on HDR_TYPE_ATS_DATA.
                        sess.pending_candidate = Some(PendingReceiverCandidate {
                            cipher: new_cipher,
                            sm_cipher: new_sm_cipher,
                            tx_ctrl_cipher: new_tx_ctrl_cipher,
                            peer_fp,
                            sender_eph_fp,
                            setup_digest: digest,
                            init_nonce: hs.init_nonce,
                            rx_ec: snap_rx_ec,
                            rx_kem: snap_rx_kem,
                            used_pending_ephemeral: snap_used_pending_eph,
                        });
                        forward_setup = false;
                    } else if sess.pending_elicit_sender_fp == Some(sender_eph_fp) {
                        sess.sm_cipher = Some(new_sm_cipher);
                        sess.tx_ctrl_cipher = Some(new_tx_ctrl_cipher);
                        sess.last_setup_digest = Some(digest);
                        sess.pending_elicit_sender_fp = None;
                        sess.rejected_pq_ct_fp = None;
                    }
                }

                if !forward_setup {
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }
                let _ = decode_plain_setup_from_ats_into(packet, out);
                Ok(IncomingIntoDecision::Replaced)
            }
            HDR_TYPE_ATS_DATA => {
                if packet.len() < DATA_HEADER_LENGTH {
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }
                let dh = DataHeader::decode(ab, 0);
                // Normative §8 / §11 item 9: wire ATS_DATA must carry zeroed term_offset, CURRENT_VERSION, and exact frame_length.
                if frame_version(ab, 0) != CURRENT_VERSION
                    || dh.term_offset != 0
                    || dh.frame_length as usize != packet.len()
                {
                    self.counters.aead_errors.increment();
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                }
                let key = EndpointSessionKey {
                    endpoint_id: transport.endpoint_id,
                    session_id: dh.session_id,
                    stream_id: dh.stream_id,
                };

                // Drop unestablished ATS_DATA silently (no session allocation, keygen, or SM reflection).
                let (cipher_and_confirmed, pending_snap, prev_cipher_opt) = {
                    let rx_read = self
                        .receiver_sessions
                        .read()
                        .expect("receiver_sessions poisoned");
                    let Some(s) = rx_read.get(&key) else {
                        return Ok(IncomingIntoDecision::Drop { reply: None });
                    };
                    let active = s
                        .cipher
                        .as_ref()
                        .map(|c| (Arc::clone(c), Arc::clone(&s.peer_confirmed)));
                    let pend = s.pending_candidate.as_ref().map(|p| {
                        (
                            Arc::clone(&p.cipher),
                            p.sender_eph_fp,
                            p.setup_digest,
                        )
                    });
                    let prev = s
                        .prev_cipher
                        .as_ref()
                        .filter(|(_, ts)| now_ns.saturating_sub(*ts) <= RETIRED_CIPHER_GRACE_NS)
                        .map(|(c, _)| Arc::clone(c));
                    (active, pend, prev)
                };

                let Some((cipher, peer_confirmed)) = cipher_and_confirmed else {
                    return Ok(IncomingIntoDecision::Drop { reply: None });
                };

                let validate_inner = |pt: &[u8]| -> bool {
                    if pt.len() < DATA_HEADER_LENGTH {
                        return false;
                    }
                    let inner_ab = unsafe { AtomicBuffer::from_slice(pt) };
                    let inner_type = frame_type(inner_ab, 0);
                    if inner_type != HDR_TYPE_DATA && inner_type != HDR_TYPE_PAD {
                        return false;
                    }
                    if frame_version(inner_ab, 0) != CURRENT_VERSION
                        || frame_flags(inner_ab, 0) != dh.flags
                    {
                        return false;
                    }
                    let inner_flen = frame_length(inner_ab, 0);
                    if (inner_flen != 0 || pt.len() != DATA_HEADER_LENGTH)
                        && (inner_flen < DATA_HEADER_LENGTH as i32
                            || (inner_flen as usize) > pt.len())
                    {
                        return false;
                    }
                    let inner_dh = DataHeader::decode(inner_ab, 0);
                    inner_dh.session_id == dh.session_id && inner_dh.stream_id == dh.stream_id
                };

                let aad = &packet[..DATA_HEADER_LENGTH];
                let body = &packet[DATA_HEADER_LENGTH..];
                let decrypted = if cipher.decrypt_datagram_checked_into(aad, body, out, validate_inner) {
                    if !peer_confirmed.load(Ordering::Relaxed) {
                        peer_confirmed.store(true, Ordering::Release);
                    }
                    true
                } else if pending_snap.as_ref().is_some_and(|(cand_cipher, _, _)| {
                    cand_cipher.decrypt_datagram_checked_into(aad, body, out, validate_inner)
                }) {
                    let (_, cand_eph_fp, cand_digest) = pending_snap.unwrap();
                    self.promote_pending_candidate(key, cand_eph_fp, cand_digest, now_ns);
                    true
                } else {
                    prev_cipher_opt
                        .is_some_and(|prev| prev.decrypt_datagram_checked_into(aad, body, out, validate_inner))
                };
                if !decrypted {
                    out.zeroize();
                    out.clear();
                    self.counters.aead_errors.increment();
                    return Ok(IncomingIntoDecision::Drop { reply: None });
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

    fn needs_setup(&self, transport: &TransportMetadata, session_id: i32, stream_id: i32) -> bool {
        if !transport.ats_enabled || transport.kind != InterceptorEndpointKind::Send {
            return false;
        }
        let key = EndpointSessionKey {
            endpoint_id: transport.endpoint_id,
            session_id,
            stream_id,
        };
        let ss = self.sender_sessions.read().expect("sender_sessions poisoned");
        ss.get(&key).is_some_and(|sess| {
            sess.setup_urgent.load(Ordering::Acquire)
                || sess.rekey_requested.load(Ordering::Acquire)
                || sess.rekey_in_progress.load(Ordering::Acquire)
                || (sess.is_shared && !sess.pending_mcast_peers.is_empty())
        })
    }

    fn needs_urgent_setup(
        &self,
        transport: &TransportMetadata,
        session_id: i32,
        stream_id: i32,
    ) -> bool {
        if !transport.ats_enabled || transport.kind != InterceptorEndpointKind::Send {
            return false;
        }
        let key = EndpointSessionKey {
            endpoint_id: transport.endpoint_id,
            session_id,
            stream_id,
        };
        let ss = self.sender_sessions.read().expect("sender_sessions poisoned");
        ss.get(&key)
            .is_some_and(|sess| sess.setup_urgent.load(Ordering::Acquire))
    }

    fn on_destination_removed(&self, transport: &TransportMetadata, destination: SocketAddr) {
        if !transport.ats_enabled {
            return;
        }
        {
            let mut ss = self.sender_sessions.write().expect("sender_sessions poisoned");
            for (k, sess) in ss.iter_mut() {
                if k.endpoint_id == transport.endpoint_id {
                    sess.remove_destination(destination);
                }
            }
        }
        {
            let mut pe = self
                .pending_elicitations
                .lock()
                .expect("pending_elicitations poisoned");
            pe.retain(|(eid, _, dst), _| !(*eid == transport.endpoint_id && *dst == destination));
        }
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
                            candidate = Some(SenderSessionState::new_for_mode(
                                is_shared,
                                self.config.mode,
                                initial_term_id,
                            ));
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
            )
            .unwrap(),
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
            .unwrap()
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
                saved_ec = s.rx_ec.replace(Arc::new(P384Ephemeral::generate()));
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
            s.rx_ec = Some(Arc::new(P384Ephemeral::generate()));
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

    #[test]
    fn unicast_signed_sm_replay_from_spoofed_src_preserves_active_cipher() {
        let tx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40001);
        let rx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40002);
        let tx_meta = test_meta(1, InterceptorEndpointKind::Send, false);
        let rx_meta = test_meta(2, InterceptorEndpointKind::Receive, false);
        let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_rx = IdentityPrivateKey::generate_ml_dsa_87();
        let cfg_tx = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_tx.clone(), vec![sk_rx.public_key()]).unwrap();
        let cfg_rx = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx, vec![sk_tx.public_key()]).unwrap();
        let (_m3, _v3, mut cm3) = test_counters_manager();
        let (_m4, _v4, mut cm4) = test_counters_manager();
        let tx_h = AtsChannelInterceptor::load(cfg_tx, &mut cm3).unwrap();
        let rx_h = AtsChannelInterceptor::load(cfg_rx, &mut cm4).unwrap();

        let setup = make_setup(7, 1001, 1);
        let setup1 = match tx_h.on_outgoing(&tx_meta, rx_addr, &setup, 100_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected setup1: {other:?}"),
        };
        let captured_signed_sm = match rx_h.on_incoming(&rx_meta, tx_addr, &setup1, 101_000_000).unwrap() {
            IncomingDecision::Drop { reply: Some((_, r)) } => r,
            other => panic!("expected elicitation SM: {other:?}"),
        };
        let _ = tx_h.on_incoming(&tx_meta, rx_addr, &captured_signed_sm, 102_000_000).unwrap();
        let setup2 = match tx_h.on_outgoing(&tx_meta, rx_addr, &setup, 103_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected setup2: {other:?}"),
        };
        let _ = rx_h.on_incoming(&rx_meta, tx_addr, &setup2, 104_000_000).unwrap();

        let spoofed_src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 49999);
        // Replay captured_signed_sm from spoofed_src BEFORE tx sends data: must NOT overwrite active cipher
        // once cipher is already derived for this peer_eph_fp.
        let replay_res = tx_h.on_incoming(&tx_meta, spoofed_src, &captured_signed_sm, 150_000_000).unwrap();
        assert!(matches!(replay_res, IncomingDecision::Drop { reply: None } | IncomingDecision::Replace(_)));

        let post_replay_data = make_data(7, 1001, 1, b"still-decrypts");
        let ats_d = match tx_h.on_outgoing(&tx_meta, rx_addr, &post_replay_data, 151_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected ATS_DATA: {other:?}"),
        };
        assert!(matches!(
            rx_h.on_incoming(&rx_meta, tx_addr, &ats_d, 152_000_000).unwrap(),
            IncomingDecision::Replace(p) if p[..] == post_replay_data[..]
        ));
    }

    #[test]
    fn rejects_inapplicable_tlvs_and_keeps_cooldown_monotonic() {
        use aeron_common::ats::{CipherSuite, KeyAgreementType};

        // 1. Cnsa2 rejects ec_key presence.
        let mut hs = AtsHeaderSet::new(CipherSuite::Aes256GcmSha384, KeyAgreementType::MlKem1024);
        hs.rsa_key_id = Some([0x11; ATS_KEY_FINGERPRINT_LEN]);
        hs.pq_identity_key = Some(vec![1; 32]);
        hs.pq_sig = Some(vec![2; 64]);
        hs.init_nonce = Some([3; ATS_INIT_NONCE_LEN]);
        hs.pq_ct = Some(vec![4; 1568]);
        assert!(validate_signed_headers(AtsSecurityMode::Cnsa2, &hs, true));
        hs.ec_key = Some(vec![5; 97]);
        assert!(!validate_signed_headers(AtsSecurityMode::Cnsa2, &hs, true));

        // 2. Hybrid rejects pq_key on ATS_SETUP (sender->receiver) and pq_ct on ATS_SM.
        let mut hs_h = AtsHeaderSet::new(
            CipherSuite::Aes256GcmSha384,
            KeyAgreementType::HybridSecP384r1MlKem1024,
        );
        hs_h.rsa_key_id = Some([0x11; ATS_KEY_FINGERPRINT_LEN]);
        hs_h.pq_identity_key = Some(vec![1; 32]);
        hs_h.pq_sig = Some(vec![2; 64]);
        hs_h.ec_key = Some(vec![3; 97]);
        hs_h.init_nonce = Some([4; ATS_INIT_NONCE_LEN]);
        assert!(validate_signed_headers(AtsSecurityMode::Hybrid, &hs_h, true));
        hs_h.pq_key = Some(vec![9; 1568]);
        assert!(!validate_signed_headers(AtsSecurityMode::Hybrid, &hs_h, true));
        hs_h.pq_ct = Some(vec![8; 1568]);
        assert!(!validate_signed_headers(AtsSecurityMode::Hybrid, &hs_h, false));

        // 3. Compact SM rejects unexpected TLVs.
        let mut compact = AtsHeaderSet::new(
            CipherSuite::Aes256GcmSha384,
            KeyAgreementType::HybridSecP384r1MlKem1024,
        );
        compact.rsa_key_id = Some([7; ATS_KEY_FINGERPRINT_LEN]);
        compact.sm_tag = Some([8; aeron_common::ats::ATS_SM_TAG_LEN]);
        assert!(validate_compact_sm_headers(&compact));
        compact.ec_key = Some(vec![1; 97]);
        assert!(!validate_compact_sm_headers(&compact));

        // 4. First elicitation succeeds at now_ns == 0 and back-to-back elicitation is rate-limited.
        let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_rx = IdentityPrivateKey::generate_ml_dsa_87();
        let cfg_tx = AtsConfig::from_keys(AtsSecurityMode::Cnsa2, sk_tx.clone(), vec![sk_rx.public_key()]).unwrap();
        let cfg_rx = AtsConfig::from_keys(AtsSecurityMode::Cnsa2, sk_rx, vec![sk_tx.public_key()]).unwrap();
        let (_m1, _v1, mut cm1) = test_counters_manager();
        let (_m2, _v2, mut cm2) = test_counters_manager();
        let tx = AtsChannelInterceptor::load(cfg_tx, &mut cm1).unwrap();
        let rx = AtsChannelInterceptor::load(cfg_rx, &mut cm2).unwrap();
        let tx_meta = test_meta(1, InterceptorEndpointKind::Send, false);
        let rx_meta = test_meta(2, InterceptorEndpointKind::Receive, false);
        let tx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40001);
        let rx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40002);

        let setup = make_setup(7, 1001, 1);
        let s1 = match tx.on_outgoing(&tx_meta, rx_addr, &setup, 0).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected setup1: {other:?}"),
        };
        assert!(matches!(
            rx.on_incoming(&rx_meta, tx_addr, &s1, 0).unwrap(),
            IncomingDecision::Drop { reply: Some(_) }
        ));
        assert!(matches!(
            rx.on_incoming(&rx_meta, tx_addr, &s1, 1_000).unwrap(),
            IncomingDecision::Drop { reply: None }
        ));
    }

    #[test]
    fn inner_validation_seq_cap_salt_pin_rekey_and_hygiene() {
        use crate::crypto::{MAX_AES_GCM_RECORDS_PER_KEY, SOFT_REKEY_AES_GCM_RECORDS};
        use aeron_common::ats::CipherSuite;

        // ML-KEM-1024 rejects out-of-range polynomial coefficient (>= 3329).
        assert!(MlKem1024Ephemeral::encapsulate(&[0xFFu8; 1568]).is_err());

        // encode_ats_data_datagram_into rejects < MIN_HEADER_LENGTH.
        let cipher = SessionCipher::new(CipherSuite::Aes256GcmSha384, Zeroizing::new([0x22; 32]));
        let mut scratch = Vec::new();
        assert!(encode_ats_data_datagram_into(&cipher, 7, 1001, 1, &[0u8; 4], &mut scratch).is_err());

        // Cnsa2 does not generate P-384 ephemerals.
        let sender_cnsa2 = SenderSessionState::new_for_mode(false, AtsSecurityMode::Cnsa2, 1);
        assert!(sender_cnsa2.tx_ec.is_none());
        let recv_cnsa2 = ReceiverSessionState::new(false, AtsSecurityMode::Cnsa2, 0);
        assert!(recv_cnsa2.rx_ec.is_none());

        // Inner SETUP/cross-session rejected & zeroized; salt pinned; replay cleared.
        let data_ok = make_data(7, 1001, 1, b"ok");
        let aad = vec![0u8; DATA_HEADER_LENGTH];
        let mut dgram = Vec::new();
        encode_ats_data_datagram_into(&cipher, 7, 1001, 1, &data_ok, &mut dgram).unwrap();

        let rx_cipher = SessionCipher::new(CipherSuite::Aes256GcmSha384, Zeroizing::new([0x22; 32]));
        let mut out = Vec::new();
        assert!(rx_cipher.decrypt_datagram_checked_into(&dgram[..DATA_HEADER_LENGTH], &dgram[DATA_HEADER_LENGTH..], &mut out, |_| true));
        assert!(!rx_cipher.decrypt_datagram_checked_into(&dgram[..DATA_HEADER_LENGTH], &dgram[DATA_HEADER_LENGTH..], &mut out, |_| true));
        assert!(out.is_empty());

        let tx2_cipher = SessionCipher::new(CipherSuite::Aes256GcmSha384, Zeroizing::new([0x22; 32]));
        let mut dgram_diff_salt = Vec::new();
        encode_ats_data_datagram_into(&tx2_cipher, 7, 1001, 1, &data_ok, &mut dgram_diff_salt).unwrap();
        if dgram_diff_salt[DATA_HEADER_LENGTH..DATA_HEADER_LENGTH + 4] != dgram[DATA_HEADER_LENGTH..DATA_HEADER_LENGTH + 4] {
            assert!(!rx_cipher.decrypt_datagram_checked_into(&dgram_diff_salt[..DATA_HEADER_LENGTH], &dgram_diff_salt[DATA_HEADER_LENGTH..], &mut out, |_| true));
        }

        // Proactive rekey watermark via set_tx_counter_for_test.
        assert!(!cipher.needs_rekey());
        cipher.set_tx_counter_for_test(SOFT_REKEY_AES_GCM_RECORDS);
        assert!(cipher.needs_rekey());
        cipher.set_tx_counter_for_test(MAX_AES_GCM_RECORDS_PER_KEY);
        assert!(cipher.encrypt_in_place_into(&aad, &data_ok, &mut scratch).is_err());

        // Full interceptor path: inner SETUP or wrong session/stream inside ATS_DATA is dropped.
        let ((_m1, _v1), (_m2, _v2), tx, rx, tx_meta, rx_meta, tx_addr, rx_addr) =
            perform_unicast_handshake(AtsSecurityMode::Cnsa2);
        let setup_inner = make_setup(7, 1001, 1);
        let sender_c = Arc::clone(
            tx.sender_sessions
                .read()
                .unwrap()
                .get(&EndpointSessionKey {
                    endpoint_id: 1,
                    session_id: 7,
                    stream_id: 1001,
                })
                .unwrap()
                .cipher
                .as_ref()
                .unwrap(),
        );
        let mut bad_inner = Vec::new();
        encode_ats_data_datagram_into(&sender_c, 7, 1001, 1, &setup_inner, &mut bad_inner).unwrap();
        assert!(matches!(
            rx.on_incoming(&rx_meta, tx_addr, &bad_inner, 200_000_000).unwrap(),
            IncomingDecision::Drop { reply: None }
        ));
        let cross_sess_inner = make_data(9999, 8888, 1, b"hijack");
        encode_ats_data_datagram_into(&sender_c, 7, 1001, 1, &cross_sess_inner, &mut bad_inner).unwrap();
        assert!(matches!(
            rx.on_incoming(&rx_meta, tx_addr, &bad_inner, 201_000_000).unwrap(),
            IncomingDecision::Drop { reply: None }
        ));
        let good_data = make_data(7, 1001, 1, b"valid-after-drops");
        let good_ats = match tx.on_outgoing(&tx_meta, rx_addr, &good_data, 202_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected ATS_DATA: {other:?}"),
        };
        assert!(matches!(
            rx.on_incoming(&rx_meta, tx_addr, &good_ats, 203_000_000).unwrap(),
            IncomingDecision::Replace(p) if p[..] == good_data[..]
        ));
    }

    #[test]
    fn unconfirmed_candidate_setup_is_staged_without_breaking_live_flow() {
        let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_rx = IdentityPrivateKey::generate_ml_dsa_87();
        let cfg_tx = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_tx.clone(), vec![sk_rx.public_key()]).unwrap();
        let cfg_rx = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_rx.clone(), vec![sk_tx.public_key()]).unwrap();
        let cfg_other = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_tx, vec![sk_rx.public_key()]).unwrap();

        let (_m1, _v1, mut cm1) = test_counters_manager();
        let (_m2, _v2, mut cm2) = test_counters_manager();
        let (_m3, _v3, mut cm3) = test_counters_manager();
        let tx = AtsChannelInterceptor::load(cfg_tx, &mut cm1).unwrap();
        let rx = AtsChannelInterceptor::load(cfg_rx, &mut cm2).unwrap();
        let tx_other = AtsChannelInterceptor::load(cfg_other, &mut cm3).unwrap();

        let tx_meta = test_meta(1, InterceptorEndpointKind::Send, false);
        let rx_meta = test_meta(2, InterceptorEndpointKind::Receive, false);
        let other_meta = test_meta(9, InterceptorEndpointKind::Send, false);
        let tx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40001);
        let rx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40002);

        let setup = make_setup(7, 1001, 1);
        let s1 = match tx.on_outgoing(&tx_meta, rx_addr, &setup, 100_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected s1: {other:?}"),
        };
        let elicit = match rx.on_incoming(&rx_meta, tx_addr, &s1, 101_000_000).unwrap() {
            IncomingDecision::Drop { reply: Some((_, r)) } => r,
            other => panic!("expected elicit: {other:?}"),
        };
        let _ = tx.on_incoming(&tx_meta, rx_addr, &elicit, 102_000_000).unwrap();
        let s2 = match tx.on_outgoing(&tx_meta, rx_addr, &setup, 103_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected s2: {other:?}"),
        };
        let _ = rx.on_incoming(&rx_meta, tx_addr, &s2, 104_000_000).unwrap();

        // Cross-endpoint sender using the same trusted identity builds a stale/unconfirmed SETUP.
        let _other_s1 = match tx_other.on_outgoing(&other_meta, rx_addr, &setup, 110_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected other_s1: {other:?}"),
        };
        let _ = tx_other.on_incoming(&other_meta, rx_addr, &elicit, 111_000_000).unwrap();
        let stale_setup = match tx_other.on_outgoing(&other_meta, rx_addr, &setup, 112_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected stale_setup: {other:?}"),
        };
        let _ = rx.on_incoming(&rx_meta, tx_addr, &stale_setup, 113_000_000).unwrap();

        // Live sender's data MUST still decrypt with active cipher (pending_candidate does not clobber).
        let live_data = make_data(7, 1001, 1, b"live-survives-candidate");
        let live_ats = match tx.on_outgoing(&tx_meta, rx_addr, &live_data, 114_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected live_ats: {other:?}"),
        };
        assert!(matches!(
            rx.on_incoming(&rx_meta, tx_addr, &live_ats, 115_000_000).unwrap(),
            IncomingDecision::Replace(p) if p[..] == live_data[..]
        ));
    }

    #[test]
    fn shared_sm_flood_no_prehandshake_pin_and_shared_sender_pinning() {
        let sk_tx1 = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_tx2 = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_rx = IdentityPrivateKey::generate_ml_dsa_87();
        let cfg_tx = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_tx1.clone(), vec![sk_rx.public_key()]).unwrap();
        let cfg_tx2 = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_tx2.clone(), vec![sk_rx.public_key()]).unwrap();
        let cfg_rx = AtsConfig::from_keys(
            AtsSecurityMode::Hybrid,
            sk_rx,
            vec![sk_tx1.public_key(), sk_tx2.public_key()],
        )
        .unwrap();

        let (_m1, _v1, mut cm1) = test_counters_manager();
        let (_m2, _v2, mut cm2) = test_counters_manager();
        let (_m3, _v3, mut cm3) = test_counters_manager();
        let tx = AtsChannelInterceptor::load(cfg_tx, &mut cm1).unwrap();
        let rx = AtsChannelInterceptor::load(cfg_rx, &mut cm2).unwrap();
        let tx2 = AtsChannelInterceptor::load(cfg_tx2, &mut cm3).unwrap();

        let s_meta = test_meta(10, InterceptorEndpointKind::Send, true);
        let r_meta = test_meta(11, InterceptorEndpointKind::Receive, true);
        let mcast_group = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 1, 10)), 40404);
        let s_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41001);
        let r_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41002);

        let setup = make_setup(55, 2002, 1);
        let init_setup = match tx.on_outgoing(&s_meta, mcast_group, &setup, 100_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected mcast setup: {other:?}"),
        };
        let signed_sm = match rx.on_incoming(&r_meta, s_addr, &init_setup, 101_000_000).unwrap() {
            IncomingDecision::Drop { reply: Some((_, p)) } => p,
            other => panic!("expected mcast elicit sm: {other:?}"),
        };
        assert!(matches!(
            tx.on_incoming(&s_meta, r_addr, &signed_sm, 102_000_000).unwrap(),
            IncomingDecision::Replace(_)
        ));
        let wrapped_setup = match tx.on_outgoing(&s_meta, mcast_group, &setup, 103_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected wrapped mcast setup: {other:?}"),
        };
        assert!(matches!(
            rx.on_incoming(&r_meta, s_addr, &wrapped_setup, 104_000_000).unwrap(),
            IncomingDecision::Replace(_)
        ));

        // Shared receiver pins sender_fp; different trusted key `tx2` cannot hijack (55, 2002).
        let hijack_setup = match tx2.on_outgoing(&s_meta, mcast_group, &setup, 104_500_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected tx2 mcast setup: {other:?}"),
        };
        assert!(matches!(
            rx.on_incoming(&r_meta, s_addr, &hijack_setup, 104_600_000).unwrap(),
            IncomingDecision::Drop { reply: None }
        ));

        // Compact SM confirms `rx` into `peer_sm_ciphers`.
        let sm_plain = make_sm(0, 55, 2002, 65536, 99, None);
        let compact_sm = match rx.on_outgoing(&r_meta, s_addr, &sm_plain, 105_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected compact SM: {other:?}"),
        };
        assert!(matches!(
            tx.on_incoming(&s_meta, r_addr, &compact_sm, 106_000_000).unwrap(),
            IncomingDecision::Replace(_)
        ));

        // 1,050 spoofed source signed-SM replays neither evict confirmed rx nor bloat pending_sm_ciphers.
        for i in 0..1050u16 {
            let spoof = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000 + i);
            let _ = tx.on_incoming(&s_meta, spoof, &signed_sm, 107_000_000 + i as i64).unwrap();
        }
        let compact_sm2 = match rx.on_outgoing(&r_meta, s_addr, &sm_plain, 108_500_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected compact_sm2: {other:?}"),
        };
        assert!(matches!(
            tx.on_incoming(&s_meta, r_addr, &compact_sm2, 109_000_000).unwrap(),
            IncomingDecision::Replace(_)
        ));

        // Unicast pre-handshake elicitation (session_id=0) from rx1 does NOT pin unicast_peer_fp.
        let sk_u_tx = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_u_rx1 = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_u_rx2 = IdentityPrivateKey::generate_ml_dsa_87();
        let cfg_u_tx = AtsConfig::from_keys(
            AtsSecurityMode::Hybrid,
            sk_u_tx.clone(),
            vec![sk_u_rx1.public_key(), sk_u_rx2.public_key()],
        )
        .unwrap();
        let cfg_u_rx1 =
            AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_u_rx1, vec![sk_u_tx.public_key()])
                .unwrap();
        let cfg_u_rx2 =
            AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_u_rx2, vec![sk_u_tx.public_key()])
                .unwrap();
        let (_mu1, _vu1, mut cmu1) = test_counters_manager();
        let (_mu2, _vu2, mut cmu2) = test_counters_manager();
        let (_mu3, _vu3, mut cmu3) = test_counters_manager();
        let u_tx = AtsChannelInterceptor::load(cfg_u_tx, &mut cmu1).unwrap();
        let u_rx1 = AtsChannelInterceptor::load(cfg_u_rx1, &mut cmu2).unwrap();
        let u_rx2 = AtsChannelInterceptor::load(cfg_u_rx2, &mut cmu3).unwrap();
        let u_s_meta = test_meta(20, InterceptorEndpointKind::Send, false);
        let u_r_meta = test_meta(21, InterceptorEndpointKind::Receive, false);
        let sm_zero = make_sm(SM_SEND_SETUP_FLAG, 0, 1001, 65536, 1, None);
        let elicit_zero = match u_rx1.on_outgoing(&u_r_meta, s_addr, &sm_zero, 200_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected elicit_zero: {other:?}"),
        };
        let _ = u_tx.on_incoming(&u_s_meta, r_addr, &elicit_zero, 201_000_000).unwrap();
        let s1 = match u_tx.on_outgoing(&u_s_meta, r_addr, &make_setup(77, 1001, 1), 202_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected s1: {other:?}"),
        };
        let elicit_rx2 = match u_rx2.on_incoming(&u_r_meta, s_addr, &s1, 203_000_000).unwrap() {
            IncomingDecision::Drop { reply: Some((_, r)) } => r,
            other => panic!("expected rx2 elicit: {other:?}"),
        };
        assert!(matches!(
            u_tx.on_incoming(&u_s_meta, r_addr, &elicit_rx2, 204_000_000).unwrap(),
            IncomingDecision::Replace(_)
        ));
    }

    #[test]
    fn proactive_soft_rekey_cnsa2_and_shared_multicast() {
        use crate::crypto::SOFT_REKEY_AES_GCM_RECORDS;

        // 1. Unicast Cnsa2 soft rekey via needs_setup without livelock.
        let ((_m1, _v1), (_m2, _v2), tx, rx, tx_meta, rx_meta, tx_addr, rx_addr) =
            perform_unicast_handshake(AtsSecurityMode::Cnsa2);

        // Exchange one data packet so rx marks peer_confirmed and establishes live cipher.
        let d1 = make_data(7, 1001, 1, b"before-soft-rekey");
        let e1 = match tx.on_outgoing(&tx_meta, rx_addr, &d1, 200_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected ATS_DATA: {other:?}"),
        };
        assert!(matches!(
            rx.on_incoming(&rx_meta, tx_addr, &e1, 201_000_000).unwrap(),
            IncomingDecision::Replace(p) if p[..] == d1[..]
        ));

        // Force soft threshold crossing on next DATA send.
        {
            let ss = tx.sender_sessions.read().unwrap();
            let sess = ss
                .get(&EndpointSessionKey {
                    endpoint_id: 1,
                    session_id: 7,
                    stream_id: 1001,
                })
                .unwrap();
            sess.cipher
                .as_ref()
                .unwrap()
                .set_tx_counter_for_test(SOFT_REKEY_AES_GCM_RECORDS);
        }
        let d_trig = make_data(7, 1001, 1, b"trigger-soft");
        let _ = tx.on_outgoing(&tx_meta, rx_addr, &d_trig, 202_000_000).unwrap();
        assert!(tx.needs_setup(&tx_meta, 7, 1001));

        // Outgoing SETUP begins proactive rekey; retrying before PROACTIVE_REKEY_RETRY_NS keeps same init_nonce.
        let setup_base = make_setup(7, 1001, 1);
        let s_rot_1 = match tx
            .on_outgoing(&tx_meta, rx_addr, &setup_base, 210_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected rotated SETUP1: {other:?}"),
        };
        assert!(tx.needs_setup(&tx_meta, 7, 1001));
        let s_rot_repeat = match tx
            .on_outgoing(&tx_meta, rx_addr, &setup_base, 220_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected identical rotated SETUP before retry window: {other:?}"),
        };
        assert_eq!(s_rot_1, s_rot_repeat);

        // Receiver responds with elicitation SM carrying pending ML-KEM ek.
        let elicit_sm = match rx
            .on_incoming(&rx_meta, tx_addr, &s_rot_1, 225_000_000)
            .unwrap()
        {
            IncomingDecision::Drop { reply: Some((_, p)) } => p,
            other => panic!("expected rekey elicitation SM: {other:?}"),
        };
        assert!(matches!(
            tx.on_incoming(&tx_meta, rx_addr, &elicit_sm, 226_000_000)
                .unwrap(),
            IncomingDecision::Replace(_)
        ));
        assert!(!tx.needs_setup(&tx_meta, 7, 1001));

        // Sender emits SETUP2 with pq_ct; receiver stages candidate and promotes on next DATA.
        let s_rot_2 = match tx
            .on_outgoing(&tx_meta, rx_addr, &setup_base, 230_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected rotated SETUP2: {other:?}"),
        };
        assert!(matches!(
            rx.on_incoming(&rx_meta, tx_addr, &s_rot_2, 231_000_000)
                .unwrap(),
            IncomingDecision::Drop { reply: None }
        ));
        let d_new = make_data(7, 1001, 1, b"after-soft-rekey");
        let e_new = match tx.on_outgoing(&tx_meta, rx_addr, &d_new, 232_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected encrypted new DATA: {other:?}"),
        };
        assert!(matches!(
            rx.on_incoming(&rx_meta, tx_addr, &e_new, 233_000_000).unwrap(),
            IncomingDecision::Replace(p) if p[..] == d_new[..]
        ));
        assert_eq!(tx.counters().unicast_rekeyings.get(), 1);
        assert_eq!(rx.counters().unicast_rekeyings.get(), 1);

        // 2. Shared multicast soft rekey rotates stream secret across subscriber.
        let sk_m_tx = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_m_rx = IdentityPrivateKey::generate_ml_dsa_87();
        let cfg_m_tx =
            AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_m_tx.clone(), vec![sk_m_rx.public_key()])
                .unwrap();
        let cfg_m_rx =
            AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_m_rx, vec![sk_m_tx.public_key()])
                .unwrap();
        let (_mm1, _mv1, mut mcm1) = test_counters_manager();
        let (_mm2, _mv2, mut mcm2) = test_counters_manager();
        let mtx = AtsChannelInterceptor::load(cfg_m_tx, &mut mcm1).unwrap();
        let mrx = AtsChannelInterceptor::load(cfg_m_rx, &mut mcm2).unwrap();
        let m_tx_meta = test_meta(10, InterceptorEndpointKind::Send, true);
        let m_rx_meta = test_meta(11, InterceptorEndpointKind::Receive, true);
        let m_dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 1, 1)), 40500);
        let sub_src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40501);

        let ms1 = match mtx
            .on_outgoing(&m_tx_meta, m_dst, &make_setup(88, 2002, 1), 100_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected mcast setup1: {other:?}"),
        };
        let m_elicit = match mrx
            .on_incoming(&m_rx_meta, tx_addr, &ms1, 101_000_000)
            .unwrap()
        {
            IncomingDecision::Drop { reply: Some((_, r)) } => r,
            other => panic!("expected mcast elicit: {other:?}"),
        };
        assert!(matches!(
            mtx.on_incoming(&m_tx_meta, sub_src, &m_elicit, 102_000_000)
                .unwrap(),
            IncomingDecision::Replace(_)
        ));
        assert!(mtx.needs_setup(&m_tx_meta, 88, 2002));
        let ms2 = match mtx
            .on_outgoing(&m_tx_meta, m_dst, &make_setup(88, 2002, 1), 103_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected mcast setup2: {other:?}"),
        };
        assert!(matches!(
            mrx.on_incoming(&m_rx_meta, tx_addr, &ms2, 104_000_000)
                .unwrap(),
            IncomingDecision::Replace(_)
        ));
        let m_compact_sm = match mrx
            .on_outgoing(
                &m_rx_meta,
                tx_addr,
                &make_sm(0, 88, 2002, 65536, 1, None),
                104_500_000,
            )
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected mcast compact sm: {other:?}"),
        };
        assert!(matches!(
            mtx.on_incoming(&m_tx_meta, sub_src, &m_compact_sm, 104_800_000)
                .unwrap(),
            IncomingDecision::Replace(_)
        ));
        assert!(!mtx.needs_setup(&m_tx_meta, 88, 2002));

        let old_secret = {
            let ss = mtx.sender_sessions.read().unwrap();
            let sess = ss
                .get(&EndpointSessionKey {
                    endpoint_id: 10,
                    session_id: 88,
                    stream_id: 2002,
                })
                .unwrap();
            sess.cipher
                .as_ref()
                .unwrap()
                .set_tx_counter_for_test(SOFT_REKEY_AES_GCM_RECORDS);
            sess.shared_stream_secret.clone().unwrap()
        };
        let md_trig = make_data(88, 2002, 1, b"mcast-before-rekey");
        let me_trig = match mtx.on_outgoing(&m_tx_meta, m_dst, &md_trig, 105_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected mcast data: {other:?}"),
        };
        assert!(matches!(
            mrx.on_incoming(&m_rx_meta, tx_addr, &me_trig, 106_000_000).unwrap(),
            IncomingDecision::Replace(p) if p[..] == md_trig[..]
        ));
        assert!(mtx.needs_setup(&m_tx_meta, 88, 2002));

        let ms_rot_1 = match mtx
            .on_outgoing(&m_tx_meta, m_dst, &make_setup(88, 2002, 1), 150_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected mcast rotated setup1: {other:?}"),
        };
        let new_secret = mtx
            .sender_sessions
            .read()
            .unwrap()
            .get(&EndpointSessionKey {
                endpoint_id: 10,
                session_id: 88,
                stream_id: 2002,
            })
            .unwrap()
            .shared_stream_secret
            .clone()
            .unwrap();
        assert_ne!(*new_secret, *old_secret);

        let m_rot_elicit = match mrx
            .on_incoming(&m_rx_meta, tx_addr, &ms_rot_1, 151_000_000)
            .unwrap()
        {
            IncomingDecision::Drop { reply: Some((_, r)) } => r,
            other => panic!("expected mcast subscriber re-elicit: {other:?}"),
        };
        assert!(matches!(
            mtx.on_incoming(&m_tx_meta, sub_src, &m_rot_elicit, 152_000_000)
                .unwrap(),
            IncomingDecision::Replace(_)
        ));
        let ms_rot_2 = match mtx
            .on_outgoing(&m_tx_meta, m_dst, &make_setup(88, 2002, 1), 153_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected mcast rotated setup2: {other:?}"),
        };
        assert!(matches!(
            mrx.on_incoming(&m_rx_meta, tx_addr, &ms_rot_2, 154_000_000)
                .unwrap(),
            IncomingDecision::Drop { reply: None }
        ));
        let md_after = make_data(88, 2002, 1, b"mcast-after-rekey");
        let me_after = match mtx
            .on_outgoing(&m_tx_meta, m_dst, &md_after, 155_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected mcast new data: {other:?}"),
        };
        assert!(matches!(
            mrx.on_incoming(&m_rx_meta, tx_addr, &me_after, 156_000_000).unwrap(),
            IncomingDecision::Replace(p) if p[..] == md_after[..]
        ));
    }

    #[test]
    fn bidirectional_rttm_err_rsp_setup_auth() {
        let ((_m1, _v1), (_m2, _v2), tx, rx, tx_meta, rx_meta, tx_addr, rx_addr) =
            perform_unicast_handshake(AtsSecurityMode::Hybrid);

        // Confirm peer via DATA packet so receiver allows outgoing control frames.
        let d = make_data(7, 1001, 1, b"confirm");
        let e = match tx.on_outgoing(&tx_meta, rx_addr, &d, 200_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected DATA: {other:?}"),
        };
        assert!(matches!(
            rx.on_incoming(&rx_meta, tx_addr, &e, 201_000_000).unwrap(),
            IncomingDecision::Replace(_)
        ));

        let mut rttm = [0u8; RTTM_HEADER_LENGTH];
        RttMeasurementFrame {
            flags: 0x01,
            session_id: 7,
            stream_id: 1001,
            echo_timestamp: 123_456,
            reception_delta: 42,
            receiver_id: 99,
        }
        .encode(&mut rttm);

        let mut err_buf = vec![0u8; ERR_HEADER_LENGTH + 11];
        let err_len = ErrorFrame {
            flags: 0,
            session_id: 7,
            stream_id: 1001,
            receiver_id: 99,
            group_tag: 0,
            error_code: aeron_common::error::ErrorCode::GenericError,
            error_message: "hello-error".to_string(),
        }
        .encode(&mut err_buf);
        let err_plain = &err_buf[..err_len];

        let mut rsp = [0u8; RSP_SETUP_HEADER_LENGTH];
        ResponseSetupFrame {
            session_id: 7,
            stream_id: 1001,
            response_session_id: 777,
        }
        .encode(&mut rsp);

        // Send -> Receive direction (RTTM, ERR, RSP_SETUP)
        for plain in [&rttm[..], err_plain, &rsp[..]] {
            let wire = match tx.on_outgoing(&tx_meta, rx_addr, plain, 210_000_000).unwrap() {
                OutgoingDecision::Replace(p) => p,
                other => panic!("expected wrapped tx ctrl frame: {other:?}"),
            };
            assert_eq!(wire.len(), plain.len() + ATS_CTRL_TRAILER_LEN);
            assert!(matches!(
                rx.on_incoming(&rx_meta, tx_addr, &wire, 211_000_000).unwrap(),
                IncomingDecision::Replace(p) if p == plain
            ));

            // Cross-direction reflection attack: feed TX-originated control frame back into TX incoming!
            assert!(matches!(
                tx.on_incoming(&tx_meta, rx_addr, &wire, 212_000_000).unwrap(),
                IncomingDecision::Drop { reply: None }
            ));

            // Trailing garbage rejected.
            let mut trailing = wire.clone();
            trailing.push(0x99);
            let before_disc = rx.counters().discards_non_ats.get();
            assert!(matches!(
                rx.on_incoming(&rx_meta, tx_addr, &trailing, 213_000_000).unwrap(),
                IncomingDecision::Drop { reply: None }
            ));
            assert_eq!(rx.counters().discards_non_ats.get(), before_disc + 1);

            // Tampered tag rejected.
            let mut tampered = wire;
            let last = tampered.len() - 1;
            tampered[last] ^= 0x55;
            let before_aead = rx.counters().aead_errors.get();
            assert!(matches!(
                rx.on_incoming(&rx_meta, tx_addr, &tampered, 214_000_000).unwrap(),
                IncomingDecision::Drop { reply: None }
            ));
            assert_eq!(rx.counters().aead_errors.get(), before_aead + 1);
        }

        // Receive -> Send direction (RTTM, ERR, RSP_SETUP)
        for plain in [&rttm[..], err_plain, &rsp[..]] {
            let wire = match rx.on_outgoing(&rx_meta, tx_addr, plain, 220_000_000).unwrap() {
                OutgoingDecision::Replace(p) => p,
                other => panic!("expected wrapped rx ctrl frame: {other:?}"),
            };
            assert_eq!(wire.len(), plain.len() + ATS_CTRL_TRAILER_LEN);
            assert!(matches!(
                tx.on_incoming(&tx_meta, rx_addr, &wire, 221_000_000).unwrap(),
                IncomingDecision::Replace(p) if p == plain
            ));

            // Cross-direction reflection attack: feed RX-originated control frame back into RX incoming!
            assert!(matches!(
                rx.on_incoming(&rx_meta, tx_addr, &wire, 222_000_000).unwrap(),
                IncomingDecision::Drop { reply: None }
            ));
        }
    }

    #[test]
    fn key_revocation_reload_and_destination_removal() {
        let ((_m1, _v1), (_m2, _v2), tx, rx, tx_meta, rx_meta, tx_addr, rx_addr) =
            perform_unicast_handshake(AtsSecurityMode::Cnsa2);

        // Revoking peer keys drops unicast sender and receiver sessions immediately.
        tx.reload_trusted_keys(vec![]).unwrap();
        assert!(tx.sender_sessions.read().unwrap().is_empty());
        assert!(matches!(
            tx.on_outgoing(&tx_meta, rx_addr, &make_data(7, 1001, 1, b"revoked"), 300_000_000)
                .unwrap(),
            OutgoingDecision::Drop
        ));

        rx.reload_trusted_keys(vec![]).unwrap();
        assert!(rx.receiver_sessions.read().unwrap().is_empty());
        let s1 = make_setup(7, 1001, 1);
        assert!(matches!(
            rx.on_incoming(&rx_meta, tx_addr, &s1, 301_000_000).unwrap(),
            IncomingDecision::Drop { reply: None }
        ));

        // Shared multicast session: removing a peer key triggers rekey_requested; on_destination_removed cleans up dest.
        let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_rx1 = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_rx2 = IdentityPrivateKey::generate_ml_dsa_87();
        let pk_rx1 = sk_rx1.public_key();
        let pk_rx2 = sk_rx2.public_key();
        let cfg_tx = AtsConfig::from_keys(
            AtsSecurityMode::Cnsa2,
            sk_tx.clone(),
            vec![pk_rx1.clone(), pk_rx2.clone()],
        )
        .unwrap();
        let cfg_rx1 = AtsConfig::from_keys(AtsSecurityMode::Cnsa2, sk_rx1, vec![sk_tx.public_key()]).unwrap();
        let (_cm_m1, _cm_v1, mut cm1) = test_counters_manager();
        let (_cm_m2, _cm_v2, mut cm2) = test_counters_manager();
        let mtx = AtsChannelInterceptor::load(cfg_tx, &mut cm1).unwrap();
        let mrx = AtsChannelInterceptor::load(cfg_rx1, &mut cm2).unwrap();
        let mdst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 1, 2)), 40600);
        let sub1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40601);
        let m_tx_meta = test_meta(30, InterceptorEndpointKind::Send, true);
        let m_rx_meta = test_meta(31, InterceptorEndpointKind::Receive, true);

        let setup_wire = match mtx
            .on_outgoing(&m_tx_meta, mdst, &make_setup(55, 1001, 1), 100_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected setup: {other:?}"),
        };
        let elicit = match mrx
            .on_incoming(&m_rx_meta, tx_addr, &setup_wire, 101_000_000)
            .unwrap()
        {
            IncomingDecision::Drop { reply: Some((_, p)) } => p,
            other => panic!("expected elicit: {other:?}"),
        };
        assert!(matches!(
            mtx.on_incoming(&m_tx_meta, sub1, &elicit, 102_000_000).unwrap(),
            IncomingDecision::Replace(_)
        ));

        // Revoking rx1 while keeping rx2 preserves session and triggers rekey_requested via needs_setup().
        mtx.reload_trusted_keys(vec![pk_rx2]).unwrap();
        assert!(mtx.needs_setup(&m_tx_meta, 55, 1001));

        // on_destination_removed removes matching pending_elicitations and peer entries.
        let orphan_elicit = match mrx
            .on_outgoing(
                &m_rx_meta,
                tx_addr,
                &make_sm(SM_SEND_SETUP_FLAG, 0, 1001, 65536, 1, None),
                109_000_000,
            )
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected orphan elicit: {other:?}"),
        };
        let (_cm_m3, _cm_v3, mut cm3) = test_counters_manager();
        let mtx2 = AtsChannelInterceptor::load(
            AtsConfig::from_keys(AtsSecurityMode::Cnsa2, sk_tx, vec![pk_rx1]).unwrap(),
            &mut cm3,
        )
        .unwrap();
        assert!(matches!(
            mtx2.on_incoming(&m_tx_meta, sub1, &orphan_elicit, 110_000_000)
                .unwrap(),
            IncomingDecision::Replace(_)
        ));
        assert!(!mtx2.pending_elicitations.lock().unwrap().is_empty());
        mtx2.on_destination_removed(&m_tx_meta, sub1);
        assert!(mtx2.pending_elicitations.lock().unwrap().is_empty());
    }

    #[test]
    fn confirmed_peer_lru_ttl_and_per_peer_elicitation_cap() {
        use crate::session::{CONFIRMED_PEER_IDLE_TTL_NS, MAX_CONFIRMED_PEERS_PER_SESSION};
        use aeron_common::ats::CipherSuite;

        let mut sess = SenderSessionState::new_for_mode(true, AtsSecurityMode::Cnsa2, 1);
        let dummy_cipher = || {
            Arc::new(SessionCipher::new(
                CipherSuite::Aes256GcmSha384,
                Zeroizing::new([0x44; 32]),
            ))
        };
        let mut stale_fp = [0u8; ATS_KEY_FINGERPRINT_LEN];
        stale_fp[0] = 1;
        let stale_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30000);

        for i in 0..MAX_CONFIRMED_PEERS_PER_SESSION {
            let mut fp = [0u8; ATS_KEY_FINGERPRINT_LEN];
            fp[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30000 + (i as u16));
            let c_sm = dummy_cipher();
            let c_ctrl = dummy_cipher();
            let ts = if i == 0 {
                100
            } else {
                CONFIRMED_PEER_IDLE_TTL_NS + i as i64 * 10
            };
            sess.insert_peer_material(
                fp,
                addr,
                PendingPeerReply {
                    peer_fp: fp,
                    peer_eph_fp: fp,
                    pq_ct: None,
                    wrapped_secret: None,
                },
                Arc::clone(&c_sm),
                c_ctrl,
                true,
                ts,
            );
            sess.confirm_peer_sm_cipher(fp, addr, &c_sm, ts);
        }
        assert_eq!(sess.peer_sm_ciphers.len(), MAX_CONFIRMED_PEERS_PER_SESSION);

        // Inserting a new peer much later evicts stale i=0 (beyond CONFIRMED_PEER_IDLE_TTL_NS).
        let now_late = CONFIRMED_PEER_IDLE_TTL_NS + 1_000_000;
        let extra_fp1 = [0xAA; ATS_KEY_FINGERPRINT_LEN];
        let extra_addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55001);
        let extra_sm1 = dummy_cipher();
        sess.insert_peer_material(
            extra_fp1,
            extra_addr1,
            PendingPeerReply {
                peer_fp: extra_fp1,
                peer_eph_fp: extra_fp1,
                pq_ct: None,
                wrapped_secret: None,
            },
            Arc::clone(&extra_sm1),
            dummy_cipher(),
            true,
            now_late,
        );
        sess.confirm_peer_sm_cipher(extra_fp1, extra_addr1, &extra_sm1, now_late);
        assert!(!sess.peer_sm_ciphers.contains_key(&(stale_fp, stale_addr)));
        assert_eq!(sess.peer_sm_ciphers.len(), MAX_CONFIRMED_PEERS_PER_SESSION);

        // Verify per-peer elicitation cap (MAX_PENDING_ELICITATIONS_PER_PEER = 16).
        let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_rx = IdentityPrivateKey::generate_ml_dsa_87();
        let cfg_tx = AtsConfig::from_keys(AtsSecurityMode::Cnsa2, sk_tx.clone(), vec![sk_rx.public_key()]).unwrap();
        let cfg_rx = AtsConfig::from_keys(AtsSecurityMode::Cnsa2, sk_rx, vec![sk_tx.public_key()]).unwrap();
        let (_cm1, _cv1, mut cm1) = test_counters_manager();
        let (_cm2, _cv2, mut cm2) = test_counters_manager();
        let tx = AtsChannelInterceptor::load(cfg_tx, &mut cm1).unwrap();
        let rx = AtsChannelInterceptor::load(cfg_rx, &mut cm2).unwrap();
        let s_meta = test_meta(40, InterceptorEndpointKind::Send, true);
        let r_meta = test_meta(41, InterceptorEndpointKind::Receive, true);
        let s_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41000);
        let elicit = match rx
            .on_outgoing(
                &r_meta,
                s_addr,
                &make_sm(SM_SEND_SETUP_FLAG, 0, 1001, 65536, 1, None),
                100_000_000,
            )
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected elicit: {other:?}"),
        };
        for p in 0..20u16 {
            let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42000 + p);
            let _ = tx.on_incoming(&s_meta, src, &elicit, 200_000_000 + p as i64 * 1000);
        }
        assert_eq!(tx.pending_elicitations.lock().unwrap().len(), MAX_PENDING_ELICITATIONS_PER_PEER);
    }

    #[test]
    fn unicast_session_id_zero_completes_handshake() {
        let sk_tx = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_rx = IdentityPrivateKey::generate_ml_dsa_87();
        let cfg_tx = AtsConfig::from_keys(AtsSecurityMode::Cnsa2, sk_tx.clone(), vec![sk_rx.public_key()]).unwrap();
        let cfg_rx = AtsConfig::from_keys(AtsSecurityMode::Cnsa2, sk_rx, vec![sk_tx.public_key()]).unwrap();
        let (_cm1, _cv1, mut cm1) = test_counters_manager();
        let (_cm2, _cv2, mut cm2) = test_counters_manager();
        let tx = AtsChannelInterceptor::load(cfg_tx, &mut cm1).unwrap();
        let rx = AtsChannelInterceptor::load(cfg_rx, &mut cm2).unwrap();
        let tx_meta = test_meta(50, InterceptorEndpointKind::Send, false);
        let rx_meta = test_meta(51, InterceptorEndpointKind::Receive, false);
        let tx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43001);
        let rx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43002);

        let setup1 = match tx
            .on_outgoing(&tx_meta, rx_addr, &make_setup(0, 1001, 1), 100_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected setup1: {other:?}"),
        };
        let elicit = match rx
            .on_incoming(&rx_meta, tx_addr, &setup1, 101_000_000)
            .unwrap()
        {
            IncomingDecision::Drop { reply: Some((_, r)) } => r,
            other => panic!("expected elicit for session_id=0: {other:?}"),
        };
        assert!(matches!(
            tx.on_incoming(&tx_meta, rx_addr, &elicit, 102_000_000).unwrap(),
            IncomingDecision::Replace(_)
        ));
        let setup2 = match tx
            .on_outgoing(&tx_meta, rx_addr, &make_setup(0, 1001, 1), 103_000_000)
            .unwrap()
        {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected setup2: {other:?}"),
        };
        assert!(matches!(
            rx.on_incoming(&rx_meta, tx_addr, &setup2, 104_000_000).unwrap(),
            IncomingDecision::Replace(_)
        ));
        let data0 = make_data(0, 1001, 1, b"session-id-zero");
        let wire0 = match tx.on_outgoing(&tx_meta, rx_addr, &data0, 105_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected wire0: {other:?}"),
        };
        assert!(matches!(
            rx.on_incoming(&rx_meta, tx_addr, &wire0, 106_000_000).unwrap(),
            IncomingDecision::Replace(p) if p[..] == data0[..]
        ));
    }

    fn make_shared_meta(
        endpoint_id: u64,
        kind: InterceptorEndpointKind,
        is_multicast: bool,
        is_mdc: bool,
        remote_control: SocketAddr,
        local_address: SocketAddr,
    ) -> TransportMetadata {
        TransportMetadata {
            endpoint_id,
            kind,
            channel_uri: "aeron:udp?endpoint=127.0.0.1:41001".to_string(),
            is_multicast,
            is_mdc,
            ats_enabled: true,
            has_explicit_control: is_mdc,
            remote_control,
            local_address,
        }
    }

    #[test]
    fn ats2_01a_multicast_spoofed_src_race() {
        let sk_s = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_r1 = IdentityPrivateKey::generate_ml_dsa_87();
        let cfg_s = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_s.clone(), vec![sk_r1.public_key()]).unwrap();
        let cfg_r1 = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_r1, vec![sk_s.public_key()]).unwrap();
        let (_cm_s1, _cv_s1, mut cm_s) = test_counters_manager();
        let (_cm_r1, _cv_r1, mut cm_r1) = test_counters_manager();
        let sender = AtsChannelInterceptor::load(cfg_s, &mut cm_s).unwrap();
        let rx1 = AtsChannelInterceptor::load(cfg_r1, &mut cm_r1).unwrap();

        let mcast_group = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 1, 1)), 40500);
        let s_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40501);
        let rx1_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40502);
        let spoof_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 49999);
        let s_meta = make_shared_meta(10, InterceptorEndpointKind::Send, true, false, mcast_group, s_addr);
        let r1_meta = make_shared_meta(11, InterceptorEndpointKind::Receive, true, false, s_addr, rx1_addr);

        let setup = make_setup(99, 2001, 1);
        let init_setup = match sender.on_outgoing(&s_meta, mcast_group, &setup, 100_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected init_setup: {other:?}"),
        };
        let w_sm1 = match rx1.on_incoming(&r1_meta, s_addr, &init_setup, 101_000_000).unwrap() {
            IncomingDecision::Drop { reply: Some((_, p)) } => p,
            other => panic!("expected w_sm1: {other:?}"),
        };
        assert!(matches!(
            sender.on_incoming(&s_meta, spoof_addr, &w_sm1, 102_000_000).unwrap(),
            IncomingDecision::Replace(_)
        ));
        let _ = sender.on_incoming(&s_meta, rx1_addr, &w_sm1, 103_000_000).unwrap();

        let m_setup1 = match sender.on_outgoing(&s_meta, mcast_group, &setup, 104_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected m_setup1: {other:?}"),
        };
        let _ = rx1.on_incoming(&r1_meta, s_addr, &m_setup1, 105_000_000).unwrap();

        let sm_plain = make_sm(0, 99, 2001, 32768, 21, None);
        let compact_sm = match rx1.on_outgoing(&r1_meta, s_addr, &sm_plain, 108_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected compact_sm: {other:?}"),
        };
        assert!(matches!(
            sender.on_incoming(&s_meta, rx1_addr, &compact_sm, 109_000_000).unwrap(),
            IncomingDecision::Replace(_)
        ));
        assert_eq!(sender.counters().aead_errors.get(), 0);
        assert!(!sender.needs_setup(&s_meta, 99, 2001));
    }

    #[test]
    fn ats2_01b_mdc_spoofed_src_race() {
        let sk_s = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_r1 = IdentityPrivateKey::generate_ml_dsa_87();
        let cfg_s = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_s.clone(), vec![sk_r1.public_key()]).unwrap();
        let cfg_r1 = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_r1, vec![sk_s.public_key()]).unwrap();
        let (_cm_s1, _cv_s1, mut cm_s) = test_counters_manager();
        let (_cm_r1, _cv_r1, mut cm_r1) = test_counters_manager();
        let sender = AtsChannelInterceptor::load(cfg_s, &mut cm_s).unwrap();
        let rx1 = AtsChannelInterceptor::load(cfg_r1, &mut cm_r1).unwrap();

        let s_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40601);
        let rx1_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40602);
        let spoof_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 49999);
        let s_meta = make_shared_meta(20, InterceptorEndpointKind::Send, false, true, s_addr, s_addr);
        let r1_meta = make_shared_meta(21, InterceptorEndpointKind::Receive, false, true, s_addr, rx1_addr);

        let setup = make_setup(55, 2002, 1);
        let init_setup = match sender.on_outgoing(&s_meta, rx1_addr, &setup, 100_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected init_setup: {other:?}"),
        };
        let w_sm1 = match rx1.on_incoming(&r1_meta, s_addr, &init_setup, 101_000_000).unwrap() {
            IncomingDecision::Drop { reply: Some((_, p)) } => p,
            other => panic!("expected w_sm1: {other:?}"),
        };
        assert!(matches!(
            sender.on_incoming(&s_meta, spoof_addr, &w_sm1, 102_000_000).unwrap(),
            IncomingDecision::Replace(_)
        ));
        // Genuine rx1_addr after TTL still registers and receives wrapped secret.
        assert!(matches!(
            sender.on_incoming(&s_meta, rx1_addr, &w_sm1, 60_000_000_000).unwrap(),
            IncomingDecision::Replace(_)
        ));
        let setup_after = match sender.on_outgoing(&s_meta, rx1_addr, &setup, 60_001_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected setup_after: {other:?}"),
        };
        let hs_after = AtsHeaderSet::decode(&setup_after[SETUP_HEADER_LENGTH..]).unwrap();
        assert!(hs_after.secret.is_some());
    }

    #[test]
    fn ats2_02_signed_sm_replay_dropped_after_compact_confirmation() {
        let sk_s = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_r1 = IdentityPrivateKey::generate_ml_dsa_87();
        let cfg_s = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_s.clone(), vec![sk_r1.public_key()]).unwrap();
        let cfg_r1 = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_r1, vec![sk_s.public_key()]).unwrap();
        let (_cm_s1, _cv_s1, mut cm_s) = test_counters_manager();
        let (_cm_r1, _cv_r1, mut cm_r1) = test_counters_manager();
        let sender = AtsChannelInterceptor::load(cfg_s, &mut cm_s).unwrap();
        let rx1 = AtsChannelInterceptor::load(cfg_r1, &mut cm_r1).unwrap();

        let mcast_group = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 1, 2)), 40700);
        let s_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40701);
        let rx1_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40702);
        let s_meta = make_shared_meta(30, InterceptorEndpointKind::Send, true, false, mcast_group, s_addr);
        let r1_meta = make_shared_meta(31, InterceptorEndpointKind::Receive, true, false, s_addr, rx1_addr);

        let setup = make_setup(77, 2003, 1);
        let init_setup = match sender.on_outgoing(&s_meta, mcast_group, &setup, 100_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("{other:?}"),
        };
        let w_sm1 = match rx1.on_incoming(&r1_meta, s_addr, &init_setup, 101_000_000).unwrap() {
            IncomingDecision::Drop { reply: Some((_, p)) } => p,
            other => panic!("{other:?}"),
        };
        assert!(matches!(
            sender.on_incoming(&s_meta, rx1_addr, &w_sm1, 102_000_000).unwrap(),
            IncomingDecision::Replace(_)
        ));
        let m_setup1 = match sender.on_outgoing(&s_meta, mcast_group, &setup, 103_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("{other:?}"),
        };
        let _ = rx1.on_incoming(&r1_meta, s_addr, &m_setup1, 104_000_000).unwrap();

        let compact_sm = match rx1.on_outgoing(&r1_meta, s_addr, &make_sm(0, 77, 2003, 32768, 31, None), 105_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("{other:?}"),
        };
        assert!(matches!(
            sender.on_incoming(&s_meta, rx1_addr, &compact_sm, 106_000_000).unwrap(),
            IncomingDecision::Replace(_)
        ));
        // Replaying captured signed SM (SM_SEND_SETUP_FLAG set or cleared) must be dropped.
        assert!(matches!(
            sender.on_incoming(&s_meta, rx1_addr, &w_sm1, 206_000_000).unwrap(),
            IncomingDecision::Drop { reply: None }
        ));
        let mut w_sm1_cleared = w_sm1.clone();
        w_sm1_cleared[3] &= !SM_SEND_SETUP_FLAG;
        assert!(matches!(
            sender.on_incoming(&s_meta, rx1_addr, &w_sm1_cleared, 306_000_000).unwrap(),
            IncomingDecision::Drop { reply: None }
        ));
    }

    #[test]
    fn ats2_03_unsigned_cnsa2_setup_flood_does_not_starve_trusted_peer() {
        use aeron_common::ats::{CipherSuite, KeyAgreementType};
        use aeron_common::protocol::{set_frame_length, set_frame_type};

        let sk_s = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_r = IdentityPrivateKey::generate_ml_dsa_87();
        let cfg_r = AtsConfig::from_keys(AtsSecurityMode::Cnsa2, sk_r, vec![sk_s.public_key()]).unwrap();
        let cfg_s = AtsConfig::from_keys(
            AtsSecurityMode::Cnsa2,
            sk_s,
            vec![IdentityPrivateKey::generate_ml_dsa_87().public_key()],
        )
        .unwrap();
        let (_cm_r1, _cv_r1, mut cm_r) = test_counters_manager();
        let (_cm_s1, _cv_s1, mut cm_s) = test_counters_manager();
        let rx = AtsChannelInterceptor::load(cfg_r, &mut cm_r).unwrap();
        let tx = AtsChannelInterceptor::load(cfg_s, &mut cm_s).unwrap();

        let tx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42000);
        let rx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42001);
        let tx_meta = make_shared_meta(40, InterceptorEndpointKind::Send, false, false, tx_addr, tx_addr);
        let rx_meta = make_shared_meta(41, InterceptorEndpointKind::Receive, false, false, tx_addr, rx_addr);

        let setup = make_setup(88, 3001, 1);
        let valid_setup = match tx.on_outgoing(&tx_meta, rx_addr, &setup, 1_000_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("{other:?}"),
        };

        let mut junk_pkt = setup.to_vec();
        let mut hs_min = AtsHeaderSet::new(CipherSuite::Aes256GcmSha384, KeyAgreementType::MlKem1024);
        hs_min.init_nonce = Some([0xAA; ATS_INIT_NONCE_LEN]);
        hs_min.encode_into(&mut junk_pkt).unwrap();
        let ab = unsafe { AtomicBuffer::from_mut_slice(&mut junk_pkt) };
        set_frame_type(ab, 0, HDR_TYPE_ATS_SETUP);
        set_frame_length(ab, 0, junk_pkt.len() as i32);

        for i in 0..512usize {
            let port = 41001u16 + (i % 11) as u16;
            let spoof = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            let _ = rx.on_incoming(&rx_meta, spoof, &junk_pkt, 1_000_000_000).unwrap();
        }
        let legitimate = rx.on_incoming(&rx_meta, tx_addr, &valid_setup, 1_000_000_000).unwrap();
        assert!(matches!(legitimate, IncomingDecision::Drop { reply: Some(_) }));
    }

    #[test]
    fn ats2_04_revoked_ttl_evicted_passive_receiver_cannot_decrypt_and_peers_rekey() {
        let sk_s = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_r1 = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_r2 = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_r3 = IdentityPrivateKey::generate_ml_dsa_87();
        let pk_r1 = sk_r1.public_key();
        let pk_r2 = sk_r2.public_key();
        let pk_r3 = sk_r3.public_key();

        let cfg_s = AtsConfig::from_keys(
            AtsSecurityMode::Hybrid,
            sk_s.clone(),
            vec![pk_r1.clone(), pk_r2, pk_r3.clone()],
        )
        .unwrap();
        let cfg_r1 = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_r1, vec![sk_s.public_key()]).unwrap();
        let cfg_r2 = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_r2, vec![sk_s.public_key()]).unwrap();
        let cfg_r3 = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_r3, vec![sk_s.public_key()]).unwrap();

        let (_cms, _cvs, mut cms) = test_counters_manager();
        let (_cm1, _cv1, mut cm1) = test_counters_manager();
        let (_cm2, _cv2, mut cm2) = test_counters_manager();
        let (_cm3, _cv3, mut cm3) = test_counters_manager();
        let sender = AtsChannelInterceptor::load(cfg_s, &mut cms).unwrap();
        let rx1 = AtsChannelInterceptor::load(cfg_r1, &mut cm1).unwrap();
        let rx2 = AtsChannelInterceptor::load(cfg_r2, &mut cm2).unwrap();
        let rx3 = AtsChannelInterceptor::load(cfg_r3, &mut cm3).unwrap();

        let mcast_group = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 1, 9)), 40800);
        let s_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40801);
        let r1_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40802);
        let r2_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40803);
        let r3_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40804);

        let s_meta = make_shared_meta(50, InterceptorEndpointKind::Send, true, false, mcast_group, s_addr);
        let r1_meta = make_shared_meta(51, InterceptorEndpointKind::Receive, true, false, s_addr, r1_addr);
        let r2_meta = make_shared_meta(52, InterceptorEndpointKind::Receive, true, false, s_addr, r2_addr);
        let r3_meta = make_shared_meta(53, InterceptorEndpointKind::Receive, true, false, s_addr, r3_addr);

        let setup = make_setup(101, 4001, 1);
        let init_setup = match sender.on_outgoing(&s_meta, mcast_group, &setup, 100_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("{other:?}"),
        };
        let w_sm1 = match rx1.on_incoming(&r1_meta, s_addr, &init_setup, 101_000_000).unwrap() {
            IncomingDecision::Drop { reply: Some((_, p)) } => p,
            other => panic!("{other:?}"),
        };
        let w_sm2 = match rx2.on_incoming(&r2_meta, s_addr, &init_setup, 101_000_000).unwrap() {
            IncomingDecision::Drop { reply: Some((_, p)) } => p,
            other => panic!("{other:?}"),
        };
        assert!(matches!(sender.on_incoming(&s_meta, r1_addr, &w_sm1, 102_000_000).unwrap(), IncomingDecision::Replace(_)));
        assert!(matches!(sender.on_incoming(&s_meta, r2_addr, &w_sm2, 102_000_000).unwrap(), IncomingDecision::Replace(_)));

        let m_setup1 = match sender.on_outgoing(&s_meta, mcast_group, &setup, 103_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("{other:?}"),
        };
        let m_setup2 = match sender.on_outgoing(&s_meta, mcast_group, &setup, 104_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("{other:?}"),
        };
        let _ = rx1.on_incoming(&r1_meta, s_addr, &m_setup1, 105_000_000).unwrap();
        let _ = rx2.on_incoming(&r2_meta, s_addr, &m_setup1, 105_000_000).unwrap();
        let _ = rx1.on_incoming(&r1_meta, s_addr, &m_setup2, 106_000_000).unwrap();
        let _ = rx2.on_incoming(&r2_meta, s_addr, &m_setup2, 106_000_000).unwrap();

        let c_sm1 = match rx1.on_outgoing(&r1_meta, s_addr, &make_sm(0, 101, 4001, 4096, 1, None), 107_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("{other:?}"),
        };
        assert!(matches!(sender.on_incoming(&s_meta, r1_addr, &c_sm1, 108_000_000).unwrap(), IncomingDecision::Replace(_)));

        let w_sm3 = match rx3.on_incoming(&r3_meta, s_addr, &init_setup, 12_000_000_000).unwrap() {
            IncomingDecision::Drop { reply: Some((_, p)) } => p,
            other => panic!("{other:?}"),
        };
        assert!(matches!(sender.on_incoming(&s_meta, r3_addr, &w_sm3, 12_001_000_000).unwrap(), IncomingDecision::Replace(_)));
        let m_setup3 = match sender.on_outgoing(&s_meta, mcast_group, &setup, 12_002_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("{other:?}"),
        };
        let _ = rx3.on_incoming(&r3_meta, s_addr, &m_setup3, 12_003_000_000).unwrap();
        let c_sm3 = match rx3.on_outgoing(&r3_meta, s_addr, &make_sm(0, 101, 4001, 4096, 3, None), 12_004_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("{other:?}"),
        };
        assert!(matches!(sender.on_incoming(&s_meta, r3_addr, &c_sm3, 12_005_000_000).unwrap(), IncomingDecision::Replace(_)));

        // Revoke rx2: urgent shared rekey runs immediately.
        sender.reload_trusted_keys(vec![pk_r1, pk_r3]).unwrap();
        assert!(sender.needs_setup(&s_meta, 101, 4001));
        assert!(sender.needs_urgent_setup(&s_meta, 101, 4001));

        let data_after_revoke = make_data(101, 4001, 1, b"top-secret-after-revoke");
        let wire_after = match sender.on_outgoing(&s_meta, mcast_group, &data_after_revoke, 13_001_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("{other:?}"),
        };
        assert!(matches!(
            rx2.on_incoming(&r2_meta, s_addr, &wire_after, 13_002_000_000).unwrap(),
            IncomingDecision::Drop { reply: None }
        ));

        // Legitimate rx1 and rx3 re-elicit and decrypt under the new stream secret.
        let setup_rekey_init = match sender.on_outgoing(&s_meta, mcast_group, &setup, 13_003_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("{other:?}"),
        };
        let rekey_sm1 = match rx1.on_incoming(&r1_meta, s_addr, &setup_rekey_init, 13_004_000_000).unwrap() {
            IncomingDecision::Drop { reply: Some((_, p)) } => p,
            other => panic!("expected rx1 re-elicitation: {other:?}"),
        };
        let rekey_sm3 = match rx3.on_incoming(&r3_meta, s_addr, &setup_rekey_init, 13_004_000_000).unwrap() {
            IncomingDecision::Drop { reply: Some((_, p)) } => p,
            other => panic!("expected rx3 re-elicitation: {other:?}"),
        };
        assert!(matches!(sender.on_incoming(&s_meta, r1_addr, &rekey_sm1, 13_005_000_000).unwrap(), IncomingDecision::Replace(_)));
        assert!(matches!(sender.on_incoming(&s_meta, r3_addr, &rekey_sm3, 13_005_000_000).unwrap(), IncomingDecision::Replace(_)));
        let setup_wrap1 = match sender.on_outgoing(&s_meta, mcast_group, &setup, 13_006_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("{other:?}"),
        };
        let setup_wrap2 = match sender.on_outgoing(&s_meta, mcast_group, &setup, 13_007_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("{other:?}"),
        };
        let _ = rx1.on_incoming(&r1_meta, s_addr, &setup_wrap1, 13_008_000_000).unwrap();
        let _ = rx3.on_incoming(&r3_meta, s_addr, &setup_wrap1, 13_008_000_000).unwrap();
        let _ = rx1.on_incoming(&r1_meta, s_addr, &setup_wrap2, 13_009_000_000).unwrap();
        let _ = rx3.on_incoming(&r3_meta, s_addr, &setup_wrap2, 13_009_000_000).unwrap();
        assert!(matches!(
            rx1.on_incoming(&r1_meta, s_addr, &wire_after, 13_010_000_000).unwrap(),
            IncomingDecision::Replace(p) if p == data_after_revoke
        ));
        assert!(matches!(
            rx3.on_incoming(&r3_meta, s_addr, &wire_after, 13_010_000_000).unwrap(),
            IncomingDecision::Replace(p) if p == data_after_revoke
        ));
    }

    #[test]
    fn ats2_03_per_key_ip_cap_isolates_trusted_keys_from_spoof_flood() {
        let mut limiter = AuthRateLimiter::new();
        let key_a = [0x11u8; ATS_KEY_FINGERPRINT_LEN];
        let key_b = [0x22u8; ATS_KEY_FINGERPRINT_LEN];
        let now_ns = 1_000_000_000i64;

        // Exhaust key_a's per-key burst and fill key_a's per-key IP cap across 4,096 spoofed IPs.
        for i in 0u32..4096 {
            let octets = i.to_be_bytes();
            let ip = IpAddr::V4(Ipv4Addr::new(10, octets[2], octets[3], 1));
            let _ = limiter.allow_trusted(key_a, ip, now_ns);
        }
        assert!(
            limiter
                .by_key
                .get(&key_a)
                .is_some_and(|ks| ks.peers.len() <= MAX_AUTH_RATE_LIMIT_IPS_PER_KEY)
        );
        // Key B on an unseen source IP must remain unaffected.
        let legit_b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        assert!(limiter.allow_trusted(key_b, legit_b, now_ns));

        // Exhaust global bucket; unseen keys/IPs must not populate by_key.
        for i in 0..1024 {
            let k = [(i & 0xff) as u8; ATS_KEY_FINGERPRINT_LEN];
            let _ = limiter.allow_trusted(k, legit_b, now_ns);
        }
        let prev_len = limiter.by_key.len();
        let key_c = [0x99u8; ATS_KEY_FINGERPRINT_LEN];
        assert!(!limiter.allow_trusted(key_c, legit_b, now_ns));
        assert_eq!(limiter.by_key.len(), prev_len);
    }

    #[test]
    fn ats2_01b_mdc_spoofed_src_clone_is_strictly_bounded_and_cooldown_gated() {
        let sk_s = IdentityPrivateKey::generate_ml_dsa_87();
        let sk_r1 = IdentityPrivateKey::generate_ml_dsa_87();
        let cfg_s = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_s.clone(), vec![sk_r1.public_key()]).unwrap();
        let cfg_r1 = AtsConfig::from_keys(AtsSecurityMode::Hybrid, sk_r1, vec![sk_s.public_key()]).unwrap();
        let (_cm_s1, _cv_s1, mut cm_s) = test_counters_manager();
        let (_cm_r1, _cv_r1, mut cm_r1) = test_counters_manager();
        let sender = AtsChannelInterceptor::load(cfg_s, &mut cm_s).unwrap();
        let rx1 = AtsChannelInterceptor::load(cfg_r1, &mut cm_r1).unwrap();

        let s_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40611);
        let rx1_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40612);
        let s_meta = make_shared_meta(25, InterceptorEndpointKind::Send, false, true, s_addr, s_addr);
        let r1_meta = make_shared_meta(26, InterceptorEndpointKind::Receive, false, true, s_addr, rx1_addr);

        let setup = make_setup(58, 2004, 1);
        let init_setup = match sender.on_outgoing(&s_meta, rx1_addr, &setup, 100_000_000).unwrap() {
            OutgoingDecision::Replace(p) => p,
            other => panic!("expected init_setup: {other:?}"),
        };
        let w_sm1 = match rx1.on_incoming(&r1_meta, s_addr, &init_setup, 101_000_000).unwrap() {
            IncomingDecision::Drop { reply: Some((_, p)) } => p,
            other => panic!("expected w_sm1: {other:?}"),
        };

        // First arrival at rx1_addr is accepted; immediate replays from spoofed IPs inside cooldown drop.
        assert!(matches!(
            sender.on_incoming(&s_meta, rx1_addr, &w_sm1, 102_000_000).unwrap(),
            IncomingDecision::Replace(_)
        ));
        let mut accepted_spurious = 0usize;
        for i in 0u16..20 {
            let sp = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 45000 + i);
            let t = 102_100_000 + (i as i64) * 30_000_000;
            if matches!(
                sender.on_incoming(&s_meta, sp, &w_sm1, t).unwrap(),
                IncomingDecision::Replace(_)
            ) {
                accepted_spurious += 1;
            }
        }
        assert!(accepted_spurious < crate::session::MAX_PENDING_SRCS_PER_EPH);
    }
}
