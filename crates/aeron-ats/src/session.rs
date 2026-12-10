use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use aeron_common::ats::{
    encode_ats_data_header, AtsHeaderSet, AtsSecurityMode, CipherSuite, KeyAgreementType,
    ATS_INIT_NONCE_LEN, ATS_KEY_FINGERPRINT_LEN, ATS_SM_TAG_LEN,
};
use aeron_common::concurrent::AtomicBuffer;
use aeron_common::error::{AeronError, Result};
use aeron_common::protocol::{
    frame_flags, frame_length, frame_type, set_frame_length, set_frame_type, SetupFrame,
    StatusMessageFrame, DATA_HEADER_LENGTH, ERR_ERROR_LENGTH_FIELD_OFFSET, ERR_HEADER_LENGTH,
    HDR_TYPE_ATS_SETUP, HDR_TYPE_ATS_SM, HDR_TYPE_ERR, HDR_TYPE_NAK, HDR_TYPE_SM,
    NAK_HEADER_LENGTH, SETUP_HEADER_LENGTH, SM_HEADER_LENGTH, SM_HEADER_LENGTH_WITH_GROUP_TAG,
    SM_SEND_SETUP_FLAG,
};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::{Zeroize, Zeroizing};

use crate::config::AtsConfig;
use crate::crypto::{
    build_auth_transcript, combine_hybrid_ikm, derive_session_key_32, sha256_fingerprint,
    unwrap_shared_secret, wrap_shared_secret, CachedSigningKey, CachedVerifyingKey,
    IdentityPublicKey, MlKem1024Ephemeral, P384Ephemeral, SessionCipher,
    ATS_CTRL_TX_TO_RX_KEY_LABEL, ATS_SESSION_KEY_LABEL, ATS_SM_AUTH_KEY_LABEL,
    ATS_WRAP_KEY_LABEL,
};

pub const ELICITATION_COOLDOWN_NS: i64 = 25_000_000;
pub const MAX_SEEN_EPH_FPS: usize = 64;
pub const MAX_PENDING_PEERS_PER_SESSION: usize = 1024;
pub const MAX_PENDING_ENTRIES_PER_PEER: usize = 16;
pub const MAX_PENDING_SRCS_PER_EPH: usize = 4;
pub const MAX_CONFIRMED_PEERS_PER_SESSION: usize = 4096;
pub const UNESTABLISHED_SESSION_TTL_NS: i64 = 10_000_000_000;
pub const RETIRED_CIPHER_GRACE_NS: i64 = 5_000_000_000;
pub const CONFIRMED_PEER_IDLE_TTL_NS: i64 = 300_000_000_000;
pub const PROACTIVE_REKEY_RETRY_NS: i64 = 2_000_000_000;
pub const ATS_NAK_TRAILER_LEN: usize = ATS_KEY_FINGERPRINT_LEN + ATS_SM_TAG_LEN; // 32B fp + 12B iv + 16B tag = 60B
pub const ATS_CTRL_TRAILER_LEN: usize = ATS_NAK_TRAILER_LEN;

pub const ATS_RTTM_TX_AAD_LABEL: &[u8] = b"aeron-ats-rttm-tx-v1";
pub const ATS_RTTM_RX_AAD_LABEL: &[u8] = b"aeron-ats-rttm-rx-v1";
pub const ATS_ERR_TX_AAD_LABEL: &[u8] = b"aeron-ats-err-tx-v1";
pub const ATS_ERR_RX_AAD_LABEL: &[u8] = b"aeron-ats-err-rx-v1";
pub const ATS_RSP_SETUP_TX_AAD_LABEL: &[u8] = b"aeron-ats-rspsetup-tx-v1";
pub const ATS_RSP_SETUP_RX_AAD_LABEL: &[u8] = b"aeron-ats-rspsetup-rx-v1";

#[inline]
pub(crate) fn opt_arc_ptr_eq<T>(a: &Option<Arc<T>>, b: &Option<Arc<T>>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => Arc::ptr_eq(x, y),
        (None, None) => true,
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EndpointSessionKey {
    pub endpoint_id: u64,
    pub session_id: i32,
    pub stream_id: i32,
}

#[derive(Clone)]
pub struct PendingPeerReply {
    pub peer_fp: [u8; ATS_KEY_FINGERPRINT_LEN],
    pub peer_eph_fp: [u8; ATS_KEY_FINGERPRINT_LEN],
    pub pq_ct: Option<Vec<u8>>,
    pub wrapped_secret: Option<Vec<u8>>,
}

pub struct SenderSessionState {
    pub is_shared: bool,
    pub initial_term_id: i32,
    pub tx_ec: Option<Arc<P384Ephemeral>>,
    pub init_nonce: [u8; ATS_INIT_NONCE_LEN],
    pub prev_init_nonce: Option<[u8; ATS_INIT_NONCE_LEN]>,
    pub shared_stream_secret: Option<Zeroizing<[u8; 32]>>,
    pub unicast_peer_fp: Option<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub unicast_peer_eph_fp: Option<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub unicast_compact_verified: bool,
    pub last_dup_sm_forward_ns: Option<i64>,
    pub unicast_last_hs: Option<AtsHeaderSet>,
    pub rekey_requested: AtomicBool,
    pub rekey_in_progress: AtomicBool,
    pub setup_urgent: AtomicBool,
    pub rekey_started_ns: Option<i64>,
    pub seen_peer_eph_fps: VecDeque<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub pending_peers: HashMap<SocketAddr, PendingPeerReply>,
    pub pending_peers_order: VecDeque<SocketAddr>,
    pub pending_peers_created_ns: HashMap<SocketAddr, i64>,
    pub pending_by_eph: HashSet<([u8; ATS_KEY_FINGERPRINT_LEN], [u8; ATS_KEY_FINGERPRINT_LEN], SocketAddr)>,
    pub pending_mcast_peers: VecDeque<SocketAddr>,
    pub pending_sm_ciphers: HashMap<([u8; ATS_KEY_FINGERPRINT_LEN], SocketAddr), Arc<SessionCipher>>,
    pub pending_tx_ctrl_ciphers: HashMap<([u8; ATS_KEY_FINGERPRINT_LEN], SocketAddr), Arc<SessionCipher>>,
    pub peer_sm_ciphers: HashMap<([u8; ATS_KEY_FINGERPRINT_LEN], SocketAddr), Arc<SessionCipher>>,
    pub peer_tx_ctrl_ciphers: HashMap<([u8; ATS_KEY_FINGERPRINT_LEN], SocketAddr), Arc<SessionCipher>>,
    pub peer_last_seen_ns: HashMap<([u8; ATS_KEY_FINGERPRINT_LEN], SocketAddr), i64>,
    pub confirmed_peer_ephs: HashMap<([u8; ATS_KEY_FINGERPRINT_LEN], SocketAddr), [u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub latest_peer: Option<PendingPeerReply>,
    pub cipher: Option<Arc<SessionCipher>>,
    pub cached_setup_sig: Option<([u8; ATS_KEY_FINGERPRINT_LEN], Vec<u8>)>,
}

impl SenderSessionState {
    pub fn new(is_shared: bool, initial_term_id: i32) -> Self {
        Self::new_for_mode(is_shared, AtsSecurityMode::Hybrid, initial_term_id)
    }

    pub fn new_for_mode(is_shared: bool, mode: AtsSecurityMode, initial_term_id: i32) -> Self {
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
        let tx_ec = (mode != AtsSecurityMode::Cnsa2).then(|| Arc::new(P384Ephemeral::generate()));
        Self {
            is_shared,
            initial_term_id,
            tx_ec,
            init_nonce,
            prev_init_nonce: None,
            shared_stream_secret,
            unicast_peer_fp: None,
            unicast_peer_eph_fp: None,
            unicast_compact_verified: false,
            last_dup_sm_forward_ns: None,
            unicast_last_hs: None,
            rekey_requested: AtomicBool::new(false),
            rekey_in_progress: AtomicBool::new(false),
            setup_urgent: AtomicBool::new(false),
            rekey_started_ns: None,
            seen_peer_eph_fps: VecDeque::new(),
            pending_peers: HashMap::new(),
            pending_peers_order: VecDeque::new(),
            pending_peers_created_ns: HashMap::new(),
            pending_by_eph: HashSet::new(),
            pending_mcast_peers: VecDeque::new(),
            pending_sm_ciphers: HashMap::new(),
            pending_tx_ctrl_ciphers: HashMap::new(),
            peer_sm_ciphers: HashMap::new(),
            peer_tx_ctrl_ciphers: HashMap::new(),
            peer_last_seen_ns: HashMap::new(),
            confirmed_peer_ephs: HashMap::new(),
            latest_peer: None,
            cipher,
            cached_setup_sig: None,
        }
    }

    pub fn generate_ephemeral() -> (P384Ephemeral, [u8; ATS_INIT_NONCE_LEN]) {
        let mut init_nonce = [0u8; ATS_INIT_NONCE_LEN];
        OsRng.fill_bytes(&mut init_nonce);
        (P384Ephemeral::generate(), init_nonce)
    }

    pub fn generate_ephemeral_for_mode(
        mode: AtsSecurityMode,
    ) -> (Option<P384Ephemeral>, [u8; ATS_INIT_NONCE_LEN]) {
        let mut init_nonce = [0u8; ATS_INIT_NONCE_LEN];
        OsRng.fill_bytes(&mut init_nonce);
        let ec = (mode != AtsSecurityMode::Cnsa2).then(P384Ephemeral::generate);
        (ec, init_nonce)
    }

    fn reset_pending_for_rotation(
        &mut self,
        tx_ec: Option<Arc<P384Ephemeral>>,
        init_nonce: [u8; ATS_INIT_NONCE_LEN],
    ) {
        self.prev_init_nonce = Some(self.init_nonce);
        self.tx_ec = tx_ec;
        self.init_nonce = init_nonce;
        self.last_dup_sm_forward_ns = None;
        self.pending_peers.clear();
        self.pending_peers_order.clear();
        self.pending_peers_created_ns.clear();
        self.pending_by_eph.clear();
        self.pending_mcast_peers.clear();
        self.pending_sm_ciphers.clear();
        self.pending_tx_ctrl_ciphers.clear();
        self.latest_peer = None;
        self.cached_setup_sig = None;
    }

    pub(crate) fn commit_rotated_ephemeral_arc(
        &mut self,
        tx_ec: Option<Arc<P384Ephemeral>>,
        init_nonce: [u8; ATS_INIT_NONCE_LEN],
    ) {
        self.reset_pending_for_rotation(tx_ec, init_nonce);
        self.unicast_compact_verified = false;
        self.rekey_requested.store(false, Ordering::Release);
        self.rekey_in_progress.store(false, Ordering::Release);
        self.rekey_started_ns = None;
        self.peer_sm_ciphers.clear();
        self.peer_tx_ctrl_ciphers.clear();
        self.peer_last_seen_ns.clear();
        self.confirmed_peer_ephs.clear();
    }

    pub fn commit_rotated_ephemeral(
        &mut self,
        tx_ec: P384Ephemeral,
        init_nonce: [u8; ATS_INIT_NONCE_LEN],
    ) {
        self.commit_rotated_ephemeral_arc(Some(Arc::new(tx_ec)), init_nonce);
    }

    pub(crate) fn begin_proactive_unicast_rekey(
        &mut self,
        tx_ec: Option<Arc<P384Ephemeral>>,
        init_nonce: [u8; ATS_INIT_NONCE_LEN],
        now_ns: i64,
    ) {
        self.reset_pending_for_rotation(tx_ec, init_nonce);
        self.rekey_requested.store(false, Ordering::Release);
        self.rekey_in_progress.store(true, Ordering::Release);
        self.rekey_started_ns = Some(now_ns);
    }

    pub(crate) fn begin_proactive_shared_rekey(
        &mut self,
        tx_ec: Option<Arc<P384Ephemeral>>,
        init_nonce: [u8; ATS_INIT_NONCE_LEN],
        new_stream_secret: Zeroizing<[u8; 32]>,
    ) {
        self.reset_pending_for_rotation(tx_ec, init_nonce);
        self.confirmed_peer_ephs.clear();
        self.shared_stream_secret = Some(new_stream_secret.clone());
        self.cipher = Some(Arc::new(SessionCipher::new(
            CipherSuite::Aes256GcmSha384,
            new_stream_secret,
        )));
        self.rekey_requested.store(false, Ordering::Release);
        self.rekey_in_progress.store(false, Ordering::Release);
        self.rekey_started_ns = None;
    }

    pub fn record_seen_peer_eph(&mut self, fp: [u8; ATS_KEY_FINGERPRINT_LEN]) {
        push_bounded_fp(&mut self.seen_peer_eph_fps, fp);
    }

    pub(crate) fn is_peer_eph_confirmed(
        &self,
        peer_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
        peer_eph_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    ) -> bool {
        self.confirmed_peer_ephs
            .iter()
            .any(|((fp, _), eph)| fp == peer_fp && eph == peer_eph_fp)
    }

    pub(crate) fn find_pending_src_for_eph(
        &self,
        peer_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
        peer_eph_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    ) -> Option<SocketAddr> {
        self.pending_by_eph
            .iter()
            .find(|(fp, eph, addr)| {
                fp == peer_fp
                    && eph == peer_eph_fp
                    && self.pending_peers.get(addr).is_some_and(|p| p.peer_fp == *peer_fp)
            })
            .map(|(_, _, addr)| *addr)
    }

    pub(crate) fn remove_pending_addr(&mut self, evict_addr: SocketAddr) {
        self.pending_peers_created_ns.remove(&evict_addr);
        self.pending_peers_order.retain(|a| *a != evict_addr);
        self.pending_mcast_peers.retain(|a| *a != evict_addr);
        if let Some(evicted) = self.pending_peers.remove(&evict_addr) {
            self.pending_by_eph
                .remove(&(evicted.peer_fp, evicted.peer_eph_fp, evict_addr));
            self.pending_sm_ciphers.remove(&(evicted.peer_fp, evict_addr));
            self.pending_tx_ctrl_ciphers
                .remove(&(evicted.peer_fp, evict_addr));
        }
    }

    pub(crate) fn expire_pending_peers(&mut self, now_ns: i64) {
        let mut expired = Vec::new();
        for (&addr, &created) in &self.pending_peers_created_ns {
            if now_ns.saturating_sub(created) > UNESTABLISHED_SESSION_TTL_NS {
                expired.push(addr);
            }
        }
        for addr in expired {
            self.remove_pending_addr(addr);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_peer_material(
        &mut self,
        peer_fp: [u8; ATS_KEY_FINGERPRINT_LEN],
        src: SocketAddr,
        reply: PendingPeerReply,
        sm_cipher: Arc<SessionCipher>,
        tx_ctrl_cipher: Arc<SessionCipher>,
        is_multicast: bool,
        now_ns: i64,
    ) {
        self.expire_pending_peers(now_ns);

        if !self.pending_peers.contains_key(&src) {
            let mut per_peer_count = self
                .pending_peers
                .values()
                .filter(|p| p.peer_fp == peer_fp)
                .count();
            while per_peer_count >= MAX_PENDING_ENTRIES_PER_PEER {
                let Some(evict_addr) = self
                    .pending_peers_order
                    .iter()
                    .find(|addr| {
                        self.pending_peers
                            .get(*addr)
                            .is_some_and(|p| p.peer_fp == peer_fp)
                    })
                    .copied()
                else {
                    break;
                };
                self.remove_pending_addr(evict_addr);
                per_peer_count -= 1;
            }
            while self.pending_peers.len() >= MAX_PENDING_PEERS_PER_SESSION {
                let Some(evict_addr) = self.pending_peers_order.pop_front() else {
                    break;
                };
                self.remove_pending_addr(evict_addr);
            }
            self.pending_peers_order.push_back(src);
        }
        let new_eph_fp = reply.peer_eph_fp;
        if let Some(prev) = self.pending_peers.insert(src, reply) {
            self.pending_by_eph
                .remove(&(prev.peer_fp, prev.peer_eph_fp, src));
            if prev.peer_fp != peer_fp {
                self.pending_sm_ciphers.remove(&(prev.peer_fp, src));
                self.pending_tx_ctrl_ciphers.remove(&(prev.peer_fp, src));
            }
        }
        self.pending_peers_created_ns.insert(src, now_ns);
        self.pending_by_eph.insert((peer_fp, new_eph_fp, src));
        self.pending_sm_ciphers.insert((peer_fp, src), sm_cipher);
        self.pending_tx_ctrl_ciphers
            .insert((peer_fp, src), tx_ctrl_cipher);
        if is_multicast && !self.pending_mcast_peers.contains(&src) {
            self.pending_mcast_peers.push_back(src);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_peer_material_alias(
        &mut self,
        peer_fp: [u8; ATS_KEY_FINGERPRINT_LEN],
        src: SocketAddr,
        reply: PendingPeerReply,
        sm_cipher: Arc<SessionCipher>,
        tx_ctrl_cipher: Arc<SessionCipher>,
        now_ns: i64,
    ) -> bool {
        self.expire_pending_peers(now_ns);
        if !self.pending_peers.contains_key(&src) {
            let same_eph = self
                .pending_peers
                .values()
                .filter(|p| p.peer_fp == peer_fp && p.peer_eph_fp == reply.peer_eph_fp)
                .count();
            let same_peer = self
                .pending_peers
                .values()
                .filter(|p| p.peer_fp == peer_fp)
                .count();
            if same_eph >= MAX_PENDING_SRCS_PER_EPH
                || same_peer >= MAX_PENDING_ENTRIES_PER_PEER
                || self.pending_peers.len() >= MAX_PENDING_PEERS_PER_SESSION
            {
                return false;
            }
        }
        self.insert_peer_material(peer_fp, src, reply, sm_cipher, tx_ctrl_cipher, false, now_ns);
        true
    }

    pub(crate) fn touch_confirmed_peer(
        &mut self,
        peer_fp: [u8; ATS_KEY_FINGERPRINT_LEN],
        src: SocketAddr,
        now_ns: i64,
    ) {
        let key = (peer_fp, src);
        if self.peer_sm_ciphers.contains_key(&key) {
            self.peer_last_seen_ns.insert(key, now_ns);
        } else if !self.is_shared && self.unicast_peer_fp == Some(peer_fp) {
            let found = self
                .peer_sm_ciphers
                .keys()
                .find(|(fp, _)| *fp == peer_fp)
                .copied();
            if let Some(k) = found {
                self.peer_last_seen_ns.insert(k, now_ns);
            }
        }
    }

    pub(crate) fn lookup_sm_cipher_candidates(
        &self,
        peer_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
        src: SocketAddr,
    ) -> (Option<Arc<SessionCipher>>, Vec<Arc<SessionCipher>>) {
        let confirmed = self
            .peer_sm_ciphers
            .get(&(*peer_fp, src))
            .map(Arc::clone)
            .or_else(|| {
                (!self.is_shared && self.unicast_peer_fp == Some(*peer_fp)).then(|| {
                    self.peer_sm_ciphers
                        .iter()
                        .find(|((fp, _), _)| fp == peer_fp)
                        .map(|(_, c)| Arc::clone(c))
                })?
            });
        let mut pending: Vec<Arc<SessionCipher>> = Vec::new();
        let push_unique = |list: &mut Vec<Arc<SessionCipher>>, c: &Arc<SessionCipher>| {
            let ptr = Arc::as_ptr(c);
            if confirmed.as_ref().is_some_and(|conf| Arc::as_ptr(conf) == ptr) {
                return;
            }
            if !list.iter().any(|existing| Arc::as_ptr(existing) == ptr) {
                list.push(Arc::clone(c));
            }
        };
        if let Some(exact) = self.pending_sm_ciphers.get(&(*peer_fp, src)) {
            push_unique(&mut pending, exact);
        }
        if self.is_shared || self.unicast_peer_fp == Some(*peer_fp) {
            for ((fp, addr), c) in &self.pending_sm_ciphers {
                if fp == peer_fp && *addr != src {
                    push_unique(&mut pending, c);
                }
            }
        }
        (confirmed, pending)
    }

    pub fn lookup_sm_cipher(
        &self,
        peer_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
        src: SocketAddr,
    ) -> Option<Arc<SessionCipher>> {
        let (confirmed, pending) = self.lookup_sm_cipher_candidates(peer_fp, src);
        confirmed.or_else(|| pending.into_iter().next())
    }

    pub(crate) fn lookup_tx_ctrl_cipher(&self, dest: SocketAddr) -> Option<Arc<SessionCipher>> {
        if let Some(c) = self
            .peer_tx_ctrl_ciphers
            .iter()
            .find(|((_, addr), _)| *addr == dest)
            .map(|(_, c)| Arc::clone(c))
        {
            return Some(c);
        }
        if let Some(c) = self
            .pending_tx_ctrl_ciphers
            .iter()
            .find(|((_, addr), _)| *addr == dest)
            .map(|(_, c)| Arc::clone(c))
        {
            return Some(c);
        }
        if !self.is_shared {
            if let Some(fp) = self.unicast_peer_fp {
                return self
                    .peer_tx_ctrl_ciphers
                    .iter()
                    .find(|((pfp, _), _)| *pfp == fp)
                    .map(|(_, c)| Arc::clone(c))
                    .or_else(|| {
                        self.pending_tx_ctrl_ciphers
                            .iter()
                            .find(|((pfp, _), _)| *pfp == fp)
                            .map(|(_, c)| Arc::clone(c))
                    });
            }
        }
        None
    }

    pub(crate) fn confirm_peer_sm_cipher(
        &mut self,
        peer_fp: [u8; ATS_KEY_FINGERPRINT_LEN],
        src: SocketAddr,
        cipher: &Arc<SessionCipher>,
        now_ns: i64,
    ) {
        let matched_key = if self
            .pending_sm_ciphers
            .get(&(peer_fp, src))
            .is_some_and(|c| Arc::ptr_eq(c, cipher))
        {
            Some((peer_fp, src))
        } else if self.is_shared || self.unicast_peer_fp == Some(peer_fp) {
            self.pending_sm_ciphers
                .iter()
                .find(|((fp, _), c)| *fp == peer_fp && Arc::ptr_eq(c, cipher))
                .map(|(k, _)| *k)
        } else {
            None
        };
        if let Some(k) = matched_key {
            if let Some(promoted) = self.pending_sm_ciphers.remove(&k) {
                let promoted_tx_ctrl = self.pending_tx_ctrl_ciphers.remove(&k);
                let eph_fp = self
                    .pending_peers
                    .get(&k.1)
                    .filter(|p| p.peer_fp == k.0)
                    .map(|p| p.peer_eph_fp);
                let confirmed_key = (k.0, src);
                if !self.peer_sm_ciphers.contains_key(&confirmed_key)
                    && self.peer_sm_ciphers.len() >= MAX_CONFIRMED_PEERS_PER_SESSION
                {
                    let stale: Vec<_> = self
                        .peer_sm_ciphers
                        .keys()
                        .filter(|ck| {
                            let last = self.peer_last_seen_ns.get(ck).copied().unwrap_or(0);
                            now_ns.saturating_sub(last) > CONFIRMED_PEER_IDLE_TTL_NS
                        })
                        .copied()
                        .collect();
                    for ck in stale {
                        self.remove_confirmed_peer(&ck);
                    }
                    if self.peer_sm_ciphers.len() >= MAX_CONFIRMED_PEERS_PER_SESSION {
                        if let Some(lru_k) = self
                            .peer_sm_ciphers
                            .keys()
                            .min_by_key(|ck| {
                                self.peer_last_seen_ns.get(ck).copied().unwrap_or(i64::MIN)
                            })
                            .copied()
                        {
                            self.remove_confirmed_peer(&lru_k);
                        }
                    }
                }
                if let Some(eph) = eph_fp {
                    self.confirmed_peer_ephs.insert(confirmed_key, eph);
                }
                self.peer_sm_ciphers.insert(confirmed_key, promoted);
                if let Some(tc) = promoted_tx_ctrl {
                    self.peer_tx_ctrl_ciphers.insert(confirmed_key, tc);
                }
                self.peer_last_seen_ns.insert(confirmed_key, now_ns);
                self.remove_pending_addr(k.1);
                if let Some(eph) = eph_fp {
                    let siblings: Vec<SocketAddr> = self
                        .pending_by_eph
                        .iter()
                        .filter(|(fp, e, _)| *fp == k.0 && *e == eph)
                        .map(|(_, _, addr)| *addr)
                        .collect();
                    for s_addr in siblings {
                        self.remove_pending_addr(s_addr);
                    }
                }
            }
        }
        if !self.is_shared {
            self.unicast_compact_verified = true;
        }
    }

    fn remove_confirmed_peer(&mut self, key: &([u8; ATS_KEY_FINGERPRINT_LEN], SocketAddr)) {
        self.peer_sm_ciphers.remove(key);
        self.peer_tx_ctrl_ciphers.remove(key);
        self.confirmed_peer_ephs.remove(key);
        self.peer_last_seen_ns.remove(key);
    }

    fn retain_confirmed_peers<F>(&mut self, mut keep: F) -> bool
    where
        F: FnMut(&([u8; ATS_KEY_FINGERPRINT_LEN], SocketAddr)) -> bool,
    {
        let prev = self.peer_sm_ciphers.len();
        self.peer_sm_ciphers.retain(|k, _| keep(k));
        self.peer_tx_ctrl_ciphers
            .retain(|k, _| self.peer_sm_ciphers.contains_key(k));
        self.confirmed_peer_ephs
            .retain(|k, _| self.peer_sm_ciphers.contains_key(k));
        self.peer_last_seen_ns
            .retain(|k, _| self.peer_sm_ciphers.contains_key(k));
        self.peer_sm_ciphers.len() != prev
    }

    pub(crate) fn remove_destination(&mut self, dest: SocketAddr) {
        let mut removed_any = self.pending_peers.contains_key(&dest);
        self.remove_pending_addr(dest);
        self.pending_by_eph.retain(|(_, _, a)| *a != dest);
        removed_any |= self.retain_confirmed_peers(|(_, addr)| *addr != dest);
        if removed_any {
            self.cached_setup_sig = None;
        }
    }

    pub(crate) fn purge_revoked_peers(
        &mut self,
        trusted: &HashMap<[u8; ATS_KEY_FINGERPRINT_LEN], CachedVerifyingKey>,
    ) -> bool {
        if !self.is_shared
            && self
                .unicast_peer_fp
                .is_some_and(|fp| !trusted.contains_key(&fp))
        {
            return true;
        }

        let mut removed_any = false;
        let revoked_pending: Vec<SocketAddr> = self
            .pending_peers
            .iter()
            .filter(|(_, p)| !trusted.contains_key(&p.peer_fp))
            .map(|(addr, _)| *addr)
            .collect();
        for addr in revoked_pending {
            self.remove_pending_addr(addr);
            removed_any = true;
        }
        removed_any |= self.retain_confirmed_peers(|(fp, _)| trusted.contains_key(fp));
        if self
            .latest_peer
            .as_ref()
            .is_some_and(|p| !trusted.contains_key(&p.peer_fp))
        {
            self.latest_peer = None;
            removed_any = true;
        }
        if removed_any {
            self.cached_setup_sig = None;
            if self.is_shared && self.cipher.is_some() {
                self.rekey_requested.store(true, Ordering::Release);
            }
        }
        false
    }
}

pub(crate) struct PendingReceiverCandidate {
    pub cipher: Arc<SessionCipher>,
    pub sm_cipher: Arc<SessionCipher>,
    pub tx_ctrl_cipher: Arc<SessionCipher>,
    pub peer_fp: [u8; ATS_KEY_FINGERPRINT_LEN],
    pub sender_eph_fp: [u8; ATS_KEY_FINGERPRINT_LEN],
    pub setup_digest: [u8; ATS_KEY_FINGERPRINT_LEN],
    pub init_nonce: Option<[u8; ATS_INIT_NONCE_LEN]>,
    pub rx_ec: Option<Arc<P384Ephemeral>>,
    pub rx_kem: Option<Arc<MlKem1024Ephemeral>>,
    pub used_pending_ephemeral: bool,
}

pub struct ReceiverSessionState {
    pub is_shared: bool,
    pub created_ns: i64,
    pub rx_ec: Option<Arc<P384Ephemeral>>,
    pub rx_kem: Option<Arc<MlKem1024Ephemeral>>,
    pub pending_rx_ec: Option<Arc<P384Ephemeral>>,
    pub pending_rx_kem: Option<Arc<MlKem1024Ephemeral>>,
    pub pending_sent_public_key: Arc<AtomicBool>,
    pub(crate) pending_candidate: Option<PendingReceiverCandidate>,
    pub cipher: Option<Arc<SessionCipher>>,
    pub prev_cipher: Option<(Arc<SessionCipher>, i64)>,
    pub sm_cipher: Option<Arc<SessionCipher>>,
    pub tx_ctrl_cipher: Option<Arc<SessionCipher>>,
    pub prev_tx_ctrl_cipher: Option<(Arc<SessionCipher>, i64)>,
    pub peer_confirmed: Arc<AtomicBool>,
    pub sent_public_key: Arc<AtomicBool>,
    pub rejected_pq_ct_fp: Option<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub peer_fp: Option<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub last_sender_eph_fp: Option<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub seen_sender_eph_fps: VecDeque<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub last_setup_digest: Option<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub last_seen_sender_nonce: Option<[u8; ATS_INIT_NONCE_LEN]>,
    pub pending_elicit_sender_fp: Option<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    pub last_elicitation_reply_ns: Option<i64>,
    pub cached_sm_sig: Option<([u8; ATS_KEY_FINGERPRINT_LEN], Vec<u8>)>,
}

impl ReceiverSessionState {
    pub fn new(is_shared: bool, mode: AtsSecurityMode, created_ns: i64) -> Self {
        Self {
            is_shared,
            created_ns,
            rx_ec: (mode != AtsSecurityMode::Cnsa2).then(|| Arc::new(P384Ephemeral::generate())),
            rx_kem: (mode != AtsSecurityMode::Classical)
                .then(|| Arc::new(MlKem1024Ephemeral::generate())),
            pending_rx_ec: None,
            pending_rx_kem: None,
            pending_sent_public_key: Arc::new(AtomicBool::new(false)),
            pending_candidate: None,
            cipher: None,
            prev_cipher: None,
            sm_cipher: None,
            tx_ctrl_cipher: None,
            prev_tx_ctrl_cipher: None,
            peer_confirmed: Arc::new(AtomicBool::new(false)),
            sent_public_key: Arc::new(AtomicBool::new(false)),
            rejected_pq_ct_fp: None,
            peer_fp: None,
            last_sender_eph_fp: None,
            seen_sender_eph_fps: VecDeque::new(),
            last_setup_digest: None,
            last_seen_sender_nonce: None,
            pending_elicit_sender_fp: None,
            last_elicitation_reply_ns: None,
            cached_sm_sig: None,
        }
    }

    pub fn record_seen_sender_eph(&mut self, fp: [u8; ATS_KEY_FINGERPRINT_LEN]) {
        push_bounded_fp(&mut self.seen_sender_eph_fps, fp);
    }

    pub fn receiver_wrap_fp(&self, ka: KeyAgreementType) -> Option<[u8; ATS_KEY_FINGERPRINT_LEN]> {
        wrap_fp(ka, self.rx_ec.as_deref(), self.rx_kem.as_deref())
    }
}

fn wrap_fp(
    ka: KeyAgreementType,
    rx_ec: Option<&P384Ephemeral>,
    rx_kem: Option<&MlKem1024Ephemeral>,
) -> Option<[u8; ATS_KEY_FINGERPRINT_LEN]> {
    if ka.is_pure_cnsa2() {
        return rx_kem.map(|kem| sha256_fingerprint(&kem.ek_bytes));
    }
    rx_ec.map(|ec| sha256_fingerprint(&ec.public_der))
}

#[inline]
pub fn canonical_setup_fields(setup: &SetupFrame) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = setup.flags;
    out[1..5].copy_from_slice(&setup.term_offset.to_le_bytes());
    out[5..9].copy_from_slice(&setup.session_id.to_le_bytes());
    out[9..13].copy_from_slice(&setup.stream_id.to_le_bytes());
    out[13..17].copy_from_slice(&setup.initial_term_id.to_le_bytes());
    out[17..21].copy_from_slice(&setup.active_term_id.to_le_bytes());
    out[21..25].copy_from_slice(&setup.term_length.to_le_bytes());
    out[25..29].copy_from_slice(&setup.mtu_length.to_le_bytes());
    out[29..33].copy_from_slice(&setup.ttl.to_le_bytes());
    out
}

#[inline]
pub fn canonical_sm_fields(sm: &StatusMessageFrame, group_tag: Option<i64>) -> [u8; 38] {
    let mut out = [0u8; 38];
    out[0] = sm.flags;
    out[1..5].copy_from_slice(&sm.session_id.to_le_bytes());
    out[5..9].copy_from_slice(&sm.stream_id.to_le_bytes());
    out[9..13].copy_from_slice(&sm.consumption_term_id.to_le_bytes());
    out[13..17].copy_from_slice(&sm.consumption_term_offset.to_le_bytes());
    out[17..21].copy_from_slice(&sm.receiver_window.to_le_bytes());
    out[21..29].copy_from_slice(&sm.receiver_id.to_le_bytes());
    if let Some(tag) = group_tag {
        out[29] = 1;
        out[30..38].copy_from_slice(&tag.to_le_bytes());
    }
    out
}

#[inline]
pub fn build_compact_sm_aad(
    sm: &StatusMessageFrame,
    hs: &AtsHeaderSet,
    signer_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
) -> [u8; 89] {
    let mut out = [0u8; 89];
    out[..15].copy_from_slice(b"aeron-ats-sm-v1");
    out[15..17].copy_from_slice(&hs.cipher_suite.to_be_bytes());
    out[17..19].copy_from_slice(&hs.key_agreement.to_be_bytes());
    out[19..51].copy_from_slice(signer_fp);
    out[51..89].copy_from_slice(&canonical_sm_fields(sm, hs.group_tag));
    out
}

#[inline]
pub fn build_nak_aad(
    plain_nak: &[u8],
    signer_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
) -> [u8; 76] {
    let mut out = [0u8; 76];
    out[..16].copy_from_slice(b"aeron-ats-nak-v1");
    out[16..44].copy_from_slice(&plain_nak[..NAK_HEADER_LENGTH]);
    out[44..76].copy_from_slice(signer_fp);
    out
}

pub fn encode_ats_nak_into(
    sm_cipher: &SessionCipher,
    local_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    plain_nak: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if plain_nak.len() < NAK_HEADER_LENGTH {
        return Err(AeronError::IllegalArgument("truncated NAK frame".into()));
    }
    let aad = build_nak_aad(plain_nak, local_fp);
    let mut tag_buf = Vec::with_capacity(aad.len() + ATS_SM_TAG_LEN);
    sm_cipher.encrypt_in_place_into(&aad, &[], &mut tag_buf)?;
    out.clear();
    out.reserve(NAK_HEADER_LENGTH + ATS_NAK_TRAILER_LEN);
    out.extend_from_slice(&plain_nak[..NAK_HEADER_LENGTH]);
    out.extend_from_slice(local_fp);
    out.extend_from_slice(&tag_buf[aad.len()..aad.len() + ATS_SM_TAG_LEN]);
    tag_buf.zeroize();
    let total_len = i32::try_from(NAK_HEADER_LENGTH + ATS_NAK_TRAILER_LEN)
        .map_err(|_| AeronError::IllegalArgument("ATS NAK frame length exceeds i32::MAX".into()))?;
    let ab = unsafe { AtomicBuffer::from_mut_slice(out) };
    set_frame_length(ab, 0, total_len);
    Ok(())
}

pub fn decode_ats_nak_into(
    sm_cipher: &SessionCipher,
    peer_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    wire_nak: &[u8],
    out: &mut Vec<u8>,
) -> bool {
    if wire_nak.len() != NAK_HEADER_LENGTH + ATS_NAK_TRAILER_LEN {
        return false;
    }
    let ab = unsafe { AtomicBuffer::from_slice(wire_nak) };
    if frame_type(ab, 0) != HDR_TYPE_NAK
        || frame_length(ab, 0) != (NAK_HEADER_LENGTH + ATS_NAK_TRAILER_LEN) as i32
    {
        return false;
    }
    out.clear();
    out.extend_from_slice(&wire_nak[..NAK_HEADER_LENGTH]);
    let out_ab = unsafe { AtomicBuffer::from_mut_slice(out) };
    set_frame_length(out_ab, 0, NAK_HEADER_LENGTH as i32);
    let aad = build_nak_aad(out, peer_fp);
    let tag_body = &wire_nak[NAK_HEADER_LENGTH + ATS_KEY_FINGERPRINT_LEN
        ..NAK_HEADER_LENGTH + ATS_NAK_TRAILER_LEN];
    let mut pt = Vec::new();
    let ok = sm_cipher.decrypt_datagram_into(&aad, tag_body, &mut pt);
    pt.zeroize();
    if !ok {
        out.zeroize();
        out.clear();
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub fn encode_ats_ctrl_frame_into(
    ctrl_cipher: &SessionCipher,
    local_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    expected_type: i16,
    min_len: usize,
    max_len: usize,
    aad_label: &[u8],
    plain_pkt: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    let plain_len = plain_pkt.len();
    if plain_len < min_len || plain_len > max_len {
        return Err(AeronError::IllegalArgument(format!(
            "control frame length {plain_len} outside [{min_len}, {max_len}]"
        )));
    }
    let ab = unsafe { AtomicBuffer::from_slice(plain_pkt) };
    if frame_type(ab, 0) != expected_type || frame_length(ab, 0) as usize != plain_len {
        return Err(AeronError::IllegalArgument(
            "mismatched control frame header".into(),
        ));
    }
    if expected_type == HDR_TYPE_ERR {
        let err_len = ab.get_int(ERR_ERROR_LENGTH_FIELD_OFFSET);
        if err_len < 0 || ERR_HEADER_LENGTH + (err_len as usize) > plain_len {
            return Err(AeronError::IllegalArgument(
                "invalid ERROR frame message length".into(),
            ));
        }
    }

    let mut aad = Vec::with_capacity(aad_label.len() + plain_len + ATS_KEY_FINGERPRINT_LEN);
    aad.extend_from_slice(aad_label);
    aad.extend_from_slice(plain_pkt);
    aad.extend_from_slice(local_fp);

    let mut tag_buf = Vec::with_capacity(aad.len() + ATS_SM_TAG_LEN);
    ctrl_cipher.encrypt_in_place_into(&aad, &[], &mut tag_buf)?;
    let total_len = plain_len
        .checked_add(ATS_CTRL_TRAILER_LEN)
        .and_then(|n| i32::try_from(n).ok())
        .ok_or_else(|| AeronError::IllegalArgument("ATS control frame length exceeds i32::MAX".into()))?;

    out.clear();
    out.reserve(plain_len + ATS_CTRL_TRAILER_LEN);
    out.extend_from_slice(plain_pkt);
    out.extend_from_slice(local_fp);
    out.extend_from_slice(&tag_buf[aad.len()..aad.len() + ATS_SM_TAG_LEN]);
    tag_buf.zeroize();
    aad.zeroize();
    let out_ab = unsafe { AtomicBuffer::from_mut_slice(out) };
    set_frame_length(out_ab, 0, total_len);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn decode_ats_ctrl_frame_into(
    ctrl_cipher: &SessionCipher,
    peer_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    expected_type: i16,
    min_len: usize,
    max_len: usize,
    aad_label: &[u8],
    wire_pkt: &[u8],
    out: &mut Vec<u8>,
) -> bool {
    let Some(min_wire) = min_len.checked_add(ATS_CTRL_TRAILER_LEN) else {
        return false;
    };
    if wire_pkt.len() < min_wire {
        return false;
    }
    let ab = unsafe { AtomicBuffer::from_slice(wire_pkt) };
    let wire_flen = frame_length(ab, 0);
    if frame_type(ab, 0) != expected_type || wire_flen <= 0 || (wire_flen as usize) != wire_pkt.len()
    {
        return false;
    }
    let plain_len = wire_pkt.len() - ATS_CTRL_TRAILER_LEN;
    if plain_len > max_len {
        return false;
    }
    if &wire_pkt[plain_len..plain_len + ATS_KEY_FINGERPRINT_LEN] != peer_fp {
        return false;
    }

    out.clear();
    out.extend_from_slice(&wire_pkt[..plain_len]);
    let out_ab = unsafe { AtomicBuffer::from_mut_slice(out) };
    set_frame_length(out_ab, 0, plain_len as i32);
    if expected_type == HDR_TYPE_ERR {
        let err_len = out_ab.get_int(ERR_ERROR_LENGTH_FIELD_OFFSET);
        if err_len < 0 || ERR_HEADER_LENGTH + (err_len as usize) > plain_len {
            out.clear();
            return false;
        }
    }

    let mut aad = Vec::with_capacity(aad_label.len() + plain_len + ATS_KEY_FINGERPRINT_LEN);
    aad.extend_from_slice(aad_label);
    aad.extend_from_slice(&out[..plain_len]);
    aad.extend_from_slice(peer_fp);

    let tag_body = &wire_pkt[plain_len + ATS_KEY_FINGERPRINT_LEN..];
    let mut pt = Vec::new();
    let ok = ctrl_cipher.decrypt_datagram_into(&aad, tag_body, &mut pt);
    pt.zeroize();
    aad.zeroize();
    if !ok {
        out.zeroize();
        out.clear();
        return false;
    }
    true
}

pub(crate) struct SetupSigCacheUpdate {
    pub tx_ec: Option<Arc<P384Ephemeral>>,
    pub init_nonce: [u8; ATS_INIT_NONCE_LEN],
    pub digest: [u8; ATS_KEY_FINGERPRINT_LEN],
    pub sig: Vec<u8>,
}

pub(crate) struct PreparedAtsSetup {
    base_hdr: [u8; SETUP_HEADER_LENGTH],
    hs: AtsHeaderSet,
    transcript: Vec<u8>,
    transcript_digest: [u8; ATS_KEY_FINGERPRINT_LEN],
    cached_sig: Option<Vec<u8>>,
    tx_ec: Option<Arc<P384Ephemeral>>,
    tx_init_nonce: [u8; ATS_INIT_NONCE_LEN],
}

impl PreparedAtsSetup {
    pub(crate) fn finish(self, cfg: &AtsConfig) -> Result<(Vec<u8>, Option<SetupSigCacheUpdate>)> {
        let signer = CachedSigningKey::from_private_key(&cfg.private_key);
        self.finish_with_signer(cfg, &signer)
    }

    pub(crate) fn finish_with_signer(
        mut self,
        cfg: &AtsConfig,
        signer: &CachedSigningKey,
    ) -> Result<(Vec<u8>, Option<SetupSigCacheUpdate>)> {
        let (sig, cache_upd) = if let Some(c_sig) = self.cached_sig.take() {
            (c_sig, None)
        } else {
            let s = signer.sign_transcript(&self.transcript);
            let upd = SetupSigCacheUpdate {
                tx_ec: self.tx_ec,
                init_nonce: self.tx_init_nonce,
                digest: self.transcript_digest,
                sig: s.clone(),
            };
            (s, Some(upd))
        };
        if cfg.private_key.is_pqc() {
            self.hs.pq_sig = Some(sig);
        } else {
            self.hs.ec_sig = Some(sig);
        }

        let mut out = Vec::with_capacity(SETUP_HEADER_LENGTH + 6500);
        out.extend_from_slice(&self.base_hdr);
        self.hs.encode_into(&mut out)?;
        let total_len = i32::try_from(out.len()).map_err(|_| {
            AeronError::IllegalArgument("ATS_SETUP packet exceeds i32::MAX bytes".into())
        })?;
        let ab = unsafe { AtomicBuffer::from_mut_slice(&mut out) };
        set_frame_type(ab, 0, HDR_TYPE_ATS_SETUP);
        set_frame_length(ab, 0, total_len);
        Ok((out, cache_upd))
    }
}

pub(crate) fn prepare_ats_setup_packet(
    cfg: &AtsConfig,
    local_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    base_setup_pkt: &[u8],
    sess: &mut SenderSessionState,
    dest: SocketAddr,
    is_multicast: bool,
) -> Result<PreparedAtsSetup> {
    let setup = SetupFrame::decode(base_setup_pkt)
        .ok_or_else(|| AeronError::IllegalArgument("truncated SETUP frame".into()))?;
    let mut base_hdr = [0u8; SETUP_HEADER_LENGTH];
    base_hdr.copy_from_slice(&base_setup_pkt[..SETUP_HEADER_LENGTH]);
    let setup_hdr_bytes = canonical_setup_fields(&setup);
    let ka = cfg.mode.key_agreement(sess.is_shared);

    let mcast_target = if is_multicast {
        let mut chosen = None;
        let max_scans = sess.pending_mcast_peers.len();
        for _ in 0..max_scans {
            if let Some(addr) = sess.pending_mcast_peers.pop_front() {
                if sess.pending_peers.contains_key(&addr) {
                    sess.pending_mcast_peers.push_back(addr);
                    chosen = Some(addr);
                    break;
                }
            }
        }
        chosen
    } else {
        None
    };

    let peer_reply = if is_multicast {
        mcast_target.and_then(|addr| sess.pending_peers.get(&addr))
    } else {
        sess.pending_peers
            .get(&dest)
            .or(if !sess.is_shared { sess.latest_peer.as_ref() } else { None })
    };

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
    hs.init_nonce = Some(sess.init_nonce);

    let ec_bytes: &[u8] = if !ka.is_pure_cnsa2() {
        let tx_ec = sess
            .tx_ec
            .as_ref()
            .ok_or_else(|| AeronError::IllegalState("missing sender P-384 ephemeral key".into()))?;
        hs.ec_key = Some(tx_ec.public_der.clone());
        &tx_ec.public_der
    } else {
        &[]
    };

    if let Some(reply) = peer_reply {
        if let Some(ct) = &reply.pq_ct {
            hs.pq_ct = Some(ct.clone());
        }
        if let Some(sec) = &reply.wrapped_secret {
            hs.secret = Some(sec.clone());
        }
    }
    let pq_or_ct = hs.pq_ct.as_deref().unwrap_or(&[]);
    let wrapped_secret = hs.secret.as_deref().unwrap_or(&[]);

    let transcript = build_auth_transcript(
        true,
        hs.cipher_suite,
        ka,
        local_fp,
        &setup_hdr_bytes,
        ec_bytes,
        pq_or_ct,
        wrapped_secret,
        Some(&sess.init_nonce),
    )?;
    let transcript_digest = sha256_fingerprint(&transcript);
    let cached_sig = sess
        .cached_setup_sig
        .as_ref()
        .and_then(|(digest, sig)| (*digest == transcript_digest).then(|| sig.clone()));

    Ok(PreparedAtsSetup {
        base_hdr,
        hs,
        transcript,
        transcript_digest,
        cached_sig,
        tx_ec: sess.tx_ec.as_ref().map(Arc::clone),
        tx_init_nonce: sess.init_nonce,
    })
}

pub fn build_ats_setup_packet(
    cfg: &AtsConfig,
    local_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    base_setup_pkt: &[u8],
    sess: &mut SenderSessionState,
    dest: SocketAddr,
    is_multicast: bool,
) -> Result<Vec<u8>> {
    let prepared = prepare_ats_setup_packet(
        cfg,
        local_fp,
        base_setup_pkt,
        sess,
        dest,
        is_multicast,
    )?;
    let (out, cache_upd) = prepared.finish(cfg)?;
    if let Some(u) = cache_upd {
        sess.cached_setup_sig = Some((u.digest, u.sig));
    }
    Ok(out)
}

fn encode_compact_ats_sm_packet(
    cfg: &AtsConfig,
    local_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    base_sm: &StatusMessageFrame,
    is_shared: bool,
    sm_cipher: &SessionCipher,
) -> Result<Vec<u8>> {
    let ka = cfg.mode.key_agreement(is_shared);
    let mut hs = AtsHeaderSet::new(CipherSuite::Aes256GcmSha384, ka);
    hs.rsa_key_id = Some(*local_fp);
    hs.group_tag = base_sm.group_tag;

    let aad = build_compact_sm_aad(base_sm, &hs, local_fp);
    let mut tag_buf = Vec::with_capacity(aad.len() + ATS_SM_TAG_LEN);
    sm_cipher.encrypt_in_place_into(&aad, &[], &mut tag_buf)?;
    let arr: [u8; ATS_SM_TAG_LEN] = tag_buf[aad.len()..aad.len() + ATS_SM_TAG_LEN]
        .try_into()
        .expect("28-byte SM tag");
    hs.sm_tag = Some(arr);

    encode_ats_sm_frame(base_sm, &hs)
}

fn encode_ats_sm_frame(base_sm: &StatusMessageFrame, hs: &AtsHeaderSet) -> Result<Vec<u8>> {
    let mut plain_sm = *base_sm;
    plain_sm.group_tag = None; // group_tag rides in OPT_HDR_TYPE_ATS_GROUP_TAG on HDR_TYPE_ATS_SM.
    let mut out = vec![0u8; SM_HEADER_LENGTH];
    plain_sm.encode(&mut out);
    hs.encode_into(&mut out)?;
    let total_len = i32::try_from(out.len()).map_err(|_| {
        AeronError::IllegalArgument("ATS_SM packet exceeds i32::MAX bytes".into())
    })?;
    let ab = unsafe { AtomicBuffer::from_mut_slice(&mut out) };
    set_frame_type(ab, 0, HDR_TYPE_ATS_SM);
    set_frame_length(ab, 0, total_len);
    Ok(out)
}

pub(crate) struct SmSigCacheUpdate {
    pub rx_ec: Option<Arc<P384Ephemeral>>,
    pub sender_nonce: Option<[u8; ATS_INIT_NONCE_LEN]>,
    pub digest: [u8; ATS_KEY_FINGERPRINT_LEN],
    pub sig: Vec<u8>,
}

pub(crate) struct PreparedSignedAtsSm {
    base_sm: StatusMessageFrame,
    hs: AtsHeaderSet,
    transcript: Vec<u8>,
    transcript_digest: [u8; ATS_KEY_FINGERPRINT_LEN],
    cached_sig: Option<Vec<u8>>,
    rx_ec: Option<Arc<P384Ephemeral>>,
    sender_nonce: Option<[u8; ATS_INIT_NONCE_LEN]>,
    sent_public_key: Arc<AtomicBool>,
}

pub(crate) enum PreparedAtsSm {
    Compact {
        base_sm: StatusMessageFrame,
        is_shared: bool,
        sm_cipher: Arc<SessionCipher>,
    },
    Signed(Box<PreparedSignedAtsSm>),
}

impl PreparedAtsSm {
    pub(crate) fn finish(
        self,
        cfg: &AtsConfig,
        local_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    ) -> Result<(Vec<u8>, Option<SmSigCacheUpdate>)> {
        let signer = CachedSigningKey::from_private_key(&cfg.private_key);
        self.finish_with_signer(cfg, &signer, local_fp)
    }

    pub(crate) fn finish_with_signer(
        self,
        cfg: &AtsConfig,
        signer: &CachedSigningKey,
        local_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    ) -> Result<(Vec<u8>, Option<SmSigCacheUpdate>)> {
        match self {
            Self::Compact {
                base_sm,
                is_shared,
                sm_cipher,
            } => {
                let out = encode_compact_ats_sm_packet(
                    cfg,
                    local_fp,
                    &base_sm,
                    is_shared,
                    &sm_cipher,
                )?;
                Ok((out, None))
            }
            Self::Signed(signed) => {
                let PreparedSignedAtsSm {
                    base_sm,
                    mut hs,
                    transcript,
                    transcript_digest,
                    cached_sig,
                    rx_ec,
                    sender_nonce,
                    sent_public_key,
                } = *signed;
                let (sig, cache_upd) = if let Some(c_sig) = cached_sig {
                    (c_sig, None)
                } else {
                    let s = signer.sign_transcript(&transcript);
                    let upd = SmSigCacheUpdate {
                        rx_ec,
                        sender_nonce,
                        digest: transcript_digest,
                        sig: s.clone(),
                    };
                    (s, Some(upd))
                };
                if cfg.private_key.is_pqc() {
                    hs.pq_sig = Some(sig);
                } else {
                    hs.ec_sig = Some(sig);
                }
                let out = encode_ats_sm_frame(&base_sm, &hs)?;
                sent_public_key.store(true, Ordering::Release);
                Ok((out, cache_upd))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_signed_ats_sm_with_keys(
    cfg: &AtsConfig,
    local_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    base_sm: &StatusMessageFrame,
    is_shared: bool,
    rx_ec: Option<&Arc<P384Ephemeral>>,
    rx_kem: Option<&Arc<MlKem1024Ephemeral>>,
    sent_public_key: &Arc<AtomicBool>,
    sender_nonce: Option<[u8; ATS_INIT_NONCE_LEN]>,
    cached_sm_sig: Option<&([u8; ATS_KEY_FINGERPRINT_LEN], Vec<u8>)>,
) -> Result<PreparedAtsSm> {
    let ka = cfg.mode.key_agreement(is_shared);
    let mut hs = AtsHeaderSet::new(CipherSuite::Aes256GcmSha384, ka);
    hs.rsa_key_id = Some(*local_fp);
    hs.group_tag = base_sm.group_tag;

    match &cfg.public_key {
        IdentityPublicKey::Rsa(der) => hs.rsa_key = Some(der.clone()),
        IdentityPublicKey::MlDsa87(vk) => {
            if cfg.include_pq_identity_key {
                hs.pq_identity_key = Some(vk.clone());
            }
        }
    }
    let ec_bytes: &[u8] = if !ka.is_pure_cnsa2() {
        let ec = rx_ec
            .ok_or_else(|| AeronError::IllegalState("missing receiver P-384 ephemeral key".into()))?;
        hs.ec_key = Some(ec.public_der.clone());
        &ec.public_der
    } else {
        &[]
    };
    let pq_bytes: &[u8] = if ka.uses_pqc() {
        let kem = rx_kem
            .ok_or_else(|| AeronError::IllegalState("missing receiver ML-KEM keypair".into()))?;
        hs.pq_key = Some(kem.ek_bytes.clone());
        &kem.ek_bytes
    } else {
        &[]
    };
    if let Some(nonce) = sender_nonce {
        hs.init_nonce = Some(nonce);
    }
    let sm_hdr_bytes = canonical_sm_fields(base_sm, base_sm.group_tag);
    let transcript = build_auth_transcript(
        false,
        hs.cipher_suite,
        ka,
        local_fp,
        &sm_hdr_bytes,
        ec_bytes,
        pq_bytes,
        &[],
        hs.init_nonce.as_ref().map(|n| n.as_slice()),
    )?;
    let transcript_digest = sha256_fingerprint(&transcript);
    let cached_sig = cached_sm_sig
        .and_then(|(digest, sig)| (*digest == transcript_digest).then(|| sig.clone()));

    Ok(PreparedAtsSm::Signed(Box::new(PreparedSignedAtsSm {
        base_sm: *base_sm,
        hs,
        transcript,
        transcript_digest,
        cached_sig,
        rx_ec: rx_ec.map(Arc::clone),
        sender_nonce,
        sent_public_key: Arc::clone(sent_public_key),
    })))
}

pub(crate) fn prepare_ats_sm_packet(
    cfg: &AtsConfig,
    local_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    base_sm: &StatusMessageFrame,
    rx_sess: &ReceiverSessionState,
    compact_if_established: bool,
) -> Result<PreparedAtsSm> {
    let can_use_compact = compact_if_established
        && (base_sm.flags & SM_SEND_SETUP_FLAG) == 0
        && rx_sess.peer_confirmed.load(Ordering::Acquire)
        && rx_sess.sm_cipher.is_some();

    if can_use_compact {
        let sm_cipher = rx_sess.sm_cipher.as_ref().expect("checked is_some");
        return Ok(PreparedAtsSm::Compact {
            base_sm: *base_sm,
            is_shared: rx_sess.is_shared,
            sm_cipher: Arc::clone(sm_cipher),
        });
    }

    prepare_signed_ats_sm_with_keys(
        cfg,
        local_fp,
        base_sm,
        rx_sess.is_shared,
        rx_sess.rx_ec.as_ref(),
        rx_sess.rx_kem.as_ref(),
        &rx_sess.sent_public_key,
        rx_sess.last_seen_sender_nonce,
        rx_sess.cached_sm_sig.as_ref(),
    )
}

pub fn build_ats_sm_packet(
    cfg: &AtsConfig,
    local_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    base_sm: &StatusMessageFrame,
    rx_sess: &mut ReceiverSessionState,
    compact_if_established: bool,
) -> Result<Vec<u8>> {
    let prepared = prepare_ats_sm_packet(
        cfg,
        local_fp,
        base_sm,
        rx_sess,
        compact_if_established,
    )?;
    let (out, cache_upd) = prepared.finish(cfg, local_fp)?;
    if let Some(u) = cache_upd {
        rx_sess.cached_sm_sig = Some((u.digest, u.sig));
    }
    Ok(out)
}

fn elicitation_sm_frame(session_id: i32, stream_id: i32) -> StatusMessageFrame {
    StatusMessageFrame {
        flags: SM_SEND_SETUP_FLAG,
        session_id,
        stream_id,
        consumption_term_id: 0,
        consumption_term_offset: 0,
        receiver_window: 0,
        receiver_id: 0,
        group_tag: None,
    }
}

pub(crate) fn prepare_elicitation_ats_sm(
    cfg: &AtsConfig,
    local_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    session_id: i32,
    stream_id: i32,
    rx_sess: &ReceiverSessionState,
) -> Result<PreparedAtsSm> {
    let sm = elicitation_sm_frame(session_id, stream_id);
    prepare_ats_sm_packet(cfg, local_fp, &sm, rx_sess, false)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_elicitation_ats_sm_with_keys(
    cfg: &AtsConfig,
    local_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    session_id: i32,
    stream_id: i32,
    is_shared: bool,
    rx_ec: Option<&Arc<P384Ephemeral>>,
    rx_kem: Option<&Arc<MlKem1024Ephemeral>>,
    sent_public_key: &Arc<AtomicBool>,
    sender_nonce: Option<[u8; ATS_INIT_NONCE_LEN]>,
) -> Result<PreparedAtsSm> {
    let sm = elicitation_sm_frame(session_id, stream_id);
    prepare_signed_ats_sm_with_keys(
        cfg,
        local_fp,
        &sm,
        is_shared,
        rx_ec,
        rx_kem,
        sent_public_key,
        sender_nonce,
        None,
    )
}

pub fn build_elicitation_ats_sm(
    cfg: &AtsConfig,
    local_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    session_id: i32,
    stream_id: i32,
    rx_sess: &mut ReceiverSessionState,
) -> Result<Vec<u8>> {
    let sm = elicitation_sm_frame(session_id, stream_id);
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
    if plaintext_pkt.len() < aeron_common::protocol::MIN_HEADER_LENGTH {
        return Err(AeronError::IllegalArgument(
            "plaintext packet shorter than minimum header length".into(),
        ));
    }
    let ab = unsafe { AtomicBuffer::from_slice(plaintext_pkt) };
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

pub fn validate_compact_sm_headers(hs: &AtsHeaderSet) -> bool {
    hs.rsa_key_id.is_some()
        && hs.sm_tag.is_some()
        && hs.rsa_key.is_none()
        && hs.ec_key.is_none()
        && hs.ec_sig.is_none()
        && hs.secret.is_none()
        && hs.pq_key.is_none()
        && hs.pq_ct.is_none()
        && hs.pq_sig.is_none()
        && hs.pq_identity_key.is_none()
        && hs.init_nonce.is_none()
}

pub fn validate_signed_headers(
    mode: AtsSecurityMode,
    hs: &AtsHeaderSet,
    is_from_sender: bool,
) -> bool {
    if hs.rsa_key_id.is_none() || (hs.ec_sig.is_none() && hs.pq_sig.is_none()) {
        return false;
    }
    let ka = hs.key_agreement;
    if !mode.allows_key_agreement(ka) {
        return false;
    }
    if ka.is_pure_cnsa2() && hs.ec_key.is_some() {
        return false;
    }
    if !ka.is_pure_cnsa2() && hs.ec_key.is_none() {
        return false;
    }
    if !ka.uses_pqc() && (hs.pq_key.is_some() || hs.pq_ct.is_some()) {
        return false;
    }
    if (hs.rsa_key.is_some() && hs.pq_identity_key.is_some())
        || (hs.ec_sig.is_some() && hs.pq_sig.is_some())
    {
        return false;
    }
    if !mode.allows_rsa_identity() && (hs.rsa_key.is_some() || hs.ec_sig.is_some()) {
        return false;
    }
    if !mode.allows_ml_dsa_identity() && (hs.pq_identity_key.is_some() || hs.pq_sig.is_some()) {
        return false;
    }
    if is_from_sender {
        if hs.pq_key.is_some() || hs.group_tag.is_some() || hs.sm_tag.is_some() {
            return false;
        }
        if !ka.is_shared() && hs.secret.is_some() {
            return false;
        }
        if hs.init_nonce.is_none() {
            return false;
        }
    } else {
        if hs.pq_ct.is_some() || hs.secret.is_some() || hs.sm_tag.is_some() {
            return false;
        }
        if ka.uses_pqc() && hs.pq_key.is_none() {
            return false;
        }
    }
    true
}

pub(crate) fn precheck_trusted_peer_headers(
    mode: AtsSecurityMode,
    trusted_by_fp: &HashMap<[u8; ATS_KEY_FINGERPRINT_LEN], CachedVerifyingKey>,
    hs: &AtsHeaderSet,
) -> std::result::Result<[u8; ATS_KEY_FINGERPRINT_LEN], PeerAuthFailure> {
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
    if peer.is_pqc() {
        if hs.ec_sig.is_some() || hs.rsa_key.is_some() || hs.pq_sig.is_none() {
            return Err(PeerAuthFailure::BadSignature);
        }
    } else if hs.pq_sig.is_some() || hs.pq_identity_key.is_some() || hs.ec_sig.is_none() {
        return Err(PeerAuthFailure::BadSignature);
    }
    if let Some(rsa_der) = &hs.rsa_key {
        if sha256_fingerprint(rsa_der) != key_id || rsa_der.as_slice() != peer.canonical_bytes() {
            return Err(PeerAuthFailure::UnknownKey);
        }
    }
    if let Some(pq_vk) = &hs.pq_identity_key {
        if sha256_fingerprint(pq_vk) != key_id || pq_vk.as_slice() != peer.canonical_bytes() {
            return Err(PeerAuthFailure::UnknownKey);
        }
    }
    Ok(key_id)
}

pub(crate) fn authenticate_peer_headers_cached(
    mode: AtsSecurityMode,
    trusted_by_fp: &HashMap<[u8; ATS_KEY_FINGERPRINT_LEN], CachedVerifyingKey>,
    hs: &AtsHeaderSet,
    is_from_sender: bool,
    frame_hdr_bytes: &[u8],
) -> std::result::Result<[u8; ATS_KEY_FINGERPRINT_LEN], PeerAuthFailure> {
    if hs.rsa_key_id.is_none() {
        return Err(PeerAuthFailure::UnknownKey);
    }
    if !validate_signed_headers(mode, hs, is_from_sender) {
        return Err(PeerAuthFailure::BadSignature);
    }
    let key_id = precheck_trusted_peer_headers(mode, trusted_by_fp, hs)?;
    let peer = trusted_by_fp
        .get(&key_id)
        .ok_or(PeerAuthFailure::UnknownKey)?;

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

    if is_from_sender && hs.init_nonce.is_none() {
        return Err(PeerAuthFailure::BadSignature);
    }
    let init_nonce = hs.init_nonce.as_ref().map(|n| n.as_slice());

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

    let transcript = build_auth_transcript(
        is_from_sender,
        hs.cipher_suite,
        hs.key_agreement,
        &key_id,
        frame_hdr_bytes,
        ec_slice,
        pq_slice,
        hs.secret.as_deref().unwrap_or(&[]),
        init_nonce,
    )
    .map_err(|_| PeerAuthFailure::BadSignature)?;
    if !peer.verify_transcript(&transcript, sig) {
        return Err(PeerAuthFailure::BadSignature);
    }

    Ok(key_id)
}

pub fn authenticate_peer_headers(
    mode: AtsSecurityMode,
    trusted_by_fp: &HashMap<[u8; ATS_KEY_FINGERPRINT_LEN], IdentityPublicKey>,
    hs: &AtsHeaderSet,
    is_from_sender: bool,
    frame_hdr_bytes: &[u8],
) -> std::result::Result<(IdentityPublicKey, [u8; ATS_KEY_FINGERPRINT_LEN]), PeerAuthFailure> {
    let mut cached = HashMap::with_capacity(1);
    if let Some(key_id) = hs.rsa_key_id {
        if let Some(pk) = trusted_by_fp.get(&key_id) {
            if let Ok(cvk) = CachedVerifyingKey::from_public_key(pk) {
                cached.insert(key_id, cvk);
            }
        }
    }
    let key_id =
        authenticate_peer_headers_cached(mode, &cached, hs, is_from_sender, frame_hdr_bytes)?;
    Ok((trusted_by_fp[&key_id].clone(), key_id))
}

pub struct DerivedSenderMaterial {
    pub pq_ct: Option<Vec<u8>>,
    pub wrapped_secret: Option<Vec<u8>>,
    pub unicast_cipher: Option<Arc<SessionCipher>>,
    pub sm_cipher: Arc<SessionCipher>,
    pub tx_ctrl_cipher: Arc<SessionCipher>,
}

#[allow(clippy::too_many_arguments)]
pub fn sender_derive_for_session(
    mode: AtsSecurityMode,
    sender_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    receiver_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    session_id: i32,
    stream_id: i32,
    tx_sess: &SenderSessionState,
    hs: &AtsHeaderSet,
) -> Result<DerivedSenderMaterial> {
    sender_derive_material(
        mode,
        sender_fp,
        receiver_fp,
        session_id,
        stream_id,
        tx_sess.is_shared,
        tx_sess.shared_stream_secret.as_ref(),
        tx_sess.tx_ec.as_deref(),
        &tx_sess.init_nonce,
        hs,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sender_derive_for_session_with(
    mode: AtsSecurityMode,
    sender_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    receiver_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    session_id: i32,
    stream_id: i32,
    tx_sess: &SenderSessionState,
    tx_ec: &P384Ephemeral,
    init_nonce: &[u8; ATS_INIT_NONCE_LEN],
    hs: &AtsHeaderSet,
) -> Result<DerivedSenderMaterial> {
    sender_derive_material(
        mode,
        sender_fp,
        receiver_fp,
        session_id,
        stream_id,
        tx_sess.is_shared,
        tx_sess.shared_stream_secret.as_ref(),
        Some(tx_ec),
        init_nonce,
        hs,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sender_derive_material(
    mode: AtsSecurityMode,
    sender_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    receiver_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    session_id: i32,
    stream_id: i32,
    is_shared: bool,
    shared_stream_secret: Option<&Zeroizing<[u8; 32]>>,
    tx_ec: Option<&P384Ephemeral>,
    init_nonce: &[u8; ATS_INIT_NONCE_LEN],
    hs: &AtsHeaderSet,
) -> Result<DerivedSenderMaterial> {
    let ka = mode.key_agreement(is_shared);
    let (tx_ec_pub, rx_ec_pub, ss_ec) = if !ka.is_pure_cnsa2() {
        let tx_ec = tx_ec
            .ok_or_else(|| AeronError::IllegalState("missing sender P-384 ephemeral key".into()))?;
        let rx_ec = hs
            .ec_key
            .as_deref()
            .ok_or_else(|| AeronError::IllegalArgument("missing receiver EC key".into()))?;
        (
            tx_ec.public_der.as_slice(),
            rx_ec,
            Some(tx_ec.diffie_hellman(rx_ec)?),
        )
    } else {
        (&[][..], &[][..], None)
    };

    let (rx_pq_ek, pq_ct_opt, ss_pq_opt) = if ka.uses_pqc() {
        let rx_pq = hs
            .pq_key
            .as_deref()
            .ok_or_else(|| AeronError::IllegalArgument("missing receiver PQ key".into()))?;
        let (ct, ss_pq) = MlKem1024Ephemeral::encapsulate(rx_pq)?;
        (rx_pq, Some(ct), Some(ss_pq))
    } else {
        (&[][..], None, None)
    };
    let pq_ct_slice = pq_ct_opt.as_deref().unwrap_or(&[]);

    let ikm: Zeroizing<Vec<u8>> = match (ss_pq_opt, ss_ec) {
        (Some(pq), Some(ec)) => combine_hybrid_ikm(pq.as_slice(), ec.as_slice()),
        (Some(pq), None) => Zeroizing::new(pq.to_vec()),
        (None, Some(ec)) => ec,
        (None, None) => {
            return Err(AeronError::IllegalState("no key agreement secret derived".into()));
        }
    };

    let sm_key = derive_session_key_32(
        &ikm,
        ATS_SM_AUTH_KEY_LABEL,
        session_id,
        stream_id,
        hs.cipher_suite,
        ka,
        sender_fp,
        receiver_fp,
        init_nonce,
        tx_ec_pub,
        rx_ec_pub,
        rx_pq_ek,
        pq_ct_slice,
    )?;
    let sm_cipher = Arc::new(SessionCipher::new(hs.cipher_suite, sm_key));
    let tx_ctrl_key = derive_session_key_32(
        &ikm,
        ATS_CTRL_TX_TO_RX_KEY_LABEL,
        session_id,
        stream_id,
        hs.cipher_suite,
        ka,
        sender_fp,
        receiver_fp,
        init_nonce,
        tx_ec_pub,
        rx_ec_pub,
        rx_pq_ek,
        pq_ct_slice,
    )?;
    let tx_ctrl_cipher = Arc::new(SessionCipher::new(hs.cipher_suite, tx_ctrl_key));

    if is_shared {
        let stream_secret = shared_stream_secret
            .ok_or_else(|| AeronError::IllegalState("missing shared stream secret".into()))?;
        let wrap_key = derive_session_key_32(
            &ikm,
            ATS_WRAP_KEY_LABEL,
            session_id,
            stream_id,
            hs.cipher_suite,
            ka,
            sender_fp,
            receiver_fp,
            init_nonce,
            tx_ec_pub,
            rx_ec_pub,
            rx_pq_ek,
            pq_ct_slice,
        )?;
        let rx_eph_fp = if ka.is_pure_cnsa2() {
            sha256_fingerprint(rx_pq_ek)
        } else {
            sha256_fingerprint(rx_ec_pub)
        };
        let wrapped = wrap_shared_secret(hs.cipher_suite, &wrap_key, &rx_eph_fp, stream_secret)?;
        Ok(DerivedSenderMaterial {
            pq_ct: pq_ct_opt,
            wrapped_secret: Some(wrapped),
            unicast_cipher: None,
            sm_cipher,
            tx_ctrl_cipher,
        })
    } else {
        let session_key = derive_session_key_32(
            &ikm,
            ATS_SESSION_KEY_LABEL,
            session_id,
            stream_id,
            hs.cipher_suite,
            ka,
            sender_fp,
            receiver_fp,
            init_nonce,
            tx_ec_pub,
            rx_ec_pub,
            rx_pq_ek,
            pq_ct_slice,
        )?;
        Ok(DerivedSenderMaterial {
            pq_ct: pq_ct_opt,
            wrapped_secret: None,
            unicast_cipher: Some(Arc::new(SessionCipher::new(hs.cipher_suite, session_key))),
            sm_cipher,
            tx_ctrl_cipher,
        })
    }
}

fn push_bounded_fp(
    queue: &mut VecDeque<[u8; ATS_KEY_FINGERPRINT_LEN]>,
    fp: [u8; ATS_KEY_FINGERPRINT_LEN],
) {
    if queue.contains(&fp) {
        return;
    }
    if queue.len() >= MAX_SEEN_EPH_FPS {
        queue.pop_front();
    }
    queue.push_back(fp);
}

pub fn receiver_derive_session_cipher(
    sender_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    receiver_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    session_id: i32,
    stream_id: i32,
    rx_sess: &ReceiverSessionState,
    hs: &AtsHeaderSet,
) -> Option<(Arc<SessionCipher>, Arc<SessionCipher>)> {
    receiver_derive_material(
        sender_fp,
        receiver_fp,
        session_id,
        stream_id,
        rx_sess.rx_ec.as_deref(),
        rx_sess.rx_kem.as_deref(),
        hs,
    )
    .map(|(data_cipher, sm_cipher, _)| (data_cipher, sm_cipher))
}

pub(crate) fn receiver_derive_material(
    sender_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    receiver_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
    session_id: i32,
    stream_id: i32,
    rx_ec: Option<&P384Ephemeral>,
    rx_kem: Option<&MlKem1024Ephemeral>,
    hs: &AtsHeaderSet,
) -> Option<(Arc<SessionCipher>, Arc<SessionCipher>, Arc<SessionCipher>)> {
    let ka = hs.key_agreement;
    let init_nonce = hs.init_nonce.as_ref()?;
    let (tx_ec_pub, rx_ec_pub, ss_ec) = if !ka.is_pure_cnsa2() {
        let ec = rx_ec?;
        let tx_ec = hs.ec_key.as_deref()?;
        let ss = ec.diffie_hellman(tx_ec).ok()?;
        (tx_ec, ec.public_der.as_slice(), Some(ss))
    } else {
        (&[][..], &[][..], None)
    };

    let (rx_pq_ek, pq_ct_slice, ss_pq) = if ka.uses_pqc() {
        let pq_ct = hs.pq_ct.as_deref()?;
        let kem = rx_kem?;
        let ss = kem.decapsulate(pq_ct).ok()?;
        (kem.ek_bytes.as_slice(), pq_ct, Some(ss))
    } else {
        (&[][..], &[][..], None)
    };

    let ikm: Zeroizing<Vec<u8>> = match (ss_pq, ss_ec) {
        (Some(pq), Some(ec)) => combine_hybrid_ikm(pq.as_slice(), ec.as_slice()),
        (Some(pq), None) => Zeroizing::new(pq.to_vec()),
        (None, Some(ec)) => ec,
        (None, None) => return None,
    };

    let sm_key = derive_session_key_32(
        &ikm,
        ATS_SM_AUTH_KEY_LABEL,
        session_id,
        stream_id,
        hs.cipher_suite,
        ka,
        sender_fp,
        receiver_fp,
        init_nonce,
        tx_ec_pub,
        rx_ec_pub,
        rx_pq_ek,
        pq_ct_slice,
    )
    .ok()?;
    let sm_cipher = Arc::new(SessionCipher::new(hs.cipher_suite, sm_key));
    let tx_ctrl_key = derive_session_key_32(
        &ikm,
        ATS_CTRL_TX_TO_RX_KEY_LABEL,
        session_id,
        stream_id,
        hs.cipher_suite,
        ka,
        sender_fp,
        receiver_fp,
        init_nonce,
        tx_ec_pub,
        rx_ec_pub,
        rx_pq_ek,
        pq_ct_slice,
    )
    .ok()?;
    let tx_ctrl_cipher = Arc::new(SessionCipher::new(hs.cipher_suite, tx_ctrl_key));

    let data_cipher = if ka.is_shared() {
        let secret_payload = hs.secret.as_deref()?;
        let wrap_key = derive_session_key_32(
            &ikm,
            ATS_WRAP_KEY_LABEL,
            session_id,
            stream_id,
            hs.cipher_suite,
            ka,
            sender_fp,
            receiver_fp,
            init_nonce,
            tx_ec_pub,
            rx_ec_pub,
            rx_pq_ek,
            pq_ct_slice,
        )
        .ok()?;
        let expected_fp = wrap_fp(ka, rx_ec, rx_kem)?;
        let stream_key = unwrap_shared_secret(hs.cipher_suite, &wrap_key, &expected_fp, secret_payload)?;
        Arc::new(SessionCipher::new(hs.cipher_suite, stream_key))
    } else {
        let session_key = derive_session_key_32(
            &ikm,
            ATS_SESSION_KEY_LABEL,
            session_id,
            stream_id,
            hs.cipher_suite,
            ka,
            sender_fp,
            receiver_fp,
            init_nonce,
            tx_ec_pub,
            rx_ec_pub,
            rx_pq_ek,
            pq_ct_slice,
        )
        .ok()?;
        Arc::new(SessionCipher::new(hs.cipher_suite, session_key))
    };

    Some((data_cipher, sm_cipher, tx_ctrl_cipher))
}

fn push_len_prefixed_opt(out: &mut Vec<u8>, opt: Option<&[u8]>) {
    match opt {
        Some(bytes) => {
            out.push(1);
            let len = u32::try_from(bytes.len()).expect("ATS field length exceeds u32::MAX");
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(bytes);
        }
        None => out.push(0),
    }
}

pub fn setup_auth_digest(
    setup: &SetupFrame,
    hs: &AtsHeaderSet,
    peer_fp: &[u8; ATS_KEY_FINGERPRINT_LEN],
) -> [u8; ATS_KEY_FINGERPRINT_LEN] {
    let ka = hs.key_agreement;
    let mut material = Vec::with_capacity(512);
    material.extend_from_slice(&hs.cipher_suite.to_be_bytes());
    material.extend_from_slice(&ka.to_be_bytes());
    material.extend_from_slice(peer_fp);
    material.extend_from_slice(&canonical_setup_fields(setup));
    push_len_prefixed_opt(&mut material, (!ka.is_pure_cnsa2()).then_some(hs.ec_key.as_deref()).flatten());
    push_len_prefixed_opt(&mut material, ka.uses_pqc().then_some(hs.pq_ct.as_deref()).flatten());
    push_len_prefixed_opt(&mut material, hs.init_nonce.as_ref().map(|n| n.as_slice()));
    push_len_prefixed_opt(&mut material, ka.is_shared().then_some(hs.secret.as_deref()).flatten());
    push_len_prefixed_opt(&mut material, hs.pq_sig.as_deref());
    push_len_prefixed_opt(&mut material, hs.ec_sig.as_deref());
    sha256_fingerprint(&material)
}

pub fn peer_ephemeral_fingerprint(hs: &AtsHeaderSet, is_from_sender: bool) -> [u8; ATS_KEY_FINGERPRINT_LEN] {
    let ka = hs.key_agreement;
    let mut material = Vec::with_capacity(256);
    push_len_prefixed_opt(&mut material, (!ka.is_pure_cnsa2()).then_some(hs.ec_key.as_deref()).flatten());
    if is_from_sender {
        push_len_prefixed_opt(&mut material, hs.init_nonce.as_ref().map(|n| n.as_slice()));
    } else {
        push_len_prefixed_opt(&mut material, ka.uses_pqc().then_some(hs.pq_key.as_deref()).flatten());
    }
    sha256_fingerprint(&material)
}

pub fn validate_sm_frame_bounds(pkt: &[u8]) -> Option<StatusMessageFrame> {
    if pkt.len() < SM_HEADER_LENGTH {
        return None;
    }
    let ab = unsafe { AtomicBuffer::from_slice(pkt) };
    let flen = frame_length(ab, 0);
    if flen < SM_HEADER_LENGTH as i32 || (flen as usize) != pkt.len() {
        return None;
    }
    if frame_type(ab, 0) != HDR_TYPE_ATS_SM && frame_type(ab, 0) != HDR_TYPE_SM {
        return None;
    }
    StatusMessageFrame::decode(pkt)
}
