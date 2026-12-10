use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use agrona::collections::Prim2ObjectHashMap;

use aeron_archive::{CredentialsSupplier, NullCredentialsSupplier};
use aeron_client::{
    Aeron, Context as ClientContext, ControlledAction, ExclusivePublication, Subscription,
};
use aeron_common::bitutil::NULL_VALUE;
use aeron_common::channel_uri::IPC_CHANNEL;
use aeron_common::error::OfferError;
use aeron_common::logbuffer::Header;

use crate::codecs::{
    AdminRequest, AdminRequestType, AdminResponse, AdminResponseCode, Challenge,
    ChallengeResponse, EventCode, NewLeaderEvent, SbeMessageHeader, SessionAssembler,
    SessionCloseRequest, SessionConnectRequest, SessionEvent, SessionKeepAlive,
    SessionMessageHeader, CLIENT_PROTOCOL_SEMANTIC_VERSION, CLUSTER_SCHEMA_ID,
    EGRESS_STREAM_ID_DEFAULT, INGRESS_STREAM_ID_DEFAULT, SESSION_HEADER_LENGTH,
    TEMPLATE_ADMIN_RESPONSE, TEMPLATE_CHALLENGE, TEMPLATE_NEW_LEADER_EVENT,
    TEMPLATE_SESSION_EVENT, TEMPLATE_SESSION_MESSAGE_HEADER,
};
use crate::error::{ClusterError, Result};

const DEFAULT_MESSAGE_TIMEOUT_NS: u64 = 10_000_000_000;
const FRAGMENT_LIMIT: usize = 32;

/// Parsed egress event returned by [`AeronCluster::poll_egress`].
#[derive(Debug, Clone)]
pub enum EgressEvent {
    Message {
        cluster_session_id: i64,
        timestamp: i64,
        data: Vec<u8>,
    },
    SessionEvent {
        cluster_session_id: i64,
        correlation_id: i64,
        leadership_term_id: i64,
        leader_member_id: i32,
        code: EventCode,
        detail: String,
    },
    NewLeader {
        cluster_session_id: i64,
        leadership_term_id: i64,
        leader_member_id: i32,
        ingress_endpoints: String,
    },
    AdminResponse {
        cluster_session_id: i64,
        correlation_id: i64,
        request_type: AdminRequestType,
        response_code: AdminResponseCode,
        message: String,
        payload: Vec<u8>,
    },
}

/// Callback listener for [`AeronCluster::poll_egress_with`].
pub trait EgressListener {
    fn on_message(
        &mut self,
        cluster_session_id: i64,
        timestamp: i64,
        data: &[u8],
        header: &Header,
    );

    fn on_session_event(
        &mut self,
        _correlation_id: i64,
        _cluster_session_id: i64,
        _leadership_term_id: i64,
        _leader_member_id: i32,
        _code: EventCode,
        _detail: &str,
    ) {
    }

    fn on_new_leader(
        &mut self,
        _cluster_session_id: i64,
        _leadership_term_id: i64,
        _leader_member_id: i32,
        _ingress_endpoints: &str,
    ) {
    }

    fn on_admin_response(
        &mut self,
        _cluster_session_id: i64,
        _correlation_id: i64,
        _request_type: AdminRequestType,
        _response_code: AdminResponseCode,
        _message: &str,
        _payload: &[u8],
    ) {
    }
}

/// Configuration for [`AeronCluster`].
#[derive(Clone)]
pub struct AeronClusterContext {
    pub aeron_dir: PathBuf,
    pub aeron: Option<Arc<Aeron>>,
    pub ingress_channel: String,
    pub ingress_stream_id: i32,
    pub ingress_endpoints: String,
    pub egress_channel: String,
    pub egress_stream_id: i32,
    pub is_ingress_exclusive: bool,
    pub message_timeout_ns: u64,
    pub credentials_supplier: Arc<dyn CredentialsSupplier>,
}

impl Default for AeronClusterContext {
    fn default() -> Self {
        Self::new()
    }
}

impl AeronClusterContext {
    pub fn new() -> Self {
        Self {
            aeron_dir: aeron_common::channel_uri::default_aeron_dir(),
            aeron: None,
            ingress_channel: IPC_CHANNEL.to_string(),
            ingress_stream_id: INGRESS_STREAM_ID_DEFAULT,
            ingress_endpoints: String::new(),
            egress_channel: IPC_CHANNEL.to_string(),
            egress_stream_id: EGRESS_STREAM_ID_DEFAULT,
            is_ingress_exclusive: true,
            message_timeout_ns: DEFAULT_MESSAGE_TIMEOUT_NS,
            credentials_supplier: Arc::new(NullCredentialsSupplier),
        }
    }

    pub fn aeron_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.aeron_dir = dir.into();
        self
    }

    pub fn aeron(mut self, aeron: Arc<Aeron>) -> Self {
        self.aeron = Some(aeron);
        self
    }

    pub fn ingress_channel(mut self, ch: impl Into<String>) -> Self {
        self.ingress_channel = ch.into();
        self
    }

    pub fn ingress_stream_id(mut self, id: i32) -> Self {
        self.ingress_stream_id = id;
        self
    }

    pub fn ingress_endpoints(mut self, endpoints: impl Into<String>) -> Self {
        self.ingress_endpoints = endpoints.into();
        self
    }

    pub fn egress_channel(mut self, ch: impl Into<String>) -> Self {
        self.egress_channel = ch.into();
        self
    }

    pub fn egress_stream_id(mut self, id: i32) -> Self {
        self.egress_stream_id = id;
        self
    }

    pub fn message_timeout_ns(mut self, ns: u64) -> Self {
        self.message_timeout_ns = ns;
        self
    }

    pub fn credentials_supplier(mut self, supplier: Arc<dyn CredentialsSupplier>) -> Self {
        self.credentials_supplier = supplier;
        self
    }

    pub fn parse_endpoints(&self) -> Prim2ObjectHashMap<i32, String> {
        let mut map = Prim2ObjectHashMap::new();
        for pair in self.ingress_endpoints.split(',') {
            let trimmed = pair.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                if let Ok(id) = k.trim().parse::<i32>() {
                    map.put(id, v.trim().to_string());
                }
            }
        }
        map
    }
}

/// Client API for interacting with an Aeron cluster.
pub struct AeronCluster {
    ctx: AeronClusterContext,
    aeron: Arc<Aeron>,
    owns_aeron: bool,
    cluster_session_id: i64,
    leadership_term_id: i64,
    leader_member_id: i32,
    member_endpoints: Prim2ObjectHashMap<i32, String>,
    ingress_publication: Option<ExclusivePublication>,
    egress_subscription: Subscription,
    assembler: SessionAssembler,
    encode_buf: Vec<u8>,
    closed: bool,
}

impl AeronCluster {
    /// Connects over IPC to a local single-node cluster.
    pub fn connect_ipc(aeron_dir: impl Into<PathBuf>) -> Result<Self> {
        let ctx = AeronClusterContext::new()
            .aeron_dir(aeron_dir)
            .ingress_channel(IPC_CHANNEL)
            .egress_channel(IPC_CHANNEL);
        Self::connect(ctx)
    }

    /// Connects to a UDP cluster given comma-separated `id=host:port` ingress endpoints.
    pub fn connect_endpoints(
        aeron_dir: impl Into<PathBuf>,
        ingress_endpoints: impl Into<String>,
        egress_channel: impl Into<String>,
    ) -> Result<Self> {
        let ctx = AeronClusterContext::new()
            .aeron_dir(aeron_dir)
            .ingress_channel("aeron:udp")
            .ingress_endpoints(ingress_endpoints)
            .egress_channel(egress_channel);
        Self::connect(ctx)
    }

    /// Connects a new session to an Aeron cluster using [`AeronClusterContext`].
    pub fn connect(ctx: AeronClusterContext) -> Result<Self> {
        if !ctx.is_ingress_exclusive {
            return Err(ClusterError::Configuration(
                "shared (non-exclusive) ingress publications are not supported; set is_ingress_exclusive = true"
                    .into(),
            ));
        }
        let (aeron, owns_aeron) = match &ctx.aeron {
            Some(a) => (a.clone(), false),
            None => (
                Arc::new(Aeron::connect(ClientContext::new().set_aeron_dir(&ctx.aeron_dir))?),
                true,
            ),
        };

        let egress_sub = aeron.add_subscription(&ctx.egress_channel, ctx.egress_stream_id)?;
        let resolved_egress_ch = Self::resolve_response_channel(&aeron, &egress_sub, &ctx.egress_channel);
        let mut endpoints_map = ctx.parse_endpoints();

        let candidate_channels: Vec<String> = if !endpoints_map.is_empty() {
            let mut keys: Vec<i32> = endpoints_map.keys().collect();
            keys.sort_unstable();
            keys.into_iter()
                .map(|k| {
                    let ep = endpoints_map.get(k).expect("key present");
                    Self::build_ingress_channel(&ctx.ingress_channel, ep)
                })
                .collect()
        } else {
            vec![ctx.ingress_channel.clone()]
        };

        let overall_deadline = Instant::now() + Duration::from_nanos(ctx.message_timeout_ns);
        let mut assembler = SessionAssembler::new();
        let mut encode_buf = Vec::with_capacity(256);

        let mut cand_idx = 0usize;
        let mut override_ch: Option<String> = None;

        'attempt: loop {
            if Instant::now() >= overall_deadline {
                return Err(ClusterError::Timeout(
                    "timed out connecting to AeronCluster".into(),
                ));
            }
            let target_ch = override_ch
                .take()
                .unwrap_or_else(|| candidate_channels[cand_idx % candidate_channels.len()].clone());
            cand_idx += 1;

            let mut ingress_pub = match aeron.add_exclusive_publication(&target_ch, ctx.ingress_stream_id)
            {
                Ok(pub_) => pub_,
                Err(e) => {
                    if candidate_channels.len() > 1 && Instant::now() < overall_deadline {
                        std::thread::sleep(Duration::from_millis(5));
                        continue 'attempt;
                    }
                    return Err(e.into());
                }
            };
            let attempt_deadline = Instant::now()
                + Duration::from_millis(750).min(overall_deadline.saturating_duration_since(Instant::now()));

            while !ingress_pub.is_connected() {
                if Instant::now() >= attempt_deadline {
                    let _ = ingress_pub.close();
                    continue 'attempt;
                }
                std::thread::sleep(Duration::from_micros(250));
            }

            let corr_id = aeron.next_correlation_id();
            let creds = ctx.credentials_supplier.encoded_credentials();
            encode_buf.clear();
            SessionConnectRequest {
                correlation_id: corr_id,
                response_stream_id: ctx.egress_stream_id,
                version: CLIENT_PROTOCOL_SEMANTIC_VERSION,
                response_channel: resolved_egress_ch.clone(),
                encoded_credentials: creds,
                client_info: "aeron-cluster-client-rust".to_string(),
            }
            .encode(&mut encode_buf);

            while ingress_pub.offer(&encode_buf).is_err() {
                if Instant::now() >= attempt_deadline {
                    let _ = ingress_pub.close();
                    continue 'attempt;
                }
                std::thread::sleep(Duration::from_micros(200));
            }

            let mut response_event: Option<SessionEvent> = None;
            let mut challenge_ev: Option<Challenge> = None;

            while Instant::now() < attempt_deadline {
                assembler.poll(&egress_sub, 16, |data, _| {
                    if let Ok(sh) = SbeMessageHeader::decode(data) {
                        if sh.schema_id != CLUSTER_SCHEMA_ID {
                            return;
                        }
                        match sh.template_id {
                            TEMPLATE_SESSION_EVENT => {
                                if let Ok(ev) = SessionEvent::decode(data) {
                                    if ev.correlation_id == corr_id {
                                        response_event = Some(ev);
                                    }
                                }
                            }
                            TEMPLATE_CHALLENGE => {
                                if let Ok(ch) = Challenge::decode(data) {
                                    if ch.correlation_id == corr_id {
                                        challenge_ev = Some(ch);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                });

                if let Some(ch) = challenge_ev.take() {
                    let resp_creds = ctx.credentials_supplier.on_challenge(&ch.encoded_challenge);
                    encode_buf.clear();
                    ChallengeResponse {
                        correlation_id: ch.correlation_id,
                        cluster_session_id: ch.cluster_session_id,
                        encoded_credentials: resp_creds,
                    }
                    .encode(&mut encode_buf);
                    let _ = ingress_pub.offer(&encode_buf);
                }

                if let Some(ev) = response_event.take() {
                    match ev.code {
                        EventCode::Ok => {
                            Self::update_endpoints_from_detail(&mut endpoints_map, &ev.detail);
                            return Ok(Self {
                                ctx,
                                aeron,
                                owns_aeron,
                                cluster_session_id: ev.cluster_session_id,
                                leadership_term_id: ev.leadership_term_id,
                                leader_member_id: ev.leader_member_id,
                                member_endpoints: endpoints_map,
                                ingress_publication: Some(ingress_pub),
                                egress_subscription: egress_sub,
                                assembler,
                                encode_buf,
                                closed: false,
                            });
                        }
                        EventCode::Redirect => {
                            let _ = ingress_pub.close();
                            if !ev.detail.is_empty() {
                                if ev.detail.contains('=') {
                                    Self::update_endpoints_from_detail(&mut endpoints_map, &ev.detail);
                                    if let Some(ep) = endpoints_map.get(ev.leader_member_id) {
                                        override_ch = Some(Self::build_ingress_channel(
                                            &ctx.ingress_channel,
                                            ep,
                                        ));
                                    }
                                } else {
                                    override_ch = Some(Self::build_ingress_channel(
                                        &ctx.ingress_channel,
                                        &ev.detail,
                                    ));
                                }
                            } else if let Some(ep) = endpoints_map.get(ev.leader_member_id) {
                                override_ch =
                                    Some(Self::build_ingress_channel(&ctx.ingress_channel, ep));
                            }
                            continue 'attempt;
                        }
                        EventCode::AuthenticationRejected => {
                            let _ = ingress_pub.close();
                            return Err(ClusterError::AuthenticationRejected(ev.detail));
                        }
                        EventCode::Error | EventCode::Closed => {
                            let _ = ingress_pub.close();
                            return Err(ClusterError::Protocol {
                                code: ev.code,
                                message: format!("connect failed: {:?} {}", ev.code, ev.detail),
                            });
                        }
                    }
                }
                std::thread::sleep(Duration::from_micros(250));
            }
            let _ = ingress_pub.close();
        }
    }

    fn resolve_response_channel(aeron: &Aeron, sub: &Subscription, raw: &str) -> String {
        crate::consensus::resolve_wildcard_response_channel(aeron, sub, raw)
    }

    fn update_endpoints_from_detail(map: &mut Prim2ObjectHashMap<i32, String>, detail: &str) {
        for pair in detail.split(',') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if let Ok(id) = k.trim().parse::<i32>() {
                    map.put(id, v.trim().to_string());
                }
            }
        }
    }

    #[inline]
    pub fn cluster_session_id(&self) -> i64 {
        self.cluster_session_id
    }

    #[inline]
    pub fn leadership_term_id(&self) -> i64 {
        self.leadership_term_id
    }

    #[inline]
    pub fn leader_member_id(&self) -> i32 {
        self.leader_member_id
    }

    #[inline]
    pub fn aeron(&self) -> &Arc<Aeron> {
        &self.aeron
    }

    /// Offers a session ingress payload directly using a zero-copy vectored write
    /// (`[32-byte SessionMessageHeader | payload]`).
    pub fn offer(&mut self, payload: &[u8]) -> std::result::Result<i64, OfferError> {
        if self.closed {
            return Err(OfferError::Closed);
        }
        let Some(pub_) = self.ingress_publication.as_mut() else {
            return Err(OfferError::NotConnected);
        };
        let hdr = SessionMessageHeader {
            leadership_term_id: self.leadership_term_id,
            cluster_session_id: self.cluster_session_id,
            timestamp: 0,
        }
        .encode_header_bytes();
        pub_.offer_two(&hdr, payload, None)
    }

    /// Sends a [`SessionKeepAlive`] message to extend the session timeout on the leader.
    pub fn send_keep_alive(&mut self) -> std::result::Result<i64, OfferError> {
        if self.closed {
            return Err(OfferError::Closed);
        }
        let Some(pub_) = self.ingress_publication.as_mut() else {
            return Err(OfferError::NotConnected);
        };
        self.encode_buf.clear();
        SessionKeepAlive {
            leadership_term_id: self.leadership_term_id,
            cluster_session_id: self.cluster_session_id,
        }
        .encode(&mut self.encode_buf);
        pub_.offer(&self.encode_buf)
    }

    /// Offers a pre-encoded raw frame (e.g., an extension schema message) onto cluster ingress.
    pub fn offer_raw(&mut self, data: &[u8]) -> std::result::Result<i64, OfferError> {
        if self.closed {
            return Err(OfferError::Closed);
        }
        let Some(pub_) = self.ingress_publication.as_mut() else {
            return Err(OfferError::NotConnected);
        };
        pub_.offer(data)
    }

    #[inline]
    pub fn egress_subscription(&self) -> &Subscription {
        &self.egress_subscription
    }

    /// Sends an [`AdminRequest`] requesting the cluster take an online snapshot.
    pub fn send_admin_request_to_take_snapshot(
        &mut self,
        correlation_id: i64,
    ) -> std::result::Result<i64, OfferError> {
        if self.closed {
            return Err(OfferError::Closed);
        }
        let Some(pub_) = self.ingress_publication.as_mut() else {
            return Err(OfferError::NotConnected);
        };
        self.encode_buf.clear();
        AdminRequest {
            leadership_term_id: self.leadership_term_id,
            cluster_session_id: self.cluster_session_id,
            correlation_id,
            request_type: AdminRequestType::Snapshot,
            payload: Vec::new(),
        }
        .encode(&mut self.encode_buf);
        pub_.offer(&self.encode_buf)
    }

    /// Polls egress messages via a standalone [`EgressPoller`] skipping unknown schemas (`08` §4.2).
    pub fn poll_egress(&mut self) -> Vec<EgressEvent> {
        self.poll_egress_with_extension(FRAGMENT_LIMIT, |_, _| {})
    }

    /// Polls cluster egress frames and passes non-cluster extension schema frames to `on_extension`
    /// on the same fragment assembler (`08` §4.2).
    pub fn poll_egress_with_extension<F>(
        &mut self,
        fragment_limit: usize,
        mut on_extension: F,
    ) -> Vec<EgressEvent>
    where
        F: FnMut(&SbeMessageHeader, &[u8]),
    {
        let mut events = Vec::new();
        let session_id = self.cluster_session_id;
        let mut new_leader_update: Option<(i64, i32, String)> = None;

        self.assembler.poll(&self.egress_subscription, fragment_limit, |data, _| {
            let Ok(sh) = SbeMessageHeader::decode(data) else {
                return;
            };
            if sh.schema_id != CLUSTER_SCHEMA_ID {
                on_extension(&sh, data);
                return;
            }
            match sh.template_id {
                TEMPLATE_SESSION_MESSAGE_HEADER => {
                    let body_off = crate::codecs::SBE_MESSAGE_HEADER_LENGTH + sh.block_length as usize;
                    if data.len() >= body_off && data.len() >= SESSION_HEADER_LENGTH {
                        if let Ok(hdr) = SessionMessageHeader::decode(data) {
                            if hdr.cluster_session_id == session_id {
                                events.push(EgressEvent::Message {
                                    cluster_session_id: hdr.cluster_session_id,
                                    timestamp: hdr.timestamp,
                                    data: data[body_off..].to_vec(),
                                });
                            }
                        }
                    }
                }
                TEMPLATE_SESSION_EVENT => {
                    if let Ok(ev) = SessionEvent::decode(data) {
                        if ev.cluster_session_id == session_id {
                            events.push(EgressEvent::SessionEvent {
                                cluster_session_id: ev.cluster_session_id,
                                correlation_id: ev.correlation_id,
                                leadership_term_id: ev.leadership_term_id,
                                leader_member_id: ev.leader_member_id,
                                code: ev.code,
                                detail: ev.detail,
                            });
                        }
                    }
                }
                TEMPLATE_NEW_LEADER_EVENT => {
                    if let Ok(ev) = NewLeaderEvent::decode(data) {
                        if ev.cluster_session_id == session_id {
                            if !Self::is_stale_leader_update(
                                self.leadership_term_id,
                                self.leader_member_id,
                                ev.leadership_term_id,
                                ev.leader_member_id,
                            ) && Self::should_replace_leader_update(
                                self.leadership_term_id,
                                new_leader_update.as_ref().map(|u| u.0),
                                ev.leadership_term_id,
                            ) {
                                new_leader_update = Some((
                                    ev.leadership_term_id,
                                    ev.leader_member_id,
                                    ev.ingress_endpoints.clone(),
                                ));
                            }
                            events.push(EgressEvent::NewLeader {
                                cluster_session_id: ev.cluster_session_id,
                                leadership_term_id: ev.leadership_term_id,
                                leader_member_id: ev.leader_member_id,
                                ingress_endpoints: ev.ingress_endpoints,
                            });
                        }
                    }
                }
                TEMPLATE_ADMIN_RESPONSE => {
                    if let Ok(resp) = AdminResponse::decode(data) {
                        if resp.cluster_session_id == session_id {
                            events.push(EgressEvent::AdminResponse {
                                cluster_session_id: resp.cluster_session_id,
                                correlation_id: resp.correlation_id,
                                request_type: resp.request_type,
                                response_code: resp.response_code,
                                message: resp.message,
                                payload: resp.payload,
                            });
                        }
                    }
                }
                _ => {}
            }
        });

        if let Some((term, leader_id, endpoints)) = new_leader_update {
            self.apply_new_leader(term, leader_id, &endpoints);
        }

        events
    }

    /// Zero-allocation egress poll invoking `listener`.
    pub fn poll_egress_with(
        &mut self,
        listener: &mut dyn EgressListener,
        fragment_limit: usize,
    ) -> usize {
        let session_id = self.cluster_session_id;
        let mut new_leader_update: Option<(i64, i32, String)> = None;

        let n = self.assembler.poll(&self.egress_subscription, fragment_limit, |data, header| {
            let Ok(sh) = SbeMessageHeader::decode(data) else {
                return;
            };
            if sh.schema_id != CLUSTER_SCHEMA_ID {
                return;
            }
            match sh.template_id {
                TEMPLATE_SESSION_MESSAGE_HEADER => {
                    let body_off = crate::codecs::SBE_MESSAGE_HEADER_LENGTH + sh.block_length as usize;
                    if data.len() >= body_off && data.len() >= SESSION_HEADER_LENGTH {
                        if let Ok(hdr) = SessionMessageHeader::decode(data) {
                            if hdr.cluster_session_id == session_id {
                                listener.on_message(
                                    hdr.cluster_session_id,
                                    hdr.timestamp,
                                    &data[body_off..],
                                    header,
                                );
                            }
                        }
                    }
                }
                TEMPLATE_SESSION_EVENT => {
                    if let Ok(ev) = SessionEvent::decode(data) {
                        if ev.cluster_session_id == session_id {
                            listener.on_session_event(
                                ev.correlation_id,
                                ev.cluster_session_id,
                                ev.leadership_term_id,
                                ev.leader_member_id,
                                ev.code,
                                &ev.detail,
                            );
                        }
                    }
                }
                TEMPLATE_NEW_LEADER_EVENT => {
                    if let Ok(ev) = NewLeaderEvent::decode(data) {
                        if ev.cluster_session_id == session_id {
                            if !Self::is_stale_leader_update(
                                self.leadership_term_id,
                                self.leader_member_id,
                                ev.leadership_term_id,
                                ev.leader_member_id,
                            ) && Self::should_replace_leader_update(
                                self.leadership_term_id,
                                new_leader_update.as_ref().map(|u| u.0),
                                ev.leadership_term_id,
                            ) {
                                new_leader_update = Some((
                                    ev.leadership_term_id,
                                    ev.leader_member_id,
                                    ev.ingress_endpoints.clone(),
                                ));
                            }
                            listener.on_new_leader(
                                ev.cluster_session_id,
                                ev.leadership_term_id,
                                ev.leader_member_id,
                                &ev.ingress_endpoints,
                            );
                        }
                    }
                }
                TEMPLATE_ADMIN_RESPONSE => {
                    if let Ok(resp) = AdminResponse::decode(data) {
                        if resp.cluster_session_id == session_id {
                            listener.on_admin_response(
                                resp.cluster_session_id,
                                resp.correlation_id,
                                resp.request_type,
                                resp.response_code,
                                &resp.message,
                                &resp.payload,
                            );
                        }
                    }
                }
                _ => {}
            }
        });

        if let Some((term, leader_id, endpoints)) = new_leader_update {
            self.apply_new_leader(term, leader_id, &endpoints);
        }
        n
    }

    fn build_ingress_channel(base_channel: &str, endpoint: &str) -> String {
        if let Ok(mut uri) = aeron_common::channel_uri::ChannelUri::parse(base_channel) {
            if uri.media() == "udp"
                && uri
                    .put(aeron_common::channel_uri::ENDPOINT_PARAM_NAME, endpoint)
                    .is_ok()
            {
                return uri.to_string();
            }
        }
        aeron_common::channel_uri::ChannelUri::create_destination_uri("aeron:udp", endpoint)
            .unwrap_or_default()
    }

    fn should_replace_leader_update(
        current_term: i64,
        pending_best: Option<i64>,
        candidate_term: i64,
    ) -> bool {
        match pending_best {
            Some(best) => candidate_term > best,
            None => candidate_term >= current_term,
        }
    }

    fn is_stale_leader_update(
        current_term: i64,
        current_leader: i32,
        term: i64,
        leader_id: i32,
    ) -> bool {
        term < current_term || (term == current_term && leader_id == current_leader)
    }

    fn apply_new_leader(&mut self, term: i64, leader_id: i32, endpoints: &str) {
        if Self::is_stale_leader_update(
            self.leadership_term_id,
            self.leader_member_id,
            term,
            leader_id,
        ) {
            return;
        }
        self.leadership_term_id = term;
        self.leader_member_id = leader_id;
        Self::update_endpoints_from_detail(&mut self.member_endpoints, endpoints);
        if let Some(ep) = self.member_endpoints.get(leader_id) {
            let new_ch = Self::build_ingress_channel(&self.ctx.ingress_channel, ep);
            if let Some(mut old) = self.ingress_publication.take() {
                let _ = old.close();
            }
            if let Ok(pub_) = self
                .aeron
                .add_exclusive_publication(&new_ch, self.ctx.ingress_stream_id)
            {
                self.ingress_publication = Some(pub_);
            }
        }
        let _ = NULL_VALUE;
    }

    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        if let Some(mut pub_) = self.ingress_publication.take() {
            self.encode_buf.clear();
            SessionCloseRequest {
                leadership_term_id: self.leadership_term_id,
                cluster_session_id: self.cluster_session_id,
            }
            .encode(&mut self.encode_buf);
            let _ = pub_.offer(&self.encode_buf);
            let _ = pub_.close();
        }
        let _ = self.egress_subscription.close();
        if self.owns_aeron {
            self.aeron.close();
        }
    }
}

impl Drop for AeronCluster {
    fn drop(&mut self) {
        self.close();
    }
}

/// Non-blocking cluster egress poller matching `io.aeron.cluster.client.EgressPoller` (`08` §4.2).
///
/// Explicitly skips foreign schemas (`schema_id != CLUSTER_SCHEMA_ID`) so application-specific
/// extension streams sharing the egress subscription do not disturb cluster egress handling.
pub struct EgressPoller {
    subscription: Subscription,
    assembler: SessionAssembler,
    cluster_session_id: i64,
    template_id: i32,
    is_poll_complete: bool,
    pub last_event: Option<EgressEvent>,
}

impl EgressPoller {
    pub fn new(subscription: Subscription, cluster_session_id: i64) -> Self {
        Self {
            subscription,
            assembler: SessionAssembler::new(),
            cluster_session_id,
            template_id: NULL_VALUE,
            is_poll_complete: false,
            last_event: None,
        }
    }

    pub fn template_id(&self) -> i32 {
        self.template_id
    }

    pub fn is_poll_complete(&self) -> bool {
        self.is_poll_complete
    }

    pub fn poll(&mut self) -> usize {
        self.template_id = NULL_VALUE;
        self.is_poll_complete = false;
        self.last_event = None;
        let session_id = self.cluster_session_id;
        let mut parsed = None;
        let mut tid = NULL_VALUE;
        let mut complete = false;

        let n = self
            .assembler
            .controlled_poll(&self.subscription, FRAGMENT_LIMIT, |data, _| {
                if complete {
                    return ControlledAction::Break;
                }
                let Ok(sh) = SbeMessageHeader::decode(data) else {
                    return ControlledAction::Continue;
                };
                if sh.schema_id != CLUSTER_SCHEMA_ID {
                    // skip unknown schemas (ControlledAction::Continue)
                    return ControlledAction::Continue;
                }
                tid = sh.template_id as i32;
                match sh.template_id {
                    TEMPLATE_SESSION_MESSAGE_HEADER
                        if data.len()
                            >= crate::codecs::SBE_MESSAGE_HEADER_LENGTH + sh.block_length as usize
                            && data.len() >= SESSION_HEADER_LENGTH =>
                    {
                        let body_off =
                            crate::codecs::SBE_MESSAGE_HEADER_LENGTH + sh.block_length as usize;
                        if let Ok(hdr) = SessionMessageHeader::decode(data) {
                            if hdr.cluster_session_id == session_id {
                                parsed = Some(EgressEvent::Message {
                                    cluster_session_id: hdr.cluster_session_id,
                                    timestamp: hdr.timestamp,
                                    data: data[body_off..].to_vec(),
                                });
                                complete = true;
                                return ControlledAction::Break;
                            }
                        }
                    }
                    TEMPLATE_SESSION_EVENT => {
                        if let Ok(ev) = SessionEvent::decode(data) {
                            if ev.cluster_session_id == session_id {
                                parsed = Some(EgressEvent::SessionEvent {
                                    cluster_session_id: ev.cluster_session_id,
                                    correlation_id: ev.correlation_id,
                                    leadership_term_id: ev.leadership_term_id,
                                    leader_member_id: ev.leader_member_id,
                                    code: ev.code,
                                    detail: ev.detail,
                                });
                                complete = true;
                                return ControlledAction::Break;
                            }
                        }
                    }
                    TEMPLATE_NEW_LEADER_EVENT => {
                        if let Ok(ev) = NewLeaderEvent::decode(data) {
                            if ev.cluster_session_id == session_id {
                                parsed = Some(EgressEvent::NewLeader {
                                    cluster_session_id: ev.cluster_session_id,
                                    leadership_term_id: ev.leadership_term_id,
                                    leader_member_id: ev.leader_member_id,
                                    ingress_endpoints: ev.ingress_endpoints,
                                });
                                complete = true;
                                return ControlledAction::Break;
                            }
                        }
                    }
                    TEMPLATE_ADMIN_RESPONSE => {
                        if let Ok(resp) = AdminResponse::decode(data) {
                            if resp.cluster_session_id == session_id {
                                parsed = Some(EgressEvent::AdminResponse {
                                    cluster_session_id: resp.cluster_session_id,
                                    correlation_id: resp.correlation_id,
                                    request_type: resp.request_type,
                                    response_code: resp.response_code,
                                    message: resp.message,
                                    payload: resp.payload,
                                });
                                complete = true;
                                return ControlledAction::Break;
                            }
                        }
                    }
                    _ => {}
                }
                ControlledAction::Continue
            });
        self.template_id = tid;
        self.is_poll_complete = complete;
        self.last_event = parsed;
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_ingress_channel_preserves_uri_params() {
        assert_eq!(
            AeronCluster::build_ingress_channel(
                "aeron:udp?interface=127.0.0.1|term-length=64k|mtu=1408",
                "127.0.0.2:9010"
            ),
            "aeron:udp?endpoint=127.0.0.2:9010|interface=127.0.0.1|mtu=1408|term-length=64k"
        );
        assert_eq!(
            AeronCluster::build_ingress_channel("aeron:ipc", "127.0.0.2:9010"),
            "aeron:udp?endpoint=127.0.0.2:9010"
        );
    }

    #[test]
    fn stale_leader_update_guard_rejects_old_term_and_duplicate_leader() {
        assert!(AeronCluster::is_stale_leader_update(5, 1, 4, 2));
        assert!(AeronCluster::is_stale_leader_update(5, 1, 5, 1));
        assert!(!AeronCluster::is_stale_leader_update(5, 1, 5, 2));
        assert!(!AeronCluster::is_stale_leader_update(5, 1, 6, 1));
        assert!(AeronCluster::should_replace_leader_update(1, None, 3));
        assert!(!AeronCluster::should_replace_leader_update(1, Some(3), 2));
        assert!(!AeronCluster::should_replace_leader_update(1, Some(3), 3));
        assert!(AeronCluster::should_replace_leader_update(1, Some(3), 4));
    }
}
