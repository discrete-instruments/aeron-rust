use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use aeron_client::{
    Aeron, Context as ClientContext, Counter, Subscription, SYSTEM_COUNTER_ID_AERON_VERSION,
};
use aeron_common::channel_uri::default_aeron_dir;
use aeron_common::concurrent::counters::RECORD_ALLOCATED;
use aeron_common::concurrent::CountersReader;
use aeron_common::counters::{
    DRIVER_SUBSCRIPTION_POSITION_TYPE_ID, SELECTOR_CLIENTS_COUNTER_TYPE_ID,
    SELECTOR_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID, SELECTOR_MAX_CYCLE_TIME_TYPE_ID,
    SELECTOR_SUBSCRIPTIONS_COUNTER_TYPE_ID,
};
use aeron_common::properties::PropertyStore;
use mio::net::{TcpListener, TcpStream};
use mio::{Events, Interest, Poll, Token};

use crate::error::{Result, SelectorError};
use crate::histogram::CycleHistogram;
use crate::protocol::{
    current_version_tuple, is_protocol_compatible, validate_driver_version, SelectorFrame,
    ERR_DRIVER_ERROR, ERR_DUPLICATE_CLIENT, ERR_INVALID_REQUEST, ERR_VERSION_MISMATCH,
    SELECTOR_COMMIT, SELECTOR_VERSION_MAJOR, SELECTOR_VERSION_MINOR, SELECTOR_VERSION_PATCH,
    SELECTOR_VERSION_TEXT,
};

const LISTENER_TOKEN: Token = Token(0);
const MAX_CLIENT_READ_BUF: usize = 1024 * 1024;
const MAX_CLIENT_WRITE_BUF_BYTES: usize = 4 * 1024 * 1024;
const BUF_COMPACT_THRESHOLD: usize = 4096;
const ACTIVE_WAITER_POLL_TIMEOUT: Duration = Duration::from_micros(200);
const IDLE_POLL_TIMEOUT: Duration = Duration::from_millis(5);
const COUNTER_REFRESH_MIN_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone)]
pub struct SelectorDaemonConfig {
    pub aeron_dir: PathBuf,
    pub bind_address: SocketAddr,
    pub cycle_threshold_ns: i64,
    pub daemon_client_id: i64,
    pub commit: String,
}

impl Default for SelectorDaemonConfig {
    fn default() -> Self {
        Self {
            aeron_dir: default_aeron_dir(),
            bind_address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            cycle_threshold_ns: 1_000_000_000,
            daemon_client_id: 1,
            commit: SELECTOR_COMMIT.to_string(),
        }
    }
}

impl SelectorDaemonConfig {
    pub fn from_property_store(store: &PropertyStore) -> Result<Self> {
        let mut cfg = Self::default();
        if let Some(dir) = store.get("aeron.dir") {
            cfg.aeron_dir = PathBuf::from(dir);
        }
        if let Some(addr_str) = store.get("aeron.selector.address") {
            cfg.bind_address = addr_str.parse::<SocketAddr>().map_err(|e| {
                SelectorError::InvalidArgument(format!(
                    "invalid aeron.selector.address '{addr_str}': {e}"
                ))
            })?;
        }
        cfg.cycle_threshold_ns = store
            .get_i64("aeron.selector.cycle.time.threshold", cfg.cycle_threshold_ns)
            .map_err(|e| SelectorError::InvalidArgument(e.to_string()))?;
        if cfg.cycle_threshold_ns <= 0 {
            return Err(SelectorError::InvalidArgument(
                "cycle threshold must be > 0 ns".into(),
            ));
        }
        cfg.daemon_client_id = store
            .get_i64("aeron.selector.client.id", cfg.daemon_client_id)
            .map_err(|e| SelectorError::InvalidArgument(e.to_string()))?;
        Ok(cfg)
    }
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct MonitoredKey {
    channel: String,
    stream_id: i32,
}

struct MonitoredSubscription {
    subscription: Subscription,
    ref_count: usize,
}

#[derive(Debug, Clone)]
struct RegisteredSub {
    sub_registration_id: i64,
    key: MonitoredKey,
    pos_counters: Vec<(i32, i32)>, // (counter_id, session_id)
    last_img_count: usize,
    last_counter_refresh: Option<Instant>,
}

struct ClientConn {
    stream: TcpStream,
    read_buf: Vec<u8>,
    read_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    writable_registered: bool,
    handshake_done: bool,
    aeron_client_id: Option<i64>,
    subs: Vec<RegisteredSub>,
    pending_wait_seq: Option<u64>,
    close_after_flush: bool,
}

impl ClientConn {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            read_buf: Vec::with_capacity(4096),
            read_pos: 0,
            write_buf: Vec::with_capacity(4096),
            write_pos: 0,
            writable_registered: false,
            handshake_done: false,
            aeron_client_id: None,
            subs: Vec::new(),
            pending_wait_seq: None,
            close_after_flush: false,
        }
    }

    #[inline]
    fn unread_slice(&self) -> &[u8] {
        &self.read_buf[self.read_pos..]
    }

    #[inline]
    fn unread_len(&self) -> usize {
        self.read_buf.len() - self.read_pos
    }

    #[inline]
    fn consume_read(&mut self, n: usize) {
        self.read_pos += n;
        if self.read_pos >= self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
        } else if self.read_pos >= BUF_COMPACT_THRESHOLD {
            let rem = self.read_buf.len() - self.read_pos;
            self.read_buf.copy_within(self.read_pos.., 0);
            self.read_buf.truncate(rem);
            self.read_pos = 0;
        }
    }

    #[inline]
    fn has_pending_write(&self) -> bool {
        self.write_pos < self.write_buf.len()
    }

    fn compact_write_buf(&mut self) {
        if self.write_pos >= self.write_buf.len() {
            self.write_buf.clear();
            self.write_pos = 0;
        } else if self.write_pos >= BUF_COMPACT_THRESHOLD {
            let rem = self.write_buf.len() - self.write_pos;
            self.write_buf.copy_within(self.write_pos.., 0);
            self.write_buf.truncate(rem);
            self.write_pos = 0;
        }
    }

    #[inline]
    fn pending_write_bytes(&self) -> usize {
        self.write_buf.len().saturating_sub(self.write_pos)
    }

    fn queue_ready_notify(&mut self, seq: u64, ready_sub_reg_ids: &[i64]) -> bool {
        self.compact_write_buf();
        if self.pending_write_bytes() >= MAX_CLIENT_WRITE_BUF_BYTES {
            return false;
        }
        let prev_len = self.write_buf.len();
        SelectorFrame::encode_ready_notify(seq, ready_sub_reg_ids, &mut self.write_buf);
        if self.pending_write_bytes() > MAX_CLIENT_WRITE_BUF_BYTES {
            self.write_buf.truncate(prev_len);
            return false;
        }
        true
    }

    fn queue_frame(&mut self, frame: &SelectorFrame) -> bool {
        self.compact_write_buf();
        if self.pending_write_bytes() >= MAX_CLIENT_WRITE_BUF_BYTES {
            return false;
        }
        let prev_len = self.write_buf.len();
        frame.encode(&mut self.write_buf);
        if self.pending_write_bytes() > MAX_CLIENT_WRITE_BUF_BYTES {
            self.write_buf.truncate(prev_len);
            return false;
        }
        true
    }

    fn flush_write(&mut self) -> Result<()> {
        while self.write_pos < self.write_buf.len() {
            match self.stream.write(&self.write_buf[self.write_pos..]) {
                Ok(0) => {
                    return Err(SelectorError::Io(std::io::Error::new(
                        ErrorKind::WriteZero,
                        "client closed socket while flushing",
                    )))
                }
                Ok(n) => {
                    self.write_pos += n;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(SelectorError::Io(e)),
            }
        }
        if self.write_pos >= self.write_buf.len() {
            self.write_buf.clear();
            self.write_pos = 0;
        } else if self.write_pos >= BUF_COMPACT_THRESHOLD {
            let rem = self.write_buf.len() - self.write_pos;
            self.write_buf.copy_within(self.write_pos.., 0);
            self.write_buf.truncate(rem);
            self.write_pos = 0;
        }
        Ok(())
    }
}

/// Single-threaded Transport Selector daemon (`aeronsd`).
pub struct SelectorDaemon {
    aeron: Aeron,
    config: SelectorDaemonConfig,
    listener: TcpListener,
    local_addr: SocketAddr,
    poll: Poll,
    events: Events,
    event_tokens: Vec<Token>,
    waiter_tokens: Vec<Token>,
    ready_scratch: Vec<i64>,
    clients: HashMap<Token, ClientConn>,
    active_client_ids: HashMap<i64, Token>,
    next_token: usize,
    monitored: HashMap<MonitoredKey, MonitoredSubscription>,
    clients_counter: Counter,
    subscriptions_counter: Counter,
    max_cycle_time_counter: Counter,
    cycle_threshold_exceeded_counter: Counter,
    histogram: CycleHistogram,
    startup_banner: String,
    active_subs_total: usize,
    closed: bool,
}

impl SelectorDaemon {
    pub fn start(config: SelectorDaemonConfig) -> Result<Self> {
        let cctx = ClientContext::new()
            .set_aeron_dir(&config.aeron_dir)
            .set_use_conductor_agent_invoker(true)
            .set_client_name("aeronsd");
        let aeron = Aeron::connect(cctx)?;

        let counters_reader = aeron.counters_reader();
        let driver_ver = counters_reader
            .get_counter_value(SYSTEM_COUNTER_ID_AERON_VERSION)
            .map_err(|_| SelectorError::Protocol("missing AERON_VERSION system counter".into()))?;
        validate_driver_version(driver_ver as i32)?;

        let std_listener = std::net::TcpListener::bind(config.bind_address)?;
        std_listener.set_nonblocking(true)?;
        let local_addr = std_listener.local_addr()?;
        let mut listener = TcpListener::from_std(std_listener);

        let poll = Poll::new()?;
        poll.registry()
            .register(&mut listener, LISTENER_TOKEN, Interest::READABLE)?;

        let pid = std::process::id();
        let key = config.daemon_client_id.to_le_bytes();
        let clients_label = format!(
            "aeronsd clients: clientId={} version={} commit={} pid={} address={}",
            config.daemon_client_id, SELECTOR_VERSION_TEXT, config.commit, pid, local_addr
        );
        let subs_label = format!("aeronsd subscriptions: clientId={}", config.daemon_client_id);
        let max_cycle_label = format!(
            "aeronsd max cycle time in ns: clientId={}",
            config.daemon_client_id
        );
        let exceeded_label = format!(
            "aeronsd cycle time threshold exceeded count: clientId={} threshold={}ns",
            config.daemon_client_id, config.cycle_threshold_ns
        );

        let clients_counter =
            aeron.add_counter(SELECTOR_CLIENTS_COUNTER_TYPE_ID, &key, &clients_label)?;
        clients_counter.set(0);
        let subscriptions_counter =
            aeron.add_counter(SELECTOR_SUBSCRIPTIONS_COUNTER_TYPE_ID, &key, &subs_label)?;
        subscriptions_counter.set(0);
        let max_cycle_time_counter =
            aeron.add_counter(SELECTOR_MAX_CYCLE_TIME_TYPE_ID, &key, &max_cycle_label)?;
        max_cycle_time_counter.set(0);
        let cycle_threshold_exceeded_counter = aeron.add_counter(
            SELECTOR_CYCLE_TIME_THRESHOLD_EXCEEDED_TYPE_ID,
            &key,
            &exceeded_label,
        )?;
        cycle_threshold_exceeded_counter.set(0);

        let startup_banner = format!(
            "{} : {:>20} - {}",
            clients_counter.id(),
            0,
            clients_label
        );

        Ok(Self {
            aeron,
            histogram: CycleHistogram::new(config.cycle_threshold_ns),
            config,
            listener,
            local_addr,
            poll,
            events: Events::with_capacity(128),
            event_tokens: Vec::with_capacity(128),
            waiter_tokens: Vec::with_capacity(32),
            ready_scratch: Vec::with_capacity(32),
            clients: HashMap::new(),
            active_client_ids: HashMap::new(),
            next_token: 1,
            monitored: HashMap::new(),
            clients_counter,
            subscriptions_counter,
            max_cycle_time_counter,
            cycle_threshold_exceeded_counter,
            startup_banner,
            active_subs_total: 0,
            closed: false,
        })
    }

    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[inline]
    pub fn startup_banner(&self) -> &str {
        &self.startup_banner
    }

    #[inline]
    pub fn counters_reader(&self) -> CountersReader {
        self.aeron.counters_reader()
    }

    #[inline]
    pub fn histogram(&self) -> &CycleHistogram {
        &self.histogram
    }

    #[inline]
    pub fn clients_counter_id(&self) -> i32 {
        self.clients_counter.id()
    }

    #[inline]
    pub fn subscriptions_counter_id(&self) -> i32 {
        self.subscriptions_counter.id()
    }

    #[inline]
    pub fn max_cycle_time_counter_id(&self) -> i32 {
        self.max_cycle_time_counter.id()
    }

    #[inline]
    pub fn threshold_exceeded_counter_id(&self) -> i32 {
        self.cycle_threshold_exceeded_counter.id()
    }

    #[inline]
    pub fn active_client_count(&self) -> usize {
        self.active_client_ids.len()
    }

    /// Runs the single-threaded readiness duty cycle until `stop` becomes `true`.
    pub fn run_until(&mut self, stop: &AtomicBool) -> Result<()> {
        while !stop.load(Ordering::Acquire) {
            let any_waiter = self.clients.values().any(|c| c.pending_wait_seq.is_some());
            let timeout = if any_waiter {
                ACTIVE_WAITER_POLL_TIMEOUT
            } else {
                IDLE_POLL_TIMEOUT
            };
            self.step(timeout)?;
        }
        Ok(())
    }

    /// Executes one poll + conductor + readiness pass.
    pub fn step(&mut self, poll_timeout: Duration) -> Result<usize> {
        match self.poll.poll(&mut self.events, Some(poll_timeout)) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => return Ok(0),
            Err(e) => return Err(SelectorError::Io(e)),
        }

        let cycle_start = Instant::now();
        let mut work = 0usize;

        self.event_tokens.clear();
        for ev in self.events.iter() {
            self.event_tokens.push(ev.token());
        }
        for i in 0..self.event_tokens.len() {
            let token = self.event_tokens[i];
            if token == LISTENER_TOKEN {
                work += self.accept_clients()?;
            } else {
                work += self.service_client_io(token);
            }
        }

        work += self.aeron.conductor_do_work();
        work += self.dispatch_pending_waiters(cycle_start);

        let elapsed_ns = cycle_start.elapsed().as_nanos().min(i64::MAX as u128) as i64;
        let (new_max, exceeded) = self.histogram.record_ns(elapsed_ns);
        if new_max {
            self.max_cycle_time_counter
                .atomic()
                .propose_max_ordered(elapsed_ns);
        }
        if exceeded {
            self.cycle_threshold_exceeded_counter.increment_ordered();
        }

        Ok(work)
    }

    fn accept_clients(&mut self) -> Result<usize> {
        let mut accepted = 0usize;
        loop {
            match self.listener.accept() {
                Ok((mut stream, _addr)) => {
                    let _ = stream.set_nodelay(true);
                    let mut token_val = self.next_token.max(1);
                    while token_val == LISTENER_TOKEN.0
                        || self.clients.contains_key(&Token(token_val))
                    {
                        token_val = token_val.wrapping_add(1).max(1);
                    }
                    let token = Token(token_val);
                    self.next_token = token_val.wrapping_add(1).max(1);
                    self.poll
                        .registry()
                        .register(&mut stream, token, Interest::READABLE)?;
                    self.clients.insert(token, ClientConn::new(stream));
                    accepted += 1;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::Interrupted
                            | ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted
                            | ErrorKind::ConnectionRefused
                    ) =>
                {
                    continue
                }
                Err(e) if is_transient_accept_resource_error(&e) => break,
                Err(e) => return Err(SelectorError::Io(e)),
            }
        }
        Ok(accepted)
    }

    fn sync_client_interest(&mut self, token: Token) {
        if let Some(conn) = self.clients.get_mut(&token) {
            let want_writable = conn.has_pending_write();
            if conn.writable_registered != want_writable {
                let interest = if want_writable {
                    Interest::READABLE | Interest::WRITABLE
                } else {
                    Interest::READABLE
                };
                if self
                    .poll
                    .registry()
                    .reregister(&mut conn.stream, token, interest)
                    .is_ok()
                {
                    conn.writable_registered = want_writable;
                }
            }
        }
    }

    fn require_handshake(&mut self, token: Token, action: &str) -> bool {
        if self.clients.get(&token).is_some_and(|c| c.handshake_done) {
            return true;
        }
        let overflow = if let Some(conn) = self.clients.get_mut(&token) {
            let ok = conn.queue_frame(&SelectorFrame::Error {
                code: ERR_INVALID_REQUEST,
                message: format!("ClientHello required before {action}"),
            });
            conn.close_after_flush = true;
            !ok
        } else {
            false
        };
        if overflow {
            self.disconnect_client(token);
        }
        false
    }

    fn service_client_io(&mut self, token: Token) -> usize {
        let mut work = 0usize;
        let mut should_drop = false;
        let mut peer_eof = false;

        if let Some(conn) = self.clients.get_mut(&token) {
            if !conn.close_after_flush {
                let mut tmp = [0u8; 4096];
                loop {
                    match conn.stream.read(&mut tmp) {
                        Ok(0) => {
                            peer_eof = true;
                            break;
                        }
                        Ok(n) => {
                            if conn.unread_len() + n > MAX_CLIENT_READ_BUF {
                                should_drop = true;
                                break;
                            }
                            if conn.read_pos > 0 && conn.read_pos == conn.read_buf.len() {
                                conn.read_buf.clear();
                                conn.read_pos = 0;
                            }
                            conn.read_buf.extend_from_slice(&tmp[..n]);
                            work += 1;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => {
                            should_drop = true;
                            break;
                        }
                    }
                }
            }
        }

        if !should_drop {
            loop {
                let decoded = {
                    let Some(conn) = self.clients.get_mut(&token) else {
                        break;
                    };
                    if conn.close_after_flush {
                        break;
                    }
                    match SelectorFrame::try_decode(conn.unread_slice()) {
                        Ok(Some((frame, consumed))) => {
                            conn.consume_read(consumed);
                            Some(frame)
                        }
                        Ok(None) => None,
                        Err(err) => {
                            if !conn.queue_frame(&SelectorFrame::Error {
                                code: ERR_INVALID_REQUEST,
                                message: err.to_string(),
                            }) {
                                should_drop = true;
                            }
                            conn.close_after_flush = true;
                            None
                        }
                    }
                };
                let Some(frame) = decoded else {
                    break;
                };
                work += 1;
                if self.handle_client_frame(token, frame) {
                    should_drop = true;
                    break;
                }
            }
        }

        if peer_eof {
            if let Some(conn) = self.clients.get_mut(&token) {
                conn.close_after_flush = true;
            }
        }

        if let Some(conn) = self.clients.get_mut(&token) {
            if conn.flush_write().is_err() || (conn.close_after_flush && !conn.has_pending_write())
            {
                should_drop = true;
            }
        }

        if should_drop {
            self.disconnect_client(token);
        } else {
            self.sync_client_interest(token);
        }

        work
    }

    /// Returns `true` if the client connection should be terminated immediately.
    fn handle_client_frame(&mut self, token: Token, frame: SelectorFrame) -> bool {
        match frame {
            SelectorFrame::ClientHello {
                major,
                minor,
                patch,
                aeron_client_id,
            } => {
                if self.clients.get(&token).is_some_and(|c| c.handshake_done) {
                    if let Some(conn) = self.clients.get_mut(&token) {
                        if !conn.queue_frame(&SelectorFrame::Error {
                            code: ERR_INVALID_REQUEST,
                            message: "duplicate ClientHello on established connection".into(),
                        }) {
                            return true;
                        }
                        conn.close_after_flush = true;
                    }
                    return false;
                }
                if !is_protocol_compatible((major, minor, patch), current_version_tuple()) {
                    if let Some(conn) = self.clients.get_mut(&token) {
                        if !conn.queue_frame(&SelectorFrame::Error {
                            code: ERR_VERSION_MISMATCH,
                            message: format!(
                                "version mismatch: client={major}.{minor}.{patch} daemon={SELECTOR_VERSION_TEXT}"
                            ),
                        }) {
                            return true;
                        }
                        conn.close_after_flush = true;
                    }
                    return false;
                }

                if self.active_client_ids.contains_key(&aeron_client_id) {
                    if let Some(conn) = self.clients.get_mut(&token) {
                        if !conn.queue_frame(&SelectorFrame::Error {
                            code: ERR_DUPLICATE_CLIENT,
                            message: format!(
                                "multiple selector clients rejected for Aeron clientId={aeron_client_id}"
                            ),
                        }) {
                            return true;
                        }
                        conn.close_after_flush = true;
                    }
                    return false;
                }

                self.active_client_ids.insert(aeron_client_id, token);
                // Counter 300 is a metadata label carrier whose value stays 0 per spec §4.
                if let Some(conn) = self.clients.get_mut(&token) {
                    conn.handshake_done = true;
                    conn.aeron_client_id = Some(aeron_client_id);
                    if !conn.queue_frame(&SelectorFrame::ServerHello {
                        major: SELECTOR_VERSION_MAJOR,
                        minor: SELECTOR_VERSION_MINOR,
                        patch: SELECTOR_VERSION_PATCH,
                        assigned_client_id: self.config.daemon_client_id,
                    }) {
                        return true;
                    }
                }
                false
            }
            SelectorFrame::RegisterSubscription {
                sub_registration_id,
                stream_id,
                channel,
            } => {
                if !self.require_handshake(token, "registering") {
                    return false;
                }
                let Some(conn) = self.clients.get_mut(&token) else {
                    return false;
                };
                if channel.is_empty() {
                    return !conn.queue_frame(&SelectorFrame::Error {
                        code: ERR_INVALID_REQUEST,
                        message: "subscription channel must not be empty".into(),
                    });
                }
                if let Some((prev_stream, prev_channel)) = conn
                    .subs
                    .iter()
                    .find(|s| s.sub_registration_id == sub_registration_id)
                    .map(|s| (s.key.stream_id, s.key.channel.as_str()))
                {
                    let reply = if prev_stream == stream_id && prev_channel == channel {
                        SelectorFrame::Ack {
                            ref_id: sub_registration_id,
                        }
                    } else {
                        SelectorFrame::Error {
                            code: ERR_INVALID_REQUEST,
                            message: format!(
                                "sub_registration_id {sub_registration_id} already registered for {prev_channel}:{prev_stream}"
                            ),
                        }
                    };
                    return !conn.queue_frame(&reply);
                }

                let key = MonitoredKey { channel, stream_id };
                if let Err(err) = self.retain_monitored(&key) {
                    if let Some(conn) = self.clients.get_mut(&token) {
                        if !conn.queue_frame(&SelectorFrame::Error {
                            code: ERR_DRIVER_ERROR,
                            message: err.to_string(),
                        }) {
                            return true;
                        }
                    }
                    return false;
                }

                let mut overflow = false;
                if let Some(conn) = self.clients.get_mut(&token) {
                    conn.subs.push(RegisteredSub {
                        sub_registration_id,
                        key,
                        pos_counters: Vec::new(),
                        last_img_count: 0,
                        last_counter_refresh: None,
                    });
                    overflow = !conn.queue_frame(&SelectorFrame::Ack {
                        ref_id: sub_registration_id,
                    });
                }
                self.active_subs_total += 1;
                self.subscriptions_counter
                    .set(self.active_subs_total as i64);
                overflow
            }
            SelectorFrame::UnregisterSubscription {
                sub_registration_id,
            } => {
                if !self.require_handshake(token, "unregistering") {
                    return false;
                }
                let mut overflow = false;
                let removed_key = if let Some(conn) = self.clients.get_mut(&token) {
                    if let Some(pos) = conn
                        .subs
                        .iter()
                        .position(|s| s.sub_registration_id == sub_registration_id)
                    {
                        let s = conn.subs.remove(pos);
                        overflow = !conn.queue_frame(&SelectorFrame::Ack {
                            ref_id: sub_registration_id,
                        });
                        Some(s.key)
                    } else {
                        overflow = !conn.queue_frame(&SelectorFrame::Ack {
                            ref_id: sub_registration_id,
                        });
                        None
                    }
                } else {
                    None
                };

                if let Some(key) = removed_key {
                    self.release_monitored(&key);
                    self.active_subs_total = self.active_subs_total.saturating_sub(1);
                    self.subscriptions_counter
                        .set(self.active_subs_total as i64);
                }
                overflow
            }
            SelectorFrame::WaitReady {
                seq,
                immediate_only,
            } => {
                if !self.require_handshake(token, "awaiting ready") {
                    return false;
                }
                let _ = self.aeron.conductor_do_work();
                let mut ready = std::mem::take(&mut self.ready_scratch);
                self.collect_ready_for_client_into(token, Instant::now(), &mut ready);
                let mut overflow = false;
                if !ready.is_empty() || immediate_only {
                    if let Some(conn) = self.clients.get_mut(&token) {
                        conn.pending_wait_seq = None;
                        overflow = !conn.queue_ready_notify(seq, &ready);
                    }
                } else if let Some(conn) = self.clients.get_mut(&token) {
                    conn.pending_wait_seq = Some(seq);
                }
                ready.clear();
                self.ready_scratch = ready;
                overflow
            }
            SelectorFrame::Close => true,
            _ => {
                if let Some(conn) = self.clients.get_mut(&token) {
                    if !conn.queue_frame(&SelectorFrame::Error {
                        code: ERR_INVALID_REQUEST,
                        message: "unexpected selector frame".into(),
                    }) {
                        return true;
                    }
                }
                false
            }
        }
    }

    fn dispatch_pending_waiters(&mut self, now: Instant) -> usize {
        self.waiter_tokens.clear();
        for (&tok, conn) in &self.clients {
            if conn.pending_wait_seq.is_some() {
                self.waiter_tokens.push(tok);
            }
        }

        let mut notified = 0usize;
        for i in 0..self.waiter_tokens.len() {
            let token = self.waiter_tokens[i];
            let mut ready = std::mem::take(&mut self.ready_scratch);
            self.collect_ready_for_client_into(token, now, &mut ready);
            let has_ready = !ready.is_empty();
            if has_ready {
                let mut should_drop = false;
                if let Some(conn) = self.clients.get_mut(&token) {
                    if let Some(seq) = conn.pending_wait_seq.take() {
                        if !conn.queue_ready_notify(seq, &ready) || conn.flush_write().is_err() {
                            should_drop = true;
                        }
                        notified += 1;
                    }
                }
                if should_drop {
                    self.disconnect_client(token);
                } else {
                    self.sync_client_interest(token);
                }
            }
            ready.clear();
            self.ready_scratch = ready;
        }
        notified
    }

    fn collect_ready_for_client_into(
        &mut self,
        token: Token,
        now: Instant,
        ready: &mut Vec<i64>,
    ) {
        ready.clear();
        let counters = self.aeron.counters_reader();
        let Some(conn) = self.clients.get_mut(&token) else {
            return;
        };
        for sub in &mut conn.subs {
            let Some(mon) = self.monitored.get(&sub.key) else {
                continue;
            };
            let imgs = mon.subscription.images();
            if imgs.is_empty() {
                sub.pos_counters.clear();
                sub.last_img_count = 0;
                sub.last_counter_refresh = None;
                continue;
            }
            let prev_len = sub.pos_counters.len();
            sub.pos_counters.retain(|&(cid, sid)| {
                counters.get_counter_state(cid).ok() == Some(RECORD_ALLOCATED)
                    && counters.get_counter_type_id(cid).ok()
                        == Some(DRIVER_SUBSCRIPTION_POSITION_TYPE_ID)
                    && counters.get_counter_registration_id(cid).ok()
                        == Some(sub.sub_registration_id)
                    && imgs.iter().any(|img| img.session_id() == sid)
            });
            if sub.pos_counters.len() < imgs.len() {
                let should_refresh = imgs.len() != sub.last_img_count
                    || sub.pos_counters.len() < prev_len
                    || sub
                        .last_counter_refresh
                        .is_none_or(|t| now.saturating_duration_since(t) >= COUNTER_REFRESH_MIN_INTERVAL);
                if should_refresh {
                    refresh_sub_pos_counters(
                        &counters,
                        sub.sub_registration_id,
                        sub.key.stream_id,
                        &mut sub.pos_counters,
                        |sid| imgs.iter().any(|img| img.session_id() == sid),
                    );
                    sub.last_img_count = imgs.len();
                    sub.last_counter_refresh = Some(now);
                }
            } else {
                sub.last_img_count = imgs.len();
            }
            let mut is_ready = false;
            for &(counter_id, session_id) in &sub.pos_counters {
                let Ok(app_pos) = counters.get_counter_value(counter_id) else {
                    continue;
                };
                if let Some(img) = imgs.iter().find(|i| i.session_id() == session_id) {
                    // Advance daemon image position to follow the application subscriber so
                    // daemon never holds back publisher flow-control limit.
                    if app_pos > img.position() {
                        img.set_position(app_pos);
                    }
                    if img.has_available_data_at(app_pos) {
                        is_ready = true;
                        break;
                    }
                }
            }
            if is_ready {
                ready.push(sub.sub_registration_id);
            }
        }
    }

    fn retain_monitored(&mut self, key: &MonitoredKey) -> Result<()> {
        if let Some(entry) = self.monitored.get_mut(key) {
            entry.ref_count += 1;
            return Ok(());
        }
        let sub = self.aeron.add_subscription(&key.channel, key.stream_id)?;
        let _ = self.aeron.conductor_do_work();
        self.monitored.insert(
            key.clone(),
            MonitoredSubscription {
                subscription: sub,
                ref_count: 1,
            },
        );
        Ok(())
    }

    fn release_monitored(&mut self, key: &MonitoredKey) {
        let remove = if let Some(entry) = self.monitored.get_mut(key) {
            entry.ref_count = entry.ref_count.saturating_sub(1);
            entry.ref_count == 0
        } else {
            false
        };
        if remove {
            if let Some(entry) = self.monitored.remove(key) {
                let _ = entry.subscription.close();
                let _ = self.aeron.conductor_do_work();
            }
        }
    }

    fn disconnect_client(&mut self, token: Token) {
        if let Some(mut conn) = self.clients.remove(&token) {
            let _ = self.poll.registry().deregister(&mut conn.stream);
            if let Some(cid) = conn.aeron_client_id.take() {
                if self.active_client_ids.get(&cid) == Some(&token) {
                    self.active_client_ids.remove(&cid);
                }
            }
            let subs = std::mem::take(&mut conn.subs);
            let mut dropped = 0usize;
            for sub in subs {
                self.release_monitored(&sub.key);
                dropped += 1;
            }
            if dropped > 0 {
                self.active_subs_total = self.active_subs_total.saturating_sub(dropped);
                self.subscriptions_counter
                    .set(self.active_subs_total as i64);
            }
        }
    }

    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let tokens: Vec<Token> = self.clients.keys().copied().collect();
        for t in tokens {
            self.disconnect_client(t);
        }
        let _ = self.clients_counter.close();
        let _ = self.subscriptions_counter.close();
        let _ = self.max_cycle_time_counter.close();
        let _ = self.cycle_threshold_exceeded_counter.close();
        self.aeron.close();
    }
}

impl Drop for SelectorDaemon {
    fn drop(&mut self) {
        self.close();
    }
}

fn refresh_sub_pos_counters(
    counters: &CountersReader,
    sub_registration_id: i64,
    stream_id: i32,
    out: &mut Vec<(i32, i32)>,
    mut is_active_session: impl FnMut(i32) -> bool,
) {
    out.clear();
    let stream_bytes = stream_id.to_le_bytes();
    counters.for_each(|id, type_id, key, _| {
        if type_id == DRIVER_SUBSCRIPTION_POSITION_TYPE_ID
            && key.len() >= 16
            && key[12..16] == stream_bytes
            && counters.get_counter_registration_id(id).ok() == Some(sub_registration_id)
        {
            let session_id = i32::from_le_bytes([key[8], key[9], key[10], key[11]]);
            if is_active_session(session_id) && !out.iter().any(|&(_, s)| s == session_id) {
                out.push((id, session_id));
            }
        }
    });
}

#[inline]
fn is_transient_accept_resource_error(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(
            e.raw_os_error(),
            Some(code)
                if code == libc::EMFILE
                    || code == libc::ENFILE
                    || code == libc::ENOBUFS
                    || code == libc::ENOMEM
        )
    }
    #[cfg(windows)]
    {
        matches!(e.raw_os_error(), Some(8 | 10024 | 10055))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = e;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_write_buf_rejects_overflow_above_4mib() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let std_stream = std::net::TcpStream::connect(addr).expect("connect loopback");
        let _accepted = listener.accept().expect("accept");
        let mio_stream = TcpStream::from_std(std_stream);
        let mut conn = ClientConn::new(mio_stream);

        let big_msg = "x".repeat(4096);
        let frame = SelectorFrame::Error {
            code: ERR_INVALID_REQUEST,
            message: big_msg,
        };
        let mut queued = 0usize;
        while conn.queue_frame(&frame) {
            queued += 1;
            assert!(conn.pending_write_bytes() <= MAX_CLIENT_WRITE_BUF_BYTES);
            if queued > 2000 {
                panic!("queue_frame did not enforce MAX_CLIENT_WRITE_BUF_BYTES");
            }
        }
        assert!(queued > 0);
        assert!(conn.pending_write_bytes() <= MAX_CLIENT_WRITE_BUF_BYTES);

        let ids: Vec<i64> = (0..1024).collect();
        assert!(!conn.queue_ready_notify(1, &ids));
        assert!(conn.pending_write_bytes() <= MAX_CLIENT_WRITE_BUF_BYTES);
    }
}
