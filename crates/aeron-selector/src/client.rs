use std::io::{ErrorKind, Read, Write};
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use aeron_client::{Aeron, Subscription};
use aeron_common::concurrent::CountersReader;
use aeron_common::counters::resolve_wildcard_channel;
use mio::net::TcpStream;
use mio::{Events, Interest, Poll, Token};

use crate::error::{Result, SelectorError};
use crate::protocol::{
    current_version_tuple, is_protocol_compatible, load_auth_token_file,
    resolve_client_auth_token_path, SelectorFrame, ERR_DUPLICATE_CLIENT, ERR_VERSION_MISMATCH,
    MAX_FRAME_PAYLOAD_LEN, MAX_REGISTER_CHANNEL_LEN,
};

const CLIENT_TOKEN: Token = Token(0);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const BUF_COMPACT_THRESHOLD: usize = 4096;
const MAX_CLIENT_READ_BUF: usize = MAX_FRAME_PAYLOAD_LEN * 4;

fn parse_daemon_version(message: &str) -> Option<(u8, u8, u8)> {
    let (_, tail) = message.split_once("daemon=")?;
    let ver_str = tail.split_whitespace().next()?;
    let mut parts = ver_str.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    Some((major, minor, patch))
}

/// Single-threaded Transport Selector client, strictly bound 1:1 to an [`Aeron`] client.
///
/// `SelectorClient` is `!Send` and `!Sync` and also validates the calling `ThreadId` at runtime.
pub struct SelectorClient {
    stream: TcpStream,
    poll: Poll,
    events: Events,
    read_buf: Vec<u8>,
    read_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    writable_registered: bool,
    bound_flag: Option<Arc<AtomicBool>>,
    owner_thread: ThreadId,
    daemon_version: (u8, u8, u8),
    assigned_client_id: i64,
    ready_ids: Vec<i64>,
    next_seq: u64,
    closed: bool,
    counters_reader: CountersReader,
    _not_send_sync: PhantomData<*mut ()>,
}

impl SelectorClient {
    /// Connects to `daemon_addr` and binds 1:1 to `aeron`.
    ///
    /// Returns [`SelectorError::AlreadyBound`] if another `SelectorClient` is already bound
    /// to this `Aeron` client instance.
    pub fn connect(aeron: &Aeron, daemon_addr: SocketAddr) -> Result<Self> {
        Self::connect_with_version(aeron, daemon_addr, current_version_tuple(), true)
    }

    pub fn connect_with_token(
        aeron: &Aeron,
        daemon_addr: SocketAddr,
        auth_token: [u8; 32],
    ) -> Result<Self> {
        Self::connect_with_version_and_token(
            aeron,
            daemon_addr,
            current_version_tuple(),
            true,
            Some(auth_token),
        )
    }

    /// Variant allowing tests to specify an explicit protocol version or bypass local
    /// `try_bind_selector` to test daemon-side duplicate-client enforcement.
    #[doc(hidden)]
    pub fn connect_with_version(
        aeron: &Aeron,
        daemon_addr: SocketAddr,
        client_version: (u8, u8, u8),
        enforce_local_binding: bool,
    ) -> Result<Self> {
        Self::connect_with_version_and_token(
            aeron,
            daemon_addr,
            client_version,
            enforce_local_binding,
            None,
        )
    }

    #[doc(hidden)]
    pub fn connect_with_version_and_token(
        aeron: &Aeron,
        daemon_addr: SocketAddr,
        client_version: (u8, u8, u8),
        enforce_local_binding: bool,
        auth_token_override: Option<[u8; 32]>,
    ) -> Result<Self> {
        let bound_flag = if enforce_local_binding {
            Some(
                aeron
                    .try_bind_selector()
                    .ok_or(SelectorError::AlreadyBound)?,
            )
        } else {
            None
        };

        let res = Self::connect_inner(
            aeron,
            daemon_addr,
            client_version,
            bound_flag.clone(),
            auth_token_override,
        );
        if res.is_err() {
            if let Some(flag) = bound_flag {
                flag.store(false, Ordering::Release);
            }
        }
        res
    }

    fn connect_inner(
        aeron: &Aeron,
        daemon_addr: SocketAddr,
        client_version: (u8, u8, u8),
        bound_flag: Option<Arc<AtomicBool>>,
        auth_token_override: Option<[u8; 32]>,
    ) -> Result<Self> {
        let auth_token = match auth_token_override {
            Some(tok) => tok,
            None => {
                let path = resolve_client_auth_token_path(aeron.context().aeron_dir());
                load_auth_token_file(&path)?
            }
        };
        let mut stream = TcpStream::connect(daemon_addr)?;
        let mut poll = Poll::new()?;
        let mut events = Events::with_capacity(16);
        poll.registry()
            .register(&mut stream, CLIENT_TOKEN, Interest::READABLE | Interest::WRITABLE)?;

        let deadline = Instant::now() + CONNECT_TIMEOUT;
        loop {
            match stream.peer_addr() {
                Ok(_) => break,
                Err(_) => {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(SelectorError::Io(std::io::Error::new(
                            ErrorKind::TimedOut,
                            "timed out connecting to aeronsd",
                        )));
                    }
                    match poll.poll(&mut events, Some(rem.min(Duration::from_millis(50)))) {
                        Ok(()) => {}
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(SelectorError::Io(e)),
                    }
                    if let Some(err) = stream.take_error()? {
                        return Err(SelectorError::Io(err));
                    }
                }
            }
        }
        let _ = stream.set_nodelay(true);

        let mut client = Self {
            stream,
            poll,
            events,
            read_buf: Vec::with_capacity(4096),
            read_pos: 0,
            write_buf: Vec::with_capacity(1024),
            write_pos: 0,
            writable_registered: true,
            bound_flag,
            owner_thread: std::thread::current().id(),
            daemon_version: (0, 0, 0),
            assigned_client_id: 0,
            ready_ids: Vec::new(),
            next_seq: 1,
            closed: false,
            counters_reader: aeron.counters_reader(),
            _not_send_sync: PhantomData,
        };
        let hello = SelectorFrame::ClientHello {
            major: client_version.0,
            minor: client_version.1,
            patch: client_version.2,
            aeron_client_id: aeron.client_id(),
            auth_token,
        };
        client.send_and_flush(&hello, deadline)?;

        let reply = client.recv_frame(deadline)?;
        match reply {
            SelectorFrame::ServerHello {
                major,
                minor,
                patch,
                assigned_client_id,
            } => {
                if !is_protocol_compatible(client_version, (major, minor, patch)) {
                    return Err(SelectorError::VersionMismatch {
                        client: client_version,
                        daemon: (major, minor, patch),
                    });
                }
                client.daemon_version = (major, minor, patch);
                client.assigned_client_id = assigned_client_id;
                Ok(client)
            }
            SelectorFrame::Error { code, message } => {
                if code == ERR_VERSION_MISMATCH {
                    Err(SelectorError::VersionMismatch {
                        client: client_version,
                        daemon: parse_daemon_version(&message).unwrap_or((0, 0, 0)),
                    })
                } else if code == ERR_DUPLICATE_CLIENT {
                    Err(SelectorError::DuplicateClient(aeron.client_id()))
                } else {
                    Err(SelectorError::Protocol(message))
                }
            }
            other => Err(SelectorError::Protocol(format!(
                "unexpected handshake response: {other:?}"
            ))),
        }
    }

    #[inline]
    pub(crate) fn is_owner_thread(&self) -> bool {
        self.owner_thread == std::thread::current().id()
    }

    #[inline]
    fn check_owner_and_open(&self) -> Result<()> {
        if !self.is_owner_thread() {
            return Err(SelectorError::WrongThread);
        }
        if self.closed {
            return Err(SelectorError::Closed);
        }
        Ok(())
    }

    #[inline]
    pub fn daemon_version(&self) -> (u8, u8, u8) {
        self.daemon_version
    }

    #[inline]
    pub fn assigned_client_id(&self) -> i64 {
        self.assigned_client_id
    }

    #[inline]
    pub fn ready_registration_ids(&self) -> &[i64] {
        &self.ready_ids
    }

    pub fn register_subscription(&mut self, sub: &Subscription) -> Result<()> {
        let resolved = resolve_wildcard_channel(
            &self.counters_reader,
            sub.channel_status_id(),
            sub.channel(),
        );
        self.register_subscription_raw(sub.registration_id(), sub.stream_id(), &resolved)
    }

    pub fn register_subscription_raw(
        &mut self,
        sub_registration_id: i64,
        stream_id: i32,
        channel: &str,
    ) -> Result<()> {
        self.check_owner_and_open()?;
        if channel.is_empty() || channel.len() > MAX_REGISTER_CHANNEL_LEN {
            return Err(SelectorError::InvalidArgument(format!(
                "subscription channel length {} must be in 1..={MAX_REGISTER_CHANNEL_LEN}",
                channel.len()
            )));
        }
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let frame = SelectorFrame::RegisterSubscription {
            sub_registration_id,
            stream_id,
            channel: channel.to_string(),
        };
        self.send_and_flush(&frame, deadline)?;
        match self.recv_non_notify_frame(deadline)? {
            SelectorFrame::Ack { ref_id } if ref_id == sub_registration_id => Ok(()),
            SelectorFrame::Error { message, .. } => Err(SelectorError::Protocol(message)),
            other => Err(SelectorError::Protocol(format!(
                "unexpected register response: {other:?}"
            ))),
        }
    }

    pub fn unregister_subscription(&mut self, sub: &Subscription) -> Result<()> {
        self.unregister_subscription_raw(sub.registration_id())
    }

    pub fn unregister_subscription_raw(&mut self, sub_registration_id: i64) -> Result<()> {
        self.check_owner_and_open()?;
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let frame = SelectorFrame::UnregisterSubscription {
            sub_registration_id,
        };
        self.send_and_flush(&frame, deadline)?;
        match self.recv_non_notify_frame(deadline)? {
            SelectorFrame::Ack { ref_id } if ref_id == sub_registration_id => Ok(()),
            SelectorFrame::Error { message, .. } => Err(SelectorError::Protocol(message)),
            other => Err(SelectorError::Protocol(format!(
                "unexpected unregister response: {other:?}"
            ))),
        }
    }

    /// Waits up to `timeout` for any registered subscription to become readable.
    ///
    /// Returns the number of ready subscriptions (populated in `ready_registration_ids()`),
    /// or `0` on timeout.
    pub fn await_ready(&mut self, timeout: Duration) -> Result<usize> {
        self.check_owner_and_open()?;
        self.ready_ids.clear();

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        let immediate_only = timeout.is_zero();

        let io_deadline = Instant::now()
            .checked_add(timeout.max(Duration::from_secs(1)))
            .ok_or_else(|| SelectorError::InvalidArgument("await_ready timeout overflow".into()))?;
        self.send_and_flush(
            &SelectorFrame::WaitReady {
                seq,
                immediate_only,
            },
            io_deadline,
        )?;

        let wait_delta = if immediate_only {
            Duration::from_millis(500)
        } else {
            timeout
        };
        let wait_deadline = Instant::now()
            .checked_add(wait_delta)
            .ok_or_else(|| SelectorError::InvalidArgument("await_ready timeout overflow".into()))?;
        loop {
            if let Some(frame) = self.try_pop_frame()? {
                match frame {
                    SelectorFrame::ReadyNotify {
                        seq: rseq,
                        ready_sub_reg_ids,
                    } if rseq == seq => {
                        self.ready_ids.clear();
                        self.ready_ids.extend_from_slice(&ready_sub_reg_ids);
                        return Ok(self.ready_ids.len());
                    }
                    SelectorFrame::ReadyNotify { .. } => {
                        // Stale notification from an earlier timed-out WaitReady.
                        continue;
                    }
                    SelectorFrame::Error { message, .. } => {
                        return Err(SelectorError::Protocol(message));
                    }
                    other => {
                        return Err(SelectorError::Protocol(format!(
                            "unexpected frame while awaiting ready: {other:?}"
                        )));
                    }
                }
            }

            let remaining = wait_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(0);
            }

            match self.poll.poll(&mut self.events, Some(remaining)) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(SelectorError::Io(e)),
            }
            let readable = self
                .events
                .iter()
                .any(|ev| ev.is_readable() || ev.is_read_closed() || ev.is_error());
            let eof = if readable || self.events.is_empty() {
                self.drain_read()?
            } else {
                false
            };
            if self.try_pop_ready_peek() {
                continue;
            }
            if eof {
                return Err(SelectorError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "aeronsd closed connection",
                )));
            }
            if Instant::now() >= wait_deadline {
                // One final non-blocking read in case ReadyNotify raced with deadline.
                let final_eof = self.drain_read()?;
                if self.try_pop_ready_peek() {
                    continue;
                }
                if final_eof {
                    return Err(SelectorError::Io(std::io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "aeronsd closed connection",
                    )));
                }
                return Ok(0);
            }
        }
    }

    #[inline]
    fn set_writable_interest(&mut self, writable: bool) -> Result<()> {
        if self.writable_registered != writable {
            let interest = if writable {
                Interest::READABLE | Interest::WRITABLE
            } else {
                Interest::READABLE
            };
            self.poll
                .registry()
                .reregister(&mut self.stream, CLIENT_TOKEN, interest)?;
            self.writable_registered = writable;
        }
        Ok(())
    }

    fn try_pop_ready_peek(&self) -> bool {
        let buf = &self.read_buf[self.read_pos..];
        if buf.len() < 4 {
            return false;
        }
        let payload_len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        payload_len == 0
            || payload_len > crate::protocol::MAX_FRAME_PAYLOAD_LEN
            || buf.len() >= 4 + payload_len
    }

    fn try_pop_frame(&mut self) -> Result<Option<SelectorFrame>> {
        if let Some((frame, used)) = SelectorFrame::try_decode(&self.read_buf[self.read_pos..])? {
            self.read_pos += used;
            if self.read_pos >= self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            } else if self.read_pos >= BUF_COMPACT_THRESHOLD {
                let rem = self.read_buf.len() - self.read_pos;
                self.read_buf.copy_within(self.read_pos.., 0);
                self.read_buf.truncate(rem);
                self.read_pos = 0;
            }
            return Ok(Some(frame));
        }
        Ok(None)
    }

    fn drain_read(&mut self) -> Result<bool> {
        let mut tmp = [0u8; 4096];
        let mut eof = false;
        loop {
            match self.stream.read(&mut tmp) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    if self.read_buf.len().saturating_sub(self.read_pos).saturating_add(n)
                        > MAX_CLIENT_READ_BUF
                    {
                        return Err(SelectorError::Protocol(
                            "selector client read buffer exceeded limit".into(),
                        ));
                    }
                    self.read_buf.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(SelectorError::Io(e)),
            }
        }
        Ok(eof)
    }

    fn send_and_flush(&mut self, frame: &SelectorFrame, deadline: Instant) -> Result<()> {
        if self.write_pos >= self.write_buf.len() {
            self.write_buf.clear();
            self.write_pos = 0;
        }
        frame.encode(&mut self.write_buf);
        while self.write_pos < self.write_buf.len() {
            match self.stream.write(&self.write_buf[self.write_pos..]) {
                Ok(0) => {
                    return Err(SelectorError::Io(std::io::Error::new(
                        ErrorKind::WriteZero,
                        "aeronsd closed connection",
                    )));
                }
                Ok(n) => {
                    self.write_pos += n;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    self.set_writable_interest(true)?;
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(SelectorError::Io(std::io::Error::new(
                            ErrorKind::TimedOut,
                            "timed out writing to aeronsd",
                        )));
                    }
                    match self
                        .poll
                        .poll(&mut self.events, Some(rem.min(Duration::from_millis(50))))
                    {
                        Ok(()) => {}
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(SelectorError::Io(e)),
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(SelectorError::Io(e)),
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        self.set_writable_interest(false)?;
        Ok(())
    }

    fn recv_non_notify_frame(&mut self, deadline: Instant) -> Result<SelectorFrame> {
        loop {
            match self.recv_frame(deadline)? {
                SelectorFrame::ReadyNotify { .. } => continue,
                other => return Ok(other),
            }
        }
    }

    fn recv_frame(&mut self, deadline: Instant) -> Result<SelectorFrame> {
        loop {
            if let Some(frame) = self.try_pop_frame()? {
                return Ok(frame);
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(SelectorError::Io(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "timed out waiting for aeronsd response",
                )));
            }
            match self
                .poll
                .poll(&mut self.events, Some(rem.min(Duration::from_millis(50))))
            {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(SelectorError::Io(e)),
            }
            let eof = self.drain_read()?;
            if let Some(frame) = self.try_pop_frame()? {
                return Ok(frame);
            }
            if eof {
                return Err(SelectorError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "aeronsd closed connection",
                )));
            }
        }
    }

    pub fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            if self.owner_thread == std::thread::current().id() {
                let mut tmp = Vec::with_capacity(8);
                SelectorFrame::Close.encode(&mut tmp);
                let _ = self.stream.write(&tmp);
            }
            if let Some(flag) = &self.bound_flag {
                flag.store(false, Ordering::Release);
            }
        }
    }
}

impl Drop for SelectorClient {
    fn drop(&mut self) {
        self.close();
    }
}
