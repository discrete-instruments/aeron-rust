use std::net::SocketAddr;

use crate::error::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterceptorEndpointKind {
    Send,
    Receive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationType {
    Add,
    Remove,
}

#[derive(Debug, Clone)]
pub struct TransportMetadata {
    pub endpoint_id: u64,
    pub kind: InterceptorEndpointKind,
    pub channel_uri: String,
    pub ats_enabled: bool,
    pub is_multicast: bool,
    pub is_mdc: bool,
    pub has_explicit_control: bool,
    pub remote_control: SocketAddr,
    pub local_address: SocketAddr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutgoingDecision {
    PassThrough,
    Replace(Vec<u8>),
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutgoingIntoDecision {
    PassThrough,
    Replaced,
    Drop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncomingDecision {
    PassThrough,
    Replace(Vec<u8>),
    Drop {
        reply: Option<(SocketAddr, Vec<u8>)>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncomingIntoDecision {
    PassThrough,
    Replaced,
    Drop {
        reply: Option<(SocketAddr, Vec<u8>)>,
    },
}

/// Pluggable UDP channel interceptor operating between driver endpoints and sockets.
pub trait ChannelInterceptor: Send + Sync {
    fn name(&self) -> &str;

    fn is_ats(&self) -> bool {
        false
    }

    fn on_outgoing(
        &self,
        transport: &TransportMetadata,
        dest: SocketAddr,
        packet: &[u8],
        now_ns: i64,
    ) -> Result<OutgoingDecision>;

    fn on_incoming(
        &self,
        transport: &TransportMetadata,
        src: SocketAddr,
        packet: &[u8],
        now_ns: i64,
    ) -> Result<IncomingDecision>;

    #[inline]
    fn on_outgoing_into(
        &self,
        transport: &TransportMetadata,
        dest: SocketAddr,
        packet: &[u8],
        now_ns: i64,
        out: &mut Vec<u8>,
    ) -> Result<OutgoingIntoDecision> {
        match self.on_outgoing(transport, dest, packet, now_ns)? {
            OutgoingDecision::PassThrough => Ok(OutgoingIntoDecision::PassThrough),
            OutgoingDecision::Replace(bytes) => {
                *out = bytes;
                Ok(OutgoingIntoDecision::Replaced)
            }
            OutgoingDecision::Drop => Ok(OutgoingIntoDecision::Drop),
        }
    }

    #[inline]
    fn on_incoming_into(
        &self,
        transport: &TransportMetadata,
        src: SocketAddr,
        packet: &[u8],
        now_ns: i64,
        out: &mut Vec<u8>,
    ) -> Result<IncomingIntoDecision> {
        match self.on_incoming(transport, src, packet, now_ns)? {
            IncomingDecision::PassThrough => Ok(IncomingIntoDecision::PassThrough),
            IncomingDecision::Replace(bytes) => {
                *out = bytes;
                Ok(IncomingIntoDecision::Replaced)
            }
            IncomingDecision::Drop { reply } => Ok(IncomingIntoDecision::Drop { reply }),
        }
    }

    fn on_transport_notification(
        &self,
        _transport: &TransportMetadata,
        _event: NotificationType,
    ) {
    }

    fn on_publication_notification(
        &self,
        _transport: &TransportMetadata,
        _session_id: i32,
        _stream_id: i32,
        _initial_term_id: i32,
        _event: NotificationType,
    ) {
    }

    fn on_image_notification(
        &self,
        _transport: &TransportMetadata,
        _session_id: i32,
        _stream_id: i32,
        _event: NotificationType,
    ) {
    }

    fn needs_setup(&self, _transport: &TransportMetadata, _session_id: i32, _stream_id: i32) -> bool {
        false
    }

    fn needs_urgent_setup(
        &self,
        _transport: &TransportMetadata,
        _session_id: i32,
        _stream_id: i32,
    ) -> bool {
        false
    }

    fn on_destination_removed(&self, _transport: &TransportMetadata, _destination: SocketAddr) {}

    fn close(&self) {}
}
