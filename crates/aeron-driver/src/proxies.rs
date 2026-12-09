use std::net::SocketAddr;
use std::sync::Arc;

use aeron_common::command::*;
use aeron_common::concurrent::broadcast::BroadcastTransmitter;
use aeron_common::concurrent::{AtomicCounter, ManyToOneConcurrentArrayQueue};
use aeron_common::error::{AeronError, ErrorCode, Result};

use crate::network_publication::NetworkPublicationSender;
use crate::publication_image::PublicationImageReceiver;
use crate::transport::{ReceiveChannelEndpoint, SendChannelEndpoint};
use crate::udp_channel::UdpChannel;

/// Broadcasts driver responses & events to clients (`to-clients` buffer).
pub struct ClientProxy {
    transmitter: BroadcastTransmitter,
}

impl ClientProxy {
    pub fn new(transmitter: BroadcastTransmitter) -> Self {
        Self { transmitter }
    }

    fn transmit_msg<F>(&self, msg_type_id: i32, length: usize, encode: F) -> Result<()>
    where
        F: FnOnce(aeron_common::concurrent::AtomicBuffer, usize) -> usize,
    {
        self.transmitter
            .transmit_with(msg_type_id, length, |ab, off| {
                let written = encode(ab, off);
                debug_assert_eq!(written, length);
            })
    }

    pub fn on_error(&self, correlation_id: i64, error_code: ErrorCode, error_message: &str) {
        let msg = ErrorResponse {
            offending_command_correlation_id: correlation_id,
            error_code,
            error_message: error_message.to_string(),
        };
        let len = ErrorResponse::encoded_length(error_message);
        let _ = self.transmit_msg(ON_ERROR, len, |ab, off| msg.encode(ab, off));
    }

    pub fn on_operation_succeeded(&self, correlation_id: i64) {
        let msg = OperationSucceeded { correlation_id };
        let _ = self.transmit_msg(
            ON_OPERATION_SUCCESS,
            OperationSucceeded::LENGTH,
            |ab, off| msg.encode(ab, off),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_publication_ready(
        &self,
        correlation_id: i64,
        registration_id: i64,
        session_id: i32,
        stream_id: i32,
        publication_limit_counter_id: i32,
        channel_status_indicator_id: i32,
        log_file_name: &str,
        is_exclusive: bool,
    ) {
        let msg = PublicationBuffersReady {
            correlation_id,
            registration_id,
            session_id,
            stream_id,
            publication_limit_counter_id,
            channel_status_indicator_id,
            log_file_name: log_file_name.to_string(),
        };
        let msg_type = if is_exclusive {
            ON_EXCLUSIVE_PUBLICATION_READY
        } else {
            ON_PUBLICATION_READY
        };
        let len = PublicationBuffersReady::encoded_length(log_file_name);
        let _ = self.transmit_msg(msg_type, len, |ab, off| msg.encode(ab, off));
    }

    pub fn on_subscription_ready(&self, correlation_id: i64, channel_status_indicator_id: i32) {
        let msg = SubscriptionReady {
            correlation_id,
            channel_status_indicator_id,
        };
        let _ = self.transmit_msg(
            ON_SUBSCRIPTION_READY,
            SubscriptionReady::LENGTH,
            |ab, off| msg.encode(ab, off),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_available_image(
        &self,
        correlation_id: i64,
        session_id: i32,
        stream_id: i32,
        subscription_registration_id: i64,
        subscriber_position_id: i32,
        log_file_name: &str,
        source_identity: &str,
    ) {
        let msg = ImageBuffersReady {
            correlation_id,
            session_id,
            stream_id,
            subscription_registration_id,
            subscriber_position_id,
            log_file_name: log_file_name.to_string(),
            source_identity: source_identity.to_string(),
        };
        let len = ImageBuffersReady::encoded_length(log_file_name, source_identity);
        let _ = self.transmit_msg(ON_AVAILABLE_IMAGE, len, |ab, off| msg.encode(ab, off));
    }

    pub fn on_unavailable_image(
        &self,
        correlation_id: i64,
        subscription_registration_id: i64,
        stream_id: i32,
        channel: &str,
    ) {
        let msg = ImageMessage {
            correlation_id,
            subscription_registration_id,
            stream_id,
            channel: channel.to_string(),
        };
        let len = ImageMessage::encoded_length(channel);
        let _ = self.transmit_msg(ON_UNAVAILABLE_IMAGE, len, |ab, off| msg.encode(ab, off));
    }

    pub fn on_counter_ready(&self, correlation_id: i64, counter_id: i32) {
        let msg = CounterUpdate {
            correlation_id,
            counter_id,
        };
        let _ = self.transmit_msg(ON_COUNTER_READY, CounterUpdate::LENGTH, |ab, off| {
            msg.encode(ab, off)
        });
    }

    pub fn on_unavailable_counter(&self, correlation_id: i64, counter_id: i32) {
        let msg = CounterUpdate {
            correlation_id,
            counter_id,
        };
        let _ = self.transmit_msg(
            ON_UNAVAILABLE_COUNTER,
            CounterUpdate::LENGTH,
            |ab, off| msg.encode(ab, off),
        );
    }

    pub fn on_static_counter(&self, correlation_id: i64, counter_id: i32) {
        let msg = CounterUpdate {
            correlation_id,
            counter_id,
        };
        let _ = self.transmit_msg(ON_STATIC_COUNTER, CounterUpdate::LENGTH, |ab, off| {
            msg.encode(ab, off)
        });
    }

    pub fn on_client_timeout(&self, client_id: i64) {
        let msg = ClientTimeout { client_id };
        let _ = self.transmit_msg(ON_CLIENT_TIMEOUT, ClientTimeout::LENGTH, |ab, off| {
            msg.encode(ab, off)
        });
    }

    pub fn on_publication_error(&self, frame: &PublicationErrorFrame) {
        let len = PublicationErrorFrame::encoded_length(&frame.error_message);
        let _ = self.transmit_msg(ON_PUBLICATION_ERROR, len, |ab, off| frame.encode(ab, off));
    }

    pub fn on_next_available_session_id(&self, correlation_id: i64, next_session_id: i32) {
        let msg = NextAvailableSessionIdResponse {
            correlation_id,
            next_session_id,
        };
        let _ = self.transmit_msg(
            ON_NEXT_AVAILABLE_SESSION_ID,
            NextAvailableSessionIdResponse::LENGTH,
            |ab, off| msg.encode(ab, off),
        );
    }
}

pub enum SenderCommand {
    RegisterSendChannelEndpoint(Arc<SendChannelEndpoint>),
    CloseSendChannelEndpoint(Arc<SendChannelEndpoint>),
    RegisterPublication(Box<NetworkPublicationSender>),
    RemovePublication { registration_id: i64, revoke: bool },
    AddDestination {
        endpoint: Arc<SendChannelEndpoint>,
        registration_id: i64,
        address: SocketAddr,
    },
    RemoveDestination {
        endpoint: Arc<SendChannelEndpoint>,
        address: SocketAddr,
    },
    RemoveDestinationById {
        endpoint: Arc<SendChannelEndpoint>,
        destination_registration_id: i64,
    },
}

#[derive(Clone)]
pub struct SenderProxy {
    queue: Arc<ManyToOneConcurrentArrayQueue<SenderCommand>>,
    fail_counter: AtomicCounter,
}

impl SenderProxy {
    pub fn new(
        queue: Arc<ManyToOneConcurrentArrayQueue<SenderCommand>>,
        fail_counter: AtomicCounter,
    ) -> Self {
        Self {
            queue,
            fail_counter,
        }
    }

    pub fn offer(&self, cmd: SenderCommand) -> Result<()> {
        if self.queue.try_offer(cmd).is_err() {
            self.fail_counter.increment();
            return Err(AeronError::BufferFull("SenderProxy queue full".into()));
        }
        Ok(())
    }
}

pub enum ReceiverCommand {
    RegisterReceiveChannelEndpoint(Arc<ReceiveChannelEndpoint>),
    CloseReceiveChannelEndpoint(Arc<ReceiveChannelEndpoint>),
    AddSubscription {
        endpoint: Arc<ReceiveChannelEndpoint>,
        stream_id: i32,
        session_id: Option<i32>,
    },
    RemoveSubscription {
        endpoint: Arc<ReceiveChannelEndpoint>,
        stream_id: i32,
        session_id: Option<i32>,
    },
    RegisterImage(PublicationImageReceiver),
    RemoveImage {
        endpoint: Arc<ReceiveChannelEndpoint>,
        session_id: i32,
        stream_id: i32,
    },
    AddDestination {
        endpoint: Arc<ReceiveChannelEndpoint>,
        channel: UdpChannel,
        destination_id: i64,
    },
    RemoveDestination {
        endpoint: Arc<ReceiveChannelEndpoint>,
        channel: UdpChannel,
    },
    RemoveCoolDown {
        endpoint: Arc<ReceiveChannelEndpoint>,
        session_id: i32,
        stream_id: i32,
    },
}

#[derive(Clone)]
pub struct ReceiverProxy {
    queue: Arc<ManyToOneConcurrentArrayQueue<ReceiverCommand>>,
    fail_counter: AtomicCounter,
}

impl ReceiverProxy {
    pub fn new(
        queue: Arc<ManyToOneConcurrentArrayQueue<ReceiverCommand>>,
        fail_counter: AtomicCounter,
    ) -> Self {
        Self {
            queue,
            fail_counter,
        }
    }

    pub fn offer(&self, cmd: ReceiverCommand) -> Result<()> {
        if self.queue.try_offer(cmd).is_err() {
            self.fail_counter.increment();
            return Err(AeronError::BufferFull("ReceiverProxy queue full".into()));
        }
        Ok(())
    }
}

pub enum ConductorCommand {
    CreatePublicationImage {
        endpoint: Arc<ReceiveChannelEndpoint>,
        transport_index: usize,
        session_id: i32,
        stream_id: i32,
        initial_term_id: i32,
        active_term_id: i32,
        term_offset: i32,
        term_length: usize,
        mtu_length: usize,
        flags: u8,
        control_address: SocketAddr,
        src_address: SocketAddr,
    },
    PublicationError {
        registration_id: i64,
        destination_registration_id: i64,
        session_id: i32,
        stream_id: i32,
        receiver_id: i64,
        group_tag: i64,
        src_address: SocketAddr,
        error_code: ErrorCode,
        error_message: String,
    },
    ResponseSetup {
        session_id: i32,
        stream_id: i32,
        response_session_id: i32,
        src_address: SocketAddr,
    },
    ErrorFrameReceived {
        session_id: i32,
        stream_id: i32,
        error_code: ErrorCode,
        error_message: String,
    },
}

#[derive(Clone)]
pub struct DriverConductorProxy {
    queue: Arc<ManyToOneConcurrentArrayQueue<ConductorCommand>>,
    fail_counter: AtomicCounter,
}

impl DriverConductorProxy {
    pub fn new(
        queue: Arc<ManyToOneConcurrentArrayQueue<ConductorCommand>>,
        fail_counter: AtomicCounter,
    ) -> Self {
        Self {
            queue,
            fail_counter,
        }
    }

    pub fn offer(&self, cmd: ConductorCommand) -> Result<()> {
        if self.queue.try_offer(cmd).is_err() {
            self.fail_counter.increment();
            return Err(AeronError::BufferFull(
                "DriverConductorProxy queue full".into(),
            ));
        }
        Ok(())
    }
}
