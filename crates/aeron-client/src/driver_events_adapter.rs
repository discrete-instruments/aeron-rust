use aeron_common::command::*;
use aeron_common::concurrent::broadcast::BroadcastReceiver;
use aeron_common::concurrent::{AtomicBuffer, DirectBuffer};
use aeron_common::error::{AeronError, Result};

pub trait DriverEventsListener {
    fn on_error(&mut self, msg: ErrorResponse);
    fn on_available_image(&mut self, msg: ImageBuffersReady);
    fn on_publication_ready(&mut self, msg: PublicationBuffersReady);
    fn on_exclusive_publication_ready(&mut self, msg: PublicationBuffersReady);
    fn on_operation_success(&mut self, msg: OperationSucceeded);
    fn on_unavailable_image(&mut self, msg: ImageMessage);
    fn on_subscription_ready(&mut self, msg: SubscriptionReady);
    fn on_counter_ready(&mut self, msg: CounterUpdate);
    fn on_unavailable_counter(&mut self, msg: CounterUpdate);
    fn on_client_timeout(&mut self, msg: ClientTimeout);
    fn on_static_counter(&mut self, msg: CounterUpdate);
    fn on_publication_error(&mut self, msg: PublicationErrorFrame);
    fn on_next_available_session_id(&mut self, msg: NextAvailableSessionIdResponse);
}

pub struct DriverEventsAdapter {
    receiver: BroadcastReceiver,
}

impl DriverEventsAdapter {
    pub fn new(receiver: BroadcastReceiver) -> Self {
        Self { receiver }
    }

    pub fn receive(&mut self, listener: &mut impl DriverEventsListener) -> Result<usize> {
        let mut decode_err: Option<AeronError> = None;
        let count = self.receiver.receive(|msg_type_id, buf, offset, len| {
            let ab = unsafe { AtomicBuffer::from_slice(buf.as_slice()) };
            let res = match msg_type_id {
                ON_ERROR => ErrorResponse::decode(ab, offset, len)
                    .map(|m| listener.on_error(m)),
                ON_AVAILABLE_IMAGE => ImageBuffersReady::decode(ab, offset, len)
                    .map(|m| listener.on_available_image(m)),
                ON_PUBLICATION_READY => PublicationBuffersReady::decode(ab, offset, len)
                    .map(|m| listener.on_publication_ready(m)),
                ON_EXCLUSIVE_PUBLICATION_READY => {
                    PublicationBuffersReady::decode(ab, offset, len)
                        .map(|m| listener.on_exclusive_publication_ready(m))
                }
                ON_OPERATION_SUCCESS => OperationSucceeded::decode(ab, offset, len)
                    .map(|m| listener.on_operation_success(m)),
                ON_UNAVAILABLE_IMAGE => ImageMessage::decode(ab, offset, len)
                    .map(|m| listener.on_unavailable_image(m)),
                ON_SUBSCRIPTION_READY => SubscriptionReady::decode(ab, offset, len)
                    .map(|m| listener.on_subscription_ready(m)),
                ON_COUNTER_READY => CounterUpdate::decode_for(ab, offset, len, msg_type_id)
                    .map(|m| listener.on_counter_ready(m)),
                ON_UNAVAILABLE_COUNTER => {
                    CounterUpdate::decode_for(ab, offset, len, msg_type_id)
                        .map(|m| listener.on_unavailable_counter(m))
                }
                ON_CLIENT_TIMEOUT => ClientTimeout::decode(ab, offset, len)
                    .map(|m| listener.on_client_timeout(m)),
                ON_STATIC_COUNTER => CounterUpdate::decode_for(ab, offset, len, msg_type_id)
                    .map(|m| listener.on_static_counter(m)),
                ON_PUBLICATION_ERROR => PublicationErrorFrame::decode(ab, offset, len)
                    .map(|m| listener.on_publication_error(m)),
                ON_NEXT_AVAILABLE_SESSION_ID => {
                    NextAvailableSessionIdResponse::decode(ab, offset, len)
                        .map(|m| listener.on_next_available_session_id(m))
                }
                _ => Ok(()),
            };
            if let Err(e) = res {
                decode_err = Some(e);
            }
        })?;

        if let Some(e) = decode_err {
            return Err(e);
        }
        Ok(count)
    }

    pub fn lapped_count(&self) -> u64 {
        self.receiver.lapped_count()
    }
}
