use aeron_common::command::*;
use aeron_common::concurrent::ring_buffer::ManyToOneRingBuffer;
use aeron_common::error::{AeronError, Result};

/// Encodes client commands into the driver's `to_driver` MPSC ring buffer.
#[derive(Debug, Clone)]
pub struct DriverProxy {
    to_driver: ManyToOneRingBuffer,
    client_id: i64,
}

impl DriverProxy {
    pub fn new(to_driver: ManyToOneRingBuffer, client_id: i64) -> Self {
        Self {
            to_driver,
            client_id,
        }
    }

    #[inline]
    pub fn client_id(&self) -> i64 {
        self.client_id
    }

    #[inline]
    pub fn time_of_last_driver_keepalive_ms(&self) -> i64 {
        self.to_driver.consumer_heartbeat_time_value()
    }

    fn claim_and_send<F>(&self, msg_type_id: i32, len: usize, encode: F) -> Result<()>
    where
        F: FnOnce(aeron_common::concurrent::AtomicBuffer, usize),
    {
        match self.to_driver.try_claim(msg_type_id, len)? {
            Some(claim) => {
                encode(claim.raw_buffer(), claim.offset());
                claim.commit();
                Ok(())
            }
            None => Err(AeronError::BufferFull(
                "to-driver ring buffer full; failed to claim command".into(),
            )),
        }
    }

    pub fn add_publication(&self, channel: &str, stream_id: i32) -> Result<i64> {
        let correlation_id = self.to_driver.next_correlation_id();
        let len = PublicationMessage::encoded_length(channel);
        let msg = PublicationMessage {
            client_id: self.client_id,
            correlation_id,
            stream_id,
            channel: channel.to_string(),
        };
        self.claim_and_send(ADD_PUBLICATION, len, |buf, off| {
            msg.encode(buf, off);
        })?;
        Ok(correlation_id)
    }

    pub fn add_exclusive_publication(&self, channel: &str, stream_id: i32) -> Result<i64> {
        let correlation_id = self.to_driver.next_correlation_id();
        let len = PublicationMessage::encoded_length(channel);
        let msg = PublicationMessage {
            client_id: self.client_id,
            correlation_id,
            stream_id,
            channel: channel.to_string(),
        };
        self.claim_and_send(ADD_EXCLUSIVE_PUBLICATION, len, |buf, off| {
            msg.encode(buf, off);
        })?;
        Ok(correlation_id)
    }

    pub fn remove_publication(&self, registration_id: i64, revoke: bool) -> Result<i64> {
        let correlation_id = self.to_driver.next_correlation_id();
        let msg = RemovePublicationMessage {
            client_id: self.client_id,
            correlation_id,
            registration_id,
            revoke,
        };
        self.claim_and_send(REMOVE_PUBLICATION, RemovePublicationMessage::LENGTH, |buf, off| {
            msg.encode(buf, off);
        })?;
        Ok(correlation_id)
    }

    pub fn add_subscription(&self, channel: &str, stream_id: i32) -> Result<i64> {
        let correlation_id = self.to_driver.next_correlation_id();
        let len = SubscriptionMessage::encoded_length(channel);
        let msg = SubscriptionMessage {
            client_id: self.client_id,
            correlation_id,
            registration_correlation_id: aeron_common::NULL_VALUE_I64,
            stream_id,
            channel: channel.to_string(),
        };
        self.claim_and_send(ADD_SUBSCRIPTION, len, |buf, off| {
            msg.encode(buf, off);
        })?;
        Ok(correlation_id)
    }

    pub fn remove_subscription(&self, registration_id: i64) -> Result<i64> {
        let correlation_id = self.to_driver.next_correlation_id();
        let msg = RemoveMessage {
            client_id: self.client_id,
            correlation_id,
            registration_id,
        };
        self.claim_and_send(REMOVE_SUBSCRIPTION, RemoveMessage::LENGTH, |buf, off| {
            msg.encode(buf, off);
        })?;
        Ok(correlation_id)
    }

    pub fn send_client_keepalive(&self) -> Result<()> {
        let msg = CorrelatedMessage {
            client_id: self.client_id,
            correlation_id: aeron_common::bitutil::NULL_VALUE_I64,
        };
        self.claim_and_send(CLIENT_KEEPALIVE, CORRELATED_LENGTH, |buf, off| {
            msg.encode(buf, off);
        })
    }

    pub fn send_client_close(&self) -> Result<()> {
        let msg = CorrelatedMessage {
            client_id: self.client_id,
            correlation_id: aeron_common::bitutil::NULL_VALUE_I64,
        };
        self.claim_and_send(CLIENT_CLOSE, CORRELATED_LENGTH, |buf, off| {
            msg.encode(buf, off);
        })
    }

    pub fn add_destination(&self, registration_id: i64, endpoint_channel: &str) -> Result<i64> {
        let correlation_id = self.to_driver.next_correlation_id();
        let len = DestinationMessage::encoded_length(endpoint_channel);
        let msg = DestinationMessage {
            client_id: self.client_id,
            correlation_id,
            registration_correlation_id: registration_id,
            channel: endpoint_channel.to_string(),
        };
        self.claim_and_send(ADD_DESTINATION, len, |buf, off| {
            msg.encode(buf, off);
        })?;
        Ok(correlation_id)
    }

    pub fn remove_destination(&self, registration_id: i64, endpoint_channel: &str) -> Result<i64> {
        let correlation_id = self.to_driver.next_correlation_id();
        let len = DestinationMessage::encoded_length(endpoint_channel);
        let msg = DestinationMessage {
            client_id: self.client_id,
            correlation_id,
            registration_correlation_id: registration_id,
            channel: endpoint_channel.to_string(),
        };
        self.claim_and_send(REMOVE_DESTINATION, len, |buf, off| {
            msg.encode(buf, off);
        })?;
        Ok(correlation_id)
    }

    pub fn remove_destination_by_id(
        &self,
        resource_registration_id: i64,
        destination_registration_id: i64,
    ) -> Result<i64> {
        let correlation_id = self.to_driver.next_correlation_id();
        let msg = DestinationByIdMessage {
            client_id: self.client_id,
            correlation_id,
            resource_registration_id,
            destination_registration_id,
        };
        self.claim_and_send(
            REMOVE_DESTINATION_BY_ID,
            DestinationByIdMessage::LENGTH,
            |buf, off| {
                msg.encode(buf, off);
            },
        )?;
        Ok(correlation_id)
    }

    pub fn add_rcv_destination(&self, registration_id: i64, endpoint_channel: &str) -> Result<i64> {
        let correlation_id = self.to_driver.next_correlation_id();
        let len = DestinationMessage::encoded_length(endpoint_channel);
        let msg = DestinationMessage {
            client_id: self.client_id,
            correlation_id,
            registration_correlation_id: registration_id,
            channel: endpoint_channel.to_string(),
        };
        self.claim_and_send(ADD_RCV_DESTINATION, len, |buf, off| {
            msg.encode(buf, off);
        })?;
        Ok(correlation_id)
    }

    pub fn remove_rcv_destination(
        &self,
        registration_id: i64,
        endpoint_channel: &str,
    ) -> Result<i64> {
        let correlation_id = self.to_driver.next_correlation_id();
        let len = DestinationMessage::encoded_length(endpoint_channel);
        let msg = DestinationMessage {
            client_id: self.client_id,
            correlation_id,
            registration_correlation_id: registration_id,
            channel: endpoint_channel.to_string(),
        };
        self.claim_and_send(REMOVE_RCV_DESTINATION, len, |buf, off| {
            msg.encode(buf, off);
        })?;
        Ok(correlation_id)
    }

    pub fn add_counter(&self, type_id: i32, key: &[u8], label: &str) -> Result<i64> {
        let correlation_id = self.to_driver.next_correlation_id();
        let len = CounterMessage::encoded_length(key.len(), label.len());
        let msg = CounterMessage {
            client_id: self.client_id,
            correlation_id,
            type_id,
            key: key.to_vec(),
            label: label.to_string(),
        };
        self.claim_and_send(ADD_COUNTER, len, |buf, off| {
            msg.encode(buf, off);
        })?;
        Ok(correlation_id)
    }

    pub fn add_static_counter(
        &self,
        type_id: i32,
        key: &[u8],
        label: &str,
        registration_id: i64,
    ) -> Result<i64> {
        let correlation_id = self.to_driver.next_correlation_id();
        let len = StaticCounterMessage::encoded_length(key.len(), label.len());
        let msg = StaticCounterMessage {
            client_id: self.client_id,
            correlation_id,
            registration_id,
            type_id,
            key: key.to_vec(),
            label: label.to_string(),
        };
        self.claim_and_send(ADD_STATIC_COUNTER, len, |buf, off| {
            msg.encode(buf, off);
        })?;
        Ok(correlation_id)
    }

    pub fn remove_counter(&self, registration_id: i64) -> Result<i64> {
        let correlation_id = self.to_driver.next_correlation_id();
        let msg = RemoveMessage {
            client_id: self.client_id,
            correlation_id,
            registration_id,
        };
        self.claim_and_send(REMOVE_COUNTER, RemoveMessage::LENGTH, |buf, off| {
            msg.encode(buf, off);
        })?;
        Ok(correlation_id)
    }

    pub fn terminate_driver(&self, token: &[u8]) -> Result<()> {
        let len = TerminateDriverMessage::encoded_length(token.len());
        let msg = TerminateDriverMessage {
            client_id: self.client_id,
            correlation_id: aeron_common::bitutil::NULL_VALUE_I64,
            token: token.to_vec(),
        };
        self.claim_and_send(TERMINATE_DRIVER, len, |buf, off| {
            msg.encode(buf, off);
        })
    }

    pub fn reject_image(
        &self,
        image_correlation_id: i64,
        position: i64,
        reason: &str,
    ) -> Result<i64> {
        let correlation_id = self.to_driver.next_correlation_id();
        let len = RejectImageMessage::encoded_length(reason);
        let msg = RejectImageMessage {
            client_id: self.client_id,
            correlation_id,
            image_correlation_id,
            position,
            reason: reason.to_string(),
        };
        self.claim_and_send(REJECT_IMAGE, len, |buf, off| {
            msg.encode(buf, off);
        })?;
        Ok(correlation_id)
    }

    pub fn get_next_available_session_id(&self, stream_id: i32) -> Result<i64> {
        let correlation_id = self.to_driver.next_correlation_id();
        let msg = GetNextAvailableSessionIdMessage {
            client_id: self.client_id,
            correlation_id,
            stream_id,
        };
        self.claim_and_send(
            GET_NEXT_AVAILABLE_SESSION_ID,
            GetNextAvailableSessionIdMessage::LENGTH,
            |buf, off| {
                msg.encode(buf, off);
            },
        )?;
        Ok(correlation_id)
    }
}
