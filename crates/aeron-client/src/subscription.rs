use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aeron_common::concurrent::{AtomicCounter, CountersReader};
use aeron_common::counters::ChannelEndpointStatus;
use aeron_common::error::Result;
use aeron_common::logbuffer::{ControlledAction, Header};

use crate::client_conductor::ClientConductorInner;
use crate::context::{AvailableImageHandler, UnavailableImageHandler};
use crate::image::Image;

pub(crate) struct SubscriptionState {
    pub(crate) registration_id: i64,
    pub(crate) stream_id: i32,
    pub(crate) channel_status_id: i32,
    pub(crate) channel: String,
    pub(crate) images: Mutex<Arc<Vec<Arc<Image>>>>,
    pub(crate) image_count: AtomicUsize,
    pub(crate) round_robin_index: AtomicUsize,
    pub(crate) is_closed: AtomicBool,
    pub(crate) available_image_handler: Option<AvailableImageHandler>,
    pub(crate) unavailable_image_handler: Option<UnavailableImageHandler>,
}

impl SubscriptionState {
    pub(crate) fn new(
        registration_id: i64,
        stream_id: i32,
        channel_status_id: i32,
        channel: String,
        available_image_handler: Option<AvailableImageHandler>,
        unavailable_image_handler: Option<UnavailableImageHandler>,
    ) -> Self {
        Self {
            registration_id,
            stream_id,
            channel_status_id,
            channel,
            images: Mutex::new(Arc::new(Vec::new())),
            image_count: AtomicUsize::new(0),
            round_robin_index: AtomicUsize::new(0),
            is_closed: AtomicBool::new(false),
            available_image_handler,
            unavailable_image_handler,
        }
    }

    #[inline]
    pub(crate) fn snapshot_images(&self) -> Arc<Vec<Arc<Image>>> {
        self.images
            .lock()
            .expect("Subscription images mutex poisoned")
            .clone()
    }

    pub(crate) fn add_image(&self, image: Arc<Image>) {
        let mut guard = self.images.lock().expect("Subscription images mutex poisoned");
        let mut next = (**guard).clone();
        next.push(image);
        let new_len = next.len();
        *guard = Arc::new(next);
        self.image_count.store(new_len, Ordering::Release);
    }

    pub(crate) fn remove_image(&self, correlation_id: i64) -> Option<Arc<Image>> {
        let mut guard = self.images.lock().expect("Subscription images mutex poisoned");
        let pos = guard.iter().position(|img| img.correlation_id() == correlation_id)?;
        let mut next = (**guard).clone();
        let removed = next.remove(pos);
        let new_len = next.len();
        *guard = Arc::new(next);
        self.image_count.store(new_len, Ordering::Release);
        Some(removed)
    }
}

/// Aeron subscriber API for receiving messages from publishers on a channel and stream ID.
pub struct Subscription {
    conductor: Arc<ClientConductorInner>,
    state: Arc<SubscriptionState>,
    counters_reader: CountersReader,
    channel_status: Option<AtomicCounter>,
}

impl Subscription {
    pub(crate) fn new(
        conductor: Arc<ClientConductorInner>,
        state: Arc<SubscriptionState>,
        counters_reader: CountersReader,
    ) -> Self {
        let channel_status = if state.channel_status_id != ChannelEndpointStatus::NO_ID_ALLOCATED {
            AtomicCounter::new(counters_reader.values_buffer(), state.channel_status_id).ok()
        } else {
            None
        };
        Self {
            conductor,
            state,
            counters_reader,
            channel_status,
        }
    }

    #[inline]
    pub fn registration_id(&self) -> i64 {
        self.state.registration_id
    }

    #[inline]
    pub fn stream_id(&self) -> i32 {
        self.state.stream_id
    }

    #[inline]
    pub fn channel(&self) -> &str {
        &self.state.channel
    }

    #[inline]
    pub fn channel_status_id(&self) -> i32 {
        self.state.channel_status_id
    }

    pub fn channel_status(&self) -> i64 {
        if self.is_closed() {
            return ChannelEndpointStatus::NO_ID_ALLOCATED as i64;
        }
        if let Some(counter) = &self.channel_status {
            counter.get()
        } else if self.state.channel_status_id != ChannelEndpointStatus::NO_ID_ALLOCATED {
            AtomicCounter::new(
                self.counters_reader.values_buffer(),
                self.state.channel_status_id,
            )
            .map(|c| c.get())
            .unwrap_or(ChannelEndpointStatus::NO_ID_ALLOCATED as i64)
        } else {
            ChannelEndpointStatus::NO_ID_ALLOCATED as i64
        }
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.state.is_closed.load(Ordering::Acquire)
    }

    #[inline]
    pub fn image_count(&self) -> usize {
        self.state.image_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn has_no_images(&self) -> bool {
        self.state.image_count.load(Ordering::Acquire) == 0
    }

    #[inline]
    pub fn is_connected(&self) -> bool {
        !self.is_closed() && !self.has_no_images()
    }

    pub fn images(&self) -> Arc<Vec<Arc<Image>>> {
        self.state.snapshot_images()
    }

    pub fn image_at_index(&self, index: usize) -> Option<Arc<Image>> {
        self.state.snapshot_images().get(index).cloned()
    }

    pub fn image_by_session_id(&self, session_id: i32) -> Option<Arc<Image>> {
        self.state
            .snapshot_images()
            .iter()
            .find(|img| img.session_id() == session_id)
            .cloned()
    }

    #[inline]
    pub fn poll<F>(&self, mut fragment_handler: F, fragment_limit: usize) -> usize
    where
        F: FnMut(&[u8], &Header),
    {
        if self.is_closed()
            || fragment_limit == 0
            || self.state.image_count.load(Ordering::Acquire) == 0
        {
            return 0;
        }
        let images = self.state.snapshot_images();
        let len = images.len();
        if len == 0 {
            return 0;
        }
        if len == 1 {
            return images[0].poll(&mut fragment_handler, fragment_limit);
        }

        let mut fragments_read = 0usize;
        let starting_index = self
            .state
            .round_robin_index
            .fetch_add(1, Ordering::Relaxed)
            % len;
        let mut i = starting_index;

        loop {
            let remaining = fragment_limit - fragments_read;
            fragments_read += images[i].poll(&mut fragment_handler, remaining);
            if fragments_read >= fragment_limit {
                break;
            }
            i = (i + 1) % len;
            if i == starting_index {
                break;
            }
        }

        fragments_read
    }

    #[inline]
    pub fn controlled_poll<F>(&self, mut fragment_handler: F, fragment_limit: usize) -> usize
    where
        F: FnMut(&[u8], &Header) -> ControlledAction,
    {
        if self.is_closed()
            || fragment_limit == 0
            || self.state.image_count.load(Ordering::Acquire) == 0
        {
            return 0;
        }
        let images = self.state.snapshot_images();
        let len = images.len();
        if len == 0 {
            return 0;
        }
        if len == 1 {
            return images[0].controlled_poll(&mut fragment_handler, fragment_limit);
        }

        let mut fragments_read = 0usize;
        let starting_index = self
            .state
            .round_robin_index
            .fetch_add(1, Ordering::Relaxed)
            % len;
        let mut i = starting_index;

        loop {
            let remaining = fragment_limit - fragments_read;
            fragments_read += images[i].controlled_poll(&mut fragment_handler, remaining);
            if fragments_read >= fragment_limit {
                break;
            }
            i = (i + 1) % len;
            if i == starting_index {
                break;
            }
        }

        fragments_read
    }

    #[inline]
    pub fn block_poll<F>(&self, mut block_handler: F, block_length_limit: usize) -> usize
    where
        F: FnMut(&[u8], i32, usize),
    {
        if self.is_closed()
            || block_length_limit == 0
            || self.state.image_count.load(Ordering::Acquire) == 0
        {
            return 0;
        }
        let images = self.state.snapshot_images();
        let mut bytes_read = 0usize;
        for image in images.iter() {
            bytes_read += image.block_poll(&mut block_handler, block_length_limit);
        }
        bytes_read
    }

    pub fn add_destination(&self, endpoint_channel: &str) -> Result<i64> {
        self.conductor
            .add_rcv_destination(self.state.registration_id, endpoint_channel)
    }

    pub fn remove_destination(&self, endpoint_channel: &str) -> Result<()> {
        self.conductor
            .remove_rcv_destination(self.state.registration_id, endpoint_channel)
    }

    pub fn close(&self) -> Result<()> {
        if !self.state.is_closed.swap(true, Ordering::AcqRel) {
            self.conductor
                .remove_subscription(self.state.registration_id)?;
        }
        Ok(())
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
