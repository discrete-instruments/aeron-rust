use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use agrona::concurrent::CachePadded;
use aeron_common::concurrent::{AtomicBuffer, AtomicCounter, CountersReader};
use aeron_common::counters::{
    find_local_sockaddr, find_local_sockaddrs, resolve_wildcard_channel, ChannelEndpointStatus,
};
use aeron_common::error::{AeronError, Result};
use aeron_common::logbuffer::{ControlledAction, Header};

use crate::client_conductor::ClientConductorInner;
use crate::context::{AvailableImageHandler, UnavailableImageHandler};
use crate::image::Image;

static NEXT_SUB_STATE_ID: AtomicU64 = AtomicU64::new(1);

type CachedImagesSlot = (u64, u64, Arc<Vec<Arc<Image>>>);

thread_local! {
    static SUBSCRIPTION_IMAGE_CACHE: RefCell<[Option<CachedImagesSlot>; 8]> =
        const { RefCell::new([const { None }; 8]) };
}

fn clear_tls_slot(instance_id: u64) {
    let slot_idx = (instance_id as usize) & 7;
    let _ = SUBSCRIPTION_IMAGE_CACHE.try_with(|cell| {
        if let Ok(mut slots) = cell.try_borrow_mut() {
            if slots[slot_idx]
                .as_ref()
                .is_some_and(|(sid, _, _)| *sid == instance_id)
            {
                slots[slot_idx] = None;
            }
        }
    });
}

struct CachedImagesGuard<'a> {
    state: &'a SubscriptionState,
    slot_idx: usize,
    version: u64,
    images: Option<Arc<Vec<Arc<Image>>>>,
}

impl Drop for CachedImagesGuard<'_> {
    fn drop(&mut self) {
        if let Some(images) = self.images.take() {
            if !self.state.is_closed.load(Ordering::Acquire)
                && self.state.images_version.load(Ordering::Acquire) == self.version
            {
                let instance_id = self.state.instance_id;
                let version = self.version;
                let slot_idx = self.slot_idx;
                let _ = SUBSCRIPTION_IMAGE_CACHE.try_with(|cell| {
                    if let Ok(mut slots) = cell.try_borrow_mut() {
                        slots[slot_idx] = Some((instance_id, version, images));
                    }
                });
            }
        }
    }
}

pub(crate) struct SubscriptionState {
    pub(crate) instance_id: u64,
    pub(crate) registration_id: i64,
    pub(crate) stream_id: i32,
    pub(crate) channel_status_id: i32,
    pub(crate) channel: String,
    pub(crate) images: Mutex<Arc<Vec<Arc<Image>>>>,
    pub(crate) images_version: AtomicU64,
    pub(crate) image_count: CachePadded<AtomicUsize>,
    pub(crate) round_robin_index: CachePadded<AtomicUsize>,
    pub(crate) is_closed: CachePadded<AtomicBool>,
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
            instance_id: NEXT_SUB_STATE_ID.fetch_add(1, Ordering::Relaxed),
            registration_id,
            stream_id,
            channel_status_id,
            channel,
            images: Mutex::new(Arc::new(Vec::new())),
            images_version: AtomicU64::new(0),
            image_count: CachePadded::new(AtomicUsize::new(0)),
            round_robin_index: CachePadded::new(AtomicUsize::new(0)),
            is_closed: CachePadded::new(AtomicBool::new(false)),
            available_image_handler,
            unavailable_image_handler,
        }
    }

    #[inline]
    pub(crate) fn snapshot_images(&self) -> Arc<Vec<Arc<Image>>> {
        self.images
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    #[inline]
    fn snapshot_images_versioned(&self) -> (u64, Arc<Vec<Arc<Image>>>) {
        let guard = self.images.lock().unwrap_or_else(|e| e.into_inner());
        let version = self.images_version.load(Ordering::Relaxed);
        (version, Arc::clone(&guard))
    }

    pub(crate) fn add_image(&self, image: Arc<Image>) {
        let mut guard = self.images.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = (**guard).clone();
        next.push(image);
        let new_len = next.len();
        *guard = Arc::new(next);
        self.images_version.fetch_add(1, Ordering::Release);
        self.image_count.store(new_len, Ordering::Release);
    }

    pub(crate) fn remove_image(&self, correlation_id: i64) -> Option<Arc<Image>> {
        let mut guard = self.images.lock().unwrap_or_else(|e| e.into_inner());
        let pos = guard.iter().position(|img| img.correlation_id() == correlation_id)?;
        let mut next = (**guard).clone();
        let removed = next.remove(pos);
        let new_len = next.len();
        *guard = Arc::new(next);
        self.images_version.fetch_add(1, Ordering::Release);
        self.image_count.store(new_len, Ordering::Release);
        Some(removed)
    }

    pub(crate) fn clear_images(&self) -> Vec<Arc<Image>> {
        let mut guard = self.images.lock().unwrap_or_else(|e| e.into_inner());
        let prev = (**guard).clone();
        if !prev.is_empty() {
            *guard = Arc::new(Vec::new());
            self.images_version.fetch_add(1, Ordering::Release);
            self.image_count.store(0, Ordering::Release);
        }
        prev
    }
}

/// Aeron subscriber API for receiving messages from publishers on a channel and stream ID.
pub struct Subscription {
    conductor: Option<Arc<ClientConductorInner>>,
    state: Arc<SubscriptionState>,
    counters_reader: Option<CountersReader>,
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
            conductor: Some(conductor),
            state,
            counters_reader: Some(counters_reader),
            channel_status,
        }
    }

    pub fn new_standalone(
        channel: impl Into<String>,
        stream_id: i32,
        registration_id: i64,
        images: Vec<Arc<Image>>,
    ) -> Self {
        let state = Arc::new(SubscriptionState::new(
            registration_id,
            stream_id,
            ChannelEndpointStatus::NO_ID_ALLOCATED,
            channel.into(),
            None,
            None,
        ));
        for image in images {
            state.add_image(image);
        }
        Self {
            conductor: None,
            state,
            counters_reader: None,
            channel_status: None,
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
            let Some(cr) = &self.counters_reader else {
                return ChannelEndpointStatus::NO_ID_ALLOCATED as i64;
            };
            AtomicCounter::new(cr.values_buffer(), self.state.channel_status_id)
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
        if fragment_limit == 0 {
            return 0;
        }
        self.with_images(|images| {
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
        })
    }

    #[inline]
    pub fn controlled_poll<F>(&self, mut fragment_handler: F, fragment_limit: usize) -> usize
    where
        F: FnMut(&[u8], &Header) -> ControlledAction,
    {
        if fragment_limit == 0 {
            return 0;
        }
        self.with_images(|images| {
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
                let mut last_action = ControlledAction::Continue;
                fragments_read += images[i].controlled_poll(
                    |data, header| {
                        let action = fragment_handler(data, header);
                        last_action = action;
                        action
                    },
                    remaining,
                );
                if fragments_read >= fragment_limit
                    || matches!(last_action, ControlledAction::Break | ControlledAction::Abort)
                {
                    break;
                }
                i = (i + 1) % len;
                if i == starting_index {
                    break;
                }
            }

            fragments_read
        })
    }

    #[inline]
    pub fn block_poll<F>(&self, mut block_handler: F, block_length_limit: usize) -> usize
    where
        F: FnMut(&[u8], i32, usize),
    {
        if block_length_limit == 0 {
            return 0;
        }
        self.with_images(|images| {
            let mut bytes_read = 0usize;
            for image in images.iter() {
                bytes_read += image.block_poll(&mut block_handler, block_length_limit);
            }
            bytes_read
        })
    }

    pub fn for_each_image<F>(&self, mut f: F)
    where
        F: FnMut(&Image),
    {
        let images = self.state.snapshot_images();
        for img in images.iter() {
            f(img);
        }
    }

    pub fn resolved_endpoint(&self) -> Option<String> {
        self.counters_reader
            .as_ref()
            .and_then(|cr| find_local_sockaddr(cr, self.state.channel_status_id))
    }

    pub fn try_resolve_channel_endpoint_port(&self) -> String {
        match &self.counters_reader {
            Some(cr) => {
                resolve_wildcard_channel(cr, self.state.channel_status_id, &self.state.channel)
            }
            None => self.state.channel.clone(),
        }
    }

    pub fn local_socket_addresses(&self) -> Vec<String> {
        self.counters_reader
            .as_ref()
            .map(|cr| find_local_sockaddrs(cr, self.state.channel_status_id))
            .unwrap_or_default()
    }

    pub fn async_add_destination(&self, endpoint_channel: &str) -> Result<i64> {
        if self.is_closed() {
            return Err(AeronError::Closed("subscription is closed".into()));
        }
        if let Some(conductor) = &self.conductor {
            conductor.start_add_rcv_destination(self.state.registration_id, endpoint_channel)
        } else {
            Ok(0)
        }
    }

    pub fn async_remove_destination(&self, endpoint_channel: &str) -> Result<i64> {
        if self.is_closed() {
            return Err(AeronError::Closed("subscription is closed".into()));
        }
        if let Some(conductor) = &self.conductor {
            conductor.start_remove_rcv_destination(self.state.registration_id, endpoint_channel)
        } else {
            Ok(0)
        }
    }

    #[inline]
    pub fn raw_poll<F>(&self, mut handler: F, block_length_limit: usize) -> usize
    where
        F: FnMut(AtomicBuffer, usize, usize, i32, i32),
    {
        if block_length_limit == 0 {
            return 0;
        }
        self.with_images(|images| {
            let mut bytes_read = 0usize;
            for image in images.iter() {
                bytes_read += image.raw_poll(&mut handler, block_length_limit);
            }
            bytes_read
        })
    }

    #[inline]
    fn with_images(&self, f: impl FnOnce(&[Arc<Image>]) -> usize) -> usize {
        if self.is_closed() || self.state.image_count.load(Ordering::Acquire) == 0 {
            clear_tls_slot(self.state.instance_id);
            return 0;
        }
        let instance_id = self.state.instance_id;
        let slot_idx = (instance_id as usize) & 7;
        let version = self.state.images_version.load(Ordering::Acquire);
        let cached = SUBSCRIPTION_IMAGE_CACHE
            .try_with(|cell| {
                cell.try_borrow_mut().ok().and_then(|mut slots| {
                    if slots[slot_idx]
                        .as_ref()
                        .is_some_and(|(sid, _, _)| *sid == instance_id)
                    {
                        if let Some((_, ver, imgs)) = slots[slot_idx].take() {
                            if ver == version {
                                return Some((ver, imgs));
                            }
                        }
                    }
                    None
                })
            })
            .ok()
            .flatten();
        let (guard_ver, images) = match cached {
            Some(pair) => pair,
            None => self.state.snapshot_images_versioned(),
        };
        let guard = CachedImagesGuard {
            state: &self.state,
            slot_idx,
            version: guard_ver,
            images: Some(images),
        };
        f(guard.images.as_deref().map_or(&[], Vec::as_slice))
    }

    pub fn add_destination(&self, endpoint_channel: &str) -> Result<i64> {
        if self.is_closed() {
            return Err(AeronError::Closed("subscription is closed".into()));
        }
        if let Some(conductor) = &self.conductor {
            conductor.add_rcv_destination(self.state.registration_id, endpoint_channel)
        } else {
            Ok(0)
        }
    }

    pub fn remove_destination(&self, endpoint_channel: &str) -> Result<()> {
        if self.is_closed() {
            return Err(AeronError::Closed("subscription is closed".into()));
        }
        if let Some(conductor) = &self.conductor {
            conductor.remove_rcv_destination(self.state.registration_id, endpoint_channel)
        } else {
            Ok(())
        }
    }

    pub fn close(&self) -> Result<()> {
        let was_open = !self.state.is_closed.swap(true, Ordering::AcqRel);
        clear_tls_slot(self.state.instance_id);
        if was_open {
            if let Some(conductor) = &self.conductor {
                conductor.remove_subscription(self.state.registration_id)?;
            }
        }
        Ok(())
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeron_common::concurrent::counters::{
        COUNTER_METADATA_LENGTH, COUNTER_VALUE_LENGTH,
    };
    use aeron_common::concurrent::{AlignedBuffer, CountersManager};
    use aeron_common::logbuffer::descriptor::{
        initialise_tail_counters, metadata_init, LOG_BUFFER_TYPE_CONCURRENT_PUBLICATION,
        TERM_MIN_LENGTH,
    };
    use aeron_common::logbuffer::LogBuffers;
    use aeron_common::{EpochClock, SystemEpochClock};

    use crate::publication::ConcurrentPublication;

    #[test]
    fn controlled_poll_stops_across_multiple_images_on_break_and_abort() {
        let vals = AlignedBuffer::with_capacity(COUNTER_VALUE_LENGTH * 8);
        let meta = AlignedBuffer::with_capacity(COUNTER_METADATA_LENGTH * 8);
        let clock = Arc::new(SystemEpochClock) as Arc<dyn EpochClock>;
        let (cmgr_meta, cmgr_vals) =
            unsafe { (meta.as_atomic_buffer(), vals.as_atomic_buffer()) };
        let mut cmgr = CountersManager::new(cmgr_meta, cmgr_vals, clock, 0).unwrap();
        let readers = CountersReader::new(cmgr_meta, cmgr_vals).unwrap();

        let sub_state = Arc::new(SubscriptionState::new(
            1,
            1001,
            ChannelEndpointStatus::NO_ID_ALLOCATED,
            "aeron:ipc".to_string(),
            None,
            None,
        ));
        let mut logs_vec = Vec::new();
        for sid in [10i32, 20i32] {
            let logs = LogBuffers::from_in_memory(TERM_MIN_LENGTH).unwrap();
            let md = logs.meta_data();
            initialise_tail_counters(md, 1, 1, 0);
            metadata_init(
                md,
                i64::MAX,
                sid,
                0,
                1,
                1,
                1408,
                TERM_MIN_LENGTH as i32,
                4096,
                32768,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                16,
                sid,
                1001,
                -1,
                -1,
                0,
                0,
                0,
                0,
                false,
                false,
                false,
                false,
                true,
                true,
                false,
                false,
                LOG_BUFFER_TYPE_CONCURRENT_PUBLICATION,
            );
            let lim_id = cmgr.allocate(1, &[0; 8], "lim").unwrap();
            let pos_id = cmgr.allocate(2, &[0; 8], "pos").unwrap();
            let lim = cmgr.atomic_counter(lim_id).unwrap();
            lim.set(i64::MAX);
            let pub_c =
                ConcurrentPublication::new_standalone("aeron:ipc", 1001, sid, lim, logs.clone(), 1);
            pub_c.offer(b"msg-a").unwrap();
            let img = Arc::new(Image::new_standalone(
                sid as i64,
                1,
                sid,
                1001,
                cmgr.atomic_counter(pos_id).unwrap(),
                logs,
                "ipc",
            ));
            sub_state.add_image(img);
            logs_vec.push(pub_c);
        }

        let sub = Subscription {
            conductor: None,
            state: sub_state,
            counters_reader: Some(readers),
            channel_status: None,
        };

        let mut seen = Vec::new();
        let read_count = sub.controlled_poll(
            |data, hdr| {
                seen.push((hdr.session_id(), data.to_vec()));
                ControlledAction::Break
            },
            10,
        );
        assert_eq!(read_count, 1);
        assert_eq!(seen.len(), 1);

        let mut abort_calls = 0usize;
        let abort_count = sub.controlled_poll(
            |_, _| {
                abort_calls += 1;
                ControlledAction::Abort
            },
            10,
        );
        assert_eq!(abort_count, 0);
        assert_eq!(abort_calls, 1);
    }
}
