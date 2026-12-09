pub mod waker;

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use aeron_client::{BufferBuilder, ConcurrentPublication, ExclusivePublication, Subscription};
use aeron_common::error::{OfferError, Result};
use aeron_common::logbuffer::frame_descriptor::{BEGIN_FRAG_FLAG, END_FRAG_FLAG, UNFRAGMENTED};
use aeron_common::logbuffer::ControlledAction;

pub use waker::PollStrategy;
use waker::BackoffTracker;

/// Async non-blocking wrapper around [`ConcurrentPublication`] requiring no Tokio/async-std runtime.
pub struct AsyncPublication {
    inner: Arc<ConcurrentPublication>,
    strategy: PollStrategy,
}

impl AsyncPublication {
    pub fn new(inner: Arc<ConcurrentPublication>) -> Self {
        Self::with_strategy(inner, PollStrategy::default())
    }

    pub fn with_strategy(inner: Arc<ConcurrentPublication>, strategy: PollStrategy) -> Self {
        Self { inner, strategy }
    }

    pub fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    pub fn position(&self) -> i64 {
        self.inner.position()
    }

    pub fn inner(&self) -> &Arc<ConcurrentPublication> {
        &self.inner
    }

    pub fn into_inner(self) -> Arc<ConcurrentPublication> {
        self.inner
    }

    pub fn close(&self) -> Result<()> {
        self.inner.close()
    }

    pub fn wait_connected(&self) -> WaitConnected<'_, ConcurrentPublication> {
        WaitConnected {
            pub_ref: &self.inner,
            is_connected: ConcurrentPublication::is_connected,
            is_closed: ConcurrentPublication::is_closed,
            tracker: BackoffTracker::new(self.strategy),
        }
    }

    pub fn offer<'a>(&'a self, data: &'a [u8]) -> OfferFuture<'a> {
        OfferFuture {
            pub_ref: &self.inner,
            data,
            tracker: BackoffTracker::new(self.strategy),
        }
    }

    pub fn try_claim_and_commit<'a, F>(
        &'a self,
        length: usize,
        fill: F,
    ) -> ClaimCommitFuture<'a, F>
    where
        F: FnMut(&mut [u8]),
    {
        ClaimCommitFuture {
            pub_ref: &self.inner,
            length,
            fill,
            tracker: BackoffTracker::new(self.strategy),
        }
    }
}

/// Async wrapper around [`ExclusivePublication`], preserving compile-time single-writer `&mut self` safety.
pub struct AsyncExclusivePublication {
    inner: ExclusivePublication,
    strategy: PollStrategy,
}

impl AsyncExclusivePublication {
    pub fn new(inner: ExclusivePublication) -> Self {
        Self::with_strategy(inner, PollStrategy::default())
    }

    pub fn with_strategy(inner: ExclusivePublication, strategy: PollStrategy) -> Self {
        Self { inner, strategy }
    }

    pub fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    pub fn position(&self) -> i64 {
        self.inner.position()
    }

    pub fn inner(&self) -> &ExclusivePublication {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut ExclusivePublication {
        &mut self.inner
    }

    pub fn into_inner(self) -> ExclusivePublication {
        self.inner
    }

    pub fn close(&mut self) -> Result<()> {
        self.inner.close()
    }

    pub fn wait_connected(&self) -> WaitConnected<'_, ExclusivePublication> {
        WaitConnected {
            pub_ref: &self.inner,
            is_connected: ExclusivePublication::is_connected,
            is_closed: ExclusivePublication::is_closed,
            tracker: BackoffTracker::new(self.strategy),
        }
    }

    pub fn offer<'a>(&'a mut self, data: &'a [u8]) -> ExclusiveOfferFuture<'a> {
        ExclusiveOfferFuture {
            pub_ref: &mut self.inner,
            data,
            tracker: BackoffTracker::new(self.strategy),
        }
    }
}

/// Async wrapper around [`Subscription`] supporting single-fragment and reassembled message delivery.
pub struct AsyncSubscription {
    inner: Subscription,
    strategy: PollStrategy,
    builders: HashMap<i32, BufferBuilder>,
}

impl AsyncSubscription {
    pub fn new(inner: Subscription) -> Self {
        Self::with_strategy(inner, PollStrategy::default())
    }

    pub fn with_strategy(inner: Subscription, strategy: PollStrategy) -> Self {
        Self {
            inner,
            strategy,
            builders: HashMap::new(),
        }
    }

    pub fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    pub fn inner(&self) -> &Subscription {
        &self.inner
    }

    pub fn into_inner(self) -> Subscription {
        self.inner
    }

    pub fn close(&self) -> Result<()> {
        self.inner.close()
    }

    pub fn wait_connected(&self) -> WaitConnected<'_, Subscription> {
        WaitConnected {
            pub_ref: &self.inner,
            is_connected: Subscription::is_connected,
            is_closed: Subscription::is_closed,
            tracker: BackoffTracker::new(self.strategy),
        }
    }

    /// Awaits the next raw Aeron fragment without cross-fragment reassembly.
    pub fn next_fragment(&self) -> NextFragmentFuture<'_> {
        NextFragmentFuture {
            sub: &self.inner,
            tracker: BackoffTracker::new(self.strategy),
        }
    }

    /// Awaits the next complete message, reassembling fragmented messages per `session_id`.
    pub fn next_message(&mut self) -> NextMessageFuture<'_> {
        let strategy = self.strategy;
        NextMessageFuture {
            sub: &self.inner,
            builders: &mut self.builders,
            tracker: BackoffTracker::new(strategy),
        }
    }
}

pub struct WaitConnected<'a, T> {
    pub_ref: &'a T,
    is_connected: fn(&T) -> bool,
    is_closed: fn(&T) -> bool,
    tracker: BackoffTracker,
}

impl<T> Future for WaitConnected<'_, T> {
    type Output = std::result::Result<(), OfferError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if (self.is_connected)(self.pub_ref) {
            return Poll::Ready(Ok(()));
        }
        if (self.is_closed)(self.pub_ref) {
            return Poll::Ready(Err(OfferError::Closed));
        }
        self.tracker.schedule_wake(cx);
        Poll::Pending
    }
}

pub struct OfferFuture<'a> {
    pub_ref: &'a ConcurrentPublication,
    data: &'a [u8],
    tracker: BackoffTracker,
}

impl Future for OfferFuture<'_> {
    type Output = std::result::Result<i64, OfferError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.pub_ref.offer(self.data) {
            Ok(pos) => Poll::Ready(Ok(pos)),
            Err(OfferError::BackPressured | OfferError::AdminAction | OfferError::NotConnected) => {
                self.tracker.schedule_wake(cx);
                Poll::Pending
            }
            Err(fatal) => Poll::Ready(Err(fatal)),
        }
    }
}

pub struct ClaimCommitFuture<'a, F> {
    pub_ref: &'a ConcurrentPublication,
    length: usize,
    fill: F,
    tracker: BackoffTracker,
}

impl<F> Unpin for ClaimCommitFuture<'_, F> {}

impl<F: FnMut(&mut [u8])> Future for ClaimCommitFuture<'_, F> {
    type Output = std::result::Result<i64, OfferError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let len = self.length;
        match self.pub_ref.try_claim(len) {
            Ok((pos, mut claim)) => {
                // SAFETY: Exclusive claim returned by `try_claim` grants sole write access until `commit()`.
                (self.fill)(unsafe { claim.data_mut() });
                claim.commit();
                Poll::Ready(Ok(pos))
            }
            Err(OfferError::BackPressured | OfferError::AdminAction | OfferError::NotConnected) => {
                self.tracker.schedule_wake(cx);
                Poll::Pending
            }
            Err(fatal) => Poll::Ready(Err(fatal)),
        }
    }
}

pub struct ExclusiveOfferFuture<'a> {
    pub_ref: &'a mut ExclusivePublication,
    data: &'a [u8],
    tracker: BackoffTracker,
}

impl Future for ExclusiveOfferFuture<'_> {
    type Output = std::result::Result<i64, OfferError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let data = self.data;
        match self.pub_ref.offer(data) {
            Ok(pos) => Poll::Ready(Ok(pos)),
            Err(OfferError::BackPressured | OfferError::AdminAction | OfferError::NotConnected) => {
                self.tracker.schedule_wake(cx);
                Poll::Pending
            }
            Err(fatal) => Poll::Ready(Err(fatal)),
        }
    }
}

pub struct NextFragmentFuture<'a> {
    sub: &'a Subscription,
    tracker: BackoffTracker,
}

impl Future for NextFragmentFuture<'_> {
    type Output = Option<Vec<u8>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut msg = None;
        let _ = self.sub.controlled_poll(
            |data, _| {
                msg = Some(data.to_vec());
                ControlledAction::Break
            },
            1,
        );
        if let Some(m) = msg {
            Poll::Ready(Some(m))
        } else if self.sub.is_closed() {
            Poll::Ready(None)
        } else {
            self.tracker.schedule_wake(cx);
            Poll::Pending
        }
    }
}

pub struct NextMessageFuture<'a> {
    sub: &'a Subscription,
    builders: &'a mut HashMap<i32, BufferBuilder>,
    tracker: BackoffTracker,
}

impl Future for NextMessageFuture<'_> {
    type Output = Option<Vec<u8>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        const FRAGMENT_LIMIT: usize = 64;
        let mut completed = None;
        let mut inserted_new = false;
        let sub = self.sub;
        let builders = &mut *self.builders;
        let polled = sub.controlled_poll(
            |data, hdr| {
                if completed.is_some() {
                    return ControlledAction::Abort;
                }
                let flags = hdr.flags();
                if (flags & UNFRAGMENTED) == UNFRAGMENTED {
                    completed = Some(data.to_vec());
                    return ControlledAction::Break;
                }
                let sid = hdr.session_id();
                if (flags & BEGIN_FRAG_FLAG) == BEGIN_FRAG_FLAG {
                    let builder = match builders.entry(sid) {
                        Entry::Occupied(e) => e.into_mut(),
                        Entry::Vacant(e) => {
                            inserted_new = true;
                            e.insert(Default::default())
                        }
                    };
                    builder.reset().capture_header(hdr);
                    if builder.append_checked(data) {
                        builder.set_next_term_offset(hdr.next_term_offset());
                    } else {
                        builders.remove(&sid);
                    }
                    return ControlledAction::Continue;
                }
                if let Some(builder) = builders.get_mut(&sid) {
                    if builder.next_term_offset() >= 0
                        && hdr.term_offset() == builder.next_term_offset()
                    {
                        if !builder.append_checked(data) {
                            builders.remove(&sid);
                            return ControlledAction::Continue;
                        }
                        if (flags & END_FRAG_FLAG) == END_FRAG_FLAG {
                            completed = Some(builder.data().to_vec());
                            builders.remove(&sid);
                            return ControlledAction::Break;
                        }
                        builder.set_next_term_offset(hdr.next_term_offset());
                    } else {
                        builders.remove(&sid);
                    }
                }
                ControlledAction::Continue
            },
            FRAGMENT_LIMIT,
        );
        if sub.is_closed() {
            builders.clear();
        } else if !builders.is_empty() && (polled == 0 || inserted_new) {
            let images = sub.images();
            builders.retain(|sid, _| images.iter().any(|img| img.session_id() == *sid));
        }
        if let Some(m) = completed {
            self.tracker.cancel();
            Poll::Ready(Some(m))
        } else if sub.is_closed() {
            self.tracker.cancel();
            Poll::Ready(None)
        } else if polled >= FRAGMENT_LIMIT {
            self.tracker.cancel();
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            self.tracker.schedule_wake(cx);
            Poll::Pending
        }
    }
}
