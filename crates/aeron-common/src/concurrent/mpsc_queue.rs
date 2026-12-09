use agrona::concurrent::queues::ManyToOneConcurrentArrayQueue as AgronaMpscQueue;
use agrona::concurrent::Pipe;

/// Bounded lock-free MPSC concurrent array queue backed directly by
/// [`agrona::concurrent::queues::ManyToOneConcurrentArrayQueue`].
pub struct ManyToOneConcurrentArrayQueue<T> {
    inner: AgronaMpscQueue<T>,
}

impl<T> ManyToOneConcurrentArrayQueue<T> {
    pub fn new(requested_capacity: usize) -> Self {
        Self {
            inner: AgronaMpscQueue::new(requested_capacity.max(2)),
        }
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    #[inline]
    pub fn try_offer(&self, value: T) -> Result<(), T> {
        self.inner.offer(value)
    }

    #[inline]
    pub fn poll(&mut self) -> Option<T> {
        self.inner.poll()
    }

    #[inline]
    pub fn drain<F>(&mut self, consumer: F, limit: usize) -> usize
    where
        F: FnMut(T),
    {
        self.inner.drain_limit(consumer, limit)
    }

    #[inline]
    pub fn size(&self) -> usize {
        self.inner.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}
