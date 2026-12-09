use std::sync::atomic::{AtomicBool, Ordering};

use crate::bitutil::align;
use crate::concurrent::{AtomicBuffer, AtomicCounter, ErrorHandler};
use crate::logbuffer::frame_descriptor::{frame_length_volatile, is_padding_frame};
use crate::logbuffer::Header;
use crate::protocol::{DATA_HEADER_LENGTH, FRAME_ALIGNMENT};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlledAction {
    Abort,
    Break,
    Commit,
    Continue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadOutcome {
    pub offset: usize,
    pub fragments_read: usize,
}

struct PositionGuard<'a> {
    subscriber_position: &'a AtomicCounter,
    base_position: i64,
    initial_offset: usize,
    committed_offset: usize,
    is_closed: Option<&'a AtomicBool>,
}

impl<'a> PositionGuard<'a> {
    #[inline]
    fn new(
        subscriber_position: &'a AtomicCounter,
        base_position: i64,
        initial_offset: usize,
        is_closed: Option<&'a AtomicBool>,
    ) -> Self {
        Self {
            subscriber_position,
            base_position,
            initial_offset,
            committed_offset: initial_offset,
            is_closed,
        }
    }

    #[inline]
    fn flush_now(&mut self) {
        if self.is_closed.is_some_and(|c| c.load(Ordering::Acquire)) {
            return;
        }
        let delta = self.committed_offset.saturating_sub(self.initial_offset) as i64;
        if delta > 0 {
            self.base_position += delta;
            self.subscriber_position.set_ordered(self.base_position);
            self.initial_offset = self.committed_offset;
        }
    }
}

impl Drop for PositionGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.flush_now();
    }
}

#[inline]
pub fn read<F>(
    term_buffer: AtomicBuffer,
    term_offset: usize,
    fragments_limit: usize,
    header: &mut Header,
    handler: F,
    current_position: i64,
    subscriber_position: &AtomicCounter,
) -> usize
where
    F: FnMut(&[u8], &Header),
{
    read_bounded(
        term_buffer,
        term_offset,
        term_buffer.len(),
        fragments_limit,
        header,
        handler,
        current_position,
        subscriber_position,
    )
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub fn read_bounded<F>(
    term_buffer: AtomicBuffer,
    term_offset: usize,
    limit_offset: usize,
    fragments_limit: usize,
    header: &mut Header,
    handler: F,
    current_position: i64,
    subscriber_position: &AtomicCounter,
) -> usize
where
    F: FnMut(&[u8], &Header),
{
    read_bounded_impl(
        term_buffer,
        term_offset,
        limit_offset,
        fragments_limit,
        header,
        handler,
        current_position,
        subscriber_position,
        None,
    )
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub fn read_bounded_with_close<F>(
    term_buffer: AtomicBuffer,
    term_offset: usize,
    limit_offset: usize,
    fragments_limit: usize,
    header: &mut Header,
    handler: F,
    current_position: i64,
    subscriber_position: &AtomicCounter,
    is_closed: &AtomicBool,
) -> usize
where
    F: FnMut(&[u8], &Header),
{
    read_bounded_impl(
        term_buffer,
        term_offset,
        limit_offset,
        fragments_limit,
        header,
        handler,
        current_position,
        subscriber_position,
        Some(is_closed),
    )
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn read_bounded_impl<F>(
    term_buffer: AtomicBuffer,
    term_offset: usize,
    limit_offset: usize,
    fragments_limit: usize,
    header: &mut Header,
    mut handler: F,
    current_position: i64,
    subscriber_position: &AtomicCounter,
    is_closed: Option<&AtomicBool>,
) -> usize
where
    F: FnMut(&[u8], &Header),
{
    let mut fragments_read = 0usize;
    let mut offset = term_offset;
    let capacity = limit_offset.min(term_buffer.len());
    let mut pos_guard = PositionGuard::new(subscriber_position, current_position, term_offset, is_closed);
    header.set_buffer(term_buffer, term_offset);

    while fragments_read < fragments_limit
        && offset < capacity
        && !is_closed.is_some_and(|c| c.load(Ordering::Acquire))
    {
        let frame_length = frame_length_volatile(term_buffer, offset);
        if frame_length <= 0 {
            break;
        }

        let frame_len_u = frame_length as usize;
        let aligned_len = align(frame_len_u, FRAME_ALIGNMENT);
        if offset
            .checked_add(aligned_len)
            .is_none_or(|end| end > capacity)
        {
            break;
        }
        let frame_offset = offset;
        offset += aligned_len;
        pos_guard.committed_offset = offset;

        if !is_padding_frame(term_buffer, frame_offset) {
            fragments_read += 1;
            header.set_offset(frame_offset);
            let payload_len = frame_len_u.saturating_sub(DATA_HEADER_LENGTH);
            let slice = unsafe {
                term_buffer.as_slice(frame_offset + DATA_HEADER_LENGTH, payload_len)
            };
            handler(slice, header);
        }
    }

    drop(pos_guard);
    fragments_read
}

#[inline]
pub fn read_no_position<F>(
    term_buffer: AtomicBuffer,
    term_offset: usize,
    fragments_limit: usize,
    header: &mut Header,
    mut handler: F,
    _error_handler: Option<&ErrorHandler>,
) -> ReadOutcome
where
    F: FnMut(&[u8], &Header),
{
    let mut fragments_read = 0usize;
    let mut offset = term_offset;
    let capacity = term_buffer.len();
    header.set_buffer(term_buffer, term_offset);

    while fragments_read < fragments_limit && offset < capacity {
        let frame_length = frame_length_volatile(term_buffer, offset);
        if frame_length <= 0 {
            break;
        }

        let frame_len_u = frame_length as usize;
        let aligned_len = align(frame_len_u, FRAME_ALIGNMENT);
        if offset
            .checked_add(aligned_len)
            .is_none_or(|end| end > capacity)
        {
            break;
        }
        let frame_offset = offset;
        offset += aligned_len;

        if !is_padding_frame(term_buffer, frame_offset) {
            fragments_read += 1;
            header.set_offset(frame_offset);
            let payload_len = frame_len_u.saturating_sub(DATA_HEADER_LENGTH);
            let slice = unsafe {
                term_buffer.as_slice(frame_offset + DATA_HEADER_LENGTH, payload_len)
            };
            handler(slice, header);
        }
    }

    ReadOutcome {
        offset,
        fragments_read,
    }
}

#[inline]
pub fn controlled_read<F>(
    term_buffer: AtomicBuffer,
    term_offset: usize,
    fragments_limit: usize,
    header: &mut Header,
    handler: F,
    current_position: i64,
    subscriber_position: &AtomicCounter,
) -> (usize, bool)
where
    F: FnMut(&[u8], &Header) -> ControlledAction,
{
    controlled_read_bounded(
        term_buffer,
        term_offset,
        term_buffer.len(),
        fragments_limit,
        header,
        handler,
        current_position,
        subscriber_position,
    )
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub fn controlled_read_bounded<F>(
    term_buffer: AtomicBuffer,
    term_offset: usize,
    limit_offset: usize,
    fragments_limit: usize,
    header: &mut Header,
    handler: F,
    current_position: i64,
    subscriber_position: &AtomicCounter,
) -> (usize, bool)
where
    F: FnMut(&[u8], &Header) -> ControlledAction,
{
    controlled_read_bounded_impl(
        term_buffer,
        term_offset,
        limit_offset,
        fragments_limit,
        header,
        handler,
        current_position,
        subscriber_position,
        None,
    )
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub fn controlled_read_bounded_with_close<F>(
    term_buffer: AtomicBuffer,
    term_offset: usize,
    limit_offset: usize,
    fragments_limit: usize,
    header: &mut Header,
    handler: F,
    current_position: i64,
    subscriber_position: &AtomicCounter,
    is_closed: &AtomicBool,
) -> (usize, bool)
where
    F: FnMut(&[u8], &Header) -> ControlledAction,
{
    controlled_read_bounded_impl(
        term_buffer,
        term_offset,
        limit_offset,
        fragments_limit,
        header,
        handler,
        current_position,
        subscriber_position,
        Some(is_closed),
    )
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn controlled_read_bounded_impl<F>(
    term_buffer: AtomicBuffer,
    term_offset: usize,
    limit_offset: usize,
    fragments_limit: usize,
    header: &mut Header,
    mut handler: F,
    current_position: i64,
    subscriber_position: &AtomicCounter,
    is_closed: Option<&AtomicBool>,
) -> (usize, bool)
where
    F: FnMut(&[u8], &Header) -> ControlledAction,
{
    let mut fragments_read = 0usize;
    let mut offset = term_offset;
    let capacity = limit_offset.min(term_buffer.len());
    let mut aborted = false;
    let mut pos_guard = PositionGuard::new(subscriber_position, current_position, term_offset, is_closed);
    header.set_buffer(term_buffer, term_offset);

    while fragments_read < fragments_limit
        && offset < capacity
        && !is_closed.is_some_and(|c| c.load(Ordering::Acquire))
    {
        let frame_length = frame_length_volatile(term_buffer, offset);
        if frame_length <= 0 {
            break;
        }

        let frame_len_u = frame_length as usize;
        let aligned_len = align(frame_len_u, FRAME_ALIGNMENT);
        if offset
            .checked_add(aligned_len)
            .is_none_or(|end| end > capacity)
        {
            break;
        }
        let frame_offset = offset;
        offset += aligned_len;

        if is_padding_frame(term_buffer, frame_offset) {
            pos_guard.committed_offset = offset;
        } else {
            header.set_offset(frame_offset);
            let payload_len = frame_len_u.saturating_sub(DATA_HEADER_LENGTH);
            let slice = unsafe {
                term_buffer.as_slice(frame_offset + DATA_HEADER_LENGTH, payload_len)
            };

            match handler(slice, header) {
                ControlledAction::Abort => {
                    aborted = true;
                    break;
                }
                ControlledAction::Break => {
                    pos_guard.committed_offset = offset;
                    fragments_read += 1;
                    break;
                }
                ControlledAction::Commit => {
                    pos_guard.committed_offset = offset;
                    fragments_read += 1;
                    pos_guard.flush_now();
                }
                ControlledAction::Continue => {
                    pos_guard.committed_offset = offset;
                    fragments_read += 1;
                }
            }
        }
    }

    drop(pos_guard);
    (fragments_read, aborted)
}
