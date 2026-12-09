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
    mut handler: F,
    current_position: i64,
    subscriber_position: &AtomicCounter,
) -> usize
where
    F: FnMut(&[u8], &Header),
{
    let mut fragments_read = 0usize;
    let mut offset = term_offset;
    let capacity = limit_offset.min(term_buffer.len());
    header.set_buffer(term_buffer, term_offset);

    while fragments_read < fragments_limit && offset < capacity {
        let frame_length = frame_length_volatile(term_buffer, offset);
        if frame_length <= 0 {
            break;
        }

        let frame_len_u = frame_length as usize;
        let aligned_len = align(frame_len_u, FRAME_ALIGNMENT);
        if offset + aligned_len > capacity {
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

    let new_position = current_position + (offset - term_offset) as i64;
    if new_position > current_position {
        subscriber_position.set_ordered(new_position);
    }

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
        let frame_offset = offset;
        offset += align(frame_len_u, FRAME_ALIGNMENT);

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
    mut handler: F,
    mut current_position: i64,
    subscriber_position: &AtomicCounter,
) -> (usize, bool)
where
    F: FnMut(&[u8], &Header) -> ControlledAction,
{
    let mut fragments_read = 0usize;
    let mut offset = term_offset;
    let mut initial_offset = term_offset;
    let capacity = limit_offset.min(term_buffer.len());
    let mut aborted = false;
    header.set_buffer(term_buffer, term_offset);

    while fragments_read < fragments_limit && offset < capacity {
        let frame_length = frame_length_volatile(term_buffer, offset);
        if frame_length <= 0 {
            break;
        }

        let frame_len_u = frame_length as usize;
        let aligned_len = align(frame_len_u, FRAME_ALIGNMENT);
        if offset + aligned_len > capacity {
            break;
        }
        let frame_offset = offset;
        offset += aligned_len;

        if !is_padding_frame(term_buffer, frame_offset) {
            header.set_offset(frame_offset);
            let payload_len = frame_len_u.saturating_sub(DATA_HEADER_LENGTH);
            let slice = unsafe {
                term_buffer.as_slice(frame_offset + DATA_HEADER_LENGTH, payload_len)
            };

            match handler(slice, header) {
                ControlledAction::Abort => {
                    offset -= aligned_len;
                    aborted = true;
                    break;
                }
                ControlledAction::Break => {
                    fragments_read += 1;
                    break;
                }
                ControlledAction::Commit => {
                    fragments_read += 1;
                    let delta = (offset - initial_offset) as i64;
                    if delta > 0 {
                        current_position += delta;
                        subscriber_position.set_ordered(current_position);
                        initial_offset = offset;
                    }
                }
                ControlledAction::Continue => {
                    fragments_read += 1;
                }
            }
        }
    }

    let delta = (offset - initial_offset) as i64;
    if delta > 0 {
        subscriber_position.set_ordered(current_position + delta);
    }

    (fragments_read, aborted)
}
