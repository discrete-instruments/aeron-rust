use aeron_common::concurrent::AtomicCounter;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetransmitState {
    Delaying,
    Lingering,
}

#[derive(Debug, Clone, Copy)]
struct RetransmitAction {
    term_id: i32,
    term_offset: usize,
    length: usize,
    expiry_ns: i64,
    state: RetransmitState,
}

/// Bounded retransmit pool preventing NAK storms and respecting `max_resend`.
pub struct RetransmitHandler {
    delay_ns: u64,
    linger_ns: u64,
    max_resend: usize,
    actions: Vec<RetransmitAction>,
    retransmit_overflow_counter: AtomicCounter,
}

impl RetransmitHandler {
    pub fn new(
        delay_ns: u64,
        linger_ns: u64,
        max_resend: usize,
        retransmit_overflow_counter: AtomicCounter,
    ) -> Self {
        Self {
            delay_ns,
            linger_ns,
            max_resend,
            actions: Vec::with_capacity(max_resend),
            retransmit_overflow_counter,
        }
    }

    #[inline]
    pub fn max_resend(&self) -> usize {
        self.max_resend
    }

    pub fn on_nak<F>(
        &mut self,
        term_id: i32,
        term_offset: usize,
        length: usize,
        term_length: usize,
        now_ns: i64,
        mut resend: F,
    ) where
        F: FnMut(i32, usize, usize),
    {
        if term_offset >= term_length || length == 0 {
            return;
        }
        let clamped_len = length.min(term_length - term_offset);

        // Deduplicate overlapping active retransmits
        for action in &self.actions {
            if action.term_id == term_id
                && term_offset >= action.term_offset
                && term_offset + clamped_len <= action.term_offset + action.length
            {
                return;
            }
        }

        if self.actions.len() >= self.max_resend {
            self.retransmit_overflow_counter.increment();
            return;
        }

        if self.delay_ns == 0 {
            resend(term_id, term_offset, clamped_len);
            if self.linger_ns > 0 {
                self.actions.push(RetransmitAction {
                    term_id,
                    term_offset,
                    length: clamped_len,
                    expiry_ns: now_ns + self.linger_ns as i64,
                    state: RetransmitState::Lingering,
                });
            }
        } else {
            self.actions.push(RetransmitAction {
                term_id,
                term_offset,
                length: clamped_len,
                expiry_ns: now_ns + self.delay_ns as i64,
                state: RetransmitState::Delaying,
            });
        }
    }

    pub fn process_timeouts<F>(&mut self, now_ns: i64, mut resend: F) -> usize
    where
        F: FnMut(i32, usize, usize),
    {
        let mut work_count = 0usize;
        let mut i = 0usize;
        while i < self.actions.len() {
            let action = &mut self.actions[i];
            if now_ns >= action.expiry_ns {
                match action.state {
                    RetransmitState::Delaying => {
                        let tid = action.term_id;
                        let off = action.term_offset;
                        let len = action.length;
                        resend(tid, off, len);
                        work_count += 1;
                        if self.linger_ns > 0 {
                            action.state = RetransmitState::Lingering;
                            action.expiry_ns = now_ns + self.linger_ns as i64;
                            i += 1;
                        } else {
                            self.actions.swap_remove(i);
                        }
                    }
                    RetransmitState::Lingering => {
                        self.actions.swap_remove(i);
                    }
                }
            } else {
                i += 1;
            }
        }
        work_count
    }
}
