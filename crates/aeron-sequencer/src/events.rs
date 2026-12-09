use std::collections::HashSet;

use aeron_common::EventCodeType;

/// Distinct event-code type identifier for Sequencer events (`EventCodeType::Sequencer = 4`).
pub const EVENT_CODE_TYPE: i32 = 4;

/// Dense, unique event codes for [`EventCodeType::Sequencer`] matching `SequencerEventCode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum SequencerEventCode {
    StateChange = 1,
    ElectionComplete = 2,
    SequenceAssigned = 3,
    DuplicateHit = 4,
    MessageGapDetected = 5,
    SnapshotStarted = 6,
    SnapshotCompleted = 7,
    SnapshotLoaded = 8,
    LinearizableReadConfirmed = 9,
    LinearizableReadDeclined = 10,
    SessionOpened = 11,
    SessionClosed = 12,
    ReplayStarted = 13,
    ReplayStopped = 14,
    TimerExpired = 15,
}

impl SequencerEventCode {
    pub const ALL: &'static [Self] = &[
        Self::StateChange,
        Self::ElectionComplete,
        Self::SequenceAssigned,
        Self::DuplicateHit,
        Self::MessageGapDetected,
        Self::SnapshotStarted,
        Self::SnapshotCompleted,
        Self::SnapshotLoaded,
        Self::LinearizableReadConfirmed,
        Self::LinearizableReadDeclined,
        Self::SessionOpened,
        Self::SessionClosed,
        Self::ReplayStarted,
        Self::ReplayStopped,
        Self::TimerExpired,
    ];

    #[inline]
    pub const fn event_code_type() -> EventCodeType {
        EventCodeType::Sequencer
    }

    #[inline]
    pub const fn type_code() -> i32 {
        EventCodeType::Sequencer.type_code()
    }

    #[inline]
    pub const fn id(self) -> u16 {
        self as u16
    }

    #[inline]
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            1 => Some(Self::StateChange),
            2 => Some(Self::ElectionComplete),
            3 => Some(Self::SequenceAssigned),
            4 => Some(Self::DuplicateHit),
            5 => Some(Self::MessageGapDetected),
            6 => Some(Self::SnapshotStarted),
            7 => Some(Self::SnapshotCompleted),
            8 => Some(Self::SnapshotLoaded),
            9 => Some(Self::LinearizableReadConfirmed),
            10 => Some(Self::LinearizableReadDeclined),
            11 => Some(Self::SessionOpened),
            12 => Some(Self::SessionClosed),
            13 => Some(Self::ReplayStarted),
            14 => Some(Self::ReplayStopped),
            15 => Some(Self::TimerExpired),
            _ => None,
        }
    }

    /// Validates that [`EVENT_CODE_TYPE`] matches [`EventCodeType::Sequencer`] and that all
    /// `SequencerEventCode` variants form a dense unique set starting at `1`.
    pub fn verify_unique_dense_ids() -> Result<(), String> {
        if Self::type_code() != EVENT_CODE_TYPE {
            return Err(format!(
                "EVENT_CODE_TYPE mismatch: expected {}, found {}",
                EVENT_CODE_TYPE,
                Self::type_code()
            ));
        }
        let mut seen = HashSet::with_capacity(Self::ALL.len());
        for (idx, code) in Self::ALL.iter().enumerate() {
            let expected = (idx + 1) as u16;
            if code.id() != expected {
                return Err(format!(
                    "SequencerEventCode is not dense: expected {expected}, got {} for {code:?}",
                    code.id()
                ));
            }
            if !seen.insert(code.id()) {
                return Err(format!("duplicate SequencerEventCode id {}", code.id()));
            }
        }
        Ok(())
    }
}
