#![cfg_attr(feature = "libfuzzer", no_main)]

#[allow(dead_code)]
#[path = "../../crates/aeron-selector/src/error.rs"]
mod error;
#[allow(dead_code)]
#[path = "../../crates/aeron-selector/src/protocol.rs"]
mod protocol;

use protocol::{SelectorFrame, ERR_INVALID_REQUEST, MAX_READY_NOTIFY_IDS};

fn fuzz_one(data: &[u8]) {
    if let Ok(Some((frame, _consumed))) = SelectorFrame::try_decode(data) {
        let mut encoded = Vec::new();
        frame.encode(&mut encoded);
        let _ = SelectorFrame::try_decode(&encoded);
    }

    // Exercise Error message truncation + UTF-8 boundary logic directly.
    let s = String::from_utf8_lossy(data).into_owned();
    let mut err_wire = Vec::new();
    SelectorFrame::Error {
        code: ERR_INVALID_REQUEST,
        message: s,
    }
    .encode(&mut err_wire);
    let _ = SelectorFrame::try_decode(&err_wire);

    // Exercise ReadyNotify chunked encoding caps.
    if data.len() >= 8 {
        let count = (data.len() / 8).min(MAX_READY_NOTIFY_IDS + 4);
        let ids: Vec<i64> = data
            .chunks_exact(8)
            .take(count)
            .map(|c| i64::from_le_bytes(c.try_into().unwrap()))
            .collect();
        let mut notify_wire = Vec::new();
        SelectorFrame::encode_ready_notify(1, &ids, &mut notify_wire);
        let _ = SelectorFrame::try_decode(&notify_wire);
    }
}

fn build_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let frames = [
        SelectorFrame::ClientHello {
            major: 0,
            minor: 2,
            patch: 0,
            aeron_client_id: 42,
            auth_token: [0x11u8; 32],
        },
        SelectorFrame::ServerHello {
            major: 0,
            minor: 2,
            patch: 0,
            assigned_client_id: 1,
        },
        SelectorFrame::RegisterSubscription {
            sub_registration_id: 99,
            stream_id: 1001,
            channel: "aeron:ipc".to_string(),
        },
        SelectorFrame::UnregisterSubscription {
            sub_registration_id: 99,
        },
        SelectorFrame::Ack { ref_id: 99 },
        SelectorFrame::WaitReady {
            seq: 7,
            immediate_only: false,
        },
        SelectorFrame::ReadyNotify {
            seq: 7,
            ready_sub_reg_ids: vec![99, 100],
        },
        SelectorFrame::Close,
        SelectorFrame::Error {
            code: ERR_INVALID_REQUEST,
            message: "invalid selector request".to_string(),
        },
    ];
    for frame in frames {
        let mut wire = Vec::new();
        frame.encode(&mut wire);
        seeds.push(wire);
    }
    seeds
}

#[cfg(not(feature = "libfuzzer"))]
fn main() {
    aeron_fuzz::run_target("selector_frame", build_seeds(), &[], 128 * 1024, fuzz_one);
}

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz_one(data);
});
