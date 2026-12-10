#![cfg_attr(feature = "libfuzzer", no_main)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use aeron_common::command::*;
use aeron_common::concurrent::AtomicBuffer;
use aeron_common::error::ErrorCode;

fn fuzz_one(data: &[u8]) {
    if data.len() < 5 {
        return;
    }
    let off = (data[0] & 0x0F) as usize;
    let writable = (data[0] & 0x10) != 0;
    let msg_type = i32::from_le_bytes([data[1], data[2], data[3], data[4]]);
    let payload = &data[5..];
    if off > payload.len() {
        return;
    }
    let len = payload.len() - off;

    let mut backing = Vec::new();
    let ab = if writable {
        let words = payload.len().div_ceil(8).max(1);
        backing.resize(words, 0u64);
        let raw = unsafe {
            std::slice::from_raw_parts_mut(backing.as_mut_ptr() as *mut u8, words * 8)
        };
        raw[..payload.len()].copy_from_slice(payload);
        unsafe { AtomicBuffer::from_mut_slice(&mut raw[..payload.len()]) }
    } else {
        unsafe { AtomicBuffer::from_slice(payload) }
    };

    let _ = CorrelatedMessage::decode(ab, off, len, msg_type);
    let _ = PublicationMessage::decode(ab, off, len, msg_type);
    let _ = SubscriptionMessage::decode(ab, off, len, msg_type);
    let _ = RemoveMessage::decode(ab, off, len, msg_type);
    let _ = RemovePublicationMessage::decode(ab, off, len, msg_type);
    let _ = DestinationMessage::decode(ab, off, len, msg_type);
    let _ = DestinationByIdMessage::decode(ab, off, len, msg_type);
    let _ = CounterMessage::decode(ab, off, len, msg_type);
    let _ = StaticCounterMessage::decode(ab, off, len, msg_type);
    let _ = TerminateDriverMessage::decode(ab, off, len, msg_type);
    let _ = RejectImageMessage::decode(ab, off, len, msg_type);
    let _ = GetNextAvailableSessionIdMessage::decode(ab, off, len, msg_type);
    let _ = PublicationBuffersReady::decode(ab, off, len);
    let _ = SubscriptionReady::decode(ab, off, len);
    let _ = ImageBuffersReady::decode(ab, off, len);
    let _ = ImageMessage::decode(ab, off, len);
    let _ = ErrorResponse::decode(ab, off, len);
    let _ = OperationSucceeded::decode(ab, off, len);
    let _ = CounterUpdate::decode(ab, off, len);
    let _ = CounterUpdate::decode_for(ab, off, len, msg_type);
    let _ = ClientTimeout::decode(ab, off, len);
    let _ = NextAvailableSessionIdResponse::decode(ab, off, len);
    let _ = PublicationErrorFrame::decode(ab, off, len);
}

fn encode_cmd(len: usize, f: impl FnOnce(AtomicBuffer)) -> Vec<u8> {
    let words = len.div_ceil(8).max(1);
    let mut backing = vec![0u64; words];
    let raw = unsafe {
        std::slice::from_raw_parts_mut(backing.as_mut_ptr() as *mut u8, words * 8)
    };
    let ab = unsafe { AtomicBuffer::from_mut_slice(&mut raw[..len]) };
    f(ab);
    raw[..len].to_vec()
}

fn wrap_seed(flags: u8, msg_type: i32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(flags);
    out.extend_from_slice(&msg_type.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn build_seeds() -> Vec<Vec<u8>> {
    let pub_msg = PublicationMessage {
        client_id: 1,
        correlation_id: 2,
        stream_id: 1001,
        channel: "aeron:ipc".to_string(),
    };
    let pub_raw = encode_cmd(PublicationMessage::encoded_length(&pub_msg.channel), |ab| {
        pub_msg.encode(ab, 0);
    });

    let sc_msg = StaticCounterMessage {
        client_id: 1,
        correlation_id: 2,
        registration_id: 3,
        type_id: 10,
        key: vec![1, 2, 3, 4],
        label: "fuzz-ctr".to_string(),
    };
    let sc_raw = encode_cmd(
        StaticCounterMessage::encoded_length(sc_msg.key.len(), sc_msg.label.len()),
        |ab| {
            sc_msg.encode(ab, 0);
        },
    );

    let err_msg = ErrorResponse {
        offending_command_correlation_id: 99,
        error_code: ErrorCode::GenericError,
        error_message: "bad command".to_string(),
    };
    let err_raw = encode_cmd(ErrorResponse::encoded_length(&err_msg.error_message), |ab| {
        err_msg.encode(ab, 0);
    });

    let pub_err_msg = PublicationErrorFrame {
        registration_id: 1,
        destination_registration_id: 2,
        session_id: 3,
        stream_id: 4,
        receiver_id: 5,
        group_tag: 6,
        source_address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40123),
        error_code: ErrorCode::GenericError,
        error_message: "pub err".to_string(),
    };
    let pub_err_raw = encode_cmd(
        PublicationErrorFrame::encoded_length(&pub_err_msg.error_message),
        |ab| {
            pub_err_msg.encode(ab, 0);
        },
    );

    vec![
        wrap_seed(0x00, 1, &pub_raw),
        wrap_seed(0x10, 1, &sc_raw),
        wrap_seed(0x00, 1, &err_raw),
        wrap_seed(0x13, 1, &pub_err_raw),
    ]
}

#[cfg(not(feature = "libfuzzer"))]
fn main() {
    aeron_fuzz::run_target("ipc_control_commands", build_seeds(), &[], 2048, fuzz_one);
}

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz_one(data);
});
