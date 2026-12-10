#![cfg_attr(feature = "libfuzzer", no_main)]

use aeron_common::bitutil::{parse_duration_ns, parse_size};
use aeron_common::channel_uri::{
    validate_subscription_position_params, ChannelUri, InferableBoolean,
};
#[allow(deprecated)]
use aeron_common::properties::{unescape_properties_value, PropertyStore};

fn exercise_text(text: &str) {
    if let Ok(mut uri) = ChannelUri::parse(text) {
        let _ = uri.parse_buffer_length("mtu");
        let _ = validate_subscription_position_params(&uri);
        let _ = uri.to_string();
        let _ = uri.replace_endpoint_wildcard_port("127.0.0.1:40123");
    }
    let _ = ChannelUri::create_destination_uri(text, text);
    let _ = InferableBoolean::parse(Some(text));

    let mut store = PropertyStore::new();
    store.load_str(text);
    if let Some(first_key) = store.keys_with_prefix("").into_iter().next() {
        let _ = store.get_bool(&first_key, false);
        let _ = store.get_i32(&first_key, 0);
        let _ = store.get_i64(&first_key, 0);
        let _ = store.get_size(&first_key, 0);
        let _ = store.get_duration_ns(&first_key, 0);
    }
    #[allow(deprecated)]
    let _ = unescape_properties_value(text);
    let _ = parse_duration_ns(text);
    let _ = parse_size(text);
}

fn fuzz_one(data: &[u8]) {
    if let Ok(s) = std::str::from_utf8(data) {
        exercise_text(s);
    } else {
        let lossy = String::from_utf8_lossy(data);
        exercise_text(&lossy);
    }
}

fn build_seeds() -> Vec<Vec<u8>> {
    vec![
        b"aeron:udp?endpoint=127.0.0.1:40123|mtu=1408|linger=500ms".to_vec(),
        b"aeron:udp?endpoint=127.0.0.1:40123|ats=true|ats=false".to_vec(),
        b"aeron-spy:aeron:ipc?term-length=64k|eos=false|init-term-id=1|term-id=1|term-offset=0"
            .to_vec(),
        b"aeron.dir=/tmp/aeron\n\\u0061eron.ats=true\nmulti=a \\\n  b\n# c\rnext=1\r".to_vec(),
        b"250ms".to_vec(),
        b"64m".to_vec(),
    ]
}

#[cfg(not(feature = "libfuzzer"))]
fn main() {
    let dict: &[&[u8]] = &[
        b"aeron:udp?",
        b"aeron:ipc",
        b"aeron-spy:",
        b"|ats=true",
        b"|ats=false",
        b"endpoint=",
        b"mtu=",
        b"\\u00",
        b"\\\n",
        b"@null",
    ];
    aeron_fuzz::run_target(
        "channel_uri_and_properties",
        build_seeds(),
        dict,
        4096,
        fuzz_one,
    );
}

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz_one(data);
});
