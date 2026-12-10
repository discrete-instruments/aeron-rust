#![cfg_attr(feature = "libfuzzer", no_main)]

#[allow(dead_code)]
#[path = "../../crates/aeron-insights/src/http_parse.rs"]
mod http_parse;

use http_parse::{
    encode_pushgateway_label, is_valid_prometheus_label_name, normalize_host_port,
    parse_pushgateway_url, percent_decode_path, percent_encode_path_segment, sanitize_status_line,
    write_help_escaped, write_label_escaped,
};

fn exercise_text(text: &str) {
    let _ = percent_decode_path(text);
    let _ = percent_encode_path_segment(text);
    let _ = encode_pushgateway_label("job", text);
    let _ = encode_pushgateway_label("instance", text);
    let _ = normalize_host_port(text);
    let _ = parse_pushgateway_url(text);
    let _ = is_valid_prometheus_label_name(text);
    let _ = sanitize_status_line(text);

    let mut help_out = String::new();
    write_help_escaped(&mut help_out, text);
    assert!(!help_out.contains('\r') && !help_out.contains('\n'));

    let mut label_out = String::new();
    write_label_escaped(&mut label_out, text);
    assert!(!label_out.contains('\r') && !label_out.contains('\n'));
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
        b"/metrics?foo=%2Fbar%0D%0A".to_vec(),
        b"http://127.0.0.1:9091/prefix/sub".to_vec(),
        b"http://user@127.0.0.1:9091/../evil".to_vec(),
        b"..".to_vec(),
        b"help line\r\n# TYPE evil counter".to_vec(),
    ]
}

#[cfg(not(feature = "libfuzzer"))]
fn main() {
    aeron_fuzz::run_target("insights_http_parser", build_seeds(), &[], 16_384, fuzz_one);
}

#[cfg(feature = "libfuzzer")]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz_one(data);
});
