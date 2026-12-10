use std::borrow::Cow;
use std::fmt::Write as _;

pub(crate) fn is_valid_prometheus_label_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub(crate) fn write_help_escaped(out: &mut String, help: &str) {
    for ch in help.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push(' '),
            _ => out.push(ch),
        }
    }
}

pub(crate) fn write_label_escaped(out: &mut String, val: &str) {
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push(' '),
            _ => out.push(ch),
        }
    }
}

pub(crate) fn percent_decode_path(raw: &str) -> Cow<'_, str> {
    if !raw.as_bytes().contains(&b'%') {
        return Cow::Borrowed(raw);
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

pub(crate) fn percent_encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

pub(crate) fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub(crate) fn encode_pushgateway_label(key: &str, value: &str) -> String {
    if value.contains('/') || matches!(value, "." | "..") {
        format!("{key}@base64/{}", base64url_encode(value.as_bytes()))
    } else {
        format!("{key}/{}", percent_encode_path_segment(value))
    }
}

pub(crate) fn normalize_host_port(host_port: &str) -> Result<String, String> {
    if host_port.starts_with('[') {
        let Some(end) = host_port.find(']') else {
            return Err("unclosed IPv6 bracket in pushgateway host".into());
        };
        let ip_part = &host_port[1..end];
        if ip_part.is_empty() || ip_part.contains('[') || ip_part.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("invalid bracketed IPv6 literal in pushgateway host".into());
        }
        let rest = &host_port[end + 1..];
        if rest.is_empty() {
            return Ok(format!("{host_port}:80"));
        }
        let Some(port_str) = rest.strip_prefix(':') else {
            return Err("unexpected suffix after IPv6 bracket in pushgateway host".into());
        };
        if port_str.is_empty()
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || port_str.parse::<u16>().ok().filter(|&p| p > 0).is_none()
        {
            return Err("invalid port in pushgateway_address".into());
        }
        return Ok(host_port.to_string());
    }
    if host_port.contains(']') {
        return Err("stray ']' in pushgateway host".into());
    }
    if let Some((host, port_str)) = host_port.split_once(':') {
        if host.is_empty() || port_str.contains(':') {
            return Err("invalid host or unbracketed IPv6 in pushgateway_address".into());
        }
        if port_str.is_empty()
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || port_str.parse::<u16>().ok().filter(|&p| p > 0).is_none()
        {
            return Err("invalid port in pushgateway_address".into());
        }
        return Ok(host_port.to_string());
    }
    Ok(format!("{host_port}:80"))
}

fn validate_pushgateway_base_path(base_path: &str) -> Result<(), String> {
    if base_path.contains(['\\', '?', '#'])
        || base_path
            .chars()
            .any(|c| !c.is_ascii() || (c as u32) <= 0x20 || (c as u32) >= 0x7F)
    {
        return Err("invalid characters in pushgateway base path".into());
    }
    for seg in base_path.split('/') {
        if seg.is_empty() {
            continue;
        }
        let b = seg.as_bytes();
        let mut decoded = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' {
                if i + 2 >= b.len() {
                    return Err("truncated percent-encoding in pushgateway base path".into());
                }
                let hi = (b[i + 1] as char).to_digit(16);
                let lo = (b[i + 2] as char).to_digit(16);
                let (Some(h), Some(l)) = (hi, lo) else {
                    return Err("malformed percent-encoding in pushgateway base path".into());
                };
                let byte = ((h << 4) | l) as u8;
                if byte == b'/' || byte == b'\\' || byte <= 0x20 || byte >= 0x7F {
                    return Err("disallowed encoded byte in pushgateway base path".into());
                }
                decoded.push(byte);
                i += 3;
            } else {
                decoded.push(b[i]);
                i += 1;
            }
        }
        let decoded_str = std::str::from_utf8(&decoded)
            .map_err(|_| "non-UTF8 percent-decoded pushgateway base path".to_string())?;
        if matches!(decoded_str, "." | "..") {
            return Err("dot-segment traversal not allowed in pushgateway base path".into());
        }
    }
    Ok(())
}

pub(crate) fn parse_pushgateway_url(address: &str) -> Result<(String, String), String> {
    let trimmed = address.trim();
    let addr = match trimmed.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
        Some((scheme, _)) => {
            return Err(format!(
                "unsupported pushgateway scheme '{scheme}://'; only http:// is supported"
            ));
        }
        None => trimmed,
    }
    .trim_end_matches('/');

    let (host_port_raw, base_path) = match addr.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (addr, String::new()),
    };
    if host_port_raw.contains(['\r', '\n']) || base_path.contains(['\r', '\n']) {
        return Err("pushgateway_address must not contain CR/LF characters".into());
    }
    if host_port_raw.is_empty()
        || host_port_raw.contains(['@', '\\', '?', '#'])
        || host_port_raw
            .chars()
            .any(|c| !c.is_ascii() || (c as u32) <= 0x20 || (c as u32) >= 0x7F)
    {
        return Err("invalid characters or empty host in pushgateway_address".into());
    }
    validate_pushgateway_base_path(&base_path)?;
    let norm_hp = normalize_host_port(host_port_raw)?;
    Ok((norm_hp, base_path))
}

pub(crate) fn sanitize_status_line(line: &str) -> String {
    line.trim_end()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}
