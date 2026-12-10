use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::path::Path;

use crate::bitutil::{is_aligned, parse_size, NULL_VALUE_I64};
use crate::error::{AeronError, Result};
use crate::logbuffer::descriptor::{
    check_term_length, compute_term_id_from_position, position_bits_to_shift, TERM_MAX_LENGTH,
};
use crate::protocol::{FRAME_ALIGNMENT, MAX_UDP_PAYLOAD_LENGTH};

pub const AERON_DIR_ENV_VAR: &str = "AERON_DIR";
pub const AERON_DRIVER_TIMEOUT_ENV_VAR: &str = "AERON_DRIVER_TIMEOUT";
pub const AERON_CLIENT_RESOURCE_LINGER_DURATION_ENV_VAR: &str = "AERON_CLIENT_RESOURCE_LINGER_DURATION";

pub const IPC_MEDIA: &str = "ipc";
pub const UDP_MEDIA: &str = "udp";
pub const IPC_CHANNEL: &str = "aeron:ipc";
pub const UDP_CHANNEL: &str = "aeron:udp";
pub const SPY_PREFIX: &str = "aeron-spy:";
pub const AERON_SCHEME: &str = "aeron";
pub const SPY_QUALIFIER: &str = "aeron-spy";
pub const MAX_URI_LENGTH: usize = 4095;
pub const INVALID_TAG: i64 = NULL_VALUE_I64;

pub const ENDPOINT_PARAM_NAME: &str = "endpoint";
pub const INTERFACE_PARAM_NAME: &str = "interface";
pub const INITIAL_TERM_ID_PARAM_NAME: &str = "init-term-id";
pub const TERM_ID_PARAM_NAME: &str = "term-id";
pub const TERM_OFFSET_PARAM_NAME: &str = "term-offset";
pub const TERM_LENGTH_PARAM_NAME: &str = "term-length";
pub const MTU_LENGTH_PARAM_NAME: &str = "mtu";
pub const TTL_PARAM_NAME: &str = "ttl";
pub const MDC_CONTROL_PARAM_NAME: &str = "control";
pub const MDC_CONTROL_MODE_PARAM_NAME: &str = "control-mode";
pub const MDC_CONTROL_MODE_MANUAL: &str = "manual";
pub const MDC_CONTROL_MODE_DYNAMIC: &str = "dynamic";
pub const CONTROL_MODE_RESPONSE: &str = "response";
pub const SESSION_ID_PARAM_NAME: &str = "session-id";
pub const LINGER_PARAM_NAME: &str = "linger";
pub const RELIABLE_STREAM_PARAM_NAME: &str = "reliable";
pub const TAGS_PARAM_NAME: &str = "tags";
pub const TAG_PREFIX: &str = "tag:";
pub const SPARSE_PARAM_NAME: &str = "sparse";
pub const ALIAS_PARAM_NAME: &str = "alias";
pub const EOS_PARAM_NAME: &str = "eos";
pub const TETHER_PARAM_NAME: &str = "tether";
pub const GROUP_PARAM_NAME: &str = "group";
pub const REJOIN_PARAM_NAME: &str = "rejoin";
pub const CONGESTION_CONTROL_PARAM_NAME: &str = "cc";
pub const FLOW_CONTROL_PARAM_NAME: &str = "fc";
pub const GROUP_TAG_PARAM_NAME: &str = "gtag";
pub const SPIES_SIMULATE_CONNECTION_PARAM_NAME: &str = "ssc";
pub const SOCKET_SNDBUF_PARAM_NAME: &str = "so-sndbuf";
pub const SOCKET_RCVBUF_PARAM_NAME: &str = "so-rcvbuf";
pub const SOCKET_TOS_PARAM_NAME: &str = "so-tos";
pub const RECEIVER_WINDOW_LENGTH_PARAM_NAME: &str = "rcv-wnd";
pub const MEDIA_RCV_TIMESTAMP_OFFSET_PARAM_NAME: &str = "media-rcv-ts-offset";
pub const CHANNEL_RECEIVE_TIMESTAMP_OFFSET_PARAM_NAME: &str = "channel-rcv-ts-offset";
pub const CHANNEL_SEND_TIMESTAMP_OFFSET_PARAM_NAME: &str = "channel-snd-ts-offset";
pub const RESERVED_OFFSET: &str = "reserved";
pub const RESPONSE_ENDPOINT_PARAM_NAME: &str = "response-endpoint";
pub const RESPONSE_CORRELATION_ID_PARAM_NAME: &str = "response-correlation-id";
pub const PROTOTYPE_CORRELATION_ID: &str = "prototype";
pub const NAK_DELAY_PARAM_NAME: &str = "nak-delay";
pub const UNTETHERED_WINDOW_LIMIT_TIMEOUT_PARAM_NAME: &str = "untethered-window-limit-timeout";
pub const UNTETHERED_LINGER_TIMEOUT_PARAM_NAME: &str = "untethered-linger-timeout";
pub const UNTETHERED_RESTING_TIMEOUT_PARAM_NAME: &str = "untethered-resting-timeout";
pub const MAX_RESEND_PARAM_NAME: &str = "max-resend";
pub const STREAM_ID_PARAM_NAME: &str = "stream-id";
pub const PUBLICATION_WINDOW_LENGTH_PARAM_NAME: &str = "pub-wnd";
pub const ATS_PARAM_NAME: &str = "ats";
pub const TRANSPORT_PARAM_NAME: &str = "transport";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InferableBoolean {
    ForceFalse,
    ForceTrue,
    Infer,
}

impl InferableBoolean {
    pub fn parse(value: Option<&str>) -> Self {
        match value {
            None | Some("infer") => Self::Infer,
            Some("true") => Self::ForceTrue,
            _ => Self::ForceFalse,
        }
    }
}

/// Default Aeron directory path matching `CommonContext.AERON_DIR_PROP_DEFAULT`.
pub fn default_aeron_dir() -> PathBuf {
    if let Ok(dir) = std::env::var(AERON_DIR_ENV_VAR) {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }

    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "default".to_string());

    #[cfg(target_os = "linux")]
    {
        let dev_shm = Path::new("/dev/shm");
        if dev_shm.exists() {
            return dev_shm.join(format!("aeron-{user}"));
        }
    }

    std::env::temp_dir().join(format!("aeron-{user}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseState {
    Media,
    ParamsKey,
    ParamsValue,
}

/// Parser and representation of Aeron channel URIs (`aeron:<media>?k=v|k=v`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelUri {
    prefix: String,
    media: String,
    params: BTreeMap<String, String>,
    tags: Vec<String>,
}

impl ChannelUri {
    pub fn parse(uri: &str) -> Result<Self> {
        if uri.len() > MAX_URI_LENGTH {
            return Err(AeronError::InvalidChannel(format!(
                "URI length ({}) exceeds max supported length ({MAX_URI_LENGTH})",
                uri.len()
            )));
        }

        let (prefix, rest) = if let Some(after_spy) = uri.strip_prefix(SPY_PREFIX) {
            (SPY_QUALIFIER.to_string(), after_spy)
        } else {
            (String::new(), uri)
        };

        if uri.chars().any(Self::is_forbidden_uri_char) {
            return Err(AeronError::InvalidChannel(format!(
                "control character not allowed in URI: {uri}"
            )));
        }

        let after_aeron = rest.strip_prefix("aeron:").ok_or_else(|| {
            AeronError::InvalidChannel(format!("Aeron URIs must start with 'aeron:', found: {uri}"))
        })?;

        let mut params: BTreeMap<String, String> = BTreeMap::new();
        let mut media = String::new();
        let mut key = String::new();
        let mut buf = String::new();
        let mut state = ParseState::Media;

        for (idx, c) in after_aeron.char_indices() {
            match state {
                ParseState::Media => match c {
                    '?' => {
                        media = std::mem::take(&mut buf);
                        Self::validate_media(&media)?;
                        state = ParseState::ParamsKey;
                    }
                    ':' | '|' | '=' => {
                        return Err(AeronError::InvalidChannel(format!(
                            "encountered '{c}' within media definition at index {idx} in {uri}"
                        )));
                    }
                    _ => buf.push(c),
                },
                ParseState::ParamsKey => {
                    if c == '=' {
                        if buf.is_empty() {
                            return Err(AeronError::InvalidChannel(format!(
                                "empty key not allowed at index {idx} in {uri}"
                            )));
                        }
                        if buf.trim() != buf {
                            return Err(AeronError::InvalidChannel(format!(
                                "whitespace not allowed around key '{buf}' in {uri}"
                            )));
                        }
                        if Self::is_ats_key(&buf) && buf != ATS_PARAM_NAME {
                            return Err(AeronError::InvalidChannel(format!(
                                "non-canonical '{ATS_PARAM_NAME}' parameter key '{buf}' in {uri}"
                            )));
                        }
                        key = std::mem::take(&mut buf);
                        state = ParseState::ParamsValue;
                    } else if c == '|' || c == '?' {
                        return Err(AeronError::InvalidChannel(format!(
                            "invalid end of key at index {idx} in {uri}"
                        )));
                    } else {
                        buf.push(c);
                    }
                }
                ParseState::ParamsValue => {
                    if c == '|' {
                        let val = std::mem::take(&mut buf);
                        let k = std::mem::take(&mut key);
                        if Self::is_ats_key(&k) && params.keys().any(|ek| Self::is_ats_key(ek)) {
                            return Err(AeronError::InvalidChannel(format!(
                                "duplicate '{ATS_PARAM_NAME}' parameter in {uri}"
                            )));
                        }
                        if Self::is_unique_security_param(&k) && params.contains_key(&k) {
                            return Err(AeronError::InvalidChannel(format!(
                                "duplicate '{k}' parameter in {uri}"
                            )));
                        }
                        params.insert(k, val);
                        state = ParseState::ParamsKey;
                    } else if c == '?' || c == '=' {
                        return Err(AeronError::InvalidChannel(format!(
                            "unexpected delimiter '{c}' in value at index {idx} in {uri}"
                        )));
                    } else {
                        buf.push(c);
                    }
                }
            }
        }

        match state {
            ParseState::Media => {
                media = buf;
                Self::validate_media(&media)?;
            }
            ParseState::ParamsValue => {
                if Self::is_ats_key(&key) && params.keys().any(|ek| Self::is_ats_key(ek)) {
                    return Err(AeronError::InvalidChannel(format!(
                        "duplicate '{ATS_PARAM_NAME}' parameter in {uri}"
                    )));
                }
                if Self::is_unique_security_param(&key) && params.contains_key(&key) {
                    return Err(AeronError::InvalidChannel(format!(
                        "duplicate '{key}' parameter in {uri}"
                    )));
                }
                params.insert(key, buf);
            }
            ParseState::ParamsKey => {
                return Err(AeronError::InvalidChannel(format!(
                    "no more input found while parsing key in {uri}"
                )));
            }
        }

        let tags = Self::split_tags(params.get(TAGS_PARAM_NAME).map(String::as_str));

        Ok(Self {
            prefix,
            media,
            params,
            tags,
        })
    }

    fn validate_media(media: &str) -> Result<()> {
        if media == IPC_MEDIA || media == UDP_MEDIA {
            Ok(())
        } else {
            Err(AeronError::InvalidChannel(format!("unknown media: {media}")))
        }
    }

    #[inline]
    fn is_forbidden_uri_char(c: char) -> bool {
        c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
    }

    #[inline]
    fn is_ats_key(key: &str) -> bool {
        key.trim().eq_ignore_ascii_case(ATS_PARAM_NAME)
    }

    #[inline]
    fn is_unique_security_param(key: &str) -> bool {
        matches!(
            key,
            ATS_PARAM_NAME
                | ENDPOINT_PARAM_NAME
                | INTERFACE_PARAM_NAME
                | MDC_CONTROL_PARAM_NAME
                | MDC_CONTROL_MODE_PARAM_NAME
                | RESPONSE_ENDPOINT_PARAM_NAME
                | RESPONSE_CORRELATION_ID_PARAM_NAME
                | TRANSPORT_PARAM_NAME
                | SESSION_ID_PARAM_NAME
                | TAGS_PARAM_NAME
        )
    }

    fn validate_uri_component(value: &str, role: &str, reject_colon: bool) -> Result<()> {
        if value.chars().any(|c| {
            matches!(c, '|' | '=' | '?')
                || Self::is_forbidden_uri_char(c)
                || (reject_colon && c == ':')
        }) {
            return Err(AeronError::InvalidChannel(format!(
                "invalid delimiter or control character in URI {role}: {value}"
            )));
        }
        Ok(())
    }

    fn validate_param_key(key: &str) -> Result<()> {
        if key.is_empty() {
            return Err(AeronError::InvalidChannel(
                "URI parameter key must not be empty".into(),
            ));
        }
        if key.trim() != key {
            return Err(AeronError::InvalidChannel(format!(
                "whitespace not allowed around URI parameter key: '{key}'"
            )));
        }
        if Self::is_ats_key(key) && key != ATS_PARAM_NAME {
            return Err(AeronError::InvalidChannel(format!(
                "non-canonical '{ATS_PARAM_NAME}' parameter key: '{key}'"
            )));
        }
        Self::validate_uri_component(key, "key", false)
    }

    fn validate_param_value(value: &str, key: &str) -> Result<()> {
        Self::validate_uri_component(value, key, false)
    }

    fn split_tags(tags_val: Option<&str>) -> Vec<String> {
        match tags_val {
            Some(v) if !v.is_empty() => v.split(',').map(ToString::to_string).collect(),
            Some(_) => vec![String::new()],
            None => Vec::new(),
        }
    }

    #[inline]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub fn set_prefix(&mut self, prefix: impl Into<String>) -> Result<()> {
        let p = prefix.into();
        if !p.is_empty() && p != SPY_QUALIFIER {
            return Err(AeronError::InvalidChannel(format!(
                "unsupported URI prefix '{p}'; only '{SPY_QUALIFIER}' is allowed"
            )));
        }
        self.prefix = p;
        Ok(())
    }

    #[inline]
    pub fn is_spy(&self) -> bool {
        self.prefix == SPY_QUALIFIER
    }

    #[inline]
    pub fn media(&self) -> &str {
        &self.media
    }

    pub fn set_media(&mut self, media: impl Into<String>) -> Result<()> {
        let m = media.into();
        Self::validate_media(&m)?;
        self.media = m;
        Ok(())
    }

    #[inline]
    pub fn is_udp(&self) -> bool {
        self.media == UDP_MEDIA
    }

    #[inline]
    pub fn is_ipc(&self) -> bool {
        self.media == IPC_MEDIA
    }

    #[inline]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.params.get(key).map(String::as_str)
    }

    #[inline]
    pub fn get_or<'a>(&'a self, key: &str, default: &'a str) -> &'a str {
        self.get(key).unwrap_or(default)
    }

    pub fn put(
        &mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<Option<String>> {
        let k = key.into();
        let v = value.into();
        Self::validate_param_key(&k)?;
        Self::validate_param_value(&v, &k)?;
        if Self::is_ats_key(&k) && self.params.keys().any(|ek| ek != &k && Self::is_ats_key(ek)) {
            return Err(AeronError::InvalidChannel(format!(
                "duplicate '{ATS_PARAM_NAME}' parameter"
            )));
        }
        if k == TAGS_PARAM_NAME {
            self.tags = Self::split_tags(Some(&v));
        }
        Ok(self.params.insert(k, v))
    }

    pub fn remove(&mut self, key: &str) -> Option<String> {
        if key == TAGS_PARAM_NAME {
            self.tags.clear();
        }
        self.params.remove(key)
    }

    #[inline]
    pub fn contains_key(&self, key: &str) -> bool {
        self.params.contains_key(key)
    }

    #[inline]
    pub fn channel_tag(&self) -> Option<&str> {
        self.tags.first().map(String::as_str)
    }

    #[inline]
    pub fn entity_tag(&self) -> Option<&str> {
        self.tags.get(1).map(String::as_str)
    }

    pub fn params(&self) -> &BTreeMap<String, String> {
        &self.params
    }

    #[inline]
    pub fn has_control_mode_response(&self) -> bool {
        self.get(MDC_CONTROL_MODE_PARAM_NAME) == Some(CONTROL_MODE_RESPONSE)
    }

    pub fn initial_position(
        &mut self,
        position: i64,
        initial_term_id: i32,
        term_length: usize,
    ) -> Result<()> {
        if position < 0 || !is_aligned(position as usize, FRAME_ALIGNMENT) {
            return Err(AeronError::IllegalArgument(format!(
                "invalid position: {position}"
            )));
        }
        check_term_length(term_length)?;
        let bits = position_bits_to_shift(term_length);
        let term_id = compute_term_id_from_position(position, bits, initial_term_id);
        let term_offset = (position as usize) & (term_length - 1);

        self.put(INITIAL_TERM_ID_PARAM_NAME, initial_term_id.to_string())?;
        self.put(TERM_ID_PARAM_NAME, term_id.to_string())?;
        self.put(TERM_OFFSET_PARAM_NAME, term_offset.to_string())?;
        self.put(TERM_LENGTH_PARAM_NAME, term_length.to_string())?;
        Ok(())
    }

    fn to_checked_string(&self) -> Result<String> {
        let rendered = self.to_string();
        if rendered.len() > MAX_URI_LENGTH {
            return Err(AeronError::InvalidChannel(format!(
                "URI length ({}) exceeds max supported length ({MAX_URI_LENGTH})",
                rendered.len()
            )));
        }
        Ok(rendered)
    }

    pub fn add_session_id(channel: &str, session_id: i32) -> Result<String> {
        let mut parsed = Self::parse(channel)?;
        parsed.put(SESSION_ID_PARAM_NAME, session_id.to_string())?;
        parsed.to_checked_string()
    }

    pub fn add_alias_if_absent(uri: &str, alias: &str) -> Result<String> {
        if alias.is_empty() {
            return Err(AeronError::InvalidChannel(
                "URI alias must not be empty".into(),
            ));
        }
        Self::validate_param_value(alias, ALIAS_PARAM_NAME)?;
        let mut parsed = Self::parse(uri)?;
        if !parsed.contains_key(ALIAS_PARAM_NAME) {
            parsed.put(ALIAS_PARAM_NAME, alias)?;
        }
        parsed.to_checked_string()
    }

    #[inline]
    pub fn is_tagged(param_value: &str) -> bool {
        param_value.starts_with(TAG_PREFIX)
    }

    pub fn get_tag(param_value: &str) -> i64 {
        if let Some(rest) = param_value.strip_prefix(TAG_PREFIX) {
            rest.parse::<i64>().unwrap_or(INVALID_TAG)
        } else {
            INVALID_TAG
        }
    }

    pub fn create_destination_uri(channel: &str, endpoint: &str) -> Result<String> {
        let parsed = Self::parse(channel)?;
        let mut dest = Self::parse(&format!("aeron:{}", parsed.media()))?;
        dest.put(ENDPOINT_PARAM_NAME, endpoint)?;
        if let Some(iface) = parsed.get(INTERFACE_PARAM_NAME) {
            dest.put(INTERFACE_PARAM_NAME, iface)?;
        }
        dest.to_checked_string()
    }

    pub fn replace_endpoint_wildcard_port(&mut self, resolved_endpoint: &str) -> Result<()> {
        Self::validate_param_value(resolved_endpoint, ENDPOINT_PARAM_NAME)?;
        let port_sep = resolved_endpoint.rfind(':').ok_or_else(|| {
            AeronError::IllegalArgument(format!(
                "no port specified on resolved_endpoint={resolved_endpoint}"
            ))
        })?;
        if port_sep == 0 {
            return Err(AeronError::IllegalArgument(format!(
                "missing host on resolved_endpoint={resolved_endpoint}"
            )));
        }
        let port_str = &resolved_endpoint[port_sep + 1..];
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AeronError::IllegalArgument(format!(
                "invalid port specified on resolved_endpoint={resolved_endpoint}"
            )));
        }
        let port: u16 = port_str.parse().map_err(|_| {
            AeronError::IllegalArgument(format!(
                "invalid port specified on resolved_endpoint={resolved_endpoint}"
            ))
        })?;
        if port == 0 {
            return Err(AeronError::IllegalArgument(format!(
                "wildcard port specified on resolved_endpoint={resolved_endpoint}"
            )));
        }

        match self.get(ENDPOINT_PARAM_NAME).map(ToString::to_string) {
            None => {
                self.put(ENDPOINT_PARAM_NAME, resolved_endpoint)?;
            }
            Some(existing) if existing.ends_with(":0") => {
                let prefix = &existing[..existing.len() - 2];
                let port_part = &resolved_endpoint[port_sep..];
                self.put(ENDPOINT_PARAM_NAME, format!("{prefix}{port_part}"))?;
            }
            Some(_) => {}
        }
        let _ = self.to_checked_string()?;
        Ok(())
    }

    pub fn parse_buffer_length(&self, param_name: &str) -> Result<Option<usize>> {
        match self.get(param_name) {
            None => Ok(None),
            Some(val) => {
                let size = parse_size(val)?;
                if size == 0 || size > i32::MAX as u64 {
                    return Err(AeronError::InvalidChannel(format!(
                        "{param_name}={val} out of range"
                    )));
                }
                Ok(Some(size as usize))
            }
        }
    }
}

impl fmt::Display for ChannelUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.prefix.is_empty() {
            write!(f, "{}:", self.prefix)?;
        }
        write!(f, "aeron:{}", self.media)?;
        if !self.params.is_empty() {
            f.write_str("?")?;
            for (idx, (k, v)) in self.params.iter().enumerate() {
                if idx > 0 {
                    f.write_str("|")?;
                }
                write!(f, "{k}={v}")?;
            }
        }
        Ok(())
    }
}

/// Validates MTU length against Aeron constraints.
pub fn validate_mtu_length(mtu_length: usize) -> Result<()> {
    if !(crate::protocol::DATA_HEADER_LENGTH..=MAX_UDP_PAYLOAD_LENGTH).contains(&mtu_length) {
        return Err(AeronError::InvalidChannel(format!(
            "mtu length out of range [{}, {MAX_UDP_PAYLOAD_LENGTH}]: {mtu_length}",
            crate::protocol::DATA_HEADER_LENGTH
        )));
    }
    if !is_aligned(mtu_length, FRAME_ALIGNMENT) {
        return Err(AeronError::InvalidChannel(format!(
            "mtu length {mtu_length} must be a multiple of {FRAME_ALIGNMENT}"
        )));
    }
    Ok(())
}

/// Validates subscription `init-term-id`, `term-id`, and `term-offset` URI params (per commit #2294).
pub fn validate_subscription_position_params(uri: &ChannelUri) -> Result<Option<(i32, i32, i32)>> {
    let init_s = uri.get(INITIAL_TERM_ID_PARAM_NAME);
    let term_s = uri.get(TERM_ID_PARAM_NAME);
    let offset_s = uri.get(TERM_OFFSET_PARAM_NAME);

    let count = init_s.is_some() as u8 + term_s.is_some() as u8 + offset_s.is_some() as u8;
    if count == 0 {
        return Ok(None);
    }
    if count < 3 {
        return Err(AeronError::InvalidChannel(format!(
            "params must be used as a complete set: {INITIAL_TERM_ID_PARAM_NAME} {TERM_ID_PARAM_NAME} {TERM_OFFSET_PARAM_NAME} channel={uri}"
        )));
    }

    let initial_term_id: i32 = init_s
        .unwrap()
        .parse()
        .map_err(|_| AeronError::InvalidChannel("invalid init-term-id".into()))?;
    let term_id: i32 = term_s
        .unwrap()
        .parse()
        .map_err(|_| AeronError::InvalidChannel("invalid term-id".into()))?;
    let term_offset: i32 = offset_s
        .unwrap()
        .parse()
        .map_err(|_| AeronError::InvalidChannel("invalid term-offset".into()))?;

    if term_offset < 0 || term_offset as usize > TERM_MAX_LENGTH {
        return Err(AeronError::InvalidChannel(format!(
            "{TERM_OFFSET_PARAM_NAME}={term_offset} out of range: channel={uri}"
        )));
    }
    if !is_aligned(term_offset as usize, FRAME_ALIGNMENT) {
        return Err(AeronError::InvalidChannel(format!(
            "{TERM_OFFSET_PARAM_NAME}={term_offset} must be a multiple of FRAME_ALIGNMENT: channel={uri}"
        )));
    }
    if term_id.wrapping_sub(initial_term_id) < 0 {
        return Err(AeronError::InvalidChannel(format!(
            "difference greater than 2^31 - 1: {INITIAL_TERM_ID_PARAM_NAME}={initial_term_id} when {TERM_ID_PARAM_NAME}={term_id} channel={uri}"
        )));
    }

    Ok(Some((initial_term_id, term_id, term_offset)))
}

#[derive(Debug, Default, Clone)]
pub struct ChannelUriStringBuilder {
    prefix: Option<String>,
    media: Option<String>,
    params: BTreeMap<String, String>,
    duplicate_error: Option<String>,
}

impl ChannelUriStringBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_uri(uri: &ChannelUri) -> Self {
        let mut params = BTreeMap::new();
        for (k, v) in uri.params() {
            params.insert(k.clone(), v.clone());
        }
        Self {
            prefix: (!uri.prefix().is_empty()).then(|| uri.prefix().to_string()),
            media: Some(uri.media().to_string()),
            params,
            duplicate_error: None,
        }
    }

    pub fn clear(&mut self) -> &mut Self {
        self.prefix = None;
        self.media = None;
        self.params.clear();
        self.duplicate_error = None;
        self
    }

    fn insert_checked(&mut self, k: String, v: String) {
        if self.duplicate_error.is_none() {
            if ChannelUri::is_ats_key(&k) && self.params.keys().any(|ek| ChannelUri::is_ats_key(ek))
            {
                self.duplicate_error = Some(format!(
                    "duplicate '{ATS_PARAM_NAME}' parameter in builder"
                ));
                return;
            }
            if ChannelUri::is_unique_security_param(&k) && self.params.contains_key(&k) {
                self.duplicate_error = Some(format!("duplicate '{k}' parameter in builder"));
                return;
            }
        }
        self.params.insert(k, v);
    }

    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }

    pub fn media(mut self, media: impl Into<String>) -> Self {
        self.media = Some(media.into());
        self
    }

    pub fn endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.insert_checked(ENDPOINT_PARAM_NAME.into(), endpoint.into());
        self
    }

    pub fn network_interface(mut self, iface: impl Into<String>) -> Self {
        self.insert_checked(INTERFACE_PARAM_NAME.into(), iface.into());
        self
    }

    pub fn control_endpoint(mut self, control: impl Into<String>) -> Self {
        self.insert_checked(MDC_CONTROL_PARAM_NAME.into(), control.into());
        self
    }

    pub fn control_mode(mut self, mode: impl Into<String>) -> Self {
        self.insert_checked(MDC_CONTROL_MODE_PARAM_NAME.into(), mode.into());
        self
    }

    pub fn session_id(mut self, session_id: i32) -> Self {
        self.insert_checked(SESSION_ID_PARAM_NAME.into(), session_id.to_string());
        self
    }

    pub fn initial_term_id(mut self, initial_term_id: i32) -> Self {
        self.params
            .insert(INITIAL_TERM_ID_PARAM_NAME.into(), initial_term_id.to_string());
        self
    }

    pub fn term_id(mut self, term_id: i32) -> Self {
        self.params.insert(TERM_ID_PARAM_NAME.into(), term_id.to_string());
        self
    }

    pub fn term_offset(mut self, term_offset: i32) -> Self {
        self.params.insert(TERM_OFFSET_PARAM_NAME.into(), term_offset.to_string());
        self
    }

    pub fn term_length(mut self, term_length: usize) -> Self {
        self.params.insert(TERM_LENGTH_PARAM_NAME.into(), term_length.to_string());
        self
    }

    pub fn mtu(mut self, mtu: usize) -> Self {
        self.params.insert(MTU_LENGTH_PARAM_NAME.into(), mtu.to_string());
        self
    }

    pub fn ttl(mut self, ttl: u8) -> Self {
        self.params.insert(TTL_PARAM_NAME.into(), ttl.to_string());
        self
    }

    pub fn reliable(mut self, reliable: bool) -> Self {
        self.params.insert(RELIABLE_STREAM_PARAM_NAME.into(), reliable.to_string());
        self
    }

    pub fn sparse(mut self, sparse: bool) -> Self {
        self.params.insert(SPARSE_PARAM_NAME.into(), sparse.to_string());
        self
    }

    pub fn eos(mut self, eos: bool) -> Self {
        self.params.insert(EOS_PARAM_NAME.into(), eos.to_string());
        self
    }

    pub fn tether(mut self, tether: bool) -> Self {
        self.params.insert(TETHER_PARAM_NAME.into(), tether.to_string());
        self
    }

    pub fn group(mut self, group: bool) -> Self {
        self.params.insert(GROUP_PARAM_NAME.into(), group.to_string());
        self
    }

    pub fn rejoin(mut self, rejoin: bool) -> Self {
        self.params.insert(REJOIN_PARAM_NAME.into(), rejoin.to_string());
        self
    }

    pub fn spies_simulate_connection(mut self, ssc: bool) -> Self {
        self.params
            .insert(SPIES_SIMULATE_CONNECTION_PARAM_NAME.into(), ssc.to_string());
        self
    }

    pub fn tags(mut self, tags: impl Into<String>) -> Self {
        self.insert_checked(TAGS_PARAM_NAME.into(), tags.into());
        self
    }

    pub fn alias(mut self, alias: impl Into<String>) -> Self {
        self.params.insert(ALIAS_PARAM_NAME.into(), alias.into());
        self
    }

    pub fn flow_control(mut self, fc: impl Into<String>) -> Self {
        self.params.insert(FLOW_CONTROL_PARAM_NAME.into(), fc.into());
        self
    }

    pub fn congestion_control(mut self, cc: impl Into<String>) -> Self {
        self.params.insert(CONGESTION_CONTROL_PARAM_NAME.into(), cc.into());
        self
    }

    pub fn group_tag(mut self, gtag: i64) -> Self {
        self.params.insert(GROUP_TAG_PARAM_NAME.into(), gtag.to_string());
        self
    }

    pub fn receiver_window_length(mut self, rcv_wnd: usize) -> Self {
        self.params
            .insert(RECEIVER_WINDOW_LENGTH_PARAM_NAME.into(), rcv_wnd.to_string());
        self
    }

    pub fn publication_window_length(mut self, pub_wnd: usize) -> Self {
        self.params
            .insert(PUBLICATION_WINDOW_LENGTH_PARAM_NAME.into(), pub_wnd.to_string());
        self
    }

    pub fn linger(mut self, linger_ns: u64) -> Self {
        self.params.insert(LINGER_PARAM_NAME.into(), linger_ns.to_string());
        self
    }

    pub fn max_resend(mut self, max_resend: usize) -> Self {
        self.params.insert(MAX_RESEND_PARAM_NAME.into(), max_resend.to_string());
        self
    }

    pub fn socket_sndbuf(mut self, len: usize) -> Self {
        self.params.insert(SOCKET_SNDBUF_PARAM_NAME.into(), len.to_string());
        self
    }

    pub fn socket_rcvbuf(mut self, len: usize) -> Self {
        self.params.insert(SOCKET_RCVBUF_PARAM_NAME.into(), len.to_string());
        self
    }

    pub fn socket_tos(mut self, tos: u8) -> Self {
        self.params.insert(SOCKET_TOS_PARAM_NAME.into(), tos.to_string());
        self
    }

    pub fn media_rcv_timestamp_offset(mut self, offset: impl Into<String>) -> Self {
        self.params
            .insert(MEDIA_RCV_TIMESTAMP_OFFSET_PARAM_NAME.into(), offset.into());
        self
    }

    pub fn channel_rcv_timestamp_offset(mut self, offset: impl Into<String>) -> Self {
        self.params
            .insert(CHANNEL_RECEIVE_TIMESTAMP_OFFSET_PARAM_NAME.into(), offset.into());
        self
    }

    pub fn channel_snd_timestamp_offset(mut self, offset: impl Into<String>) -> Self {
        self.params
            .insert(CHANNEL_SEND_TIMESTAMP_OFFSET_PARAM_NAME.into(), offset.into());
        self
    }

    pub fn response_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.insert_checked(RESPONSE_ENDPOINT_PARAM_NAME.into(), endpoint.into());
        self
    }

    pub fn response_correlation_id(mut self, correlation_id: i64) -> Self {
        self.insert_checked(
            RESPONSE_CORRELATION_ID_PARAM_NAME.into(),
            correlation_id.to_string(),
        );
        self
    }

    pub fn response_correlation_id_str(mut self, correlation_id: impl Into<String>) -> Self {
        self.insert_checked(
            RESPONSE_CORRELATION_ID_PARAM_NAME.into(),
            correlation_id.into(),
        );
        self
    }

    pub fn nak_delay(mut self, delay_ns: u64) -> Self {
        self.params
            .insert(NAK_DELAY_PARAM_NAME.into(), delay_ns.to_string());
        self
    }

    pub fn untethered_window_limit_timeout(mut self, timeout_ns: u64) -> Self {
        self.params.insert(
            UNTETHERED_WINDOW_LIMIT_TIMEOUT_PARAM_NAME.into(),
            timeout_ns.to_string(),
        );
        self
    }

    pub fn untethered_linger_timeout(mut self, timeout_ns: i64) -> Self {
        self.params.insert(
            UNTETHERED_LINGER_TIMEOUT_PARAM_NAME.into(),
            timeout_ns.to_string(),
        );
        self
    }

    pub fn untethered_resting_timeout(mut self, timeout_ns: u64) -> Self {
        self.params.insert(
            UNTETHERED_RESTING_TIMEOUT_PARAM_NAME.into(),
            timeout_ns.to_string(),
        );
        self
    }

    pub fn stream_id(mut self, stream_id: i32) -> Self {
        self.params
            .insert(STREAM_ID_PARAM_NAME.into(), stream_id.to_string());
        self
    }

    pub fn ats(mut self, enabled: bool) -> Self {
        self.insert_checked(ATS_PARAM_NAME.into(), enabled.to_string());
        self
    }

    pub fn param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.insert_checked(key.into(), value.into());
        self
    }

    pub fn build(&self) -> Result<String> {
        if let Some(err) = &self.duplicate_error {
            return Err(AeronError::InvalidChannel(err.clone()));
        }
        let media = self
            .media
            .as_deref()
            .ok_or_else(|| AeronError::InvalidChannel("media must be set".into()))?;
        if media != IPC_MEDIA && media != UDP_MEDIA {
            return Err(AeronError::InvalidChannel(format!("unknown media: {media}")));
        }

        let mut out = String::new();
        if let Some(p) = &self.prefix {
            if !p.is_empty() {
                if p != SPY_QUALIFIER {
                    return Err(AeronError::InvalidChannel(format!(
                        "unsupported URI prefix '{p}'; only '{SPY_QUALIFIER}' is allowed"
                    )));
                }
                out.push_str(p);
                out.push(':');
            }
        }
        out.push_str("aeron:");
        out.push_str(media);

        if !self.params.is_empty() {
            out.push('?');
            let mut seen_ats = false;
            for (idx, (k, v)) in self.params.iter().enumerate() {
                ChannelUri::validate_param_key(k)?;
                ChannelUri::validate_param_value(v, k)?;
                if ChannelUri::is_ats_key(k) {
                    if seen_ats {
                        return Err(AeronError::InvalidChannel(format!(
                            "duplicate '{ATS_PARAM_NAME}' parameter in builder"
                        )));
                    }
                    seen_ats = true;
                }
                if idx > 0 {
                    out.push('|');
                }
                out.push_str(k);
                out.push('=');
                out.push_str(v);
            }
        }

        if out.len() > MAX_URI_LENGTH {
            return Err(AeronError::InvalidChannel(format!(
                "built URI exceeds {MAX_URI_LENGTH} bytes"
            )));
        }

        Ok(out)
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn uri_01_rejects_duplicate_ats_and_delimiter_injection_and_bad_ports() {
        // Duplicate ats / case-variant ATS rejected in parse, put, and builder; mtu remains last-wins.
        assert!(ChannelUri::parse("aeron:udp?endpoint=127.0.0.1:40123|ats=true|ats=false").is_err());
        assert!(ChannelUri::parse("aeron:udp?endpoint=127.0.0.1:40123|ats=true|ATS=false").is_err());
        let mtu_uri = ChannelUri::parse("aeron:udp?endpoint=127.0.0.1:40123|mtu=1408|mtu=4096").unwrap();
        assert_eq!(mtu_uri.get("mtu"), Some("4096"));

        let mut uri = ChannelUri::parse("aeron:udp?endpoint=127.0.0.1:40123|ats=true").unwrap();
        assert!(uri.put("ATS", "false").is_err());

        assert!(ChannelUriStringBuilder::new()
            .media(UDP_MEDIA)
            .ats(true)
            .param("ATS", "false")
            .build()
            .is_err());

        // Delimiter and control characters rejected across mutation/construction helpers.
        for bad in ["a|b", "a=b", "a?b", "a\rb", "a\nb", "a\0b"] {
            assert!(uri.set_prefix(bad).is_err());
            assert!(uri.put("alias", bad).is_err());
            assert!(ChannelUri::add_alias_if_absent("aeron:udp?endpoint=127.0.0.1:40123", bad).is_err());
            assert!(ChannelUri::create_destination_uri("aeron:udp?endpoint=127.0.0.1:40123", bad).is_err());
            assert!(ChannelUriStringBuilder::new()
                .media(UDP_MEDIA)
                .endpoint(bad)
                .build()
                .is_err());
        }
        assert!(uri.set_prefix("a:b").is_err());

        // replace_endpoint_wildcard_port rejects bad ports and delimiters.
        for bad_ep in ["127.0.0.1:0", "127.0.0.1:+123", "127.0.0.1:abc", "127.0.0.1:", "127.0.0.1:123|ats=false"] {
            let mut u = ChannelUri::parse("aeron:udp?endpoint=127.0.0.1:0").unwrap();
            assert!(u.replace_endpoint_wildcard_port(bad_ep).is_err());
        }
        let mut ok_u = ChannelUri::parse("aeron:udp?endpoint=127.0.0.1:0").unwrap();
        ok_u.replace_endpoint_wildcard_port("127.0.0.1:40123").unwrap();
        assert_eq!(ok_u.get("endpoint"), Some("127.0.0.1:40123"));
    }

    #[test]
    fn uri_01r_and_02_hardening() {
        // Non-canonical ats spelling & leading/trailing key whitespace rejected.
        assert!(ChannelUri::parse("aeron:udp?endpoint=127.0.0.1:40123|ATS=false").is_err());
        assert!(ChannelUri::parse("aeron:udp?endpoint=127.0.0.1:40123| ats =false").is_err());
        assert!(ChannelUriStringBuilder::new()
            .media(UDP_MEDIA)
            .param("ATS", "false")
            .build()
            .is_err());

        // Duplicate security/routing parameters rejected in parse and builder.
        for param in [
            "endpoint=127.0.0.1:40123|endpoint=127.0.0.1:40124",
            "interface=127.0.0.1|interface=0.0.0.0",
            "control=127.0.0.1:40125|control=127.0.0.1:40126",
            "control-mode=dynamic|control-mode=manual",
            "session-id=1|session-id=2",
        ] {
            assert!(
                ChannelUri::parse(&format!("aeron:udp?{param}")).is_err(),
                "expected duplicate param rejection for {param}"
            );
        }
        assert!(ChannelUriStringBuilder::new()
            .media(UDP_MEDIA)
            .endpoint("127.0.0.1:40123")
            .endpoint("127.0.0.1:40124")
            .build()
            .is_err());

        // '=' in parameter value and wider control chars (\x1b, \u{2028}, \u{2029}) rejected.
        assert!(ChannelUri::parse("aeron:udp?endpoint=127.0.0.1:40123|fc=min,bogus=1").is_err());
        assert!(ChannelUri::parse("aeron:udp?endpoint=127.0.0.1:40123|alias=bad\x1b[31m").is_err());
        assert!(ChannelUri::parse("aeron:udp?endpoint=127.0.0.1:40123|alias=bad\u{2028}").is_err());

        // Prefix restricted to aeron-spy or empty; empty alias rejected; host required in replace_endpoint.
        let mut u = ChannelUri::parse("aeron:udp?endpoint=127.0.0.1:40123").unwrap();
        assert!(u.set_prefix("custom").is_err());
        assert!(u.set_prefix("aeron-spy").is_ok());
        assert!(ChannelUri::add_alias_if_absent("aeron:udp?endpoint=127.0.0.1:40123", "").is_err());
        assert!(
            ChannelUri::add_alias_if_absent(
                "aeron:udp?endpoint=127.0.0.1:40123|alias=existing",
                "bad=alias"
            )
            .is_err()
        );
        assert!(ChannelUri::add_alias_if_absent("bad-uri", "ok").is_err());
        let mut absent = ChannelUri::parse("aeron:udp").unwrap();
        assert!(absent.replace_endpoint_wildcard_port(":40123").is_err());

        // Oversized mutators rejected.
        let long_alias = "a".repeat(MAX_URI_LENGTH);
        assert!(ChannelUri::add_alias_if_absent("aeron:udp?endpoint=127.0.0.1:40123", &long_alias).is_err());
    }
}
