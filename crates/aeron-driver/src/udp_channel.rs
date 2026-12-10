use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicI64, Ordering};

use aeron_common::bitutil::{parse_duration_ns, parse_size};
use aeron_common::channel_uri::{
    ChannelUri, ATS_PARAM_NAME, CONTROL_MODE_RESPONSE, ENDPOINT_PARAM_NAME, INTERFACE_PARAM_NAME,
    MDC_CONTROL_MODE_DYNAMIC, MDC_CONTROL_MODE_MANUAL, MDC_CONTROL_MODE_PARAM_NAME,
    MDC_CONTROL_PARAM_NAME, MTU_LENGTH_PARAM_NAME, NAK_DELAY_PARAM_NAME,
    RECEIVER_WINDOW_LENGTH_PARAM_NAME, SOCKET_RCVBUF_PARAM_NAME, SOCKET_SNDBUF_PARAM_NAME,
    SOCKET_TOS_PARAM_NAME, TRANSPORT_PARAM_NAME, TTL_PARAM_NAME,
};
use aeron_common::error::{AeronError, Result};

use crate::context::SOCKET_TOS_DEFAULT;

static UNIQUE_CANONICAL_FORM_VALUE: AtomicI64 = AtomicI64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlMode {
    None,
    Dynamic,
    Manual,
    Response,
}

pub trait NameResolver: Send + Sync {
    fn resolve(&self, name: &str, uri_param_name: &str, is_re_resolution: bool) -> Result<IpAddr>;
    fn name(&self) -> &str;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultNameResolver;

impl NameResolver for DefaultNameResolver {
    fn resolve(&self, name: &str, _uri_param_name: &str, _is_re_resolution: bool) -> Result<IpAddr> {
        if let Ok(ip) = name.parse::<IpAddr>() {
            return Ok(ip);
        }
        let with_port = format!("{name}:0");
        let addrs: Vec<SocketAddr> = with_port
            .to_socket_addrs()
            .map_err(|e| AeronError::InvalidChannel(format!("unknown host '{name}': {e}")))?
            .collect();
        addrs
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| addrs.first())
            .map(|a| a.ip())
            .ok_or_else(|| AeronError::InvalidChannel(format!("unable to resolve host '{name}'")))
    }

    fn name(&self) -> &str {
        "DefaultNameResolver"
    }
}

#[derive(Debug, Clone)]
pub struct UdpChannel {
    pub uri_str: String,
    pub channel_uri: ChannelUri,
    pub canonical_form: String,
    pub remote_data: SocketAddr,
    pub remote_control: SocketAddr,
    pub local_data: SocketAddr,
    pub local_control: SocketAddr,
    pub is_multicast: bool,
    pub has_explicit_control: bool,
    pub has_explicit_endpoint: bool,
    pub has_no_distinguishing_characteristic: bool,
    pub control_mode: ControlMode,
    pub tag_id: Option<i64>,
    pub multicast_ttl: Option<u8>,
    pub socket_rcvbuf_length: usize,
    pub socket_sndbuf_length: usize,
    pub socket_tos: i32,
    pub receiver_window_length: usize,
    pub nak_delay_ns: Option<u64>,
    pub mtu_length: Option<usize>,
    pub ats_param: Option<bool>,
    pub ats_enabled: bool,
    pub transport_provider: Option<String>,
}

impl UdpChannel {
    pub fn parse(channel_uri_str: &str) -> Result<Self> {
        Self::parse_with_resolver(channel_uri_str, &DefaultNameResolver, false)
    }

    pub fn parse_destination(channel_uri_str: &str) -> Result<Self> {
        Self::parse_with_resolver(channel_uri_str, &DefaultNameResolver, true)
    }

    pub fn parse_with_resolver(
        channel_uri_str: &str,
        resolver: &dyn NameResolver,
        is_destination: bool,
    ) -> Result<Self> {
        let channel_uri = ChannelUri::parse(channel_uri_str)?;
        if !channel_uri.is_udp() {
            return Err(AeronError::InvalidChannel(format!(
                "expected UDP media in URI: {channel_uri_str}"
            )));
        }

        let endpoint_str = channel_uri.get(ENDPOINT_PARAM_NAME);
        let control_str = channel_uri.get(MDC_CONTROL_PARAM_NAME);
        let endpoint_addr = match endpoint_str {
            Some(s) => Some(parse_host_port(s, ENDPOINT_PARAM_NAME, resolver)?),
            None => None,
        };
        let control_addr = match control_str {
            Some(s) => Some(parse_host_port(s, MDC_CONTROL_PARAM_NAME, resolver)?),
            None => None,
        };

        let tag_id: Option<i64> = match channel_uri.channel_tag() {
            Some(s) => Some(
                s.parse::<i64>()
                    .map_err(|_| AeronError::InvalidChannel(format!("invalid tag: {s}")))?,
            ),
            None => None,
        };

        let control_mode = match channel_uri.get(MDC_CONTROL_MODE_PARAM_NAME) {
            None => ControlMode::None,
            Some(MDC_CONTROL_MODE_DYNAMIC) => ControlMode::Dynamic,
            Some(MDC_CONTROL_MODE_MANUAL) => ControlMode::Manual,
            Some(CONTROL_MODE_RESPONSE) => ControlMode::Response,
            Some(other) => {
                return Err(AeronError::InvalidChannel(format!(
                    "unknown control-mode: {other}"
                )))
            }
        };

        if control_mode == ControlMode::Dynamic && control_addr.is_none() {
            return Err(AeronError::InvalidChannel(format!(
                "explicit control expected with dynamic control mode: {channel_uri_str}"
            )));
        }

        let has_no_distinguishing_characteristic =
            endpoint_addr.is_none() && control_addr.is_none() && tag_id.is_none();

        if has_no_distinguishing_characteristic
            && control_mode != ControlMode::Manual
            && control_mode != ControlMode::Response
        {
            return Err(AeronError::InvalidChannel(format!(
                "URIs for UDP must specify an endpoint, control, tags, or control-mode=manual/response: {channel_uri_str}"
            )));
        }

        let socket_rcvbuf_length = channel_uri
            .get(SOCKET_RCVBUF_PARAM_NAME)
            .map(|v| parse_size(v).map(|s| s as usize))
            .transpose()?
            .unwrap_or(0);
        let socket_sndbuf_length = channel_uri
            .get(SOCKET_SNDBUF_PARAM_NAME)
            .map(|v| parse_size(v).map(|s| s as usize))
            .transpose()?
            .unwrap_or(0);
        let receiver_window_length = channel_uri
            .get(RECEIVER_WINDOW_LENGTH_PARAM_NAME)
            .map(|v| parse_size(v).map(|s| s as usize))
            .transpose()?
            .unwrap_or(0);

        let socket_tos = match channel_uri.get(SOCKET_TOS_PARAM_NAME) {
            Some(v) => {
                let parsed: i32 = v
                    .parse()
                    .map_err(|_| AeronError::InvalidChannel(format!("invalid so-tos: {v}")))?;
                if !(0..=255).contains(&parsed) {
                    return Err(AeronError::InvalidChannel(format!(
                        "so-tos must be in 0..=255: {v}"
                    )));
                }
                parsed
            }
            None => SOCKET_TOS_DEFAULT,
        };

        let nak_delay_ns = channel_uri
            .get(NAK_DELAY_PARAM_NAME)
            .map(parse_duration_ns)
            .transpose()?;
        let mtu_length = channel_uri
            .get(MTU_LENGTH_PARAM_NAME)
            .map(|v| parse_size(v).map(|s| s as usize))
            .transpose()?;

        let mut ats_matches = channel_uri
            .params()
            .iter()
            .filter(|(k, _)| k.trim().eq_ignore_ascii_case(ATS_PARAM_NAME));
        let ats_param = match ats_matches.next() {
            None => None,
            Some((_, val)) => {
                if ats_matches.next().is_some() {
                    return Err(AeronError::InvalidChannel(
                        "duplicate case-variant ats parameter in channel URI".into(),
                    ));
                }
                match val.trim().to_ascii_lowercase().as_str() {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => {
                        return Err(AeronError::InvalidChannel(format!(
                            "invalid ats parameter '{val}' (expected true or false)"
                        )))
                    }
                }
            }
        };

        let transport_provider = match channel_uri.get(TRANSPORT_PARAM_NAME) {
            None => None,
            Some(raw) => Some(crate::transport::normalize_transport_name(raw)?.to_string()),
        };

        let requires_suffix = !is_destination
            && ((endpoint_addr.is_none() && control_addr.is_none())
                || endpoint_addr.map(|a| a.port() == 0).unwrap_or(false)
                || control_addr.map(|a| a.port() == 0).unwrap_or(false));

        let has_explicit_endpoint = endpoint_addr.is_some();
        let resolved_endpoint = endpoint_addr.unwrap_or_else(|| {
            if control_addr.map(|a| a.is_ipv6()).unwrap_or(false) {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            }
        });

        let suffix = if requires_suffix {
            if let Some(tid) = tag_id {
                format!("#{tid}")
            } else {
                format!("-{}", UNIQUE_CANONICAL_FORM_VALUE.fetch_add(1, Ordering::Relaxed))
            }
        } else {
            String::new()
        };

        let iface_addr = parse_interface_addr(&channel_uri, resolved_endpoint.is_ipv6(), resolver)?;

        if resolved_endpoint.ip().is_multicast() {
            let remote_control = multicast_control_address(resolved_endpoint)?;
            let multicast_ttl = match channel_uri.get(TTL_PARAM_NAME) {
                Some(t) => Some(
                    t.parse::<u8>()
                        .map_err(|_| AeronError::InvalidChannel(format!("invalid ttl: {t}")))?,
                ),
                None => None,
            };
            let canonical_form = format!("UDP-{iface_addr}-{resolved_endpoint}{suffix}");
            Ok(Self {
                uri_str: channel_uri_str.to_string(),
                channel_uri,
                canonical_form,
                remote_data: resolved_endpoint,
                remote_control,
                local_data: iface_addr,
                local_control: iface_addr,
                is_multicast: true,
                has_explicit_control: false,
                has_explicit_endpoint,
                has_no_distinguishing_characteristic,
                control_mode,
                tag_id,
                multicast_ttl,
                socket_rcvbuf_length,
                socket_sndbuf_length,
                socket_tos,
                receiver_window_length,
                nak_delay_ns,
                mtu_length,
                ats_param,
                ats_enabled: false,
                transport_provider: transport_provider.clone(),
            })
        } else if let Some(ctrl) = control_addr {
            let canonical_form = format!("UDP-{ctrl}-{resolved_endpoint}{suffix}");
            Ok(Self {
                uri_str: channel_uri_str.to_string(),
                channel_uri,
                canonical_form,
                remote_data: resolved_endpoint,
                remote_control: ctrl,
                local_data: iface_addr,
                local_control: ctrl,
                is_multicast: false,
                has_explicit_control: true,
                has_explicit_endpoint,
                has_no_distinguishing_characteristic,
                control_mode,
                tag_id,
                multicast_ttl: None,
                socket_rcvbuf_length,
                socket_sndbuf_length,
                socket_tos,
                receiver_window_length,
                nak_delay_ns,
                mtu_length,
                ats_param,
                ats_enabled: false,
                transport_provider: transport_provider.clone(),
            })
        } else {
            let canonical_form = format!("UDP-{iface_addr}-{resolved_endpoint}{suffix}");
            Ok(Self {
                uri_str: channel_uri_str.to_string(),
                channel_uri,
                canonical_form,
                remote_data: resolved_endpoint,
                remote_control: resolved_endpoint,
                local_data: iface_addr,
                local_control: iface_addr,
                is_multicast: false,
                has_explicit_control: false,
                has_explicit_endpoint,
                has_no_distinguishing_characteristic,
                control_mode,
                tag_id,
                multicast_ttl: None,
                socket_rcvbuf_length,
                socket_sndbuf_length,
                socket_tos,
                receiver_window_length,
                nak_delay_ns,
                mtu_length,
                ats_param,
                ats_enabled: false,
                transport_provider,
            })
        }
    }

    pub fn is_manual_control_mode(&self) -> bool {
        self.control_mode == ControlMode::Manual
    }

    pub fn is_dynamic_control_mode(&self) -> bool {
        self.control_mode == ControlMode::Dynamic
    }

    pub fn is_response_control_mode(&self) -> bool {
        self.control_mode == ControlMode::Response
    }

    pub fn is_wildcard_port(&self) -> bool {
        self.remote_data.port() == 0 && self.local_data.port() == 0
    }
}

fn parse_host_port(
    s: &str,
    param_name: &str,
    resolver: &dyn NameResolver,
) -> Result<SocketAddr> {
    let (host, port_str) = if let Some(rest) = s.strip_prefix('[') {
        let close = rest.find(']').ok_or_else(|| {
            AeronError::InvalidChannel(format!("unclosed IPv6 bracket in {param_name}={s}"))
        })?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port_s = after.strip_prefix(':').ok_or_else(|| {
            AeronError::InvalidChannel(format!("missing port in {param_name}={s}"))
        })?;
        (host, port_s)
    } else {
        let colon = s.rfind(':').ok_or_else(|| {
            AeronError::InvalidChannel(format!("missing port in {param_name}={s}"))
        })?;
        (&s[..colon], &s[colon + 1..])
    };

    let port: u16 = port_str.parse().map_err(|_| {
        AeronError::InvalidChannel(format!("invalid port in {param_name}={s}"))
    })?;
    let ip = resolver.resolve(host, param_name, false)?;
    Ok(SocketAddr::new(ip, port))
}

fn parse_interface_addr(
    uri: &ChannelUri,
    prefer_v6: bool,
    resolver: &dyn NameResolver,
) -> Result<SocketAddr> {
    let default_ip = if prefer_v6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    let Some(iface) = uri.get(INTERFACE_PARAM_NAME) else {
        return Ok(SocketAddr::new(default_ip, 0));
    };

    // Strip optional CIDR prefix `/N`
    let host_and_port = iface.split('/').next().unwrap_or(iface);
    if (host_and_port.contains(':')
        && !host_and_port.starts_with('[')
        && host_and_port.matches(':').count() == 1)
        || (host_and_port.starts_with('[') && host_and_port.contains("]:"))
    {
        parse_host_port(host_and_port, INTERFACE_PARAM_NAME, resolver)
    } else {
        let trimmed = host_and_port.trim_matches(|c| c == '[' || c == ']');
        let ip = resolver.resolve(trimmed, INTERFACE_PARAM_NAME, false)?;
        Ok(SocketAddr::new(ip, 0))
    }
}

fn multicast_control_address(data_addr: SocketAddr) -> Result<SocketAddr> {
    let port = data_addr.port();
    match data_addr.ip() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if (octets[3] & 1) == 0 {
                return Err(AeronError::InvalidChannel(format!(
                    "multicast data address must be odd: {data_addr}"
                )));
            }
            let next = u32::from_be_bytes(octets).checked_add(1).ok_or_else(|| {
                AeronError::InvalidChannel(format!(
                    "multicast data address overflow: {data_addr}"
                ))
            })?;
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(next)), port))
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            if (octets[15] & 1) == 0 {
                return Err(AeronError::InvalidChannel(format!(
                    "multicast data address must be odd: {data_addr}"
                )));
            }
            let next = u128::from_be_bytes(octets).checked_add(1).ok_or_else(|| {
                AeronError::InvalidChannel(format!(
                    "multicast data address overflow: {data_addr}"
                ))
            })?;
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(next)), port))
        }
    }
}
