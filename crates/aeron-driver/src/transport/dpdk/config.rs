use std::env;
use std::net::Ipv4Addr;

use aeron_common::concurrent::ring_buffer::TRAILER_LENGTH;
use aeron_common::error::{AeronError, Result};
use aeron_common::properties::PropertyStore;

pub const DEFAULT_DPDK_PORT_ID: u16 = 0;
pub const DEFAULT_DPDK_MTU: usize = 1500;
pub const DEFAULT_DPDK_TX_QUEUE_SIZE: u16 = 2048;
pub const DEFAULT_DPDK_RX_QUEUE_SIZE: u16 = 4096;
pub const DEFAULT_DPDK_MBUF_POOL_SIZE: usize = 4096;
pub const DEFAULT_DPDK_MEMPOOL_CACHE_SIZE: usize = 512;
pub const DEFAULT_DPDK_ARP_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_DPDK_RX_RING_SIZE: usize = 128 * 1024 + TRAILER_LENGTH;
pub const DEFAULT_DPDK_SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
pub const DEFAULT_DPDK_SUBNET_MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

// Canonical 12 DPDK keys (`docs/extensions/02-transport-kernel-bypass-dpdk.md` §3)
pub const PROP_DPDK_LOCAL_IPV4_ADDRESS: &str = "aeron.dpdk.local.ipv4.address";
pub const PROP_DPDK_GATEWAY_IPV4_ADDRESS: &str = "aeron.dpdk.gateway.ipv4.address";
pub const PROP_DPDK_MTU: &str = "aeron.dpdk.mtu";
pub const PROP_DPDK_TX_QUEUE_SIZE: &str = "aeron.dpdk.tx.queue.size";
pub const PROP_DPDK_RX_QUEUE_SIZE: &str = "aeron.dpdk.rx.queue.size";
pub const PROP_DPDK_PORT_ID: &str = "aeron.dpdk.port.id";
pub const PROP_DPDK_SENDER_RX_RING_BUFFER_SIZE: &str = "aeron.dpdk.sender.rx.ring.buffer.size";
pub const PROP_DPDK_TX_MEMPOOL_CACHE_SIZE: &str = "aeron.dpdk.tx.mempool.cache.size";
pub const PROP_DPDK_RX_MEMPOOL_CACHE_SIZE: &str = "aeron.dpdk.rx.mempool.cache.size";
pub const PROP_DPDK_TX_MEMPOOL_PER_QUEUE: &str = "aeron.dpdk.tx.mempool.per.queue";
pub const PROP_DPDK_TX_MEMPOOL_OPS: &str = "aeron.dpdk.tx.mempool.ops";
pub const PROP_DPDK_RX_MEMPOOL_OPS: &str = "aeron.dpdk.rx.mempool.ops";

// Supporting privilege drop and static host/MAC helpers
pub const PROP_DPDK_SUBNET_MASK: &str = "aeron.dpdk.subnet.mask";
pub const PROP_DPDK_SRC_MAC: &str = "aeron.dpdk.src.mac";
pub const PROP_DPDK_MBUF_POOL_SIZE: &str = "aeron.dpdk.mbuf.pool.size";
pub const PROP_DPDK_ARP_TIMEOUT_MS: &str = "aeron.dpdk.arp.timeout.ms";
pub const PROP_DPDK_PORT_MAC_OVERRIDES: &str = "aeron.dpdk.port.mac.overrides";
pub const PROP_DPDK_USER: &str = "aeron.dpdk.user";
pub const PROP_DPDK_GROUP: &str = "aeron.dpdk.group";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticMacOverride {
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
}

#[derive(Debug, Clone)]
pub struct DpdkConfig {
    pub port_id: u16,
    pub src_ipv4: Ipv4Addr,
    pub gateway_ipv4: Option<Ipv4Addr>,
    pub subnet_mask: Ipv4Addr,
    pub src_mac: [u8; 6],
    pub mtu: usize,
    pub tx_queue_size: u16,
    pub rx_queue_size: u16,
    pub rx_ring_size: usize,
    pub tx_mempool_cache_size: usize,
    pub rx_mempool_cache_size: usize,
    pub tx_mempool_per_queue: bool,
    pub tx_mempool_ops: Option<String>,
    pub rx_mempool_ops: Option<String>,
    pub mbuf_pool_size: usize,
    pub arp_timeout_ms: u64,
    pub mac_overrides: Vec<StaticMacOverride>,
    pub user: Option<String>,
    pub group: Option<String>,
    pub eal_args: Vec<String>,
    pub eal_lcores: Vec<usize>,
}

impl Default for DpdkConfig {
    fn default() -> Self {
        Self {
            port_id: DEFAULT_DPDK_PORT_ID,
            src_ipv4: Ipv4Addr::LOCALHOST,
            gateway_ipv4: None,
            subnet_mask: DEFAULT_DPDK_SUBNET_MASK,
            src_mac: DEFAULT_DPDK_SRC_MAC,
            mtu: DEFAULT_DPDK_MTU,
            tx_queue_size: DEFAULT_DPDK_TX_QUEUE_SIZE,
            rx_queue_size: DEFAULT_DPDK_RX_QUEUE_SIZE,
            rx_ring_size: DEFAULT_DPDK_RX_RING_SIZE,
            tx_mempool_cache_size: DEFAULT_DPDK_MEMPOOL_CACHE_SIZE,
            rx_mempool_cache_size: DEFAULT_DPDK_MEMPOOL_CACHE_SIZE,
            tx_mempool_per_queue: false,
            tx_mempool_ops: None,
            rx_mempool_ops: None,
            mbuf_pool_size: DEFAULT_DPDK_MBUF_POOL_SIZE,
            arp_timeout_ms: DEFAULT_DPDK_ARP_TIMEOUT_MS,
            mac_overrides: Vec::new(),
            user: None,
            group: None,
            eal_args: Vec::new(),
            eal_lcores: Vec::new(),
        }
    }
}

impl DpdkConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_env() -> Result<Self> {
        let mut cfg = Self::default();
        cfg.apply_env()?;
        Ok(cfg)
    }

    pub fn from_property_store(props: &PropertyStore) -> Result<Self> {
        let mut cfg = Self::default();
        cfg.apply_property_store(props)?;
        Ok(cfg)
    }

    pub fn apply_env(&mut self) -> Result<()> {
        if let Ok(v) = env::var("AERON_DPDK_LOCAL_IPV4_ADDRESS") {
            self.src_ipv4 = parse_ipv4("AERON_DPDK_LOCAL_IPV4_ADDRESS", &v)?;
        }
        if let Ok(v) = env::var("AERON_DPDK_GATEWAY_IPV4_ADDRESS") {
            self.gateway_ipv4 = if v.trim().is_empty() {
                None
            } else {
                Some(parse_ipv4("AERON_DPDK_GATEWAY_IPV4_ADDRESS", &v)?)
            };
        }
        if let Ok(v) = env::var("AERON_DPDK_MTU") {
            self.mtu = parse_usize("AERON_DPDK_MTU", &v)?;
        }
        if let Ok(v) = env::var("AERON_DPDK_TX_QUEUE_SIZE") {
            self.tx_queue_size = parse_u16("AERON_DPDK_TX_QUEUE_SIZE", &v)?;
        }
        if let Ok(v) = env::var("AERON_DPDK_RX_QUEUE_SIZE") {
            self.rx_queue_size = parse_u16("AERON_DPDK_RX_QUEUE_SIZE", &v)?;
        }
        if let Ok(v) = env::var("AERON_DPDK_PORT_ID") {
            self.port_id = parse_u16("AERON_DPDK_PORT_ID", &v)?;
        }
        if let Ok(v) = env::var("AERON_DPDK_SENDER_RX_RING_BUFFER_SIZE") {
            self.rx_ring_size = parse_usize("AERON_DPDK_SENDER_RX_RING_BUFFER_SIZE", &v)?;
        }
        if let Ok(v) = env::var("AERON_DPDK_TX_MEMPOOL_CACHE_SIZE") {
            self.tx_mempool_cache_size = parse_usize("AERON_DPDK_TX_MEMPOOL_CACHE_SIZE", &v)?;
        }
        if let Ok(v) = env::var("AERON_DPDK_RX_MEMPOOL_CACHE_SIZE") {
            self.rx_mempool_cache_size = parse_usize("AERON_DPDK_RX_MEMPOOL_CACHE_SIZE", &v)?;
        }
        if let Ok(v) = env::var("AERON_DPDK_TX_MEMPOOL_PER_QUEUE") {
            self.tx_mempool_per_queue = parse_bool("AERON_DPDK_TX_MEMPOOL_PER_QUEUE", &v)?;
        }
        if let Ok(v) = env::var("AERON_DPDK_TX_MEMPOOL_OPS") {
            self.tx_mempool_ops = non_empty_opt(&v);
        }
        if let Ok(v) = env::var("AERON_DPDK_RX_MEMPOOL_OPS") {
            self.rx_mempool_ops = non_empty_opt(&v);
        }
        if let Ok(v) = env::var("AERON_DPDK_SUBNET_MASK") {
            self.subnet_mask = parse_ipv4("AERON_DPDK_SUBNET_MASK", &v)?;
        }
        if let Ok(v) = env::var("AERON_DPDK_SRC_MAC") {
            self.src_mac = parse_mac(&v)?;
        }
        if let Ok(v) = env::var("AERON_DPDK_MBUF_POOL_SIZE") {
            self.mbuf_pool_size = parse_usize("AERON_DPDK_MBUF_POOL_SIZE", &v)?;
        }
        if let Ok(v) = env::var("AERON_DPDK_ARP_TIMEOUT_MS") {
            self.arp_timeout_ms = parse_u64("AERON_DPDK_ARP_TIMEOUT_MS", &v)?;
        }
        if let Ok(v) = env::var("AERON_DPDK_PORT_MAC_OVERRIDES") {
            self.mac_overrides = parse_mac_overrides(&v)?;
        }
        if let Ok(v) = env::var("AERON_DPDK_USER") {
            self.user = non_empty_opt(&v);
        }
        if let Ok(v) = env::var("AERON_DPDK_GROUP") {
            self.group = non_empty_opt(&v);
        }
        self.validate()
    }

    pub fn apply_property_store(&mut self, props: &PropertyStore) -> Result<()> {
        if let Some(ref v) = props.get(PROP_DPDK_LOCAL_IPV4_ADDRESS) {
            self.src_ipv4 = parse_ipv4(PROP_DPDK_LOCAL_IPV4_ADDRESS, v)?;
        }
        if let Some(ref v) = props.get(PROP_DPDK_GATEWAY_IPV4_ADDRESS) {
            self.gateway_ipv4 = if v.trim().is_empty() {
                None
            } else {
                Some(parse_ipv4(PROP_DPDK_GATEWAY_IPV4_ADDRESS, v)?)
            };
        }
        if let Some(ref v) = props.get(PROP_DPDK_MTU) {
            self.mtu = parse_usize(PROP_DPDK_MTU, v)?;
        }
        if let Some(ref v) = props.get(PROP_DPDK_TX_QUEUE_SIZE) {
            self.tx_queue_size = parse_u16(PROP_DPDK_TX_QUEUE_SIZE, v)?;
        }
        if let Some(ref v) = props.get(PROP_DPDK_RX_QUEUE_SIZE) {
            self.rx_queue_size = parse_u16(PROP_DPDK_RX_QUEUE_SIZE, v)?;
        }
        if let Some(ref v) = props.get(PROP_DPDK_PORT_ID) {
            self.port_id = parse_u16(PROP_DPDK_PORT_ID, v)?;
        }
        if let Some(ref v) = props.get(PROP_DPDK_SENDER_RX_RING_BUFFER_SIZE) {
            self.rx_ring_size = parse_usize(PROP_DPDK_SENDER_RX_RING_BUFFER_SIZE, v)?;
        }
        if let Some(ref v) = props.get(PROP_DPDK_TX_MEMPOOL_CACHE_SIZE) {
            self.tx_mempool_cache_size = parse_usize(PROP_DPDK_TX_MEMPOOL_CACHE_SIZE, v)?;
        }
        if let Some(ref v) = props.get(PROP_DPDK_RX_MEMPOOL_CACHE_SIZE) {
            self.rx_mempool_cache_size = parse_usize(PROP_DPDK_RX_MEMPOOL_CACHE_SIZE, v)?;
        }
        if let Some(ref v) = props.get(PROP_DPDK_TX_MEMPOOL_PER_QUEUE) {
            self.tx_mempool_per_queue = parse_bool(PROP_DPDK_TX_MEMPOOL_PER_QUEUE, v)?;
        }
        if let Some(ref v) = props.get(PROP_DPDK_TX_MEMPOOL_OPS) {
            self.tx_mempool_ops = non_empty_opt(v);
        }
        if let Some(ref v) = props.get(PROP_DPDK_RX_MEMPOOL_OPS) {
            self.rx_mempool_ops = non_empty_opt(v);
        }
        if let Some(ref v) = props.get(PROP_DPDK_SUBNET_MASK) {
            self.subnet_mask = parse_ipv4(PROP_DPDK_SUBNET_MASK, v)?;
        }
        if let Some(ref v) = props.get(PROP_DPDK_SRC_MAC) {
            self.src_mac = parse_mac(v)?;
        }
        if let Some(ref v) = props.get(PROP_DPDK_MBUF_POOL_SIZE) {
            self.mbuf_pool_size = parse_usize(PROP_DPDK_MBUF_POOL_SIZE, v)?;
        }
        if let Some(ref v) = props.get(PROP_DPDK_ARP_TIMEOUT_MS) {
            self.arp_timeout_ms = parse_u64(PROP_DPDK_ARP_TIMEOUT_MS, v)?;
        }
        if let Some(ref v) = props.get(PROP_DPDK_PORT_MAC_OVERRIDES) {
            self.mac_overrides = parse_mac_overrides(v)?;
        }
        if let Some(ref v) = props.get(PROP_DPDK_USER) {
            self.user = non_empty_opt(v);
        }
        if let Some(ref v) = props.get(PROP_DPDK_GROUP) {
            self.group = non_empty_opt(v);
        }
        self.validate()
    }

    pub fn validate(&self) -> Result<()> {
        if self.mtu < crate::transport::provider::MIN_BYPASS_MTU
            || self.mtu > crate::transport::provider::MAX_BYPASS_MTU
        {
            return Err(AeronError::Configuration(format!(
                "aeron.dpdk.mtu ({}) must be in [{}..={}]",
                self.mtu,
                crate::transport::provider::MIN_BYPASS_MTU,
                crate::transport::provider::MAX_BYPASS_MTU
            )));
        }
        crate::transport::provider::validate_bypass_src_ipv4(
            PROP_DPDK_LOCAL_IPV4_ADDRESS,
            self.src_ipv4,
        )?;
        if !crate::transport::l2::is_valid_unicast_mac(&self.src_mac) {
            return Err(AeronError::Configuration(format!(
                "aeron.dpdk.src.mac ({}) must be a non-zero unicast MAC address",
                format_mac(self.src_mac)
            )));
        }
        if self.tx_queue_size == 0 || self.rx_queue_size == 0 {
            return Err(AeronError::Configuration(
                "aeron.dpdk.tx.queue.size and aeron.dpdk.rx.queue.size must be > 0".into(),
            ));
        }
        if self.mbuf_pool_size < 64 {
            return Err(AeronError::Configuration(format!(
                "aeron.dpdk.mbuf.pool.size ({}) must be >= 64",
                self.mbuf_pool_size
            )));
        }
        crate::transport::provider::validate_bypass_rx_ring_size(
            PROP_DPDK_SENDER_RX_RING_BUFFER_SIZE,
            self.rx_ring_size,
            self.mtu,
        )?;
        Ok(())
    }

    pub fn validate_eal_affinities(&self, driver_cores: (usize, usize, usize)) -> Result<()> {
        validate_eal_vs_driver_affinities(&self.eal_lcores, driver_cores)
    }

    pub fn drop_privileges_if_configured(&self) -> Result<()> {
        crate::transport::l2::drop_unix_privileges(
            self.user.as_deref(),
            self.group.as_deref(),
            "dpdk",
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDpdkCli {
    pub eal_args: Vec<String>,
    pub eal_lcores: Vec<usize>,
    pub aeron_args: Vec<String>,
    pub show_version: bool,
    pub show_help: bool,
}

/// Strictly splits `aeronmd_dpdk` CLI arguments around `--` (`<EAL args> -- <Aeron args>`).
///
/// Rejects EAL flags after `--`, Aeron properties before `--`, and `-D...` after a `.properties` file.
pub fn parse_dpdk_cli_args(args: &[String]) -> Result<ParsedDpdkCli> {
    if let Some(sep_idx) = args.iter().position(|a| a == "--") {
        let eal_args = args[..sep_idx].to_vec();
        let aeron_args = args[sep_idx + 1..].to_vec();
        for arg in &eal_args {
            if is_aeron_property_arg(arg) {
                return Err(AeronError::Configuration(format!(
                    "Aeron argument '{arg}' must appear after '--', not in EAL section"
                )));
            }
        }
        let mut seen_prop_file = false;
        for arg in &aeron_args {
            if is_eal_only_flag(arg) {
                return Err(AeronError::Configuration(format!(
                    "EAL flag '{arg}' must appear before '--', not in Aeron section"
                )));
            }
            if arg.starts_with("-D") {
                if seen_prop_file {
                    return Err(AeronError::Configuration(format!(
                        "standalone Aeron property '{arg}' must precede property files"
                    )));
                }
            } else if !matches!(arg.as_str(), "-v" | "--version" | "-h" | "--help")
                && !arg.starts_with('-')
            {
                seen_prop_file = true;
            }
        }
        let eal_lcores = extract_eal_lcores(&eal_args)?;
        let show_version = aeron_args.iter().any(|a| a == "-v" || a == "--version");
        let show_help = aeron_args.iter().any(|a| a == "-h" || a == "--help");
        return Ok(ParsedDpdkCli {
            eal_args,
            eal_lcores,
            aeron_args,
            show_version,
            show_help,
        });
    }

    let mut show_version = false;
    let mut show_help = false;
    let mut seen_prop_file = false;
    for arg in args {
        if arg == "-v" || arg == "--version" {
            show_version = true;
            continue;
        }
        if arg == "-h" || arg == "--help" {
            show_help = true;
            continue;
        }
        if is_eal_only_flag(arg) {
            return Err(AeronError::Configuration(format!(
                "DPDK EAL flag '{arg}' requires '--' separating EAL args from Aeron args"
            )));
        }
        if arg.starts_with("-D") {
            if seen_prop_file {
                return Err(AeronError::Configuration(format!(
                    "standalone Aeron property '{arg}' must precede property files"
                )));
            }
        } else if !arg.starts_with('-') {
            seen_prop_file = true;
        }
    }

    Ok(ParsedDpdkCli {
        eal_args: Vec::new(),
        eal_lcores: Vec::new(),
        aeron_args: args.to_vec(),
        show_version,
        show_help,
    })
}

fn is_aeron_property_arg(arg: &str) -> bool {
    arg.starts_with("-Daeron.")
        || arg.starts_with("aeron.")
        || arg == "-v"
        || arg == "--version"
        || arg == "-h"
        || arg == "--help"
        || arg.ends_with(".properties")
}

fn is_eal_only_flag(arg: &str) -> bool {
    matches!(
        arg,
        "-l" | "-c"
            | "-n"
            | "-m"
            | "-w"
            | "-b"
            | "-a"
            | "--no-huge"
            | "--no-telemetry"
            | "--in-memory"
            | "--file-prefix"
            | "--proc-type"
            | "--socket-mem"
    ) || arg.starts_with("-l") && arg.len() > 2
        || arg.starts_with("--lcores")
        || arg.starts_with("--proc-type=")
        || arg.starts_with("--file-prefix=")
        || arg.starts_with("--allow=")
}

pub fn extract_eal_lcores(eal_args: &[String]) -> Result<Vec<usize>> {
    let mut lcores = Vec::new();
    let mut i = 0usize;
    while i < eal_args.len() {
        let arg = &eal_args[i];
        if arg == "-l" {
            let spec = eal_args.get(i + 1).ok_or_else(|| {
                AeronError::Configuration("EAL '-l' flag requires a core list argument".into())
            })?;
            lcores.extend(parse_lcore_spec(spec)?);
            i += 2;
            continue;
        }
        if arg == "--lcores" {
            let spec = eal_args.get(i + 1).ok_or_else(|| {
                AeronError::Configuration("EAL '--lcores' flag requires a lcore map argument".into())
            })?;
            lcores.extend(parse_lcores_map(spec)?);
            i += 2;
            continue;
        }
        if let Some(rest) = arg.strip_prefix("-l") {
            if !rest.is_empty() {
                lcores.extend(parse_lcore_spec(rest)?);
            }
        } else if let Some(rest) = arg.strip_prefix("--lcores=") {
            lcores.extend(parse_lcores_map(rest)?);
        }
        i += 1;
    }
    lcores.sort_unstable();
    lcores.dedup();
    Ok(lcores)
}

fn parse_lcores_map(spec: &str) -> Result<Vec<usize>> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(AeronError::Configuration("empty EAL --lcores spec".into()));
    }
    let mut entries = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in trimmed.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.checked_sub(1).ok_or_else(|| {
                    AeronError::Configuration(format!("unbalanced ')' in EAL --lcores '{spec}'"))
                })?;
            }
            ',' if depth == 0 => {
                entries.push(&trimmed[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(AeronError::Configuration(format!(
            "unbalanced '(' in EAL --lcores '{spec}'"
        )));
    }
    entries.push(&trimmed[start..]);

    let mut out = Vec::new();
    for raw_entry in entries {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            return Err(AeronError::Configuration(format!(
                "empty entry in EAL --lcores '{spec}'"
            )));
        }
        let cpu_raw = match entry.split_once('@') {
            Some((lcores, cpus)) => {
                if lcores.trim().is_empty() {
                    return Err(AeronError::Configuration(format!(
                        "missing lcore set before '@' in EAL --lcores '{spec}'"
                    )));
                }
                cpus.trim()
            }
            None => entry,
        };
        let inner = cpu_raw
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or(cpu_raw);
        out.extend(parse_lcore_spec(inner)?);
    }
    Ok(out)
}

pub fn parse_lcore_spec(spec: &str) -> Result<Vec<usize>> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(AeronError::Configuration("empty EAL core spec".into()));
    }
    let mut out = Vec::new();
    for item in trimmed.split(',') {
        let item = item.trim();
        if let Some((start_s, end_s)) = item.split_once('-') {
            let start: usize = start_s.trim().parse().map_err(|_| {
                AeronError::Configuration(format!("invalid EAL core range start in '{spec}'"))
            })?;
            let end: usize = end_s.trim().parse().map_err(|_| {
                AeronError::Configuration(format!("invalid EAL core range end in '{spec}'"))
            })?;
            if end < start {
                return Err(AeronError::Configuration(format!(
                    "descending EAL core range '{item}' in '{spec}'"
                )));
            }
            for c in start..=end {
                out.push(c);
            }
        } else {
            let c: usize = item.parse().map_err(|_| {
                AeronError::Configuration(format!("invalid EAL core index in '{spec}'"))
            })?;
            out.push(c);
        }
    }
    Ok(out)
}

pub fn validate_eal_vs_driver_affinities(
    eal_lcores: &[usize],
    driver_cores: (usize, usize, usize),
) -> Result<()> {
    let (cond, snd, rcv) = driver_cores;
    for &c in eal_lcores {
        if c == cond || c == snd || c == rcv {
            return Err(AeronError::Configuration(format!(
                "DPDK EAL lcore {c} overlaps Aeron CPU affinity (conductor={cond}, sender={snd}, receiver={rcv})"
            )));
        }
    }
    Ok(())
}

pub fn parse_mac(raw: &str) -> Result<[u8; 6]> {
    let parts: Vec<&str> = raw.trim().split(':').collect();
    if parts.len() != 6 {
        return Err(AeronError::Configuration(format!(
            "invalid MAC address '{raw}' (expected aa:bb:cc:dd:ee:ff)"
        )));
    }
    let mut mac = [0u8; 6];
    for (idx, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return Err(AeronError::Configuration(format!(
                "invalid MAC octet '{part}' in '{raw}'"
            )));
        }
        mac[idx] = u8::from_str_radix(part, 16)
            .map_err(|_| AeronError::Configuration(format!("invalid hex octet in MAC '{raw}'")))?;
    }
    Ok(mac)
}

pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn parse_mac_overrides(raw: &str) -> Result<Vec<StaticMacOverride>> {
    let mut overrides = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (ip_s, mac_s) = entry.split_once('=').ok_or_else(|| {
            AeronError::Configuration(format!(
                "invalid aeron.dpdk.port.mac.overrides entry '{entry}' (expected ip=aa:bb:cc:dd:ee:ff)"
            ))
        })?;
        let ip = parse_ipv4(PROP_DPDK_PORT_MAC_OVERRIDES, ip_s)?;
        let mac = parse_mac(mac_s)?;
        overrides.push(StaticMacOverride { ip, mac });
    }
    Ok(overrides)
}

fn non_empty_opt(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn parse_u16(key: &str, raw: &str) -> Result<u16> {
    raw.trim()
        .parse()
        .map_err(|_| AeronError::Configuration(format!("invalid u16 for {key}: '{raw}'")))
}

fn parse_u64(key: &str, raw: &str) -> Result<u64> {
    raw.trim()
        .parse()
        .map_err(|_| AeronError::Configuration(format!("invalid u64 for {key}: '{raw}'")))
}

fn parse_usize(key: &str, raw: &str) -> Result<usize> {
    raw.trim()
        .parse()
        .map_err(|_| AeronError::Configuration(format!("invalid usize for {key}: '{raw}'")))
}

fn parse_ipv4(key: &str, raw: &str) -> Result<Ipv4Addr> {
    raw.trim()
        .parse()
        .map_err(|_| AeronError::Configuration(format!("invalid IPv4 for {key}: '{raw}'")))
}

fn parse_bool(key: &str, raw: &str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(AeronError::Configuration(format!(
            "invalid bool for {key}: '{raw}'"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_eal_lcores_handles_simple_and_grouped_maps() {
        assert_eq!(
            extract_eal_lcores(&["--lcores".into(), "0@1,2@3".into()]).unwrap(),
            vec![1, 3]
        );
        assert_eq!(
            extract_eal_lcores(&["--lcores=(0,1)@2,(3,4)@5".into()]).unwrap(),
            vec![2, 5]
        );
        assert_eq!(
            extract_eal_lcores(&["--lcores=(0,1)@(2,3),4@6".into()]).unwrap(),
            vec![2, 3, 6]
        );
        assert!(extract_eal_lcores(&["--lcores=(0,1@2".into()]).is_err());
    }
}
