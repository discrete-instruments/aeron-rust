use std::net::Ipv4Addr;

pub const ETH_HEADER_LEN: usize = 14;
pub const IPV4_MIN_HEADER_LEN: usize = 20;
pub const UDP_HEADER_LEN: usize = 8;
pub const ARP_PACKET_LEN: usize = 28;
pub const MAX_JUMBO_PAYLOAD: usize = 9216;
pub const MAX_FRAME_LEN: usize = ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN + UDP_HEADER_LEN + MAX_JUMBO_PAYLOAD;

pub const ETH_TYPE_IPV4: u16 = 0x0800;
pub const ETH_TYPE_ARP: u16 = 0x0806;

pub const IP_PROTO_ICMP: u8 = 1;
pub const IP_PROTO_UDP: u8 = 17;

pub const ARP_HTYPE_ETH: u16 = 1;
pub const ARP_PTYPE_IPV4: u16 = 0x0800;
pub const ARP_OP_REQUEST: u16 = 1;
pub const ARP_OP_REPLY: u16 = 2;

pub const IPV4_FLAG_MF: u16 = 0x2000;
pub const IPV4_FRAG_OFFSET_MASK: u16 = 0x1FFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthHeader {
    pub dst_mac: [u8; 6],
    pub src_mac: [u8; 6],
    pub ether_type: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpPacket {
    pub oper: u16,
    pub sha: [u8; 6],
    pub spa: Ipv4Addr,
    pub tha: [u8; 6],
    pub tpa: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Header {
    pub ihl_bytes: usize,
    pub tos: u8,
    pub total_len: usize,
    pub identification: u16,
    pub more_fragments: bool,
    pub frag_offset_bytes: usize,
    pub ttl: u8,
    pub protocol: u8,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: usize,
    pub checksum: u16,
}

#[inline]
pub fn internet_checksum(data: &[u8]) -> u16 {
    let sum = checksum_acc_even(0, data);
    finish_checksum(sum)
}

/// Accumulates RFC 1071 ones'-complement sum over `data` (even offset from start of summed span).
#[inline]
fn checksum_acc_even(sum: u32, data: &[u8]) -> u32 {
    let mut acc = sum as u64;
    let chunks = data.chunks_exact(8);
    let rem = chunks.remainder();
    for chunk in chunks {
        let w0 = u16::from_be_bytes([chunk[0], chunk[1]]) as u64;
        let w1 = u16::from_be_bytes([chunk[2], chunk[3]]) as u64;
        let w2 = u16::from_be_bytes([chunk[4], chunk[5]]) as u64;
        let w3 = u16::from_be_bytes([chunk[6], chunk[7]]) as u64;
        acc += w0 + w1 + w2 + w3;
    }
    let mut i = 0;
    while i + 1 < rem.len() {
        acc += u16::from_be_bytes([rem[i], rem[i + 1]]) as u64;
        i += 2;
    }
    if i < rem.len() {
        acc += (rem[i] as u64) << 8;
    }
    while (acc >> 32) != 0 {
        acc = (acc & 0xFFFF_FFFF) + (acc >> 32);
    }
    acc as u32
}

#[inline]
fn finish_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[inline]
fn udp_ipv4_pseudo_sum(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, udp_len: usize) -> u32 {
    let s = src_ip.octets();
    let d = dst_ip.octets();
    let mut sum = 0u32;
    sum = sum.wrapping_add(u16::from_be_bytes([s[0], s[1]]) as u32);
    sum = sum.wrapping_add(u16::from_be_bytes([s[2], s[3]]) as u32);
    sum = sum.wrapping_add(u16::from_be_bytes([d[0], d[1]]) as u32);
    sum = sum.wrapping_add(u16::from_be_bytes([d[2], d[3]]) as u32);
    sum = sum.wrapping_add(IP_PROTO_UDP as u32);
    sum.wrapping_add(udp_len as u32)
}

#[inline]
pub fn udp_ipv4_checksum(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    udp_header_and_payload: &[u8],
) -> u16 {
    let mut sum = udp_ipv4_pseudo_sum(src_ip, dst_ip, udp_header_and_payload.len());
    sum = checksum_acc_even(sum, udp_header_and_payload);
    let csum = finish_checksum(sum);
    if csum == 0 {
        0xFFFF
    } else {
        csum
    }
}

#[inline]
pub fn parse_eth_header(frame: &[u8]) -> Option<EthHeader> {
    if frame.len() < ETH_HEADER_LEN {
        return None;
    }
    let mut dst_mac = [0u8; 6];
    let mut src_mac = [0u8; 6];
    dst_mac.copy_from_slice(&frame[0..6]);
    src_mac.copy_from_slice(&frame[6..12]);
    let ether_type = u16::from_be_bytes([frame[12], frame[13]]);
    Some(EthHeader {
        dst_mac,
        src_mac,
        ether_type,
    })
}

pub fn encode_arp_frame(
    out: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    arp: ArpPacket,
) -> Option<usize> {
    let total = ETH_HEADER_LEN + ARP_PACKET_LEN;
    if out.len() < total {
        return None;
    }
    out[0..6].copy_from_slice(&dst_mac);
    out[6..12].copy_from_slice(&src_mac);
    out[12..14].copy_from_slice(&ETH_TYPE_ARP.to_be_bytes());
    let p = &mut out[ETH_HEADER_LEN..total];
    p[0..2].copy_from_slice(&ARP_HTYPE_ETH.to_be_bytes());
    p[2..4].copy_from_slice(&ARP_PTYPE_IPV4.to_be_bytes());
    p[4] = 6;
    p[5] = 4;
    p[6..8].copy_from_slice(&arp.oper.to_be_bytes());
    p[8..14].copy_from_slice(&arp.sha);
    p[14..18].copy_from_slice(&arp.spa.octets());
    p[18..24].copy_from_slice(&arp.tha);
    p[24..28].copy_from_slice(&arp.tpa.octets());
    Some(total)
}

pub fn parse_arp_payload(payload: &[u8]) -> Option<ArpPacket> {
    if payload.len() < ARP_PACKET_LEN {
        return None;
    }
    let htype = u16::from_be_bytes([payload[0], payload[1]]);
    let ptype = u16::from_be_bytes([payload[2], payload[3]]);
    if htype != ARP_HTYPE_ETH || ptype != ARP_PTYPE_IPV4 || payload[4] != 6 || payload[5] != 4 {
        return None;
    }
    let oper = u16::from_be_bytes([payload[6], payload[7]]);
    let mut sha = [0u8; 6];
    let mut tha = [0u8; 6];
    sha.copy_from_slice(&payload[8..14]);
    let spa = Ipv4Addr::new(payload[14], payload[15], payload[16], payload[17]);
    tha.copy_from_slice(&payload[18..24]);
    let tpa = Ipv4Addr::new(payload[24], payload[25], payload[26], payload[27]);
    Some(ArpPacket {
        oper,
        sha,
        spa,
        tha,
        tpa,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv4ParseError {
    Malformed,
    BadChecksum,
}

#[inline]
pub fn parse_ipv4_header(pkt: &[u8]) -> std::result::Result<Ipv4Header, Ipv4ParseError> {
    if pkt.len() < IPV4_MIN_HEADER_LEN {
        return Err(Ipv4ParseError::Malformed);
    }
    let ver = pkt[0] >> 4;
    let ihl_words = (pkt[0] & 0x0F) as usize;
    let ihl_bytes = ihl_words * 4;
    if ver != 4 || ihl_bytes < IPV4_MIN_HEADER_LEN || pkt.len() < ihl_bytes {
        return Err(Ipv4ParseError::Malformed);
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if total_len < ihl_bytes || pkt.len() < total_len {
        return Err(Ipv4ParseError::Malformed);
    }
    if internet_checksum(&pkt[..ihl_bytes]) != 0 {
        return Err(Ipv4ParseError::BadChecksum);
    }
    let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    let more_fragments = (flags_frag & IPV4_FLAG_MF) != 0;
    let frag_offset_bytes = ((flags_frag & IPV4_FRAG_OFFSET_MASK) as usize) * 8;

    Ok(Ipv4Header {
        ihl_bytes,
        tos: pkt[1],
        total_len,
        identification: u16::from_be_bytes([pkt[4], pkt[5]]),
        more_fragments,
        frag_offset_bytes,
        ttl: pkt[8],
        protocol: pkt[9],
        src_ip: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst_ip: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
    })
}

#[inline]
pub fn parse_udp_header(udp_pkt: &[u8]) -> Option<(UdpHeader, &[u8])> {
    if udp_pkt.len() < UDP_HEADER_LEN {
        return None;
    }
    let src_port = u16::from_be_bytes([udp_pkt[0], udp_pkt[1]]);
    let dst_port = u16::from_be_bytes([udp_pkt[2], udp_pkt[3]]);
    let length = u16::from_be_bytes([udp_pkt[4], udp_pkt[5]]) as usize;
    let checksum = u16::from_be_bytes([udp_pkt[6], udp_pkt[7]]);
    if length < UDP_HEADER_LEN || udp_pkt.len() < length {
        return None;
    }
    Some((
        UdpHeader {
            src_port,
            dst_port,
            length,
            checksum,
        },
        &udp_pkt[UDP_HEADER_LEN..length],
    ))
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub fn encode_udp_ipv4_frame(
    out: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    tos: u8,
    ttl: u8,
    ip_id: u16,
    payload: &[u8],
) -> Option<usize> {
    let udp_len = UDP_HEADER_LEN + payload.len();
    let ip_total_len = IPV4_MIN_HEADER_LEN + udp_len;
    let total_len = ETH_HEADER_LEN + ip_total_len;
    if out.len() < total_len || ip_total_len > u16::MAX as usize {
        return None;
    }

    // Ethernet II
    out[0..6].copy_from_slice(&dst_mac);
    out[6..12].copy_from_slice(&src_mac);
    out[12..14].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());

    // IPv4
    let ip = &mut out[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN];
    ip[0] = 0x45;
    ip[1] = tos;
    ip[2..4].copy_from_slice(&(ip_total_len as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&ip_id.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF bit set
    ip[8] = ttl;
    ip[9] = IP_PROTO_UDP;
    ip[10] = 0;
    ip[11] = 0;
    ip[12..16].copy_from_slice(&src_ip.octets());
    ip[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(&ip[..IPV4_MIN_HEADER_LEN]);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // UDP + Payload
    let udp_off = ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN;
    let udp = &mut out[udp_off..total_len];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[6] = 0;
    udp[7] = 0;
    udp[UDP_HEADER_LEN..].copy_from_slice(payload);
    let u_csum = udp_ipv4_checksum(src_ip, dst_ip, udp);
    udp[6..8].copy_from_slice(&u_csum.to_be_bytes());

    Some(total_len)
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub fn encode_udp_ipv4_fragments<F>(
    out: &mut [u8],
    max_l2_frame_len: usize,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    tos: u8,
    ttl: u8,
    ip_id: u16,
    payload: &[u8],
    mut on_frame: F,
) -> Option<usize>
where
    F: FnMut(&[u8]) -> bool,
{
    let udp_len = UDP_HEADER_LEN + payload.len();
    let full_ip_total_len = IPV4_MIN_HEADER_LEN + udp_len;
    if full_ip_total_len > u16::MAX as usize {
        return None;
    }

    let min_l2_frame = ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN + 8;
    if max_l2_frame_len < min_l2_frame || out.len() < min_l2_frame {
        return None;
    }

    let single_l2_len = ETH_HEADER_LEN + full_ip_total_len;
    if single_l2_len <= max_l2_frame_len && out.len() >= single_l2_len {
        let frame_len = encode_udp_ipv4_frame(
            out, dst_mac, src_mac, src_ip, dst_ip, src_port, dst_port, tos, ttl, ip_id, payload,
        )?;
        return if on_frame(&out[..frame_len]) {
            Some(1)
        } else {
            None
        };
    }

    let max_frame = out.len().min(max_l2_frame_len);
    let max_frag_ip_payload = (max_frame - ETH_HEADER_LEN - IPV4_MIN_HEADER_LEN) & !7;
    if max_frag_ip_payload < 8 {
        return None;
    }

    let mut udp_hdr = [0u8; UDP_HEADER_LEN];
    udp_hdr[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp_hdr[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp_hdr[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    let mut sum = udp_ipv4_pseudo_sum(src_ip, dst_ip, udp_len);
    sum = checksum_acc_even(sum, &udp_hdr);
    sum = checksum_acc_even(sum, payload);
    let mut u_csum = finish_checksum(sum);
    if u_csum == 0 {
        u_csum = 0xFFFF;
    }
    udp_hdr[6..8].copy_from_slice(&u_csum.to_be_bytes());

    out[0..6].copy_from_slice(&dst_mac);
    out[6..12].copy_from_slice(&src_mac);
    out[12..14].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());

    let mut frag_count = 0usize;
    let mut frag_offset = 0usize;
    while frag_offset < udp_len {
        let remaining = udp_len - frag_offset;
        let is_last = remaining <= max_frag_ip_payload;
        let frag_data_len = if is_last {
            remaining
        } else {
            max_frag_ip_payload
        };
        let frag_ip_total_len = IPV4_MIN_HEADER_LEN + frag_data_len;
        let frag_frame_len = ETH_HEADER_LEN + frag_ip_total_len;

        let flags_frag = (((frag_offset / 8) as u16) & IPV4_FRAG_OFFSET_MASK)
            | if is_last { 0 } else { IPV4_FLAG_MF };
        {
            let ip = &mut out[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN];
            ip[0] = 0x45;
            ip[1] = tos;
            ip[2..4].copy_from_slice(&(frag_ip_total_len as u16).to_be_bytes());
            ip[4..6].copy_from_slice(&ip_id.to_be_bytes());
            ip[6..8].copy_from_slice(&flags_frag.to_be_bytes());
            ip[8] = ttl;
            ip[9] = IP_PROTO_UDP;
            ip[10] = 0;
            ip[11] = 0;
            ip[12..16].copy_from_slice(&src_ip.octets());
            ip[16..20].copy_from_slice(&dst_ip.octets());
            let ip_csum = internet_checksum(&ip[..IPV4_MIN_HEADER_LEN]);
            ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        }

        let dst_off = ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN;
        let mut copied = 0usize;
        if frag_offset < UDP_HEADER_LEN {
            let hdr_take = (UDP_HEADER_LEN - frag_offset).min(frag_data_len);
            out[dst_off..dst_off + hdr_take]
                .copy_from_slice(&udp_hdr[frag_offset..frag_offset + hdr_take]);
            copied = hdr_take;
        }
        if copied < frag_data_len {
            let payload_off = (frag_offset + copied) - UDP_HEADER_LEN;
            let payload_take = frag_data_len - copied;
            out[dst_off + copied..dst_off + frag_data_len]
                .copy_from_slice(&payload[payload_off..payload_off + payload_take]);
        }

        if !on_frame(&out[..frag_frame_len]) {
            return None;
        }
        frag_count += 1;
        frag_offset += frag_data_len;
    }

    Some(frag_count)
}

pub const REASSEMBLER_MAX_SLOTS: usize = 32;
pub const REASSEMBLER_MAX_PAYLOAD: usize = MAX_JUMBO_PAYLOAD + UDP_HEADER_LEN;
const REASSEMBLE_TIMEOUT_NS: i64 = 5_000_000_000;
const REASSEMBLER_BITMAP_WORDS: usize = 19; // 19 * 64 * 8 = 9728 > REASSEMBLER_MAX_PAYLOAD

struct FragSlot {
    in_use: bool,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    ip_id: u16,
    protocol: u8,
    created_ns: i64,
    total_len: Option<usize>,
    blocks: [u64; REASSEMBLER_BITMAP_WORDS],
    buf: Box<[u8]>,
}

impl FragSlot {
    fn new() -> Self {
        Self {
            in_use: false,
            src_ip: Ipv4Addr::UNSPECIFIED,
            dst_ip: Ipv4Addr::UNSPECIFIED,
            ip_id: 0,
            protocol: 0,
            created_ns: 0,
            total_len: None,
            blocks: [0u64; REASSEMBLER_BITMAP_WORDS],
            buf: vec![0u8; REASSEMBLER_MAX_PAYLOAD].into_boxed_slice(),
        }
    }

    fn reset(&mut self) {
        self.in_use = false;
        self.total_len = None;
        self.blocks.fill(0);
    }

    #[inline]
    fn has_overlap(&self, start_byte: usize, end_byte: usize) -> bool {
        let start_blk = start_byte / 8;
        let end_blk = end_byte.div_ceil(8);
        for b in start_blk..end_blk {
            let word = b / 64;
            let bit = b % 64;
            if word < REASSEMBLER_BITMAP_WORDS && (self.blocks[word] & (1u64 << bit)) != 0 {
                return true;
            }
        }
        false
    }

    #[inline]
    fn all_marked(&self, start_byte: usize, end_byte: usize) -> bool {
        let start_blk = start_byte / 8;
        let end_blk = end_byte.div_ceil(8);
        for b in start_blk..end_blk {
            let word = b / 64;
            let bit = b % 64;
            if word >= REASSEMBLER_BITMAP_WORDS || (self.blocks[word] & (1u64 << bit)) == 0 {
                return false;
            }
        }
        start_blk < end_blk
    }

    #[inline]
    fn has_blocks_at_or_after(&self, start_blk: usize) -> bool {
        let max_blk = REASSEMBLER_BITMAP_WORDS * 64;
        for b in start_blk..max_blk {
            let word = b / 64;
            let bit = b % 64;
            if (self.blocks[word] & (1u64 << bit)) != 0 {
                return true;
            }
        }
        false
    }

    #[inline]
    fn mark_range(&mut self, start_byte: usize, end_byte: usize) {
        let start_blk = start_byte / 8;
        let end_blk = end_byte.div_ceil(8);
        for b in start_blk..end_blk {
            let word = b / 64;
            let bit = b % 64;
            if word < REASSEMBLER_BITMAP_WORDS {
                self.blocks[word] |= 1u64 << bit;
            }
        }
    }

    #[inline]
    fn is_complete(&self, total_bytes: usize) -> bool {
        let total_blks = total_bytes.div_ceil(8);
        for b in 0..total_blks {
            let word = b / 64;
            let bit = b % 64;
            if word >= REASSEMBLER_BITMAP_WORDS || (self.blocks[word] & (1u64 << bit)) == 0 {
                return false;
            }
        }
        total_blks > 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReassembleOutcome {
    Pending,
    Complete(usize),
    Exceeded,
}

/// Fixed-slot allocation-free IPv4 fragment reassembler (`88` drop / `90` fragmented).
pub struct Ipv4Reassembler {
    slots: Vec<FragSlot>,
    completed_scratch: Box<[u8]>,
}

impl Default for Ipv4Reassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl Ipv4Reassembler {
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(REASSEMBLER_MAX_SLOTS);
        for _ in 0..REASSEMBLER_MAX_SLOTS {
            slots.push(FragSlot::new());
        }
        Self {
            slots,
            completed_scratch: vec![0u8; REASSEMBLER_MAX_PAYLOAD].into_boxed_slice(),
        }
    }

    pub fn expire_timeouts(&mut self, now_ns: i64) -> usize {
        let mut expired = 0usize;
        for slot in &mut self.slots {
            if slot.in_use && now_ns.saturating_sub(slot.created_ns) > REASSEMBLE_TIMEOUT_NS {
                slot.reset();
                expired += 1;
            }
        }
        expired
    }

    pub fn ingest(&mut self, hdr: &Ipv4Header, frag_payload: &[u8], now_ns: i64) -> ReassembleOutcome {
        let Some(end) = hdr.frag_offset_bytes.checked_add(frag_payload.len()) else {
            return ReassembleOutcome::Exceeded;
        };
        if end > REASSEMBLER_MAX_PAYLOAD
            || frag_payload.is_empty()
            || !hdr.frag_offset_bytes.is_multiple_of(8)
        {
            return ReassembleOutcome::Exceeded;
        }
        if hdr.more_fragments && !frag_payload.len().is_multiple_of(8) {
            return ReassembleOutcome::Exceeded;
        }

        let mut existing = None;
        let mut free_idx = None;
        for (i, slot) in self.slots.iter().enumerate() {
            if slot.in_use {
                if slot.src_ip == hdr.src_ip
                    && slot.dst_ip == hdr.dst_ip
                    && slot.ip_id == hdr.identification
                    && slot.protocol == hdr.protocol
                {
                    existing = Some(i);
                    break;
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }

        if existing.is_none() && free_idx.is_none() {
            self.expire_timeouts(now_ns);
            for (i, slot) in self.slots.iter().enumerate() {
                if !slot.in_use {
                    free_idx = Some(i);
                    break;
                }
            }
        }

        let idx = match existing.or(free_idx) {
            Some(i) => i,
            None => return ReassembleOutcome::Exceeded,
        };

        let slot = &mut self.slots[idx];
        if !slot.in_use {
            slot.in_use = true;
            slot.src_ip = hdr.src_ip;
            slot.dst_ip = hdr.dst_ip;
            slot.ip_id = hdr.identification;
            slot.protocol = hdr.protocol;
            slot.created_ns = now_ns;
            slot.total_len = None;
            slot.blocks.fill(0);
        }

        if slot.has_overlap(hdr.frag_offset_bytes, end) {
            let mf_matches = if !hdr.more_fragments {
                slot.total_len == Some(end)
            } else {
                !matches!(slot.total_len, Some(total) if end >= total)
            };
            if mf_matches
                && slot.all_marked(hdr.frag_offset_bytes, end)
                && slot.buf[hdr.frag_offset_bytes..end] == *frag_payload
            {
                return ReassembleOutcome::Pending;
            }
            slot.reset();
            return ReassembleOutcome::Exceeded;
        }
        if !hdr.more_fragments {
            if slot.total_len.is_some() || slot.has_blocks_at_or_after(end.div_ceil(8)) {
                slot.reset();
                return ReassembleOutcome::Exceeded;
            }
            slot.total_len = Some(end);
        } else if let Some(total) = slot.total_len {
            if end >= total {
                slot.reset();
                return ReassembleOutcome::Exceeded;
            }
        }

        slot.buf[hdr.frag_offset_bytes..end].copy_from_slice(frag_payload);
        let padded_end = ((end + 7) & !7).min(REASSEMBLER_MAX_PAYLOAD);
        if padded_end > end {
            slot.buf[end..padded_end].fill(0);
        }
        slot.mark_range(hdr.frag_offset_bytes, end);

        if let Some(total) = slot.total_len {
            if slot.is_complete(total) {
                self.completed_scratch[..total].copy_from_slice(&slot.buf[..total]);
                slot.reset();
                return ReassembleOutcome::Complete(total);
            }
        }

        ReassembleOutcome::Pending
    }

    #[inline]
    pub fn completed_payload(&self, len: usize) -> &[u8] {
        &self.completed_scratch[..len]
    }
}

/// Verifies a non-zero UDP IPv4 pseudo-header checksum directly over the wire slice without copy.
#[inline]
pub fn verify_udp_checksum(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    udp_slice: &[u8],
    expected: u16,
) -> bool {
    if udp_slice.len() < UDP_HEADER_LEN || udp_slice.len() > MAX_FRAME_LEN {
        return false;
    }
    let mut sum = udp_ipv4_pseudo_sum(src_ip, dst_ip, udp_slice.len());
    // Bytes 0..6 (even), skip checksum bytes 6..8 (treated as zero), then bytes 8.. (even).
    sum = checksum_acc_even(sum, &udp_slice[..6]);
    sum = checksum_acc_even(sum, &udp_slice[UDP_HEADER_LEN..]);
    let raw_csum = finish_checksum(sum);
    let calc = if raw_csum == 0 { 0xFFFF } else { raw_csum };
    calc == expected
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticMacOverride {
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
}

pub fn parse_mac(raw: &str) -> aeron_common::error::Result<[u8; 6]> {
    let parts: Vec<&str> = raw.trim().split(':').collect();
    if parts.len() != 6 {
        return Err(aeron_common::error::AeronError::Configuration(format!(
            "invalid MAC address '{raw}' (expected aa:bb:cc:dd:ee:ff)"
        )));
    }
    let mut mac = [0u8; 6];
    for (idx, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return Err(aeron_common::error::AeronError::Configuration(format!(
                "invalid MAC octet '{part}' in '{raw}'"
            )));
        }
        mac[idx] = u8::from_str_radix(part, 16).map_err(|_| {
            aeron_common::error::AeronError::Configuration(format!(
                "invalid hex octet in MAC '{raw}'"
            ))
        })?;
    }
    Ok(mac)
}

pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn parse_mac_overrides(
    key: &str,
    raw: &str,
) -> aeron_common::error::Result<Vec<StaticMacOverride>> {
    let mut overrides = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (ip_s, mac_s) = entry.split_once('=').ok_or_else(|| {
            aeron_common::error::AeronError::Configuration(format!(
                "invalid {key} entry '{entry}' (expected ip=aa:bb:cc:dd:ee:ff)"
            ))
        })?;
        let ip: Ipv4Addr = ip_s.trim().parse().map_err(|_| {
            aeron_common::error::AeronError::Configuration(format!(
                "invalid IPv4 in {key}: '{ip_s}'"
            ))
        })?;
        let mac = parse_mac(mac_s)?;
        overrides.push(StaticMacOverride { ip, mac });
    }
    Ok(overrides)
}

/// Drops Unix group/user privileges after privileged NIC initialization completes.
#[inline]
pub fn is_valid_unicast_mac(mac: &[u8; 6]) -> bool {
    *mac != [0u8; 6] && (mac[0] & 1) == 0
}

#[inline]
pub fn is_valid_arp_peer_ip(ip: Ipv4Addr, self_ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && ip != self_ip
}

#[cfg(unix)]
fn lookup_group_gid_reentrant(name: &str, provider: &str) -> aeron_common::error::Result<libc::gid_t> {
    let c_group = std::ffi::CString::new(name).map_err(|_| {
        aeron_common::error::AeronError::Configuration(format!("invalid {provider} group name"))
    })?;
    let mut cap = 1024usize;
    loop {
        let mut buf = vec![0 as libc::c_char; cap];
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut res: *mut libc::group = std::ptr::null_mut();
        let rc = unsafe {
            libc::getgrnam_r(c_group.as_ptr(), &mut grp, buf.as_mut_ptr(), buf.len(), &mut res)
        };
        if rc == 0 {
            if res.is_null() {
                return Err(aeron_common::error::AeronError::Configuration(format!(
                    "{provider} group '{name}' not found"
                )));
            }
            return Ok(grp.gr_gid);
        }
        if rc == libc::ERANGE && cap < 65_536 {
            cap *= 2;
            continue;
        }
        return Err(aeron_common::error::AeronError::Configuration(format!(
            "failed to look up {provider} group '{name}': {}",
            std::io::Error::from_raw_os_error(rc)
        )));
    }
}

#[cfg(unix)]
fn lookup_user_ids_reentrant(
    name: &str,
    provider: &str,
) -> aeron_common::error::Result<(libc::uid_t, libc::gid_t)> {
    let c_user = std::ffi::CString::new(name).map_err(|_| {
        aeron_common::error::AeronError::Configuration(format!("invalid {provider} user name"))
    })?;
    let mut cap = 1024usize;
    loop {
        let mut buf = vec![0 as libc::c_char; cap];
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwnam_r(c_user.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut res)
        };
        if rc == 0 {
            if res.is_null() {
                return Err(aeron_common::error::AeronError::Configuration(format!(
                    "{provider} user '{name}' not found"
                )));
            }
            return Ok((pwd.pw_uid, pwd.pw_gid));
        }
        if rc == libc::ERANGE && cap < 65_536 {
            cap *= 2;
            continue;
        }
        return Err(aeron_common::error::AeronError::Configuration(format!(
            "failed to look up {provider} user '{name}': {}",
            std::io::Error::from_raw_os_error(rc)
        )));
    }
}

pub fn drop_unix_privileges(
    user: Option<&str>,
    group: Option<&str>,
    provider: &str,
) -> aeron_common::error::Result<()> {
    #[cfg(unix)]
    {
        if group.is_none() && user.is_none() {
            return Ok(());
        }
        let user_ids = user
            .map(|u| lookup_user_ids_reentrant(u, provider))
            .transpose()?;
        let explicit_gid = group
            .map(|g| lookup_group_gid_reentrant(g, provider))
            .transpose()?;
        let target_gid = explicit_gid.or_else(|| user_ids.map(|(_, gid)| gid));

        if unsafe { libc::geteuid() } == 0 {
            #[cfg(not(target_os = "macos"))]
            if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
                return Err(aeron_common::error::AeronError::Configuration(format!(
                    "failed to clear supplementary groups for {provider}: {}",
                    std::io::Error::last_os_error()
                )));
            }
            #[cfg(target_os = "macos")]
            {
                // macOS `setgroups` only accepts `ngroups == 0` with valid pointer/null under root
                let _ = unsafe { libc::setgroups(0, std::ptr::null()) };
            }
        }

        if let Some(gid) = target_gid {
            if unsafe { libc::setgid(gid) } != 0 {
                return Err(aeron_common::error::AeronError::Configuration(format!(
                    "failed to drop {provider} group to gid {gid}: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }
        if let Some((uid, _)) = user_ids {
            if unsafe { libc::setuid(uid) } != 0 {
                return Err(aeron_common::error::AeronError::Configuration(format!(
                    "failed to drop {provider} user to uid {uid}: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        if group.is_some() || user.is_some() {
            return Err(aeron_common::error::AeronError::Configuration(
                "privilege drop is only supported on unix platforms".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(any(feature = "dpdk", feature = "efvi"))]
pub(crate) const PENDING_ARP_CAP: usize = 16;

#[cfg(any(feature = "dpdk", feature = "efvi"))]
pub(crate) struct PendingArpReplyQueue {
    slots: [(u8, [u8; 64]); PENDING_ARP_CAP],
    head: usize,
    len: usize,
}

#[cfg(any(feature = "dpdk", feature = "efvi"))]
impl PendingArpReplyQueue {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [(0, [0u8; 64]); PENDING_ARP_CAP],
            head: 0,
            len: 0,
        }
    }

    #[inline]
    pub(crate) fn push(&mut self, frame: &[u8]) {
        if frame.len() > 64 || self.len >= PENDING_ARP_CAP {
            return;
        }
        let idx = (self.head + self.len) % PENDING_ARP_CAP;
        self.slots[idx].0 = frame.len() as u8;
        self.slots[idx].1[..frame.len()].copy_from_slice(frame);
        self.len += 1;
    }

    #[inline]
    pub(crate) fn drain_into(&mut self, out: &mut [(u8, [u8; 64]); PENDING_ARP_CAP]) -> usize {
        let count = self.len;
        for out_slot in out.iter_mut().take(count) {
            *out_slot = self.slots[self.head];
            self.head = (self.head + 1) % PENDING_ARP_CAP;
        }
        self.len = 0;
        self.head = 0;
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_hdr(frag_offset_bytes: usize, more_fragments: bool, id: u16) -> Ipv4Header {
        Ipv4Header {
            ihl_bytes: 20,
            tos: 0,
            total_len: 20,
            identification: id,
            more_fragments,
            frag_offset_bytes,
            ttl: 64,
            protocol: IP_PROTO_UDP,
            src_ip: Ipv4Addr::new(10, 0, 0, 1),
            dst_ip: Ipv4Addr::new(10, 0, 0, 2),
        }
    }

    #[test]
    fn reassembler_rejects_overlap_stale_tail_and_zeros_padding() {
        let mut reasm = Ipv4Reassembler::new();
        // Seed slot 0 with non-zero stale tail bytes beyond total_len
        reasm.slots[0].buf[..32].fill(0xDE);

        // First fragment: 8 bytes at [0..8)
        assert_eq!(
            reasm.ingest(&test_hdr(0, true, 7), &[1u8; 8], 100),
            ReassembleOutcome::Pending
        );
        // Exact duplicate of [0..8) must remain idempotent Pending
        assert_eq!(
            reasm.ingest(&test_hdr(0, true, 7), &[1u8; 8], 100),
            ReassembleOutcome::Pending
        );
        assert!(reasm.slots[0].in_use);
        // Overlapping fragment [0..8) with differing bytes must reset the slot per RFC 5722
        assert_eq!(
            reasm.ingest(&test_hdr(0, true, 7), &[2u8; 8], 101),
            ReassembleOutcome::Exceeded
        );
        assert!(!reasm.slots[0].in_use);

        // Partial overlap ([0..16) then [8..24)) must be rejected and reset the slot
        assert_eq!(
            reasm.ingest(&test_hdr(0, true, 10), &[0u8; 16], 150),
            ReassembleOutcome::Pending
        );
        assert_eq!(
            reasm.ingest(&test_hdr(8, true, 10), &[0u8; 16], 151),
            ReassembleOutcome::Exceeded
        );
        assert!(!reasm.slots[0].in_use);

        // Conflicting MF flag on identical bytes ([0..8) MF=true then MF=false) is rejected
        assert_eq!(
            reasm.ingest(&test_hdr(0, true, 11), &[7u8; 8], 160),
            ReassembleOutcome::Pending
        );
        assert_eq!(
            reasm.ingest(&test_hdr(0, false, 11), &[7u8; 8], 161),
            ReassembleOutcome::Exceeded
        );
        assert!(!reasm.slots[0].in_use);

        // Tail length mismatch on MF=false ([8..11) then [8..13) with zero-padded tail) is rejected
        assert_eq!(
            reasm.ingest(&test_hdr(8, false, 12), &[9u8; 3], 170),
            ReassembleOutcome::Pending
        );
        assert_eq!(
            reasm.ingest(&test_hdr(8, false, 12), &[9, 9, 9, 0, 0], 171),
            ReassembleOutcome::Exceeded
        );
        assert!(!reasm.slots[0].in_use);

        // Stale tail past MF=false total_len must be rejected
        assert_eq!(
            reasm.ingest(&test_hdr(0, true, 8), &[3u8; 8], 200),
            ReassembleOutcome::Pending
        );
        assert_eq!(
            reasm.ingest(&test_hdr(8, false, 8), &[4u8; 3], 201),
            ReassembleOutcome::Complete(11)
        );
        // Trailing bytes [11..16) in the slot were zeroed
        assert!(reasm.slots[0].buf[11..16].iter().all(|&b| b == 0));

        // Conflicting second MF=false after higher offset fragment is rejected
        assert_eq!(
            reasm.ingest(&test_hdr(16, true, 9), &[5u8; 8], 300),
            ReassembleOutcome::Pending
        );
        assert_eq!(
            reasm.ingest(&test_hdr(8, false, 9), &[6u8; 4], 301),
            ReassembleOutcome::Exceeded
        );

        // MF=true with non-8-byte-aligned payload is rejected immediately
        assert_eq!(
            reasm.ingest(&test_hdr(0, true, 13), &[1u8; 7], 310),
            ReassembleOutcome::Exceeded
        );

        // MF=true ending at or past total_len (end >= total) after MF=false resets slot
        assert_eq!(
            reasm.ingest(&test_hdr(8, false, 14), &[4u8; 4], 320),
            ReassembleOutcome::Pending
        );
        assert_eq!(
            reasm.ingest(&test_hdr(16, true, 14), &[3u8; 8], 321),
            ReassembleOutcome::Exceeded
        );
        assert!(!reasm.slots[0].in_use);
    }

    #[test]
    fn tx_ipv4_fragmentation_roundtrips_through_reassembler() {
        let mut payload = vec![0u8; 8192];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 37) ^ (i >> 3)) as u8;
        }
        let mut scratch = vec![0u8; 2048];
        let mut frames = Vec::<Vec<u8>>::new();
        let src_ip = Ipv4Addr::new(10, 0, 1, 1);
        let dst_ip = Ipv4Addr::new(10, 0, 1, 2);
        let frags = encode_udp_ipv4_fragments(
            &mut scratch,
            1514,
            [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
            [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            src_ip,
            dst_ip,
            40123,
            40124,
            0,
            64,
            0x1234,
            &payload,
            |frame| {
                assert!(frame.len() <= 1514);
                frames.push(frame.to_vec());
                true
            },
        )
        .expect("fragmentation should succeed");
        assert_eq!(frags, 6);

        let mut reasm = Ipv4Reassembler::new();
        let mut completed: Option<Vec<u8>> = None;
        for (idx, frame) in frames.iter().enumerate() {
            let eth = parse_eth_header(frame).expect("eth header");
            assert_eq!(eth.ether_type, ETH_TYPE_IPV4);
            let ip_pkt = &frame[ETH_HEADER_LEN..];
            let hdr = parse_ipv4_header(ip_pkt).expect("ipv4 header");
            let frag_payload = &ip_pkt[hdr.ihl_bytes..hdr.total_len];
            match reasm.ingest(&hdr, frag_payload, 1_000 + idx as i64) {
                ReassembleOutcome::Pending => assert!(idx + 1 < frames.len()),
                ReassembleOutcome::Complete(total_len) => {
                    let udp_buf = reasm.completed_payload(total_len);
                    let (udp_hdr, app_payload) = parse_udp_header(udp_buf).expect("udp header");
                    assert_eq!(udp_hdr.src_port, 40123);
                    assert_eq!(udp_hdr.dst_port, 40124);
                    let saved = u16::from_be_bytes([udp_buf[6], udp_buf[7]]);
                    assert!(verify_udp_checksum(src_ip, dst_ip, udp_buf, saved));
                    completed = Some(app_payload.to_vec());
                }
                other => panic!("unexpected reassembly outcome: {other:?}"),
            }
        }
        assert_eq!(completed.as_deref(), Some(payload.as_slice()));
    }
}

