use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use aeron_driver::transport::dpdk::packet::{
    internet_checksum, parse_eth_header, parse_ipv4_header, ETH_TYPE_IPV4, IP_PROTO_ICMP,
};
use aeron_driver::transport::dpdk::{
    encode_icmp_echo_frame, parse_mac, DpdkPort, MockDpdkSwitch, RxPacketSlot,
};

#[path = "dpdk_common/mod.rs"]
mod dpdk_common;

use dpdk_common::{handle_common_flags, parse_flag_val};

fn print_usage() {
    println!(
        "dpdk_ping_raw (aeron-rust {})\n\
         Usage: dpdk_ping_raw [--] [-s] [-l <ip:port>] [-r <ip:port>] [-m <mac>] [--target <ipv4>] [--src <ipv4>] [--count <n>] [--port <id>] [--timeout-ms <ms>] [--mock] [--help] [--version]",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_ip_or_sock(raw: &str) -> Result<Ipv4Addr, String> {
    if let Ok(addr) = raw.parse::<SocketAddrV4>() {
        Ok(*addr.ip())
    } else {
        raw.parse::<Ipv4Addr>().map_err(|e| e.to_string())
    }
}

fn parse_icmp_echo(
    frame: &[u8],
    expected_type: u8,
    expected_ident: u16,
    expected_seq: u16,
) -> Option<(Ipv4Addr, Ipv4Addr, usize, Vec<u8>)> {
    let eth = parse_eth_header(frame)?;
    if eth.ether_type != ETH_TYPE_IPV4 {
        return None;
    }
    let ip_slice = &frame[14..];
    let ip = parse_ipv4_header(ip_slice).ok()?;
    if ip.protocol != IP_PROTO_ICMP || ip.total_len < ip.ihl_bytes + 8 {
        return None;
    }
    let icmp = &ip_slice[ip.ihl_bytes..ip.total_len];
    if internet_checksum(icmp) != 0 {
        return None;
    }
    if icmp[0] != expected_type || icmp[1] != 0 {
        return None;
    }
    let ident = u16::from_be_bytes([icmp[4], icmp[5]]);
    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    if ident != expected_ident || seq != expected_seq {
        return None;
    }
    Some((ip.src_ip, ip.dst_ip, ip.total_len, icmp[8..].to_vec()))
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--") {
        args.remove(0);
    }
    if handle_common_flags(&args, "dpdk_ping_raw", print_usage) {
        return;
    }

    let mut target_ip: Option<Ipv4Addr> = None;
    let mut src_ip = Ipv4Addr::new(10, 0, 0, 1);
    let mut count = 3usize;
    let mut port_id = 0u16;
    let mut timeout_ms = 1000u64;
    let mut use_mock = false;
    let mut is_sender = false;
    let mut dst_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-s" => {
                is_sender = true;
                i += 1;
            }
            "-l" => {
                src_ip = parse_flag_val(&args, i, "dpdk_ping_raw", "-l", parse_ip_or_sock);
                i += 2;
            }
            "-r" => {
                target_ip = Some(parse_flag_val(&args, i, "dpdk_ping_raw", "-r", parse_ip_or_sock));
                i += 2;
            }
            "-m" => {
                dst_mac = parse_flag_val(&args, i, "dpdk_ping_raw", "-m", |s| {
                    parse_mac(s).map_err(|e| e.to_string())
                });
                i += 2;
            }
            "--target" => {
                target_ip = Some(parse_flag_val(&args, i, "dpdk_ping_raw", "--target", |s| {
                    s.parse::<Ipv4Addr>().map_err(|e| e.to_string())
                }));
                i += 2;
            }
            "--src" => {
                src_ip = parse_flag_val(&args, i, "dpdk_ping_raw", "--src", |s| {
                    s.parse::<Ipv4Addr>().map_err(|e| e.to_string())
                });
                i += 2;
            }
            "--count" => {
                count = parse_flag_val(&args, i, "dpdk_ping_raw", "--count", |s| {
                    let v = s.parse::<usize>().map_err(|e| e.to_string())?;
                    if v == 0 || v > u16::MAX as usize {
                        return Err(format!("must be in 1..={}", u16::MAX));
                    }
                    Ok(v)
                });
                i += 2;
            }
            "--port" => {
                port_id = parse_flag_val(&args, i, "dpdk_ping_raw", "--port", |s| {
                    s.parse::<u16>().map_err(|e| e.to_string())
                });
                i += 2;
            }
            "--timeout-ms" => {
                timeout_ms = parse_flag_val(&args, i, "dpdk_ping_raw", "--timeout-ms", |s| {
                    let v = s.parse::<u64>().map_err(|e| e.to_string())?;
                    if v == 0 {
                        return Err("must be > 0".into());
                    }
                    Ok(v)
                });
                i += 2;
            }
            "--mock" => {
                use_mock = true;
                i += 1;
            }
            other => {
                eprintln!("dpdk_ping_raw: unknown or incomplete argument '{other}'");
                std::process::exit(2);
            }
        }
    }

    let target = match target_ip {
        Some(t) => t,
        None if !is_sender && use_mock => Ipv4Addr::new(10, 0, 0, 2),
        None => {
            eprintln!("dpdk_ping_raw: missing required target (--target <ipv4> or -r <ip:port>)");
            print_usage();
            std::process::exit(2);
        }
    };

    if !use_mock {
        eprintln!(
            "dpdk_ping_raw: live NIC PMD is not implemented yet (pass --mock for loopback probe)"
        );
        std::process::exit(1);
    }

    let local_mac = if dst_mac == [0x02, 0x00, 0x00, 0x00, 0x00, 0x01] {
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x02]
    } else {
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x01]
    };
    let switch = MockDpdkSwitch::new();
    let local_port = switch.add_port(port_id, local_mac, 1500);
    let peer_port = switch.add_port(port_id.wrapping_add(1), dst_mac, 1500);

    const ICMP_IDENT: u16 = 0x4152;
    let mut tx_buf = [0u8; 256];
    let mut reply_buf = [0u8; 256];
    let mut local_slots = [RxPacketSlot::new(), RxPacketSlot::new()];
    let mut peer_slots = [RxPacketSlot::new(), RxPacketSlot::new()];
    let mut completed = 0usize;
    let timeout = Duration::from_millis(timeout_ms);

    for seq in 1..=count as u16 {
        let start = Instant::now();
        if is_sender {
            let req_len = encode_icmp_echo_frame(
                &mut tx_buf,
                dst_mac,
                local_mac,
                src_ip,
                target,
                8,
                ICMP_IDENT,
                seq,
                b"aeron-dpdk-ping",
            )
            .expect("icmp encode");
            if local_port.tx_burst(0, &[&tx_buf[..req_len]]) == 0 {
                continue;
            }
            let deadline = Instant::now() + timeout;
            let mut got_reply = false;
            while Instant::now() < deadline && !got_reply {
                let peer_n = peer_port.rx_burst(0, &mut peer_slots);
                for slot in peer_slots.iter().take(peer_n) {
                    if let Some((peer_src_ip, peer_dst_ip, _, payload)) =
                        parse_icmp_echo(slot.as_slice(), 8, ICMP_IDENT, seq)
                    {
                        if let Some(rlen) = encode_icmp_echo_frame(
                            &mut reply_buf,
                            local_mac,
                            dst_mac,
                            peer_dst_ip,
                            peer_src_ip,
                            0,
                            ICMP_IDENT,
                            seq,
                            &payload,
                        ) {
                            let _ = peer_port.tx_burst(0, &[&reply_buf[..rlen]]);
                        }
                    }
                }
                let local_n = local_port.rx_burst(0, &mut local_slots);
                for slot in local_slots.iter().take(local_n) {
                    if let Some((from_ip, _, total_len, _)) =
                        parse_icmp_echo(slot.as_slice(), 0, ICMP_IDENT, seq)
                    {
                        completed += 1;
                        got_reply = true;
                        println!(
                            "icmp seq={seq} from={} bytes={} rtt={:.3}ms",
                            from_ip,
                            total_len,
                            start.elapsed().as_secs_f64() * 1000.0
                        );
                        break;
                    }
                }
                if !got_reply {
                    std::thread::yield_now();
                }
            }
        } else {
            let req_len = encode_icmp_echo_frame(
                &mut tx_buf,
                local_mac,
                dst_mac,
                target,
                src_ip,
                8,
                ICMP_IDENT,
                seq,
                b"aeron-dpdk-ping",
            )
            .expect("icmp encode");
            if peer_port.tx_burst(0, &[&tx_buf[..req_len]]) == 0 {
                continue;
            }
            let deadline = Instant::now() + timeout;
            let mut sent_pong = false;
            while Instant::now() < deadline && !sent_pong {
                let local_n = local_port.rx_burst(0, &mut local_slots);
                for slot in local_slots.iter().take(local_n) {
                    if let Some((peer_src_ip, peer_dst_ip, _, payload)) =
                        parse_icmp_echo(slot.as_slice(), 8, ICMP_IDENT, seq)
                    {
                        if let Some(rlen) = encode_icmp_echo_frame(
                            &mut reply_buf,
                            dst_mac,
                            local_mac,
                            peer_dst_ip,
                            peer_src_ip,
                            0,
                            ICMP_IDENT,
                            seq,
                            &payload,
                        ) {
                            let _ = local_port.tx_burst(0, &[&reply_buf[..rlen]]);
                        }
                    }
                }
                let peer_n = peer_port.rx_burst(0, &mut peer_slots);
                for slot in peer_slots.iter().take(peer_n) {
                    if let Some((_, to_ip, total_len, _)) =
                        parse_icmp_echo(slot.as_slice(), 0, ICMP_IDENT, seq)
                    {
                        completed += 1;
                        sent_pong = true;
                        println!("icmp pong seq={seq} to={} bytes={}", to_ip, total_len);
                        break;
                    }
                }
                if !sent_pong {
                    std::thread::yield_now();
                }
            }
        }
        if seq < count as u16 {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    if completed < count {
        std::process::exit(1);
    }
}
