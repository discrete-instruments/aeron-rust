use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use aeron_driver::transport::dpdk::packet::{
    parse_eth_header, parse_ipv4_header, ETH_TYPE_IPV4, IP_PROTO_ICMP,
};
use aeron_driver::transport::dpdk::{
    encode_icmp_echo_frame, parse_mac, DpdkPort, MockLoopbackPmd, RxPacketSlot,
};

fn print_usage() {
    println!(
        "dpdk_ping_raw (aeron-rust {})\n\
         Usage: dpdk_ping_raw [--] [-s] [-l <ip:port>] [-r <ip:port>] [-m <mac>] [--target <ipv4>] [--src <ipv4>] [--count <n>] [--port <id>] [--mock] [--help] [--version]",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--") {
        args.remove(0);
    }
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return;
    }
    if args.iter().any(|a| a == "-v" || a == "--version") {
        println!("dpdk_ping_raw {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    let mut target_ip: Option<Ipv4Addr> = None;
    let mut src_ip = Ipv4Addr::new(10, 0, 0, 1);
    let mut count = 3usize;
    let mut port_id = 0u16;
    let mut use_mock = false;
    let mut _is_sender = false;
    let mut dst_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let src_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-s" => {
                _is_sender = true;
                i += 1;
            }
            "-l" if i + 1 < args.len() => {
                if let Ok(addr) = args[i + 1].parse::<SocketAddrV4>() {
                    src_ip = *addr.ip();
                } else if let Ok(ip) = args[i + 1].parse::<Ipv4Addr>() {
                    src_ip = ip;
                }
                i += 2;
            }
            "-r" if i + 1 < args.len() => {
                if let Ok(addr) = args[i + 1].parse::<SocketAddrV4>() {
                    target_ip = Some(*addr.ip());
                } else if let Ok(ip) = args[i + 1].parse::<Ipv4Addr>() {
                    target_ip = Some(ip);
                }
                i += 2;
            }
            "-m" if i + 1 < args.len() => {
                dst_mac = parse_mac(&args[i + 1]).unwrap_or(dst_mac);
                i += 2;
            }
            "--target" if i + 1 < args.len() => {
                target_ip = args[i + 1].parse().ok();
                i += 2;
            }
            "--src" if i + 1 < args.len() => {
                src_ip = args[i + 1].parse().unwrap_or(src_ip);
                i += 2;
            }
            "--count" if i + 1 < args.len() => {
                count = args[i + 1].parse().unwrap_or(count).max(1);
                i += 2;
            }
            "--port" if i + 1 < args.len() => {
                port_id = args[i + 1].parse().unwrap_or(port_id);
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

    let Some(target) = target_ip else {
        eprintln!("dpdk_ping_raw: missing required target (--target <ipv4> or -r <ip:port>)");
        print_usage();
        std::process::exit(2);
    };

    if !use_mock && !cfg!(all(target_os = "linux", feature = "dpdk-sys")) {
        eprintln!("dpdk_ping_raw: live NIC PMD requires Linux with --features dpdk-sys (pass --mock for loopback probe)");
        std::process::exit(1);
    }

    let pmd = MockLoopbackPmd::new(port_id, src_mac, 1500);
    let mut frame_buf = [0u8; 256];
    let mut slots = [RxPacketSlot::new(), RxPacketSlot::new()];
    let mut received = 0usize;

    for seq in 1..=count as u16 {
        let start = Instant::now();
        let len = encode_icmp_echo_frame(
            &mut frame_buf,
            dst_mac,
            src_mac,
            src_ip,
            target,
            8,
            0x4152,
            seq,
            b"aeron-dpdk-ping",
        )
        .expect("icmp encode");
        if pmd.tx_burst(0, &[&frame_buf[..len]]) > 0 {
            let n = pmd.rx_burst(0, &mut slots);
            for slot in slots.iter().take(n) {
                let f = slot.as_slice();
                if let Some(eth) = parse_eth_header(f) {
                    if eth.ether_type == ETH_TYPE_IPV4 {
                        if let Ok(ip) = parse_ipv4_header(&f[14..]) {
                            if ip.protocol == IP_PROTO_ICMP {
                                received += 1;
                                println!(
                                    "icmp seq={seq} from={} bytes={} rtt={:.3}ms",
                                    ip.src_ip,
                                    ip.total_len,
                                    start.elapsed().as_secs_f64() * 1000.0
                                );
                            }
                        }
                    }
                }
            }
        }
        if seq < count as u16 {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    if received == 0 {
        std::process::exit(1);
    }
}
