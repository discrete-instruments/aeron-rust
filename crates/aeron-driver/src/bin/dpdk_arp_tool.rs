use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use aeron_common::clock::NanoClock;
use aeron_driver::transport::dpdk::{
    format_mac, parse_mac, ArpTable, DpdkPort, MockLoopbackPmd, RxPacketSlot,
};
use aeron_driver::transport::dpdk::packet::{parse_arp_payload, parse_eth_header, ETH_TYPE_ARP};

fn print_usage() {
    println!(
        "dpdk_arp_tool (aeron-rust {})\n\
         Usage: dpdk_arp_tool [--target <ipv4>] [--src <ipv4>] [--gateway <ipv4>] [--mask <ipv4>] [--port <id>] [--timeout-ms <ms>] [--mock] [--help] [--version]",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return;
    }
    if args.iter().any(|a| a == "-v" || a == "--version") {
        println!("dpdk_arp_tool {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    let mut target_ip: Option<Ipv4Addr> = None;
    let mut src_ip = Ipv4Addr::new(10, 0, 0, 1);
    let mut gateway_ip: Option<Ipv4Addr> = None;
    let mut subnet_mask = Ipv4Addr::new(255, 255, 255, 0);
    let mut port_id = 0u16;
    let mut timeout_ms = 2000u64;
    let mut use_mock = false;
    let mut src_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" if i + 1 < args.len() => {
                target_ip = args[i + 1].parse().ok();
                i += 2;
            }
            "--src" if i + 1 < args.len() => {
                src_ip = args[i + 1].parse().unwrap_or(src_ip);
                i += 2;
            }
            "--gateway" if i + 1 < args.len() => {
                gateway_ip = args[i + 1].parse().ok();
                i += 2;
            }
            "--mask" if i + 1 < args.len() => {
                subnet_mask = args[i + 1].parse().unwrap_or(subnet_mask);
                i += 2;
            }
            "--src-mac" if i + 1 < args.len() => {
                src_mac = parse_mac(&args[i + 1]).unwrap_or(src_mac);
                i += 2;
            }
            "--port" if i + 1 < args.len() => {
                port_id = args[i + 1].parse().unwrap_or(port_id);
                i += 2;
            }
            "--timeout-ms" if i + 1 < args.len() => {
                timeout_ms = args[i + 1].parse().unwrap_or(timeout_ms);
                i += 2;
            }
            "--mock" => {
                use_mock = true;
                i += 1;
            }
            other => {
                eprintln!("dpdk_arp_tool: unknown or incomplete argument '{other}'");
                std::process::exit(2);
            }
        }
    }

    let Some(target) = target_ip else {
        eprintln!("dpdk_arp_tool: missing required --target <ipv4>");
        print_usage();
        std::process::exit(2);
    };

    if !use_mock && !cfg!(all(target_os = "linux", feature = "dpdk-sys")) {
        eprintln!("dpdk_arp_tool: live NIC PMD requires Linux with --features dpdk-sys (pass --mock for loopback probe)");
        std::process::exit(1);
    }

    let pmd = MockLoopbackPmd::new(port_id, src_mac, 1500);
    let responder_ip = gateway_ip.unwrap_or(target);
    pmd.set_gateway_arp_responder(responder_ip, [0x02, 0x00, 0x00, 0x00, 0x00, 0xFE]);

    let mut table = ArpTable::new(
        src_ip,
        gateway_ip,
        subnet_mask,
        src_mac,
        timeout_ms,
        &[],
        None,
        None,
        None,
    );
    let mut scratch = [0u8; 128];
    let mut slots = [RxPacketSlot::new(), RxPacketSlot::new(), RxPacketSlot::new(), RxPacketSlot::new()];

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut resolved = None;
    while Instant::now() < deadline {
        let now_ns = aeron_common::clock::SystemNanoClock.nano_time();
        if let Some(mac) = table.resolve_or_request(target, now_ns, &pmd, &mut scratch) {
            resolved = Some(mac);
            break;
        }
        let n = pmd.rx_burst(0, &mut slots);
        for slot in slots.iter().take(n) {
            let f = slot.as_slice();
            if let Some(eth) = parse_eth_header(f) {
                if eth.ether_type == ETH_TYPE_ARP {
                    if let Some(arp) = parse_arp_payload(&f[14..]) {
                        table.on_arp_packet(arp, now_ns, &pmd, &mut scratch);
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    match resolved {
        Some(mac) => {
            println!("{} -> {}", target, format_mac(mac));
        }
        None => {
            eprintln!("dpdk_arp_tool: ARP resolution timed out for {target}");
            std::process::exit(1);
        }
    }
}
