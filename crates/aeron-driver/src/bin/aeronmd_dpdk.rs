use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aeron_common::properties::PropertyStore;
use aeron_driver::context::Context;
use aeron_driver::media_driver::MediaDriver;
use aeron_driver::transport::dpdk::{parse_dpdk_cli_args, DpdkConfig};

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match parse_dpdk_cli_args(&raw_args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("aeronmd_dpdk: {e}");
            eprintln!("usage: aeronmd_dpdk [<EAL args> --] [-h|--help] [-v|--version] [-Dkey=value ...] [aeron.properties ...]");
            std::process::exit(2);
        }
    };

    if parsed.show_help {
        println!(
            "usage: aeronmd_dpdk [<EAL args> --] [-h|--help] [-v|--version] [-Dkey=value ...] [aeron.properties ...]"
        );
        return;
    }

    if parsed.show_version {
        println!(
            "aeronmd_dpdk (aeron-rust {}) dpdk-transport=enabled dpdk-sys={}",
            env!("CARGO_PKG_VERSION"),
            cfg!(all(target_os = "linux", feature = "dpdk-sys"))
        );
        return;
    }

    let (props, positional) = match PropertyStore::from_cli_args(parsed.aeron_args.clone()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("aeronmd_dpdk failed to load properties: {e}");
            std::process::exit(2);
        }
    };
    if !positional.is_empty() {
        eprintln!(
            "aeronmd_dpdk: unrecognized positional arguments: {}",
            positional.join(" ")
        );
        std::process::exit(2);
    }

    let mut ctx = match Context::from_property_store(&props) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("aeronmd_dpdk invalid Aeron context: {e}");
            std::process::exit(2);
        }
    };

    let mut dpdk_cfg = match ctx.dpdk_config() {
        Some(c) => c.clone(),
        None => match DpdkConfig::from_env() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("aeronmd_dpdk invalid DPDK environment config: {e}");
                std::process::exit(2);
            }
        },
    };
    dpdk_cfg.eal_args = parsed.eal_args;
    dpdk_cfg.eal_lcores = parsed.eal_lcores;

    if ctx.default_transport_provider() != "dpdk" {
        ctx = ctx.set_default_transport_provider("dpdk");
    }
    ctx = ctx.set_dpdk_config(dpdk_cfg);

    #[cfg(all(target_os = "linux", feature = "dpdk-sys"))]
    if !ctx.dpdk_config().expect("just set").eal_args.is_empty() {
        if let Err(e) = aeron_driver::transport::dpdk::port::linux_sys::init_eal(
            &ctx.dpdk_config().expect("just set").eal_args,
        ) {
            eprintln!("aeronmd_dpdk EAL init failed: {e}");
            std::process::exit(1);
        }
    }

    let term = Arc::new(AtomicBool::new(false));
    let term_handler = Arc::clone(&term);
    install_signal_handlers(term_handler);

    let mut driver = match MediaDriver::launch(ctx.clone()) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("aeronmd_dpdk startup error: {e}");
            std::process::exit(1);
        }
    };

    if ctx.print_configuration() {
        let dpdk_cfg = ctx.dpdk_config();
        println!(
            "aeron.dir={}\n\
             aeron.threading.mode={:?}\n\
             aeron.conductor.cpu.affinity={:?}\n\
             aeron.sender.cpu.affinity={:?}\n\
             aeron.receiver.cpu.affinity={:?}\n\
             aeron.transport.provider={}",
            driver.aeron_directory_name(),
            ctx.threading_mode(),
            ctx.conductor_cpu_affinity(),
            ctx.sender_cpu_affinity(),
            ctx.receiver_cpu_affinity(),
            ctx.default_transport_provider(),
        );
        if let Some(d) = dpdk_cfg {
            println!(
                "aeron.dpdk.port.id={}\n\
                 aeron.dpdk.local.ipv4.address={}\n\
                 aeron.dpdk.gateway.ipv4.address={:?}\n\
                 aeron.dpdk.mtu={}\n\
                 aeron.dpdk.tx.queue.size={}\n\
                 aeron.dpdk.rx.queue.size={}",
                d.port_id, d.src_ipv4, d.gateway_ipv4, d.mtu, d.tx_queue_size, d.rx_queue_size
            );
        }
    }

    while !term.load(Ordering::Acquire) && !driver.is_terminated() {
        std::thread::sleep(Duration::from_millis(50));
    }

    driver.close();
}

#[cfg(unix)]
fn install_signal_handlers(flag: Arc<AtomicBool>) {
    static TERM_FLAG: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();
    let _ = TERM_FLAG.set(flag);

    extern "C" fn handle_sig(_sig: libc::c_int) {
        if let Some(f) = TERM_FLAG.get() {
            f.store(true, Ordering::Release);
        }
    }

    unsafe {
        libc::signal(libc::SIGINT, handle_sig as *const () as libc::sighandler_t);
        #[cfg(unix)]
        libc::signal(libc::SIGTERM, handle_sig as *const () as libc::sighandler_t);
    }
}

#[cfg(not(unix))]
fn install_signal_handlers(_flag: Arc<AtomicBool>) {}
