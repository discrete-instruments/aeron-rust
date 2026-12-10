use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use aeron_common::properties::PropertyStore;
use aeron_selector::{
    SelectorDaemon, SelectorDaemonConfig, SELECTOR_COMMIT, SELECTOR_VERSION_TEXT,
};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Release);
}

fn print_help() {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "aeronsd {SELECTOR_VERSION_TEXT} ({SELECTOR_COMMIT})");
    let _ = writeln!(
        out,
        "Usage: aeronsd [OPTIONS] [-Dkey=value ...] [properties-file ...]"
    );
    let _ = writeln!(out, "Options:");
    let _ = writeln!(out, "  -h, --help                     Show this help message and exit");
    let _ = writeln!(out, "  -v, --version                  Show version and exit");
    let _ = writeln!(out, "  -d, --dir <path>               Aeron directory (aeron.dir)");
    let _ = writeln!(
        out,
        "  -a, --address <ip:port>        Bind address (aeron.selector.address, default 127.0.0.1:0)"
    );
    let _ = writeln!(
        out,
        "  -t, --cycle-threshold-ns <ns>  Cycle threshold in ns (default 1000000000)"
    );
    let _ = writeln!(
        out,
        "  -c, --client-id <id>           Selector daemon clientId (default 1)"
    );
    let _ = out.flush();
}

fn emit_line(line: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn main() {
    unsafe {
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        #[cfg(unix)]
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
    }

    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let mut dir_override: Option<String> = None;
    let mut addr_override: Option<String> = None;
    let mut thresh_override: Option<String> = None;
    let mut client_id_override: Option<String> = None;
    let mut prop_args: Vec<String> = Vec::new();

    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return;
            }
            "-v" | "--version" => {
                emit_line(&format!("aeronsd {SELECTOR_VERSION_TEXT} ({SELECTOR_COMMIT})"));
                return;
            }
            "-d" | "--dir" => {
                i += 1;
                let Some(val) = raw_args.get(i) else {
                    eprintln!("missing value for -d/--dir");
                    std::process::exit(2);
                };
                dir_override = Some(val.clone());
            }
            "-a" | "--address" => {
                i += 1;
                let Some(val) = raw_args.get(i) else {
                    eprintln!("missing value for -a/--address");
                    std::process::exit(2);
                };
                addr_override = Some(val.clone());
            }
            "-t" | "--cycle-threshold-ns" => {
                i += 1;
                let Some(val) = raw_args.get(i) else {
                    eprintln!("missing value for -t/--cycle-threshold-ns");
                    std::process::exit(2);
                };
                thresh_override = Some(val.clone());
            }
            "-c" | "--client-id" => {
                i += 1;
                let Some(val) = raw_args.get(i) else {
                    eprintln!("missing value for -c/--client-id");
                    std::process::exit(2);
                };
                client_id_override = Some(val.clone());
            }
            other => {
                prop_args.push(other.to_string());
            }
        }
        i += 1;
    }

    let (mut store, rest) = match PropertyStore::from_cli_args(&prop_args) {
        Ok(parsed) => parsed,
        Err(e) => {
            eprintln!("Failed to parse properties: {e}");
            std::process::exit(2);
        }
    };
    if !rest.is_empty() {
        eprintln!("Unrecognized arguments: {}", rest.join(" "));
        std::process::exit(2);
    }

    if let Some(d) = dir_override {
        store.set_override("aeron.dir", d);
    }
    if let Some(a) = addr_override {
        store.set_override("aeron.selector.address", a);
    }
    if let Some(t) = thresh_override {
        store.set_override("aeron.selector.cycle.time.threshold", t);
    }
    if let Some(c) = client_id_override {
        store.set_override("aeron.selector.client.id", c);
    }

    let cfg = match SelectorDaemonConfig::from_property_store(&store) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Invalid aeronsd configuration: {e}");
            std::process::exit(2);
        }
    };
    if cfg.aeron_dir.as_os_str().is_empty() {
        eprintln!("Invalid aeronsd configuration: aeron.dir must not be empty");
        std::process::exit(2);
    }

    let mut daemon = match SelectorDaemon::start(cfg) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Failed to start aeronsd: {e}");
            std::process::exit(1);
        }
    };

    emit_line(daemon.startup_banner());

    if let Err(e) = daemon.run_until(&STOP_REQUESTED) {
        eprintln!("aeronsd runtime error: {e}");
        daemon.close();
        std::process::exit(1);
    }

    daemon.close();
    emit_line("aeronsd shut down cleanly.");
}
