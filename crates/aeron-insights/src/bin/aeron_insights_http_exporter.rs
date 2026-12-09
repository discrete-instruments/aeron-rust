use std::path::Path;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use aeron_common::properties::PropertyStore;
use aeron_insights::{load_custom_counters_file, HttpExporterConfig, HttpExporterServer};

static RUNNING: AtomicBool = AtomicBool::new(true);

extern "C" fn handle_signal(_sig: libc::c_int) {
    RUNNING.store(false, Ordering::SeqCst);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut props, positional) = match PropertyStore::from_cli_args(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("error parsing properties: {err}");
            process::exit(1);
        }
    };
    for p in positional {
        let path = Path::new(&p);
        if path.is_file() {
            if let Err(err) = props.load_file(path) {
                eprintln!("failed to load properties file {p}: {err}");
                process::exit(1);
            }
        }
    }

    let cfg = match HttpExporterConfig::from_properties(&props) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            process::exit(1);
        }
    };

    let custom_counters = match &cfg.custom_counters_path {
        Some(path) => match load_custom_counters_file(Path::new(path)) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("failed to load custom counters {path}: {err}");
                process::exit(1);
            }
        },
        None => Vec::new(),
    };

    unsafe {
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        #[cfg(unix)]
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
    }

    let server = match HttpExporterServer::start(cfg, custom_counters) {
        Ok(srv) => srv,
        Err(err) => {
            eprintln!("failed to start HTTP exporter: {err}");
            process::exit(1);
        }
    };

    eprintln!(
        "aeron-insights-http-exporter listening on http://{}",
        server.bound_addr()
    );

    while RUNNING.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));
    }

    server.shutdown();
}
