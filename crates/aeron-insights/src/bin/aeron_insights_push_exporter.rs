use std::path::Path;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};

use aeron_common::properties::PropertyStore;
use aeron_insights::{load_custom_counters_file, load_observable_sources, push_once, PushExporterConfig};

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

    let cfg = match PushExporterConfig::from_properties(&props) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            process::exit(1);
        }
    };

    let sources = match load_observable_sources(&cfg.sources_spec) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("failed to load observable sources: {err}");
            process::exit(1);
        }
    };

    let custom_counters = match props.get("aeron.insights.exporter.counters.custom") {
        Some(path) => match load_custom_counters_file(Path::new(&path)) {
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

    while RUNNING.load(Ordering::SeqCst) {
        if let Err(err) = push_once(&cfg, &sources, &custom_counters) {
            eprintln!("push failed: {err}");
        }
        let deadline = std::time::Instant::now() + cfg.interval;
        while RUNNING.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
}
