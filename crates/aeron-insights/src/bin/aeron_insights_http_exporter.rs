#[path = "common/mod.rs"]
mod common;

use std::process;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aeron_insights::{resolve_custom_counters, HttpExporterConfig, HttpExporterServer};

fn main() {
    let Some(props) = common::load_exporter_properties("aeron-insights-http-exporter") else {
        return;
    };

    let cfg = match HttpExporterConfig::from_properties(&props) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            process::exit(1);
        }
    };

    let custom_counters = match resolve_custom_counters(cfg.custom_counters_path.as_deref()) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("failed to load custom counters: {err}");
            process::exit(1);
        }
    };

    common::install_signal_handlers();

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

    while common::RUNNING.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));
    }

    server.shutdown();
}
