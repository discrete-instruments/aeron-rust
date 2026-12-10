#[path = "common/mod.rs"]
mod common;

use std::process;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use aeron_insights::{load_observable_sources, push_once, resolve_custom_counters, PushExporterConfig};

fn main() {
    let Some(props) = common::load_exporter_properties("aeron-insights-push-exporter") else {
        return;
    };

    let cfg = match PushExporterConfig::from_properties(&props) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            process::exit(1);
        }
    };

    if let Err(err) = load_observable_sources(&cfg.sources_spec) {
        eprintln!("failed to load observable sources: {err}");
        process::exit(1);
    }

    let custom_counters = match resolve_custom_counters(cfg.custom_counters_path.as_deref()) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("failed to load custom counters: {err}");
            process::exit(1);
        }
    };

    common::install_signal_handlers();

    let mut next_tick = Instant::now();
    while common::RUNNING.load(Ordering::SeqCst) {
        match load_observable_sources(&cfg.sources_spec) {
            Ok(sources) => {
                if let Err(err) = push_once(&cfg, &sources, &custom_counters) {
                    eprintln!("push failed: {err}");
                }
            }
            Err(err) => {
                eprintln!("failed to reload observable sources: {err}");
            }
        }
        next_tick += cfg.interval;
        let now = Instant::now();
        if next_tick < now {
            next_tick = now + cfg.interval;
        }
        while common::RUNNING.load(Ordering::SeqCst) {
            let cur = Instant::now();
            if cur >= next_tick {
                break;
            }
            let remaining = next_tick.saturating_duration_since(cur);
            std::thread::sleep(remaining.min(Duration::from_millis(100)));
        }
    }
}
