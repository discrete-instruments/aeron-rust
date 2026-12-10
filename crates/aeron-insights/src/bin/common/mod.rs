use std::path::Path;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};

use aeron_common::properties::PropertyStore;

pub static RUNNING: AtomicBool = AtomicBool::new(true);

extern "C" fn handle_signal(_sig: libc::c_int) {
    RUNNING.store(false, Ordering::SeqCst);
}

#[cfg(unix)]
pub fn install_signal_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
}

#[cfg(not(unix))]
pub fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
    }
}

pub fn load_exporter_properties(bin_name: &str) -> Option<PropertyStore> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "Usage: {bin_name} [-Daeron.observable.sources=<spec>] [-Daeron.insights.exporter.*=<val> ...] [properties-files...]"
        );
        return None;
    }

    let (mut props, positional) = match PropertyStore::from_cli_args(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("error parsing properties: {err}");
            process::exit(1);
        }
    };
    for p in positional {
        if p.starts_with('-') {
            eprintln!("unknown flag '{p}'");
            process::exit(1);
        }
        if let Err(err) = props.load_file(Path::new(&p)) {
            eprintln!("failed to load properties file {p}: {err}");
            process::exit(1);
        }
    }
    Some(props)
}
