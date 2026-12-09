use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use aeron_client::{Aeron, Context as ClientContext};
use aeron_samples::{
    flag_value, flag_values, has_flag, install_shutdown_handler, is_retryable_offer, parse_flag,
    wait_until, SampleDriver,
};

fn print_help() {
    println!(
        "Usage: mdc-publisher [--dir DIR] [--embedded] [--mode dynamic|manual] \
[--control HOST:PORT] [--destination HOST:PORT ...] [--stream ID] [--messages N] \
[--size BYTES] [--interval-ms MS] [--linger-ms MS] [--term-length BYTES] [--timeout-secs S]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if has_flag(&args, "-v") || has_flag(&args, "--version") {
        println!("mdc-publisher {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if has_flag(&args, "-h") || has_flag(&args, "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let embedded = has_flag(&args, "--embedded");
    let explicit_dir = flag_value(&args, "--dir").map(PathBuf::from);
    let mode = flag_value(&args, "--mode").unwrap_or_else(|| "dynamic".to_string());
    let control = flag_value(&args, "--control").unwrap_or_else(|| "127.0.0.1:40456".to_string());
    let destinations = flag_values(&args, "--destination");
    let stream_id = match parse_flag::<i32>(&args, "--stream") {
        Ok(v) => v.unwrap_or(1001),
        Err(e) => {
            eprintln!("mdc-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let messages = match parse_flag::<usize>(&args, "--messages") {
        Ok(v) => v.unwrap_or(100),
        Err(e) => {
            eprintln!("mdc-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let size = match parse_flag::<usize>(&args, "--size") {
        Ok(v) => v.unwrap_or(64).max(8),
        Err(e) => {
            eprintln!("mdc-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let interval_ms = match parse_flag::<u64>(&args, "--interval-ms") {
        Ok(v) => v.unwrap_or(0),
        Err(e) => {
            eprintln!("mdc-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let linger_ms = match parse_flag::<u64>(&args, "--linger-ms") {
        Ok(v) => v.unwrap_or(200),
        Err(e) => {
            eprintln!("mdc-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let term_length = match parse_flag::<usize>(&args, "--term-length") {
        Ok(v) => v.unwrap_or(65_536),
        Err(e) => {
            eprintln!("mdc-publisher: {e}");
            return ExitCode::from(2);
        }
    };
    let timeout_secs = match parse_flag::<u64>(&args, "--timeout-secs") {
        Ok(v) => v.unwrap_or(15),
        Err(e) => {
            eprintln!("mdc-publisher: {e}");
            return ExitCode::from(2);
        }
    };

    let channel = match mode.as_str() {
        "dynamic" => format!("aeron:udp?control={control}|control-mode=dynamic"),
        "manual" => {
            if destinations.is_empty() {
                eprintln!("mdc-publisher: --mode manual requires at least one --destination");
                return ExitCode::from(2);
            }
            "aeron:udp?control-mode=manual".to_string()
        }
        other => {
            eprintln!("mdc-publisher: invalid --mode '{other}' (expected dynamic or manual)");
            return ExitCode::from(2);
        }
    };

    let shutdown = install_shutdown_handler();
    let driver = match SampleDriver::open(embedded, explicit_dir.as_deref(), "mdcpub", term_length) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("mdc-publisher: failed to open driver: {e}");
            return ExitCode::from(1);
        }
    };

    let aeron = match Aeron::connect(ClientContext::new().set_aeron_dir(&driver.aeron_dir)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("mdc-publisher: failed to connect: {e}");
            return ExitCode::from(1);
        }
    };
    let mut publication = match aeron.add_exclusive_publication(&channel, stream_id) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("mdc-publisher: add_exclusive_publication failed: {e}");
            return ExitCode::from(1);
        }
    };

    if mode == "manual" {
        for dest in &destinations {
            let ep = format!("aeron:udp?endpoint={dest}");
            if let Err(e) = publication.add_destination(&ep) {
                eprintln!("mdc-publisher: add_destination('{ep}') failed: {e}");
                return ExitCode::from(1);
            }
        }
    }

    let timeout = Duration::from_secs(timeout_secs);
    if !wait_until(timeout, shutdown, || publication.is_connected()) {
        eprintln!("mdc-publisher: timed out waiting for subscriber connection");
        return ExitCode::from(1);
    }

    let mut payload = vec![0x4Du8; size];
    for seq in 0..messages {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        payload[..8].copy_from_slice(&(seq as u64).to_le_bytes());
        let deadline = Instant::now() + timeout;
        loop {
            match publication.offer(&payload) {
                Ok(_) => break,
                Err(e) if is_retryable_offer(&e) => {
                    if shutdown.load(Ordering::Acquire) || Instant::now() >= deadline {
                        eprintln!("mdc-publisher: timed out offering seq {seq}: {e}");
                        return ExitCode::from(1);
                    }
                    std::thread::yield_now();
                }
                Err(e) => {
                    eprintln!("mdc-publisher: offer failed: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        if interval_ms > 0 && seq + 1 < messages && !shutdown.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(interval_ms));
        }
    }

    println!("[mdc-publisher] sent {messages} messages (mode={mode}, streamId={stream_id})");
    if linger_ms > 0 && !shutdown.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(linger_ms));
    }
    ExitCode::SUCCESS
}
