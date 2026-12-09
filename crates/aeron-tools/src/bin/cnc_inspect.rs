use std::process::ExitCode;

use aeron_tools::{format_cnc_json, inspect_cnc, parse_tool_cli_args};

fn print_help() {
    println!("Usage: cnc-inspect [--dir <path>] [-Daeron.dir=<path>] [--json]");
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse_tool_cli_args(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("cnc-inspect: {e}");
            return ExitCode::from(1);
        }
    };
    if opts.show_version {
        println!("cnc-inspect {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if opts.show_help {
        print_help();
        return ExitCode::SUCCESS;
    }

    match inspect_cnc(&opts.aeron_dir) {
        Ok(r) => {
            if opts.json {
                println!("{}", format_cnc_json(&r));
            } else {
                println!("CnC File: {}", r.path.display());
                println!(
                    "  version={} (0x{:08x}) bytes={} pid={} start_ms={} page_size={} liveness_ns={} heartbeat_ms={}",
                    r.semantic_version,
                    r.cnc_version,
                    r.file_bytes,
                    r.pid,
                    r.start_timestamp_ms,
                    r.file_page_size,
                    r.client_liveness_timeout_ns,
                    r.driver_heartbeat_ms
                );
                println!(
                    "  counters={} errors={}",
                    r.allocated_counters, r.distinct_errors
                );
                for reg in &r.regions {
                    println!(
                        "  region {:<18} offset={:<10} length={}",
                        reg.name, reg.offset, reg.length
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("cnc-inspect failed ({}): {e}", opts.aeron_dir.display());
            ExitCode::from(1)
        }
    }
}
