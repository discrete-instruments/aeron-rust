use std::process::ExitCode;
use std::time::Duration;

use aeron_tools::{format_counters_json, parse_tool_cli_args, read_counters};

fn print_help() {
    println!(
        "Usage: aeron-stat [--dir <path>] [-Daeron.dir=<path>] [--type <id>] [--counter <id>] [--watch <ms>] [--count <n>] [--json]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse_tool_cli_args(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("aeron-stat: {e}");
            return ExitCode::from(1);
        }
    };
    if opts.show_version {
        println!("aeron-stat {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if opts.show_help {
        print_help();
        return ExitCode::SUCCESS;
    }

    let iterations = opts
        .count
        .unwrap_or_else(|| if opts.watch_ms.is_some() { usize::MAX } else { 1 });

    for iter in 0..iterations {
        match read_counters(&opts.aeron_dir, opts.type_filter, opts.counter_filter) {
            Ok(entries) => {
                if opts.json {
                    println!("{}", format_counters_json(&entries));
                } else {
                    if iter > 0 {
                        println!("---");
                    }
                    println!("{:<6} {:<6} {:>20} LABEL", "ID", "TYPE", "VALUE");
                    for e in &entries {
                        println!("{:<6} {:<6} {:>20} {}", e.id, e.type_id, e.value, e.label);
                    }
                }
            }
            Err(e) => {
                eprintln!("aeron-stat failed ({}): {e}", opts.aeron_dir.display());
                return ExitCode::from(1);
            }
        }
        if iter + 1 < iterations {
            if let Some(ms) = opts.watch_ms {
                std::thread::sleep(Duration::from_millis(ms.max(1)));
            }
        }
    }
    ExitCode::SUCCESS
}
