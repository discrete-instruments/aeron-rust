use std::process::ExitCode;

use aeron_tools::{format_errors_json, parse_tool_cli_args, read_errors};

fn print_help() {
    println!(
        "Usage: error-stat [--dir <path>] [-Daeron.dir=<path>] [--since <ms>] [--json]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse_tool_cli_args(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error-stat: {e}");
            return ExitCode::from(1);
        }
    };
    if opts.show_version {
        println!("error-stat {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if opts.show_help {
        print_help();
        return ExitCode::SUCCESS;
    }

    match read_errors(&opts.aeron_dir, opts.since_ms) {
        Ok(entries) => {
            if opts.json {
                println!("{}", format_errors_json(&entries));
            } else {
                println!("Distinct errors ({}):", entries.len());
                for e in &entries {
                    println!(
                        "*** {} observations ({} - {}):\n{}",
                        e.observation_count, e.first_timestamp_ms, e.last_timestamp_ms, e.message
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error-stat failed ({}): {e}", opts.aeron_dir.display());
            ExitCode::from(1)
        }
    }
}
