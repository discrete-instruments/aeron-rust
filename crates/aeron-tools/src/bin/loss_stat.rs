use std::process::ExitCode;

use aeron_tools::{format_loss_json, parse_tool_cli_args, read_loss_report};

fn print_help() {
    println!("Usage: loss-stat [--dir <path>] [-Daeron.dir=<path>] [--json]");
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse_tool_cli_args(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("loss-stat: {e}");
            return ExitCode::from(1);
        }
    };
    if opts.show_version {
        println!("loss-stat {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if opts.show_help {
        print_help();
        return ExitCode::SUCCESS;
    }

    match read_loss_report(&opts.aeron_dir) {
        Ok(entries) => {
            if opts.json {
                println!("{}", format_loss_json(&entries));
            } else {
                println!(
                    "{:<8} {:<14} {:<12} {:<10} {:<24} CHANNEL",
                    "COUNT", "BYTES_LOST", "SESSION_ID", "STREAM_ID", "SOURCE"
                );
                for e in &entries {
                    println!(
                        "{:<8} {:<14} {:<12} {:<10} {:<24} {}",
                        e.observation_count,
                        e.total_bytes_lost,
                        e.session_id,
                        e.stream_id,
                        e.source,
                        e.channel
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("loss-stat failed ({}): {e}", opts.aeron_dir.display());
            ExitCode::from(1)
        }
    }
}
