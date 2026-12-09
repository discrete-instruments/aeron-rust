use std::process::ExitCode;

use aeron_tools::{compute_backlogs, format_backlogs_json, parse_tool_cli_args};

fn print_help() {
    println!("Usage: backlog-stat [--dir <path>] [-Daeron.dir=<path>] [--json]");
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse_tool_cli_args(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("backlog-stat: {e}");
            return ExitCode::from(1);
        }
    };
    if opts.show_version {
        println!("backlog-stat {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if opts.show_help {
        print_help();
        return ExitCode::SUCCESS;
    }

    match compute_backlogs(&opts.aeron_dir) {
        Ok(entries) => {
            if opts.json {
                println!("{}", format_backlogs_json(&entries));
            } else {
                println!(
                    "{:<12} {:<10} {:>16} {:>16} {:>16} SUB_BACKLOGS",
                    "SESSION_ID", "STREAM_ID", "PUB_POS", "SND_POS", "SND_BACKLOG"
                );
                for e in &entries {
                    let pub_s = e.publisher_position.map_or("-".into(), |v| v.to_string());
                    let snd_s = e.sender_position.map_or("-".into(), |v| v.to_string());
                    let bl_s = e.sender_backlog.map_or("-".into(), |v| v.to_string());
                    let subs = e
                        .subscriber_backlogs
                        .iter()
                        .map(|(cid, bl)| format!("{cid}:{bl}"))
                        .collect::<Vec<_>>()
                        .join(",");
                    println!(
                        "{:<12} {:<10} {:>16} {:>16} {:>16} {}",
                        e.session_id, e.stream_id, pub_s, snd_s, bl_s, subs
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("backlog-stat failed ({}): {e}", opts.aeron_dir.display());
            ExitCode::from(1)
        }
    }
}
