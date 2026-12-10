use std::process::ExitCode;

use aeron_archive::retention::{parse_policies_from_args, DataRetentionRegulator};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        eprintln!(
            "Usage: aeron-data-retention-regulator [-Daeron.archive.dir=<dir>] [-D<prop>=<val> ...] <properties-files...>"
        );
        return if args.is_empty() {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        };
    }

    let configured = match parse_policies_from_args(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Configuration error: {e}");
            return ExitCode::from(2);
        }
    };

    let mut regulator = match DataRetentionRegulator::new(configured.context) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Startup error: {e}");
            return ExitCode::from(3);
        }
    };

    match regulator.execute_with_retry() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            eprintln!("Retention pass completed with incomplete/failed items:");
            for failure in regulator.last_failures() {
                eprintln!(
                    "  recordingId={} op={}: {}",
                    failure.recording_id, failure.operation, failure.message
                );
            }
            ExitCode::from(4)
        }
        Err(e) => {
            eprintln!("Retention execution error: {e}");
            ExitCode::from(5)
        }
    }
}
