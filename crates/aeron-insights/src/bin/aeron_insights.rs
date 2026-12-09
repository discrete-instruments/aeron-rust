use std::io;
use std::process;

use aeron_common::properties::PropertyStore;
use aeron_insights::cli;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (props, positional) = match PropertyStore::from_cli_args(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("error parsing arguments: {err}");
            process::exit(1);
        }
    };

    let stdout = io::stdout();
    let mut handle = stdout.lock();
    if let Err(err) = cli::run_command(&props, &positional, &mut handle) {
        eprintln!("{err}");
        process::exit(1);
    }
}
