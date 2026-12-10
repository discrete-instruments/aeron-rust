use std::io;
use std::process;

use aeron_common::properties::PropertyStore;
use aeron_insights::cli;

fn parse_cli_props(args: Vec<String>) -> aeron_common::error::Result<(PropertyStore, Vec<String>)> {
    if args.iter().find(|a| !a.starts_with("-D")).map(String::as_str) == Some("describe-file") {
        let mut store = PropertyStore::new();
        let mut positional = Vec::new();
        for a in args {
            if let Some(prop) = a.strip_prefix("-D") {
                if let Some((k, v)) = prop.split_once('=') {
                    store.set_override(k.trim(), v.trim());
                } else {
                    store.set_override(prop.trim(), "true");
                }
            } else {
                positional.push(a);
            }
        }
        return Ok((store, positional));
    }
    PropertyStore::from_cli_args(args)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (props, positional) = match parse_cli_props(args) {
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
