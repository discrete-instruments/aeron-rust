use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use aeron_common::properties::PropertyStore;
use aeron_driver::{Context, MediaDriver};

static TERMINATE_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    TERMINATE_REQUESTED.store(true, Ordering::Release);
}

enum CliAction {
    Run(Box<Context>),
    PrintVersion,
    PrintHelp,
}

fn parse_cli_args(args: &[String]) -> Result<CliAction, String> {
    let mut property_files = Vec::<PathBuf>::new();
    let mut overrides = Vec::<(String, String)>::new();

    for arg in args {
        match arg.as_str() {
            "-v" | "--version" => return Ok(CliAction::PrintVersion),
            "-h" | "--help" => return Ok(CliAction::PrintHelp),
            _ => {
                if let Some(kv) = arg.strip_prefix("-D") {
                    let Some((k, v)) = kv.split_once('=') else {
                        return Err(format!("expected -Dkey=value, got '{arg}'"));
                    };
                    overrides.push((k.trim().to_string(), v.to_string()));
                } else {
                    property_files.push(PathBuf::from(arg));
                }
            }
        }
    }

    let ctx = if property_files.is_empty() && overrides.is_empty() {
        Context::new()
    } else {
        let mut store = PropertyStore::new();
        for p in &property_files {
            store.load_file(p).map_err(|e| e.to_string())?;
        }
        for (k, v) in overrides {
            store.set_override(&k, &v);
        }
        Context::from_property_store(&store).map_err(|e| e.to_string())?
    };

    Ok(CliAction::Run(Box::new(ctx)))
}

fn main() {
    unsafe {
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        #[cfg(unix)]
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    let ctx = match parse_cli_args(&args) {
        Ok(CliAction::PrintVersion) => {
            println!("aeronmd {}", aeron_common::AERON_VERSION_TXT);
            return;
        }
        Ok(CliAction::PrintHelp) => {
            println!("Usage: aeronmd [-v|--version] [-h|--help] [-Dkey=value ...] [properties_file ...]");
            return;
        }
        Ok(CliAction::Run(c)) => *c,
        Err(e) => {
            eprintln!("Invalid arguments: {e}");
            std::process::exit(2);
        }
    };

    let mut driver = match MediaDriver::launch(ctx) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Failed to launch aeronmd: {e}");
            std::process::exit(1);
        }
    };

    println!(
        "Aeron Media Driver started in {}",
        driver.aeron_directory_name()
    );

    while !TERMINATE_REQUESTED.load(Ordering::Acquire) && !driver.is_terminated() {
        std::thread::sleep(Duration::from_millis(100));
    }

    println!("Shutting down Aeron Media Driver...");
    driver.close();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| (*a).to_string()).collect()
    }

    #[test]
    fn cli_parses_flags_and_property_overrides() {
        assert!(matches!(
            parse_cli_args(&s(&["-v"])),
            Ok(CliAction::PrintVersion)
        ));
        assert!(matches!(
            parse_cli_args(&s(&["--help"])),
            Ok(CliAction::PrintHelp)
        ));
        assert!(parse_cli_args(&s(&["-Dmalformed_no_eq"])).is_err());

        let action = parse_cli_args(&s(&[
            "-Daeron.print.configuration=true",
            "-Daeron.term.buffer.lock.memory=true",
        ]))
        .expect("valid -D args");
        match action {
            CliAction::Run(ctx) => {
                assert!(ctx.print_configuration());
                assert!(ctx.lock_memory());
            }
            _ => panic!("expected CliAction::Run"),
        }
    }
}
