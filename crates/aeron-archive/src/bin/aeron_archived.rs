use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use aeron_archive::{Archive, ArchiveContext};
use aeron_common::properties::PropertyStore;

static RUNNING: AtomicBool = AtomicBool::new(true);

extern "C" fn handle_signal(_sig: libc::c_int) {
    RUNNING.store(false, Ordering::Release);
}

enum CliAction {
    Run(Box<ArchiveContext>),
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

    let mut store = PropertyStore::new();
    for p in &property_files {
        store.load_file(p).map_err(|e| e.to_string())?;
    }
    let has_explicit_ctrl_enabled = overrides
        .iter()
        .any(|(k, _)| k == "aeron.archive.control.channel.enabled")
        || store.get("aeron.archive.control.channel.enabled").is_some();
    for (k, v) in overrides {
        store.set_override(&k, &v);
    }

    let mut ctx = if property_files.is_empty() && store.get("aeron.archive.dir").is_none() {
        let mut c = ArchiveContext::new();
        c.apply_properties(&store).map_err(|e| e.to_string())?;
        c
    } else {
        ArchiveContext::from_property_store(&store).map_err(|e| e.to_string())?
    };

    if ctx.get_control_channel().is_none()
        && (!has_explicit_ctrl_enabled || ctx.is_control_channel_enabled())
    {
        ctx = ctx.control_channel("aeron:udp?endpoint=localhost:8010");
    }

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
            println!("aeron-archived {}", aeron_common::AERON_VERSION_TXT);
            return;
        }
        Ok(CliAction::PrintHelp) => {
            println!(
                "Usage: aeron-archived [-v|--version] [-h|--help] [-Dkey=value ...] [properties_file ...]"
            );
            return;
        }
        Ok(CliAction::Run(c)) => *c,
        Err(e) => {
            eprintln!("Invalid arguments: {e}");
            std::process::exit(2);
        }
    };

    let archive = match Archive::launch(ctx) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Failed to launch aeron-archived: {e}");
            std::process::exit(1);
        }
    };

    println!(
        "aeron-archived started: archiveId={} archiveDir={}",
        archive.archive_id(),
        archive.context().get_archive_dir().display()
    );

    while RUNNING.load(Ordering::Acquire) {
        if matches!(
            archive.context().get_threading_mode(),
            aeron_archive::ArchiveThreadingMode::Invoker
        ) {
            let work = archive.do_work();
            if work == 0 {
                std::thread::sleep(Duration::from_micros(200));
            }
        } else {
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    archive.close();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_version_help_and_invalid_define() {
        assert!(matches!(
            parse_cli_args(&["-v".into()]),
            Ok(CliAction::PrintVersion)
        ));
        assert!(matches!(
            parse_cli_args(&["--help".into()]),
            Ok(CliAction::PrintHelp)
        ));
        assert!(parse_cli_args(&["-Dmalformed".into()]).is_err());
    }

    #[test]
    fn parse_properties_and_overrides() {
        let dir = std::env::temp_dir().join(format!("aeron-archived-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let prop_file = dir.join("archive.properties");
        std::fs::write(
            &prop_file,
            "aeron.archive.dir=/tmp/from-prop\naeron.archive.control.stream.id=42\n",
        )
        .unwrap();

        let args = vec![
            prop_file.to_string_lossy().into_owned(),
            "-Daeron.archive.dir=/tmp/from-override".to_string(),
            "-Daeron.archive.control.channel.enabled=false".to_string(),
        ];
        match parse_cli_args(&args).unwrap() {
            CliAction::Run(ctx) => {
                assert_eq!(ctx.get_archive_dir(), std::path::Path::new("/tmp/from-override"));
                assert_eq!(ctx.get_control_stream_id(), 42);
                assert!(!ctx.is_control_channel_enabled());
                assert!(ctx.get_control_channel().is_none());
            }
            _ => panic!("expected Run"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
