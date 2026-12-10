use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeron_client::{Aeron, Context as ClientContext};
use aeron_common::concurrent::{IdleStrategy, SleepingIdleStrategy};
use aeron_sequencer::counters::SnapshotServiceCounters;
use aeron_sequencer::snapshot::{FileSystemSnapshotStorage, SnapshotService};
use agrona::concurrent::ShutdownSignalBarrier;

fn print_usage() {
    eprintln!(
        "Usage:\n\
         \x20 aeron-sequencer-snapshot-service serve --dir <path> [--aeron-dir <dir>] [--cluster-id <id>]\n\
         \x20 aeron-sequencer-snapshot-service store --dir <path> --claim <claim> --seq <n> --pos <n> (--payload <str> | --payload-file <file>) [--ts <ns>]\n\
         \x20 aeron-sequencer-snapshot-service load --dir <path> --id <snapshot_id> [--out <file>]\n\
         \x20 aeron-sequencer-snapshot-service describe --dir <path> --id <snapshot_id>\n\
         \x20 aeron-sequencer-snapshot-service list --dir <path> [--claim <claim>]\n\
         \x20 aeron-sequencer-snapshot-service latest --dir <path> --claim <claim>\n\
         \x20 aeron-sequencer-snapshot-service invalidate --dir <path> --id <snapshot_id>\n\
         \x20 aeron-sequencer-snapshot-service revalidate --dir <path> --id <snapshot_id>\n\
         \x20 aeron-sequencer-snapshot-service delete --dir <path> --id <snapshot_id>"
    );
}

fn next_flag_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    if *idx >= args.len() {
        return Err(format!("missing value for {flag}"));
    }
    Ok(args[*idx].clone())
}

fn require_dir(dir: Option<PathBuf>) -> Result<PathBuf, String> {
    dir.ok_or_else(|| "missing required --dir <path>".to_string())
}

fn require_id(id: Option<i64>) -> Result<i64, String> {
    id.ok_or_else(|| "missing required --id <snapshot_id>".to_string())
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn open_service(
    dir: &PathBuf,
    aeron_dir: Option<&PathBuf>,
    cluster_id: i32,
) -> Result<(Option<Aeron>, SnapshotService<FileSystemSnapshotStorage>), String> {
    let storage = FileSystemSnapshotStorage::open(dir).map_err(|e| e.to_string())?;
    if let Some(adir) = aeron_dir {
        let aeron = Aeron::connect(ClientContext::new().set_aeron_dir(adir))
            .map_err(|e| format!("failed to connect Aeron at {}: {e}", adir.display()))?;
        let counters = Arc::new(
            SnapshotServiceCounters::allocate(&aeron, cluster_id)
                .map_err(|e| format!("failed to allocate snapshot counters: {e}"))?,
        );
        let svc = SnapshotService::try_with_counters(storage, counters).map_err(|e| e.to_string())?;
        Ok((Some(aeron), svc))
    } else {
        let svc = SnapshotService::try_new(storage).map_err(|e| e.to_string())?;
        Ok((None, svc))
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let subcmd = args[0].as_str();
    let mut dir: Option<PathBuf> = None;
    let mut aeron_dir: Option<PathBuf> = None;
    let mut cluster_id: i32 = 0;
    let mut claim: Option<String> = None;
    let mut snapshot_id: Option<i64> = None;
    let mut seq: Option<i64> = None;
    let mut pos: Option<i64> = None;
    let mut ts: Option<i64> = None;
    let mut payload_str: Option<String> = None;
    let mut payload_file: Option<PathBuf> = None;
    let mut out_file: Option<PathBuf> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => dir = Some(PathBuf::from(next_flag_value(args, &mut i, "--dir")?)),
            "--aeron-dir" => {
                aeron_dir = Some(PathBuf::from(next_flag_value(args, &mut i, "--aeron-dir")?))
            }
            "--cluster-id" => {
                let raw = next_flag_value(args, &mut i, "--cluster-id")?;
                cluster_id = raw
                    .parse::<i32>()
                    .map_err(|_| format!("invalid --cluster-id '{raw}'"))?;
            }
            "--claim" => claim = Some(next_flag_value(args, &mut i, "--claim")?),
            "--id" => {
                let raw = next_flag_value(args, &mut i, "--id")?;
                snapshot_id = Some(
                    raw.parse::<i64>()
                        .map_err(|_| format!("invalid --id '{raw}'"))?,
                );
            }
            "--seq" => {
                let raw = next_flag_value(args, &mut i, "--seq")?;
                seq = Some(
                    raw.parse::<i64>()
                        .map_err(|_| format!("invalid --seq '{raw}'"))?,
                );
            }
            "--pos" => {
                let raw = next_flag_value(args, &mut i, "--pos")?;
                pos = Some(
                    raw.parse::<i64>()
                        .map_err(|_| format!("invalid --pos '{raw}'"))?,
                );
            }
            "--ts" => {
                let raw = next_flag_value(args, &mut i, "--ts")?;
                ts = Some(
                    raw.parse::<i64>()
                        .map_err(|_| format!("invalid --ts '{raw}'"))?,
                );
            }
            "--payload" => payload_str = Some(next_flag_value(args, &mut i, "--payload")?),
            "--payload-file" => {
                payload_file = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut i,
                    "--payload-file",
                )?))
            }
            "--out" => out_file = Some(PathBuf::from(next_flag_value(args, &mut i, "--out")?)),
            other => return Err(format!("unknown argument '{other}'")),
        }
        i += 1;
    }

    let root = require_dir(dir)?;
    match subcmd {
        "serve" => {
            let (_aeron, mut svc) = open_service(&root, aeron_dir.as_ref(), cluster_id)?;
            let running = Arc::new(AtomicBool::new(true));
            let running_cb = Arc::clone(&running);
            let _ = ShutdownSignalBarrier::install_os_signal_hooks();
            let _barrier = ShutdownSignalBarrier::with_handler(move || {
                running_cb.store(false, Ordering::Release);
            });
            let mut idle = SleepingIdleStrategy::new(Duration::from_millis(1));
            while running.load(Ordering::Acquire) {
                let results = svc.poll_queue_results(16);
                let work = results.len();
                idle.idle(work);
            }
            svc.close();
            Ok(())
        }
        "store" => {
            let claim = claim.ok_or_else(|| "missing required --claim <claim>".to_string())?;
            let seq = seq.ok_or_else(|| "missing required --seq <n>".to_string())?;
            let pos = pos.ok_or_else(|| "missing required --pos <n>".to_string())?;
            let payload = match (payload_str, payload_file) {
                (Some(_), Some(_)) => {
                    return Err("specify only one of --payload or --payload-file".into());
                }
                (Some(s), None) => s.into_bytes(),
                (None, Some(path)) => {
                    std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?
                }
                (None, None) => {
                    return Err("missing required --payload <str> or --payload-file <file>".into());
                }
            };
            let (_aeron, mut svc) = open_service(&root, aeron_dir.as_ref(), cluster_id)?;
            let meta = svc
                .store(&claim, seq, pos, ts.unwrap_or_else(now_ns), payload)
                .map_err(|e| e.to_string())?;
            println!(
                "id={} claim={} seq={} pos={} valid={} bytes={}",
                meta.snapshot_id,
                meta.claim,
                meta.sequence_index,
                meta.log_position,
                meta.valid,
                meta.size_bytes
            );
            svc.close();
            Ok(())
        }
        "load" => {
            let id = require_id(snapshot_id)?;
            let (_aeron, mut svc) = open_service(&root, aeron_dir.as_ref(), cluster_id)?;
            let (meta, data) = svc.load(id).map_err(|e| e.to_string())?;
            if let Some(path) = out_file {
                std::fs::write(&path, &data)
                    .map_err(|e| format!("write {}: {e}", path.display()))?;
                println!(
                    "id={} claim={} seq={} pos={} bytes={} out={}",
                    meta.snapshot_id,
                    meta.claim,
                    meta.sequence_index,
                    meta.log_position,
                    data.len(),
                    path.display()
                );
            } else {
                println!(
                    "id={} claim={} seq={} pos={} bytes={}",
                    meta.snapshot_id,
                    meta.claim,
                    meta.sequence_index,
                    meta.log_position,
                    data.len()
                );
            }
            svc.close();
            Ok(())
        }
        "describe" => {
            let id = require_id(snapshot_id)?;
            let (_aeron, mut svc) = open_service(&root, aeron_dir.as_ref(), cluster_id)?;
            let meta = svc.describe(id).map_err(|e| e.to_string())?;
            println!(
                "id={} claim={} seq={} pos={} valid={} bytes={} ts={}",
                meta.snapshot_id,
                meta.claim,
                meta.sequence_index,
                meta.log_position,
                meta.valid,
                meta.size_bytes,
                meta.timestamp_ns
            );
            svc.close();
            Ok(())
        }
        "list" => {
            let (_aeron, mut svc) = open_service(&root, aeron_dir.as_ref(), cluster_id)?;
            let list = svc.list(claim.as_deref()).map_err(|e| e.to_string())?;
            for meta in list {
                println!(
                    "id={} claim={} seq={} pos={} valid={} bytes={}",
                    meta.snapshot_id,
                    meta.claim,
                    meta.sequence_index,
                    meta.log_position,
                    meta.valid,
                    meta.size_bytes
                );
            }
            svc.close();
            Ok(())
        }
        "latest" => {
            let claim = claim.ok_or_else(|| "missing required --claim <claim>".to_string())?;
            let (_aeron, mut svc) = open_service(&root, aeron_dir.as_ref(), cluster_id)?;
            match svc.find_latest(&claim).map_err(|e| e.to_string())? {
                Some(meta) => println!(
                    "id={} claim={} seq={} pos={} valid={} bytes={}",
                    meta.snapshot_id,
                    meta.claim,
                    meta.sequence_index,
                    meta.log_position,
                    meta.valid,
                    meta.size_bytes
                ),
                None => println!("none"),
            }
            svc.close();
            Ok(())
        }
        "invalidate" => {
            let id = require_id(snapshot_id)?;
            let (_aeron, mut svc) = open_service(&root, aeron_dir.as_ref(), cluster_id)?;
            svc.invalidate(id).map_err(|e| e.to_string())?;
            svc.close();
            Ok(())
        }
        "revalidate" => {
            let id = require_id(snapshot_id)?;
            let (_aeron, mut svc) = open_service(&root, aeron_dir.as_ref(), cluster_id)?;
            svc.revalidate(id).map_err(|e| e.to_string())?;
            svc.close();
            Ok(())
        }
        "delete" => {
            let id = require_id(snapshot_id)?;
            let (_aeron, mut svc) = open_service(&root, aeron_dir.as_ref(), cluster_id)?;
            svc.delete(id).map_err(|e| e.to_string())?;
            svc.close();
            Ok(())
        }
        other => Err(format!("unknown subcommand '{other}'")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(1);
    }
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            print_usage();
            ExitCode::from(2)
        }
    }
}
