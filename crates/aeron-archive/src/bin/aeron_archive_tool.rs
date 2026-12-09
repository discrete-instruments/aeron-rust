use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use aeron_archive::mark_file::DEFAULT_LIVENESS_TIMEOUT_MS;
use aeron_archive::{
    checksum_by_name, list_segment_files, strip_channel_params, ArchiveMarkFileReader, Catalog,
    Checksum, RecordingDescriptor, NULL_POSITION,
};
use aeron_common::bitutil::{align, NULL_VALUE_I64};
use aeron_common::clock::{EpochClock, SystemEpochClock};
use aeron_common::logbuffer::frame_descriptor::frame_length;
use aeron_common::protocol::{
    frame_type, DATA_HEADER_LENGTH, FRAME_ALIGNMENT, HDR_TYPE_DATA, HDR_TYPE_PAD,
};

#[derive(Debug, PartialEq, Eq)]
enum ToolCommand {
    Version,
    Help,
    Describe(Option<i64>),
    DescribeAll,
    CountEntries,
    MaxEntries,
    Pid,
    Errors,
    MarkFile,
    Dump(usize),
    Verify(Option<i64>, Option<String>),
    Truncate {
        recording_id: i64,
        position: i64,
        force: bool,
        checksum: Option<String>,
    },
    Compact {
        force: bool,
        checksum: Option<String>,
    },
    UpdateChannel {
        recording_id: i64,
        channel: String,
        force: bool,
        checksum: Option<String>,
    },
    Migrate {
        src_recording_id: i64,
        dst_recording_id: i64,
        force: bool,
        checksum: Option<String>,
    },
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedArgs {
    archive_dir: PathBuf,
    command: ToolCommand,
}

fn parse_tool_args(args: &[String]) -> Result<ParsedArgs, String> {
    if args.is_empty() {
        return Err("missing arguments".into());
    }
    if args.len() == 1 {
        match args[0].as_str() {
            "-v" | "--version" => {
                return Ok(ParsedArgs {
                    archive_dir: PathBuf::new(),
                    command: ToolCommand::Version,
                });
            }
            "-h" | "--help" => {
                return Ok(ParsedArgs {
                    archive_dir: PathBuf::new(),
                    command: ToolCommand::Help,
                });
            }
            _ => {}
        }
    }
    if args.len() < 2 {
        return Err("usage: aeron-archive-tool <archive-dir> <command> [args...]".into());
    }

    let archive_dir = PathBuf::from(&args[0]);
    let cmd = args[1].as_str();
    let mut rest: Vec<&str> = Vec::new();
    let mut force = false;
    let mut checksum: Option<String> = None;
    for a in &args[2..] {
        if a == "--force" {
            force = true;
        } else if let Some(cs) = a.strip_prefix("checksum:") {
            checksum = Some(cs.to_string());
        } else {
            rest.push(a.as_str());
        }
    }

    let command = match cmd {
        "describe" => {
            let rec_id = match rest.first() {
                Some(raw) => Some(
                    raw.parse::<i64>()
                        .map_err(|_| format!("invalid recording-id: {raw}"))?,
                ),
                None => None,
            };
            ToolCommand::Describe(rec_id)
        }
        "describe-all" => ToolCommand::DescribeAll,
        "count-entries" => ToolCommand::CountEntries,
        "max-entries" => ToolCommand::MaxEntries,
        "pid" => ToolCommand::Pid,
        "errors" => ToolCommand::Errors,
        "mark-file" => ToolCommand::MarkFile,
        "dump" => {
            let limit = match rest.first() {
                Some(raw) => raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid fragment limit: {raw}"))?,
                None => usize::MAX,
            };
            ToolCommand::Dump(limit)
        }
        "verify" => {
            let mut rec_id = None;
            for tok in rest {
                if let Ok(id) = tok.parse::<i64>() {
                    rec_id = Some(id);
                } else {
                    return Err(format!("invalid verify argument: {tok}"));
                }
            }
            ToolCommand::Verify(rec_id, checksum)
        }
        "truncate" => {
            if rest.len() != 2 {
                return Err(
                    "usage: truncate <recording-id> <position> [checksum:crc32|crc32c] [--force]"
                        .into(),
                );
            }
            let recording_id = rest[0]
                .parse::<i64>()
                .map_err(|_| format!("invalid recording-id: {}", rest[0]))?;
            let position = rest[1]
                .parse::<i64>()
                .map_err(|_| format!("invalid position: {}", rest[1]))?;
            ToolCommand::Truncate {
                recording_id,
                position,
                force,
                checksum,
            }
        }
        "compact" => ToolCommand::Compact { force, checksum },
        "update-channel" => {
            if rest.len() != 2 {
                return Err(
                    "usage: update-channel <recording-id> <new-channel> [checksum:crc32|crc32c] [--force]"
                        .into(),
                );
            }
            let recording_id = rest[0]
                .parse::<i64>()
                .map_err(|_| format!("invalid recording-id: {}", rest[0]))?;
            ToolCommand::UpdateChannel {
                recording_id,
                channel: rest[1].to_string(),
                force,
                checksum,
            }
        }
        "migrate" => {
            if rest.len() != 2 {
                return Err(
                    "usage: migrate <src-recording-id> <dst-recording-id> [checksum:crc32|crc32c] [--force]"
                        .into(),
                );
            }
            let src_recording_id = rest[0]
                .parse::<i64>()
                .map_err(|_| format!("invalid src-recording-id: {}", rest[0]))?;
            let dst_recording_id = rest[1]
                .parse::<i64>()
                .map_err(|_| format!("invalid dst-recording-id: {}", rest[1]))?;
            ToolCommand::Migrate {
                src_recording_id,
                dst_recording_id,
                force,
                checksum,
            }
        }
        other => return Err(format!("unknown command '{other}'")),
    };

    Ok(ParsedArgs {
        archive_dir,
        command,
    })
}

fn ensure_inactive_for_mutation(archive_dir: &Path, force: bool) -> Result<(), String> {
    if force {
        return Ok(());
    }
    if let Ok(reader) = ArchiveMarkFileReader::open(archive_dir) {
        let activity = reader.activity_timestamp();
        let now_ms = SystemEpochClock.time();
        if activity != NULL_VALUE_I64
            && now_ms.saturating_sub(activity) <= DEFAULT_LIVENESS_TIMEOUT_MS
        {
            return Err(format!(
                "archive appears active (pid={}, activityAgeMs={}); stop archive or pass --force",
                reader.header().pid,
                now_ms.saturating_sub(activity)
            ));
        }
    }
    Ok(())
}

fn print_descriptor(d: &RecordingDescriptor) {
    println!(
        "recordingId={} startTimestamp={} stopTimestamp={} startPosition={} stopPosition={} initialTermId={} segmentFileLength={} termBufferLength={} mtuLength={} sessionId={} streamId={} strippedChannel=\"{}\" originalChannel=\"{}\" sourceIdentity=\"{}\"",
        d.recording_id,
        d.start_timestamp,
        d.stop_timestamp,
        d.start_position,
        d.stop_position,
        d.initial_term_id,
        d.segment_file_length,
        d.term_buffer_length,
        d.mtu_length,
        d.session_id,
        d.stream_id,
        d.stripped_channel,
        d.original_channel,
        d.source_identity,
    );
}

fn dump_archive(archive_dir: &Path, fragment_limit: usize) -> Result<(), String> {
    let cat = Catalog::open_read_only(archive_dir).map_err(|e| e.to_string())?;
    let descs = cat
        .list_recordings(0, cat.count().max(1))
        .map_err(|e| e.to_string())?;
    let mut printed = 0usize;
    let mut buf = [0u8; 32];
    for desc in descs {
        print_descriptor(&desc);
        let segs = list_segment_files(archive_dir, desc.recording_id).map_err(|e| e.to_string())?;
        for (seg_base, seg_path) in segs {
            let file = std::fs::File::open(&seg_path).map_err(|e| e.to_string())?;
            let file_len = file.metadata().map_err(|e| e.to_string())?.len() as usize;
            let start_off = if desc.start_position > seg_base {
                (desc.start_position - seg_base) as usize
            } else {
                0
            };
            let end_limit = if desc.stop_position != NULL_POSITION && desc.stop_position >= seg_base
            {
                ((desc.stop_position - seg_base) as usize).min(file_len)
            } else {
                file_len
            };
            let mut pos = start_off;
            let mut seg_frames = 0usize;
            while pos + DATA_HEADER_LENGTH <= end_limit && printed < fragment_limit {
                file.read_exact_at(&mut buf, pos as u64)
                    .map_err(|e| e.to_string())?;
                let ab = unsafe { aeron_common::concurrent::AtomicBuffer::from_slice(&buf) };
                let flen = frame_length(ab, 0);
                if flen <= 0 || (flen as usize) < DATA_HEADER_LENGTH {
                    break;
                }
                let htype = frame_type(ab, 0);
                if htype != HDR_TYPE_DATA && htype != HDR_TYPE_PAD {
                    break;
                }
                let aligned = align(flen as usize, FRAME_ALIGNMENT);
                let Some(next_pos) = pos.checked_add(aligned) else {
                    break;
                };
                if next_pos > end_limit {
                    break;
                }
                seg_frames += 1;
                printed += 1;
                pos = next_pos;
            }
            println!(
                "  segment basePosition={} path={} framesScanned={}",
                seg_base,
                seg_path.display(),
                seg_frames
            );
        }
    }
    Ok(())
}

fn run(parsed: ParsedArgs) -> Result<(), String> {
    let dir = &parsed.archive_dir;
    match parsed.command {
        ToolCommand::Version => {
            println!("aeron-archive-tool {}", aeron_common::AERON_VERSION_TXT);
            Ok(())
        }
        ToolCommand::Help => {
            println!(
                "Usage: aeron-archive-tool [-v|--version] [-h|--help] <archive-dir> <command> [args...]\n\
                 Commands:\n\
                 \x20 describe [recording-id]\n\
                 \x20 describe-all\n\
                 \x20 count-entries\n\
                 \x20 max-entries\n\
                 \x20 pid\n\
                 \x20 errors\n\
                 \x20 mark-file\n\
                 \x20 dump [fragment-limit]\n\
                 \x20 verify [recording-id] [checksum:crc32|crc32c]\n\
                 \x20 truncate <recording-id> <position> [checksum:crc32|crc32c] [--force]\n\
                 \x20 compact [checksum:crc32|crc32c] [--force]\n\
                 \x20 update-channel <recording-id> <new-channel> [checksum:crc32|crc32c] [--force]\n\
                 \x20 migrate <src-recording-id> <dst-recording-id> [checksum:crc32|crc32c] [--force]"
            );
            Ok(())
        }
        ToolCommand::Describe(Some(rec_id)) => {
            let cat = Catalog::open_read_only(dir).map_err(|e| e.to_string())?;
            match cat.recording_descriptor(rec_id).map_err(|e| e.to_string())? {
                Some(desc) => {
                    print_descriptor(&desc);
                    Ok(())
                }
                None => Err(format!("unknown recordingId={rec_id}")),
            }
        }
        ToolCommand::Describe(None) | ToolCommand::DescribeAll => {
            let cat = Catalog::open_read_only(dir).map_err(|e| e.to_string())?;
            let descs = cat
                .list_recordings(0, cat.count().max(1))
                .map_err(|e| e.to_string())?;
            for d in &descs {
                print_descriptor(d);
            }
            Ok(())
        }
        ToolCommand::CountEntries => {
            let cat = Catalog::open_read_only(dir).map_err(|e| e.to_string())?;
            println!("{}", cat.entry_count());
            Ok(())
        }
        ToolCommand::MaxEntries => {
            let cat = Catalog::open_read_only(dir).map_err(|e| e.to_string())?;
            println!("{}", cat.max_entries());
            Ok(())
        }
        ToolCommand::Pid => {
            let reader = ArchiveMarkFileReader::open(dir).map_err(|e| e.to_string())?;
            println!("{}", reader.header().pid);
            Ok(())
        }
        ToolCommand::Errors => {
            let reader = ArchiveMarkFileReader::open(dir).map_err(|e| e.to_string())?;
            let count = reader.read_errors(0, |obs, first_ts, latest_ts, msg| {
                println!(
                    "observations={obs} firstTimestamp={first_ts} latestTimestamp={latest_ts}\n{msg}"
                );
            });
            println!("totalErrors={count}");
            Ok(())
        }
        ToolCommand::MarkFile => {
            let reader = ArchiveMarkFileReader::open(dir).map_err(|e| e.to_string())?;
            let h = reader.header();
            println!(
                "version={} archiveId={} pid={} activityTimestamp={} startTimestamp={} controlChannel=\"{}\" controlStreamId={} localControlChannel=\"{}\" localControlStreamId={} eventsChannel=\"{}\" eventsStreamId={} aeronDirectory=\"{}\"",
                h.version,
                h.archive_id,
                h.pid,
                reader.activity_timestamp(),
                h.start_timestamp,
                h.control_channel,
                h.control_stream_id,
                h.local_control_channel,
                h.local_control_stream_id,
                h.events_channel,
                h.events_stream_id,
                h.aeron_directory,
            );
            Ok(())
        }
        ToolCommand::Dump(limit) => dump_archive(dir, limit),
        ToolCommand::Verify(rec_id, checksum_name) => {
            let cs: Option<Arc<dyn Checksum>> = match checksum_name {
                Some(name) => Some(checksum_by_name(&name).map_err(|e| e.to_string())?),
                None => None,
            };
            let cat = Catalog::open_read_only_with_checksum(dir, cs).map_err(|e| e.to_string())?;
            let report = cat.verify(rec_id).map_err(|e| e.to_string())?;
            println!(
                "checkedRecordings={} checkedSegments={} errors={}",
                report.checked_recordings,
                report.checked_segments,
                report.errors.len()
            );
            if !report.errors.is_empty() {
                for err in &report.errors {
                    eprintln!("VERIFY ERROR: {err}");
                }
                return Err(format!("verification found {} errors", report.errors.len()));
            }
            Ok(())
        }
        ToolCommand::Truncate {
            recording_id,
            position,
            force,
            checksum,
        } => {
            ensure_inactive_for_mutation(dir, force)?;
            let cs = resolve_mutation_checksum(dir, checksum.as_deref())?;
            let mut cat = Catalog::open(dir, 0, 1, cs, Arc::new(SystemEpochClock))
                .map_err(|e| e.to_string())?;
            let deleted = cat
                .truncate_recording_offline(recording_id, position)
                .map_err(|e| e.to_string())?;
            println!("truncated recordingId={recording_id} position={position} deletedSegments={deleted}");
            Ok(())
        }
        ToolCommand::Compact { force, checksum } => {
            ensure_inactive_for_mutation(dir, force)?;
            let cs = resolve_mutation_checksum(dir, checksum.as_deref())?;
            let mut cat = Catalog::open(dir, 0, 1, cs, Arc::new(SystemEpochClock))
                .map_err(|e| e.to_string())?;
            let reclaimed = cat.compact().map_err(|e| e.to_string())?;
            println!("compacted reclaimedSlots={reclaimed} entries={}", cat.entry_count());
            Ok(())
        }
        ToolCommand::UpdateChannel {
            recording_id,
            channel,
            force,
            checksum,
        } => {
            ensure_inactive_for_mutation(dir, force)?;
            let cs = resolve_mutation_checksum(dir, checksum.as_deref())?;
            let stripped = strip_channel_params(&channel).map_err(|e| e.to_string())?;
            let mut cat = Catalog::open(dir, 0, 1, cs, Arc::new(SystemEpochClock))
                .map_err(|e| e.to_string())?;
            cat.update_channel(recording_id, &stripped, &channel)
                .map_err(|e| e.to_string())?;
            println!("updatedChannel recordingId={recording_id} stripped=\"{stripped}\"");
            Ok(())
        }
        ToolCommand::Migrate {
            src_recording_id,
            dst_recording_id,
            force,
            checksum,
        } => {
            ensure_inactive_for_mutation(dir, force)?;
            let cs = resolve_mutation_checksum(dir, checksum.as_deref())?;
            let mut cat = Catalog::open(dir, 0, 1, cs, Arc::new(SystemEpochClock))
                .map_err(|e| e.to_string())?;
            let migrated = cat
                .migrate_segments_offline(src_recording_id, dst_recording_id)
                .map_err(|e| e.to_string())?;
            println!("migrated src={src_recording_id} dst={dst_recording_id} segments={migrated}");
            Ok(())
        }
    }
}

fn resolve_mutation_checksum(
    dir: &Path,
    checksum_name: Option<&str>,
) -> Result<Option<Arc<dyn Checksum>>, String> {
    if let Some(name) = checksum_name {
        return Ok(Some(checksum_by_name(name).map_err(|e| e.to_string())?));
    }
    let ro = Catalog::open_read_only(dir).map_err(|e| e.to_string())?;
    if ro.has_checksums().map_err(|e| e.to_string())? {
        return Err(
            "catalog entries contain checksums; pass checksum:crc32 or checksum:crc32c".into(),
        );
    }
    Ok(None)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match parse_tool_args(&args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = run(parsed) {
        eprintln!("Failed: {e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tool_subcommands() {
        assert_eq!(
            parse_tool_args(&["-v".into()]).unwrap().command,
            ToolCommand::Version
        );
        assert_eq!(
            parse_tool_args(&["--help".into()]).unwrap().command,
            ToolCommand::Help
        );
        let v = parse_tool_args(&[
            "/tmp/arch".into(),
            "verify".into(),
            "7".into(),
            "checksum:crc32c".into(),
        ])
        .unwrap();
        assert_eq!(
            v.command,
            ToolCommand::Verify(Some(7), Some("crc32c".into()))
        );
        let t = parse_tool_args(&[
            "/tmp/arch".into(),
            "truncate".into(),
            "3".into(),
            "4096".into(),
            "--force".into(),
        ])
        .unwrap();
        assert_eq!(
            t.command,
            ToolCommand::Truncate {
                recording_id: 3,
                position: 4096,
                force: true,
                checksum: None,
            }
        );
        for cmd_name in ["compact", "truncate", "update-channel", "migrate"] {
            let mut args = vec!["/tmp/arch".to_string(), cmd_name.to_string()];
            if cmd_name == "truncate" {
                args.extend(["3".into(), "4096".into()]);
            } else if cmd_name == "update-channel" {
                args.extend(["3".into(), "aeron:ipc".into()]);
            } else if cmd_name == "migrate" {
                args.extend(["3".into(), "4".into()]);
            }
            args.push("checksum:crc32".into());
            let parsed = parse_tool_args(&args).unwrap();
            match parsed.command {
                ToolCommand::Truncate { checksum, .. }
                | ToolCommand::Compact { checksum, .. }
                | ToolCommand::UpdateChannel { checksum, .. }
                | ToolCommand::Migrate { checksum, .. } => {
                    assert_eq!(checksum.as_deref(), Some("crc32"));
                }
                other => panic!("unexpected parsed variant: {other:?}"),
            }
        }
        assert!(parse_tool_args(&["/tmp/arch".into(), "bogus".into()]).is_err());
    }
}
