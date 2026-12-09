use std::cell::RefCell;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use aeron_archive::{
    AeronArchive, ArchiveContext, ArchiveThreadingMode, ArchivingMediaDriver, RecordingPos,
    SourceLocation, NULL_COUNTER_ID,
};
use aeron_client::FragmentAssembler;
use aeron_common::channel_uri::IPC_CHANNEL;
use aeron_driver::{Context as DriverContext, ThreadingMode};
use aeron_samples::{
    flag_value, has_flag, install_shutdown_handler, is_retryable_offer, parse_flag,
    unique_sample_dir, wait_until,
};

struct CleanupDir(Option<PathBuf>);

impl Drop for CleanupDir {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = std::fs::remove_dir_all(p);
        }
    }
}

fn print_help() {
    println!(
        "Usage: archive-sample [--dir DIR] [--archive-dir DIR] [--no-embedded] \
[--channel URI] [--stream ID] [--replay-stream ID] [--messages N] [--size BYTES] [--timeout-secs S]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if has_flag(&args, "-v") || has_flag(&args, "--version") {
        println!("archive-sample {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if has_flag(&args, "-h") || has_flag(&args, "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let no_embedded = has_flag(&args, "--no-embedded");
    let explicit_dir = flag_value(&args, "--dir").map(PathBuf::from);
    let explicit_archive_dir = flag_value(&args, "--archive-dir").map(PathBuf::from);
    let channel = flag_value(&args, "--channel").unwrap_or_else(|| IPC_CHANNEL.to_string());
    let stream_id = match parse_flag::<i32>(&args, "--stream") {
        Ok(v) => v.unwrap_or(1033),
        Err(e) => {
            eprintln!("archive-sample: {e}");
            return ExitCode::from(2);
        }
    };
    let replay_stream_id = match parse_flag::<i32>(&args, "--replay-stream") {
        Ok(v) => v.unwrap_or(1034),
        Err(e) => {
            eprintln!("archive-sample: {e}");
            return ExitCode::from(2);
        }
    };
    let messages = match parse_flag::<usize>(&args, "--messages") {
        Ok(v) => v.unwrap_or(50).max(1),
        Err(e) => {
            eprintln!("archive-sample: {e}");
            return ExitCode::from(2);
        }
    };
    let size = match parse_flag::<usize>(&args, "--size") {
        Ok(v) => v.unwrap_or(64).max(8),
        Err(e) => {
            eprintln!("archive-sample: {e}");
            return ExitCode::from(2);
        }
    };
    let timeout_secs = match parse_flag::<u64>(&args, "--timeout-secs") {
        Ok(v) => v.unwrap_or(15),
        Err(e) => {
            eprintln!("archive-sample: {e}");
            return ExitCode::from(2);
        }
    };

    let shutdown = install_shutdown_handler();
    let base_tmp = if no_embedded {
        CleanupDir(None)
    } else {
        CleanupDir(Some(unique_sample_dir("arch")))
    };

    let mut amd_opt = if !no_embedded {
        let root = base_tmp.0.as_ref().unwrap();
        let d_dir = explicit_dir.clone().unwrap_or_else(|| root.join("aeron"));
        let a_dir = explicit_archive_dir.unwrap_or_else(|| root.join("archive"));
        let d_ctx = DriverContext::new()
            .set_aeron_dir(&d_dir)
            .small_buffers()
            .set_threading_mode(ThreadingMode::Shared)
            .set_dir_delete_on_start(true)
            .set_dir_delete_on_shutdown(true);
        let a_ctx = ArchiveContext::new()
            .small_buffers()
            .archive_dir(&a_dir)
            .segment_file_length(128 * 1024)
            .threading_mode(ArchiveThreadingMode::Shared)
            .delete_archive_on_start(true);
        match ArchivingMediaDriver::launch(d_ctx, a_ctx) {
            Ok(amd) => Some(amd),
            Err(e) => {
                eprintln!("archive-sample: launch ArchivingMediaDriver failed: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        None
    };

    let aeron_dir_str = match (&amd_opt, &explicit_dir) {
        (Some(amd), _) => amd.driver().context().aeron_dir().to_string_lossy().into_owned(),
        (None, Some(d)) => d.to_string_lossy().into_owned(),
        (None, None) => std::env::var("AERON_DIR").unwrap_or_else(|_| {
            aeron_common::channel_uri::default_aeron_dir()
                .to_string_lossy()
                .into_owned()
        }),
    };

    let timeout = Duration::from_secs(timeout_secs);
    let result = (|| -> Result<(), String> {
        let mut client = AeronArchive::connect_local(&aeron_dir_str).map_err(|e| e.to_string())?;
        let sub_id = client
            .start_recording(&channel, stream_id, SourceLocation::Local)
            .map_err(|e| e.to_string())?;

        let mut pub_ = client
            .aeron()
            .add_exclusive_publication(&channel, stream_id)
            .map_err(|e| e.to_string())?;
        if !wait_until(timeout, shutdown, || pub_.is_connected()) {
            return Err("timed out waiting for archive recording subscription".into());
        }

        let session_id = pub_.session_id();
        let mut rec_id = -1i64;
        if !wait_until(timeout, shutdown, || {
            let reader = client.aeron().counters_reader();
            let cid = RecordingPos::find_counter_id_by_session(
                &reader,
                session_id,
                client.archive_id(),
            );
            if cid != NULL_COUNTER_ID {
                rec_id = RecordingPos::get_recording_id(&reader, cid);
                rec_id >= 0
            } else {
                false
            }
        }) {
            return Err("timed out waiting for RecordingPos counter".into());
        }

        let mut expected = Vec::with_capacity(messages);
        let mut last_pos = 0i64;
        for seq in 0..messages {
            let mut msg = vec![0x61u8; size];
            msg[..8].copy_from_slice(&(seq as u64).to_le_bytes());
            let dl = Instant::now() + timeout;
            loop {
                match pub_.offer(&msg) {
                    Ok(pos) => {
                        last_pos = pos;
                        break;
                    }
                    Err(e) if is_retryable_offer(&e) => {
                        if shutdown.load(Ordering::Acquire) || Instant::now() >= dl {
                            return Err(format!("timed out offering seq {seq}: {e}"));
                        }
                        std::thread::yield_now();
                    }
                    Err(e) => return Err(format!("offer failed: {e}")),
                }
            }
            expected.push(msg);
        }

        if !wait_until(timeout, shutdown, || {
            client.get_recording_position(rec_id).unwrap_or(-1) >= last_pos
        }) {
            return Err("timed out waiting for archive recording catch-up".into());
        }

        drop(pub_);
        if !wait_until(timeout, shutdown, || {
            client.get_stop_position(rec_id).unwrap_or(-1) == last_pos
        }) {
            return Err("timed out waiting for recording stop position".into());
        }
        client
            .stop_recording_subscription(sub_id)
            .map_err(|e| e.to_string())?;

        let desc = client
            .list_recording(rec_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("missing recording descriptor for recId={rec_id}"))?;
        println!(
            "[archive-sample] recorded id={} range=[{}..{}] streamId={} channel={}",
            desc.recording_id,
            desc.start_position,
            desc.stop_position,
            desc.stream_id,
            desc.stripped_channel
        );

        let (_replay_id, rsub) = client
            .replay(rec_id, 0, last_pos, &channel, replay_stream_id)
            .map_err(|e| e.to_string())?;
        let received = RefCell::new(Vec::with_capacity(messages));
        let mut asm = FragmentAssembler::new(|data, _| received.borrow_mut().push(data.to_vec()));
        if !wait_until(timeout, shutdown, || {
            rsub.poll(|d, h| asm.on_fragment(d, h), 16);
            received.borrow().len() >= expected.len()
        }) {
            return Err(format!(
                "timed out replaying recording (got {}/{})",
                received.borrow().len(),
                expected.len()
            ));
        }
        let received = received.into_inner();
        if received != expected {
            return Err("replayed payload mismatch".into());
        }
        println!(
            "[archive-sample] verified replay of {} messages ({} bytes total)",
            received.len(),
            last_pos
        );
        Ok(())
    })();

    if let Some(ref mut amd) = amd_opt {
        amd.close();
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("archive-sample: {e}");
            ExitCode::from(1)
        }
    }
}
