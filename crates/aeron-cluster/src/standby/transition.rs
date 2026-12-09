use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aeron_client::{Aeron, Context as ClientContext};
use aeron_common::bitutil::NULL_VALUE;
use aeron_common::concurrent::Agent;
use aeron_common::counters::CLUSTER_TRANSITION_MODULE_STATE_TYPE_ID;

use crate::codecs::{ClusterComponentType, TransitionNode};
use crate::consensus::{ConsensusModule, ConsensusModuleContext};
use crate::counters::TransitionModuleCounters;
use crate::error::Result;
use crate::state_files::{ClusterMarkFile, RECORDING_LOG_FILE_NAME, TRANSITION_MARK_FILE_NAME};

use super::agent::{ClusterStandby, ClusterStandbyAgent, ClusterStandbyState, StandbyLogHandler};
use super::context::ClusterStandbyContext;

pub const TRANSITION_REQUEST_FILE_NAME: &str = "transition-request";
pub const TRANSITION_STATE_FILE_NAME: &str = "transition-state";

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionModuleState {
    Init = 0,
    Standby = 1,
    Consensus = 2,
    Closed = 3,
}

#[derive(Clone)]
pub struct TransitionModuleContext {
    pub consensus_module_context: ConsensusModuleContext,
    pub cluster_standby_context: ClusterStandbyContext,
    pub transition_dir: Option<PathBuf>,
}

impl TransitionModuleContext {
    pub fn new(
        consensus_module_context: ConsensusModuleContext,
        cluster_standby_context: ClusterStandbyContext,
    ) -> Self {
        Self {
            consensus_module_context,
            cluster_standby_context,
            transition_dir: None,
        }
    }

    pub fn transition_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.transition_dir = Some(dir.into());
        self
    }

    pub fn resolved_transition_dir(&self) -> PathBuf {
        self.transition_dir
            .clone()
            .unwrap_or_else(|| self.cluster_standby_context.standby_dir.clone())
    }
}

/// Coordinator supervising [`ClusterStandby`] -> [`ConsensusModule`] failover / replacement.
pub struct TransitionModule {
    ctx: TransitionModuleContext,
    standby_agent: Option<ClusterStandbyAgent>,
    standby_runner: Option<ClusterStandby>,
    consensus_module: Option<ConsensusModule>,
    counters: Option<TransitionModuleCounters>,
    _aeron: Aeron,
    mark_file: Option<ClusterMarkFile>,
    state: TransitionModuleState,
    transition_requested: Arc<AtomicBool>,
    requested_member_id: Arc<AtomicI32>,
    transition_deadline_ns: Arc<AtomicI64>,
    last_error: Option<String>,
}

impl TransitionModule {
    /// Launches [`TransitionModule`] in STANDBY mode, ready to transition on command.
    pub fn launch(
        mut ctx: TransitionModuleContext,
        handler: Box<dyn StandbyLogHandler>,
    ) -> Result<Self> {
        let tdir = ctx.resolved_transition_dir();
        std::fs::create_dir_all(&tdir)?;
        write_transition_state_file(&tdir, TransitionModuleState::Init)?;

        ctx.cluster_standby_context.conclude()?;
        let aeron = Aeron::connect(
            ClientContext::new().set_aeron_dir(&ctx.cluster_standby_context.aeron_dir),
        )?;
        let mark_file = ClusterMarkFile::create(
            &tdir.join(TRANSITION_MARK_FILE_NAME),
            ClusterComponentType::Standby,
            ctx.cluster_standby_context.error_buffer_length,
            ctx.cluster_standby_context.liveness_timeout_ms,
            ctx.cluster_standby_context.epoch_clock.clone(),
            ctx.cluster_standby_context.archive_control_request_stream_id,
            ctx.cluster_standby_context.snapshot_stream_id,
            ctx.cluster_standby_context.consensus_stream_id,
            0,
            ctx.cluster_standby_context.cluster_member_id,
            NULL_VALUE,
            ctx.cluster_standby_context.cluster_id,
            &ctx.cluster_standby_context.aeron_dir.to_string_lossy(),
            "",
            "",
            "transition-module",
        )?;
        mark_file.signal_ready(ctx.cluster_standby_context.epoch_clock.time());

        let counters = TransitionModuleCounters::allocate(
            &aeron,
            ctx.cluster_standby_context.cluster_id,
            ctx.cluster_standby_context.cluster_member_id,
        )?;
        let _ = CLUSTER_TRANSITION_MODULE_STATE_TYPE_ID;

        let standby = ClusterStandbyAgent::start(ctx.cluster_standby_context.clone(), handler)?;
        counters
            .transition_state
            .atomic()
            .set_ordered(TransitionModuleState::Standby as i64);
        write_transition_state_file(&tdir, TransitionModuleState::Standby)?;

        Ok(Self {
            ctx,
            standby_agent: Some(standby),
            standby_runner: None,
            consensus_module: None,
            counters: Some(counters),
            _aeron: aeron,
            mark_file: Some(mark_file),
            state: TransitionModuleState::Standby,
            transition_requested: Arc::new(AtomicBool::new(false)),
            requested_member_id: Arc::new(AtomicI32::new(NULL_VALUE)),
            transition_deadline_ns: Arc::new(AtomicI64::new(0)),
            last_error: None,
        })
    }

    #[inline]
    pub fn state(&self) -> TransitionModuleState {
        self.state
    }

    #[inline]
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    #[inline]
    pub fn standby_agent_mut(&mut self) -> Option<&mut ClusterStandbyAgent> {
        self.standby_agent.as_mut()
    }

    /// Requests transition into a new cluster after `delay`.
    pub fn request_transition(&mut self, delay: Duration) {
        self.requested_member_id.store(NULL_VALUE, Ordering::Release);
        let now = self.ctx.cluster_standby_context.nano_clock.nano_time();
        self.transition_deadline_ns
            .store(now.saturating_add(delay.as_nanos() as i64), Ordering::Release);
        self.transition_requested.store(true, Ordering::Release);
    }

    /// Requests node replacement into `member_id` of the existing cluster after `delay`.
    pub fn request_transition_as_member(&mut self, member_id: i32, delay: Duration) {
        self.requested_member_id.store(member_id, Ordering::Release);
        let now = self.ctx.cluster_standby_context.nano_clock.nano_time();
        self.transition_deadline_ns
            .store(now.saturating_add(delay.as_nanos() as i64), Ordering::Release);
        self.transition_requested.store(true, Ordering::Release);
    }

    /// Programmatic message handler equivalent of `transition` / `transition-as-member`.
    pub fn on_transition_node(&mut self, msg: TransitionNode) {
        let delay = Duration::from_nanos(msg.delay_ns.max(0) as u64);
        if msg.member_id == NULL_VALUE {
            self.request_transition(delay);
        } else {
            self.request_transition_as_member(msg.member_id, delay);
        }
    }

    pub fn do_work(&mut self) -> Result<usize> {
        let cycle_start = self.ctx.cluster_standby_context.nano_clock.nano_time();
        if let Some(m) = self.mark_file.as_ref() {
            m.update_activity_timestamp(self.ctx.cluster_standby_context.epoch_clock.time());
        }

        // Check command file triggered by CLI (`aeron-cluster-tool transition ...`).
        if !self.transition_requested.load(Ordering::Acquire)
            && self.state == TransitionModuleState::Standby
        {
            self.poll_transition_request_file(cycle_start);
        }

        let work = match self.state {
            TransitionModuleState::Standby => {
                let w = if let Some(agent) = self.standby_agent.as_mut() {
                    agent.do_work()?
                } else {
                    0
                };
                if self.transition_requested.load(Ordering::Acquire)
                    && cycle_start >= self.transition_deadline_ns.load(Ordering::Acquire)
                {
                    if let Err(err) = self.execute_transition() {
                        let msg = err.to_string();
                        self.last_error = Some(msg.clone());
                        if let Some(c) = self.counters.as_ref() {
                            c.error_count.atomic().increment_ordered();
                            c.transition_state
                                .atomic()
                                .set_ordered(TransitionModuleState::Closed as i64);
                        }
                        if let Some(m) = self.mark_file.as_ref() {
                            m.error_log().record(-1, &msg);
                        }
                        let tdir = self.ctx.resolved_transition_dir();
                        let _ = write_transition_state_file(&tdir, TransitionModuleState::Closed);
                        self.state = TransitionModuleState::Closed;
                        return Err(err);
                    }
                    return Ok(w + 1);
                }
                w
            }
            TransitionModuleState::Init
            | TransitionModuleState::Consensus
            | TransitionModuleState::Closed => 0,
        };

        if let Some(c) = self.counters.as_ref() {
            let elapsed = self
                .ctx
                .cluster_standby_context
                .nano_clock
                .nano_time()
                .saturating_sub(cycle_start);
            let max_c = c.max_cycle_time.atomic();
            if elapsed > max_c.get() {
                max_c.set_ordered(elapsed);
            }
            if elapsed > self.ctx.cluster_standby_context.standby_cycle_threshold_ns {
                c.cycle_time_exceeded.atomic().increment_ordered();
            }
        }
        Ok(work)
    }

    fn poll_transition_request_file(&mut self, cycle_start: i64) {
        let req_path = self.ctx.resolved_transition_dir().join(TRANSITION_REQUEST_FILE_NAME);
        let Ok(raw) = std::fs::read_to_string(&req_path) else {
            return;
        };
        let mut parts = raw.split_whitespace();
        let (Some(member_id), Some(delay_ns)) = (
            parts.next().and_then(|s| s.parse::<i32>().ok()),
            parts.next().and_then(|s| s.parse::<i64>().ok()),
        ) else {
            return;
        };
        let _ = std::fs::remove_file(&req_path);
        self.requested_member_id.store(member_id, Ordering::Release);
        self.transition_deadline_ns
            .store(cycle_start.saturating_add(delay_ns.max(0)), Ordering::Release);
        self.transition_requested.store(true, Ordering::Release);
    }

    fn execute_transition(&mut self) -> Result<()> {
        let target_member_id = self.requested_member_id.load(Ordering::Acquire);

        if let Some(runner) = self.standby_runner.take() {
            runner.close();
        }
        if let Some(mut agent) = self.standby_agent.take() {
            agent.close_sessions_for_transition();
            agent.set_state(ClusterStandbyState::Transitioning);
            agent.on_close();
        }

        // Sync standby recording.log into consensus dir when directories differ.
        let standby_log = self
            .ctx
            .cluster_standby_context
            .standby_dir
            .join(RECORDING_LOG_FILE_NAME);
        let consensus_dir = &self.ctx.consensus_module_context.cluster_dir;
        std::fs::create_dir_all(consensus_dir)?;
        let consensus_log = consensus_dir.join(RECORDING_LOG_FILE_NAME);
        if standby_log != consensus_log && standby_log.exists() {
            std::fs::copy(&standby_log, &consensus_log)?;
        }

        let mut cm_ctx = self.ctx.consensus_module_context.clone();
        if target_member_id != NULL_VALUE {
            cm_ctx.member_id = target_member_id;
        }
        // Release standby's cluster-mark.dat lock if sharing the directory before ConsensusModule starts.
        let shared_mark = consensus_dir.join("cluster-mark.dat");
        if self.ctx.cluster_standby_context.standby_dir == *consensus_dir && shared_mark.exists() {
            let _ = std::fs::remove_file(&shared_mark);
        }

        let cm = ConsensusModule::launch(cm_ctx)?;
        self.consensus_module = Some(cm);
        self.state = TransitionModuleState::Consensus;
        if let Some(c) = self.counters.as_ref() {
            c.transition_state
                .atomic()
                .set_ordered(TransitionModuleState::Consensus as i64);
        }
        let tdir = self.ctx.resolved_transition_dir();
        write_transition_state_file(&tdir, TransitionModuleState::Consensus)?;
        Ok(())
    }

    pub fn close(mut self) {
        if let Some(mut agent) = self.standby_agent.take() {
            agent.on_close();
        }
        if let Some(r) = self.standby_runner.take() {
            r.close();
        }
        if let Some(mut cm) = self.consensus_module.take() {
            cm.close();
        }
        if let Some(c) = self.counters.take() {
            c.transition_state
                .atomic()
                .set_ordered(TransitionModuleState::Closed as i64);
        }
        let _ = write_transition_state_file(
            &self.ctx.resolved_transition_dir(),
            TransitionModuleState::Closed,
        );
        if let Some(mut m) = self.mark_file.take() {
            m.close();
        }
    }
}

fn write_transition_state_file(dir: &Path, state: TransitionModuleState) -> Result<()> {
    use std::io::Write;
    let label = match state {
        TransitionModuleState::Init => "INIT",
        TransitionModuleState::Standby => "STANDBY",
        TransitionModuleState::Consensus => "CONSENSUS",
        TransitionModuleState::Closed => "CLOSED",
    };
    let tmp = dir.join(format!("{TRANSITION_STATE_FILE_NAME}.tmp.{}", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp)?;
    f.write_all(label.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, dir.join(TRANSITION_STATE_FILE_NAME))?;
    Ok(())
}
