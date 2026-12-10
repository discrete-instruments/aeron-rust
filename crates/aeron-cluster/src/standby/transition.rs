use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aeron_client::{Aeron, Context as ClientContext, Subscription};
use aeron_common::bitutil::NULL_VALUE;
use aeron_common::concurrent::{Agent, AgentRunner};
use aeron_common::counters::CLUSTER_TRANSITION_MODULE_STATE_TYPE_ID;

use crate::codecs::{
    ClusterComponentType, SbeMessageHeader, SessionAssembler, TransitionNode, CLUSTER_SCHEMA_ID,
    TEMPLATE_TRANSITION_NODE,
};
use crate::consensus::{ConsensusModule, ConsensusModuleContext};
use crate::counters::TransitionModuleCounters;
use crate::error::{ClusterError, Result};
use crate::member::ClusterMember;
use crate::state_files::{
    ClusterMarkFile, RecordingLog, NODE_STATE_FILE_NAME, RECORDING_LOG_FILE_NAME,
    TRANSITION_MARK_FILE_NAME,
};

use super::agent::{ClusterStandbyAgent, ClusterStandbyState, StandbyLogHandler};
use super::context::ClusterStandbyContext;

pub const TRANSITION_REQUEST_FILE_NAME: &str = "transition-request";
pub const TRANSITION_STATE_FILE_NAME: &str = "transition-state";
pub const TRANSITION_CONTROL_STREAM_ID_DEFAULT: i32 = 110;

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
    pub control_channel: Option<String>,
    pub control_stream_id: i32,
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
            control_channel: None,
            control_stream_id: TRANSITION_CONTROL_STREAM_ID_DEFAULT,
        }
    }

    pub fn transition_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.transition_dir = Some(dir.into());
        self
    }

    pub fn control_channel(mut self, channel: impl Into<String>) -> Self {
        self.control_channel = Some(channel.into());
        self
    }

    pub fn control_stream_id(mut self, stream_id: i32) -> Self {
        self.control_stream_id = stream_id;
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
    consensus_module: Option<ConsensusModule>,
    counters: Option<TransitionModuleCounters>,
    control_sub: Option<Subscription>,
    control_assembler: SessionAssembler,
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

        let control_sub = if let Some(ch) = ctx
            .control_channel
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            validate_control_channel(ch)?;
            Some(aeron.add_subscription(ch, ctx.control_stream_id)?)
        } else {
            None
        };

        let standby = ClusterStandbyAgent::start(ctx.cluster_standby_context.clone(), handler)?;
        counters
            .transition_state
            .atomic()
            .set_ordered(TransitionModuleState::Standby as i64);
        write_transition_state_file(&tdir, TransitionModuleState::Standby)?;

        Ok(Self {
            ctx,
            standby_agent: Some(standby),
            consensus_module: None,
            counters: Some(counters),
            control_sub,
            control_assembler: SessionAssembler::new(),
            _aeron: aeron,
            mark_file: Some(mark_file),
            state: TransitionModuleState::Standby,
            transition_requested: Arc::new(AtomicBool::new(false)),
            requested_member_id: Arc::new(AtomicI32::new(NULL_VALUE)),
            transition_deadline_ns: Arc::new(AtomicI64::new(0)),
            last_error: None,
        })
    }

    /// Launches [`TransitionModule`] on a dedicated background thread driven by an [`AgentRunner`].
    pub fn launch_threaded(
        ctx: TransitionModuleContext,
        handler: Box<dyn StandbyLogHandler>,
    ) -> Result<TransitionModuleRunner> {
        TransitionModuleRunner::launch(ctx, handler)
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
        let delay_ns = delay.as_nanos().min(i64::MAX as u128) as i64;
        self.transition_deadline_ns
            .store(now.saturating_add(delay_ns), Ordering::Release);
        self.transition_requested.store(true, Ordering::Release);
    }

    /// Requests node replacement into `member_id` of the existing cluster after `delay`.
    pub fn request_transition_as_member(&mut self, member_id: i32, delay: Duration) {
        self.requested_member_id.store(member_id, Ordering::Release);
        let now = self.ctx.cluster_standby_context.nano_clock.nano_time();
        let delay_ns = delay.as_nanos().min(i64::MAX as u128) as i64;
        self.transition_deadline_ns
            .store(now.saturating_add(delay_ns), Ordering::Release);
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

        if !self.transition_requested.load(Ordering::Acquire)
            && self.state == TransitionModuleState::Standby
        {
            self.poll_control_commands();
            if !self.transition_requested.load(Ordering::Acquire)
                && self
                    .ctx
                    .resolved_transition_dir()
                    .join(TRANSITION_MARK_FILE_NAME)
                    .exists()
            {
                self.poll_transition_request_file(cycle_start);
            }
        }

        let work = match self.state {
            TransitionModuleState::Standby => {
                let w = if let Some(agent) = self.standby_agent.as_mut() {
                    match agent.do_work() {
                        Ok(w) => w,
                        Err(err) => {
                            let c_err: ClusterError = err.into();
                            self.fail_and_close(&c_err.to_string());
                            return Err(c_err);
                        }
                    }
                } else {
                    0
                };
                if self.transition_requested.load(Ordering::Acquire)
                    && cycle_start >= self.transition_deadline_ns.load(Ordering::Acquire)
                {
                    if let Err(err) = self.execute_transition() {
                        self.fail_and_close(&err.to_string());
                        return Err(err);
                    }
                    return Ok(w + 1);
                }
                w
            }
            TransitionModuleState::Consensus => {
                if self
                    .consensus_module
                    .as_ref()
                    .map(|cm| !cm.is_running())
                    .unwrap_or(false)
                {
                    if let Some(c) = self.counters.as_ref() {
                        c.transition_state
                            .atomic()
                            .set_ordered(TransitionModuleState::Closed as i64);
                    }
                    let tdir = self.ctx.resolved_transition_dir();
                    let _ = write_transition_state_file(&tdir, TransitionModuleState::Closed);
                    self.state = TransitionModuleState::Closed;
                }
                0
            }
            TransitionModuleState::Init | TransitionModuleState::Closed => 0,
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

    fn fail_and_close(&mut self, msg: &str) {
        self.last_error = Some(msg.to_string());
        if let Some(c) = self.counters.as_ref() {
            c.error_count.atomic().increment_ordered();
            c.transition_state
                .atomic()
                .set_ordered(TransitionModuleState::Closed as i64);
        }
        if let Some(m) = self.mark_file.as_ref() {
            m.error_log().record(-1, msg);
        }
        let tdir = self.ctx.resolved_transition_dir();
        let _ = write_transition_state_file(&tdir, TransitionModuleState::Closed);
        self.state = TransitionModuleState::Closed;
    }

    fn poll_control_commands(&mut self) {
        let Some(sub) = self.control_sub.as_ref() else {
            return;
        };
        let mut received = None;
        self.control_assembler.poll(sub, 4, |buf, _hdr| {
            if let Ok(sh) = SbeMessageHeader::decode(buf) {
                if sh.schema_id == CLUSTER_SCHEMA_ID
                    && sh.template_id == TEMPLATE_TRANSITION_NODE
                {
                    if let Ok(msg) = TransitionNode::decode(buf) {
                        received = Some(msg);
                    }
                }
            }
        });
        if let Some(msg) = received {
            self.on_transition_node(msg);
        }
    }

    fn poll_transition_request_file(&mut self, cycle_start: i64) {
        let req_path = self.ctx.resolved_transition_dir().join(TRANSITION_REQUEST_FILE_NAME);
        let Ok(bytes) = aeron_common::mapped_file::read_regular_file_bounded(&req_path, 4096)
        else {
            return;
        };
        let Ok(raw) = std::str::from_utf8(&bytes) else {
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

        // Validate ConsensusModuleContext (and target member ID membership) BEFORE tearing down standby.
        let mut cm_ctx = self.ctx.consensus_module_context.clone();
        if target_member_id != NULL_VALUE {
            cm_ctx.member_id = target_member_id;
        }
        cm_ctx.delete_dir_on_start = false;
        cm_ctx.close_recovered_sessions_on_start = true;
        cm_ctx.conclude()?;
        if target_member_id != NULL_VALUE && !cm_ctx.cluster_members.trim().is_empty() {
            let members = ClusterMember::parse(&cm_ctx.cluster_members)?;
            if !members.iter().any(|m| m.id == target_member_id) {
                return Err(ClusterError::Configuration(format!(
                    "transition target member_id={target_member_id} not found in cluster_members"
                )));
            }
        }

        if let Some(mut agent) = self.standby_agent.take() {
            agent.close_sessions_for_transition();
            agent.set_state(ClusterStandbyState::Transitioning);
            agent.on_close();
        }

        // Atomically sync standby recording.log and node-state.dat into consensus dir when dirs differ.
        let standby_dir = &self.ctx.cluster_standby_context.standby_dir;
        let consensus_dir = &self.ctx.consensus_module_context.cluster_dir;
        std::fs::create_dir_all(consensus_dir)?;

    let standby_log = standby_dir.join(RECORDING_LOG_FILE_NAME);
    let consensus_log = consensus_dir.join(RECORDING_LOG_FILE_NAME);
    if standby_log != consensus_log && standby_log.exists() {
        RecordingLog::open_read_only(standby_dir)?;
        atomic_copy_file(&standby_log, &consensus_log)?;
    }

        let standby_node_state = standby_dir.join(NODE_STATE_FILE_NAME);
        let consensus_node_state = consensus_dir.join(NODE_STATE_FILE_NAME);
        if standby_node_state != consensus_node_state && standby_node_state.exists() {
            atomic_copy_file(&standby_node_state, &consensus_node_state)?;
        }

        // Archive standby's cluster-mark.dat instead of removing it when dirs match.
        let shared_mark = consensus_dir.join("cluster-mark.dat");
        if *standby_dir == *consensus_dir && shared_mark.exists() {
            let archived = consensus_dir.join("cluster-mark.dat.standby.bak");
            std::fs::rename(&shared_mark, archived)?;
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

    fn close_inner(&mut self) {
        if let Some(mut agent) = self.standby_agent.take() {
            agent.on_close();
        }
        if let Some(mut cm) = self.consensus_module.take() {
            cm.close();
        }
        if let Some(sub) = self.control_sub.take() {
            let _ = sub.close();
        }
        if let Some(c) = self.counters.take() {
            c.transition_state
                .atomic()
                .set_ordered(TransitionModuleState::Closed as i64);
        }
        if self.state != TransitionModuleState::Closed {
            let _ = write_transition_state_file(
                &self.ctx.resolved_transition_dir(),
                TransitionModuleState::Closed,
            );
            self.state = TransitionModuleState::Closed;
        }
        if let Some(mut m) = self.mark_file.take() {
            m.close();
        }
    }

    pub fn close(mut self) {
        self.close_inner();
    }
}

impl Drop for TransitionModule {
    fn drop(&mut self) {
        self.close_inner();
    }
}

impl Agent for TransitionModule {
    fn do_work(&mut self) -> aeron_common::error::Result<usize> {
        TransitionModule::do_work(self)
            .map_err(|e| aeron_common::AeronError::AgentTermination(e.to_string()))
    }

    fn on_close(&mut self) {
        self.close_inner();
    }

    fn role_name(&self) -> &str {
        "transition-module"
    }
}

/// Threaded wrapper driving [`TransitionModule`] via an [`AgentRunner`].
pub struct TransitionModuleRunner {
    runner: AgentRunner,
}

impl TransitionModuleRunner {
    pub fn launch(
        ctx: TransitionModuleContext,
        handler: Box<dyn StandbyLogHandler>,
    ) -> Result<Self> {
        let idle = (ctx.cluster_standby_context.idle_strategy_factory)();
        let tm = TransitionModule::launch(ctx, handler)?;
        let runner = AgentRunner::start(
            tm,
            idle,
            Arc::new(|err| eprintln!("TransitionModule error: {err}")),
        )?;
        Ok(Self { runner })
    }

    #[inline]
    pub fn is_running(&self) -> bool {
        self.runner.is_running()
    }

    pub fn close(self) {
        drop(self.runner);
    }
}

fn atomic_copy_file(src: &Path, dst: &Path) -> Result<()> {
    let mut reader = aeron_common::mapped_file::open_nofollow_regular(src, true, false)?;
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = dst
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("copy");
    let nonce = aeron_common::bitutil::crypto_random_u64();
    let tmp = parent.join(format!("{fname}.tmp.{}.{nonce:016x}", std::process::id()));
    let copy_res = (|| -> std::io::Result<()> {
        let mut writer = aeron_common::mapped_file::create_new_nofollow(&tmp, false, true, None)?;
        std::io::copy(&mut reader, &mut writer)?;
        writer.sync_all()?;
        Ok(())
    })();
    if let Err(e) = copy_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    if let Err(e) = std::fs::rename(&tmp, dst) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

fn validate_control_channel(ch: &str) -> Result<()> {
    let uri = aeron_common::channel_uri::ChannelUri::parse(ch).map_err(|e| {
        ClusterError::Configuration(format!(
            "invalid TransitionModule control_channel '{ch}': {e}"
        ))
    })?;
    if !uri.prefix().is_empty() || uri.media() != "ipc" {
        return Err(ClusterError::Configuration(format!(
            "TransitionModule control_channel must be plain aeron:ipc, got '{ch}'"
        )));
    }
    Ok(())
}

fn write_transition_state_file(dir: &Path, state: TransitionModuleState) -> Result<()> {
    let label = match state {
        TransitionModuleState::Init => "INIT",
        TransitionModuleState::Standby => "STANDBY",
        TransitionModuleState::Consensus => "CONSENSUS",
        TransitionModuleState::Closed => "CLOSED",
    };
    aeron_common::mapped_file::write_atomic_nofollow(
        &dir.join(TRANSITION_STATE_FILE_NAME),
        label.as_bytes(),
        None,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_control_channel;

    #[test]
    fn clus2_01_rejects_non_ipc_control_channel() {
        assert!(validate_control_channel("aeron:ipc").is_ok());
        assert!(validate_control_channel("aeron:udp?endpoint=127.0.0.1:40100").is_err());
        assert!(validate_control_channel("aeron-spy:aeron:ipc").is_err());
        assert!(validate_control_channel("invalid").is_err());
    }
}
