use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use aeron_archive::{AeronArchive, AuthorisationService};
pub use aeron_client::ControlledAction;
use aeron_client::{Aeron, ExclusivePublication, Image, Subscription};
use aeron_common::bitutil::NULL_VALUE_I64;
use aeron_common::concurrent::IdleStrategy;
use aeron_common::error::OfferError;
use aeron_common::logbuffer::Header;

use crate::codecs::{CloseReason, ClusterTimeUnit};
use crate::consensus::ConsensusModuleContext;
use crate::error::Result;
use crate::member::ClusterMember;

pub const EXTENSION_PROPERTY_NAME: &str = "aeron.cluster.consensus.module.extension";

pub type ConsensusModuleExtensionFactory =
    Arc<dyn Fn() -> Box<dyn ConsensusModuleExtension> + Send + Sync>;

static EXTENSION_REGISTRY: OnceLock<RwLock<HashMap<String, ConsensusModuleExtensionFactory>>> =
    OnceLock::new();

fn extension_registry() -> &'static RwLock<HashMap<String, ConsensusModuleExtensionFactory>> {
    EXTENSION_REGISTRY.get_or_init(|| RwLock::new(HashMap::new()))
}

pub fn register_extension_factory(
    name: impl Into<String>,
    factory: ConsensusModuleExtensionFactory,
) {
    let mut guard = extension_registry()
        .write()
        .expect("extension_registry poisoned");
    guard.insert(name.into(), factory);
}

pub fn unregister_extension_factory(name: &str) -> bool {
    let mut guard = extension_registry()
        .write()
        .expect("extension_registry poisoned");
    guard.remove(name).is_some()
}

pub fn lookup_extension_factory(name: &str) -> Option<ConsensusModuleExtensionFactory> {
    let guard = extension_registry()
        .read()
        .expect("extension_registry poisoned");
    guard.get(name).cloned()
}

#[derive(Debug, Clone, Copy)]
pub struct ClusterClientSessionInfo {
    pub id: i64,
    pub is_open: bool,
    pub time_of_last_activity_ns: i64,
}

#[derive(Debug)]
struct QuorumStateInner {
    is_leader: AtomicBool,
    leadership_term_id: AtomicI64,
    term_commit_established: AtomicBool,
    commit_position: AtomicI64,
    applied_log_position: AtomicI64,
    cluster_time: AtomicI64,
    latest_quorum_ack_ns: AtomicI64,
    has_pending_egress: AtomicBool,
    has_pending_closes: AtomicBool,
    pending_egress: Mutex<Vec<(i64, Vec<u8>)>>,
    pending_closes: Mutex<Vec<i64>>,
    session_principals: Mutex<HashMap<i64, Vec<u8>>>,
}

impl Default for QuorumStateInner {
    fn default() -> Self {
        Self {
            is_leader: AtomicBool::new(false),
            leadership_term_id: AtomicI64::new(NULL_VALUE_I64),
            term_commit_established: AtomicBool::new(false),
            commit_position: AtomicI64::new(0),
            applied_log_position: AtomicI64::new(NULL_VALUE_I64),
            cluster_time: AtomicI64::new(0),
            latest_quorum_ack_ns: AtomicI64::new(0),
            has_pending_egress: AtomicBool::new(false),
            has_pending_closes: AtomicBool::new(false),
            pending_egress: Mutex::new(Vec::new()),
            pending_closes: Mutex::new(Vec::new()),
            session_principals: Mutex::new(HashMap::new()),
        }
    }
}

/// Shared control-plane handle allowing extensions (and off-cluster read tasks) to observe
/// quorum confirmations and enqueue egress frames without borrowing `&mut ConsensusModuleAgent`.
#[derive(Clone)]
pub struct ConsensusControlHandle {
    inner: Arc<QuorumStateInner>,
    aeron: Arc<Aeron>,
    commit_position_counter_id: i32,
    member_id: i32,
    cluster_id: i32,
    time_unit: ClusterTimeUnit,
}

impl ConsensusControlHandle {
    pub fn new(
        aeron: Arc<Aeron>,
        commit_position_counter_id: i32,
        member_id: i32,
        cluster_id: i32,
        time_unit: ClusterTimeUnit,
    ) -> Self {
        Self {
            inner: Arc::new(QuorumStateInner::default()),
            aeron,
            commit_position_counter_id,
            member_id,
            cluster_id,
            time_unit,
        }
    }

    #[inline]
    pub fn aeron(&self) -> &Arc<Aeron> {
        &self.aeron
    }

    #[inline]
    pub fn commit_position_counter_id(&self) -> i32 {
        self.commit_position_counter_id
    }

    #[inline]
    pub fn member_id(&self) -> i32 {
        self.member_id
    }

    #[inline]
    pub fn cluster_id(&self) -> i32 {
        self.cluster_id
    }

    #[inline]
    pub fn time_unit(&self) -> ClusterTimeUnit {
        self.time_unit
    }

    #[inline]
    pub fn is_leader(&self) -> bool {
        self.inner.is_leader.load(Ordering::Acquire)
    }

    #[inline]
    pub fn leadership_term_id(&self) -> i64 {
        self.inner.leadership_term_id.load(Ordering::Acquire)
    }

    #[inline]
    pub fn commit_position(&self) -> i64 {
        self.inner.commit_position.load(Ordering::Acquire)
    }

    #[inline]
    pub fn cluster_time(&self) -> i64 {
        self.inner.cluster_time.load(Ordering::Acquire)
    }

    #[inline]
    pub fn latest_quorum_ack_ns(&self) -> i64 {
        self.inner.latest_quorum_ack_ns.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_term_commit_established(&self) -> bool {
        self.inner.term_commit_established.load(Ordering::Acquire)
    }

    /// True iff this node is currently leader and a quorum has acknowledged appends/heartbeats
    /// strictly after `arrived_ns` (ReadIndex rule).
    #[inline]
    pub fn quorum_confirmed_after(&self, arrived_ns: i64) -> bool {
        self.is_leader() && self.latest_quorum_ack_ns() > arrived_ns
    }

    /// Raft §8 ReadIndex check: leader in `leadership_term_id`, with a committed entry in the
    /// current term, and quorum acks strictly after `arrived_ns`.
    #[inline]
    pub fn quorum_confirmed_for_term(&self, leadership_term_id: i64, arrived_ns: i64) -> bool {
        self.is_leader()
            && self.leadership_term_id() == leadership_term_id
            && self.is_term_commit_established()
            && self.latest_quorum_ack_ns() > arrived_ns
    }

    #[inline]
    pub fn applied_log_position(&self) -> i64 {
        self.inner.applied_log_position.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_applied_log_position(&self, pos: i64) {
        self.inner.applied_log_position.store(pos, Ordering::Release);
    }

    #[inline]
    pub fn advance_applied_log_position(&self, pos: i64) {
        if pos >= 0 {
            self.inner
                .applied_log_position
                .fetch_max(pos, Ordering::AcqRel);
        }
    }

    pub fn set_session_principal(&self, cluster_session_id: i64, principal: Vec<u8>) {
        let mut guard = self
            .inner
            .session_principals
            .lock()
            .expect("session_principals poisoned");
        guard.insert(cluster_session_id, principal);
    }

    pub fn remove_session_principal(&self, cluster_session_id: i64) {
        let mut guard = self
            .inner
            .session_principals
            .lock()
            .expect("session_principals poisoned");
        guard.remove(&cluster_session_id);
    }

    pub fn clear_session_principals(&self) {
        let mut guard = self
            .inner
            .session_principals
            .lock()
            .expect("session_principals poisoned");
        guard.clear();
    }

    pub fn session_principal(&self, cluster_session_id: i64) -> Option<Vec<u8>> {
        let guard = self
            .inner
            .session_principals
            .lock()
            .expect("session_principals poisoned");
        guard.get(&cluster_session_id).cloned()
    }

    pub fn enqueue_egress(&self, cluster_session_id: i64, frame: Vec<u8>) {
        let mut q = self
            .inner
            .pending_egress
            .lock()
            .expect("pending_egress poisoned");
        q.push((cluster_session_id, frame));
        self.inner.has_pending_egress.store(true, Ordering::Release);
    }

    pub fn enqueue_close_session(&self, cluster_session_id: i64) {
        let mut q = self
            .inner
            .pending_closes
            .lock()
            .expect("pending_closes poisoned");
        q.push(cluster_session_id);
        self.inner.has_pending_closes.store(true, Ordering::Release);
    }

    pub fn update_quorum_state(
        &self,
        is_leader: bool,
        leadership_term_id: i64,
        commit_position: i64,
        cluster_time: i64,
        latest_quorum_ack_ns: i64,
    ) {
        self.update_quorum_state_with_term_commit(
            is_leader,
            leadership_term_id,
            is_leader,
            commit_position,
            cluster_time,
            latest_quorum_ack_ns,
        );
    }

    pub fn update_quorum_state_with_term_commit(
        &self,
        is_leader: bool,
        leadership_term_id: i64,
        term_commit_established: bool,
        commit_position: i64,
        cluster_time: i64,
        latest_quorum_ack_ns: i64,
    ) {
        self.inner.is_leader.store(is_leader, Ordering::Release);
        self.inner
            .leadership_term_id
            .store(leadership_term_id, Ordering::Release);
        self.inner
            .term_commit_established
            .store(term_commit_established, Ordering::Release);
        self.inner
            .commit_position
            .store(commit_position, Ordering::Release);
        self.inner
            .cluster_time
            .store(cluster_time, Ordering::Release);
        self.inner
            .latest_quorum_ack_ns
            .store(latest_quorum_ack_ns, Ordering::Release);
    }

    pub fn drain_pending_egress(&self) -> Vec<(i64, Vec<u8>)> {
        if !self.inner.has_pending_egress.load(Ordering::Acquire) {
            return Vec::new();
        }
        let mut q = self
            .inner
            .pending_egress
            .lock()
            .expect("pending_egress poisoned");
        let drained = std::mem::take(&mut *q);
        self.inner
            .has_pending_egress
            .store(false, Ordering::Release);
        drained
    }

    pub fn drain_pending_closes(&self) -> Vec<i64> {
        if !self.inner.has_pending_closes.load(Ordering::Acquire) {
            return Vec::new();
        }
        let mut q = self
            .inner
            .pending_closes
            .lock()
            .expect("pending_closes poisoned");
        let drained = std::mem::take(&mut *q);
        self.inner
            .has_pending_closes
            .store(false, Ordering::Release);
        drained
    }

    #[inline]
    pub fn has_pending(&self) -> bool {
        self.inner.has_pending_egress.load(Ordering::Acquire)
            || self.inner.has_pending_closes.load(Ordering::Acquire)
    }

    pub fn drain_pending_egress_into(&self, out: &mut std::collections::VecDeque<(i64, Vec<u8>)>) {
        if !self.inner.has_pending_egress.load(Ordering::Acquire) {
            return;
        }
        let mut q = self
            .inner
            .pending_egress
            .lock()
            .expect("pending_egress poisoned");
        for item in q.drain(..) {
            out.push_back(item);
        }
        self.inner
            .has_pending_egress
            .store(false, Ordering::Release);
    }

    pub fn drain_pending_closes_into(&self, out: &mut Vec<i64>) {
        out.clear();
        if !self.inner.has_pending_closes.load(Ordering::Acquire) {
            return;
        }
        let mut q = self
            .inner
            .pending_closes
            .lock()
            .expect("pending_closes poisoned");
        out.extend(q.drain(..));
        self.inner
            .has_pending_closes
            .store(false, Ordering::Release);
    }
}

/// Control state passed to [`ConsensusModuleExtension`] on election / leadership term changes.
#[derive(Clone)]
pub struct ConsensusControlState {
    pub log_publication: Option<Arc<Mutex<ExclusivePublication>>>,
    pub leader_log_subscription: Option<Arc<Subscription>>,
    pub log_recording_id: i64,
    pub leadership_term_id: i64,
}

impl ConsensusControlState {
    #[inline]
    pub fn is_leader(&self) -> bool {
        self.log_publication.is_some()
    }

    #[inline]
    pub fn log_publication(&self) -> Option<&Arc<Mutex<ExclusivePublication>>> {
        self.log_publication.as_ref()
    }

    #[inline]
    pub fn leader_log_subscription(&self) -> Option<&Arc<Subscription>> {
        self.leader_log_subscription.as_ref()
    }

    #[inline]
    pub fn log_recording_id(&self) -> i64 {
        self.log_recording_id
    }

    #[inline]
    pub fn leadership_term_id(&self) -> i64 {
        self.leadership_term_id
    }

    pub fn offer_log(&self, data: &[u8]) -> std::result::Result<i64, OfferError> {
        let Some(ref pub_arc) = self.log_publication else {
            return Err(OfferError::NotConnected);
        };
        let mut pub_ = pub_arc.lock().expect("log_publication poisoned");
        pub_.offer(data)
    }

    pub fn offer_log_two(&self, a: &[u8], b: &[u8]) -> std::result::Result<i64, OfferError> {
        let Some(ref pub_arc) = self.log_publication else {
            return Err(OfferError::NotConnected);
        };
        let mut pub_ = pub_arc.lock().expect("log_publication poisoned");
        pub_.offer_two(a, b, None)
    }
}

/// Control surface exposed to [`ConsensusModuleExtension::on_start`] (`08` §3.4).
pub trait ConsensusModuleControl {
    fn member_id(&self) -> i32;
    fn time(&self) -> i64;
    fn time_unit(&self) -> ClusterTimeUnit;
    fn idle_strategy(&self) -> Box<dyn IdleStrategy>;
    fn context(&self) -> &ConsensusModuleContext;
    fn aeron(&self) -> &Arc<Aeron>;
    fn archive(&mut self) -> &mut AeronArchive;
    fn authorisation_service(&self) -> &Arc<dyn AuthorisationService>;
    fn get_client_session(&self, cluster_session_id: i64) -> Option<ClusterClientSessionInfo>;
    fn set_client_session_activity_ns(&mut self, cluster_session_id: i64, now_ns: i64);
    fn close_cluster_session(&mut self, cluster_session_id: i64) -> Result<()>;
    fn commit_position_counter_id(&self) -> i32;
    fn cluster_id(&self) -> i32;
    fn cluster_member(&self) -> Option<ClusterMember>;
    fn handle(&self) -> ConsensusControlHandle;

    fn client_session_principal(&self, _cluster_session_id: i64) -> Option<Vec<u8>> {
        None
    }
}

/// Cluster consensus module extension seam matching `io.aeron.cluster.ConsensusModuleExtension`.
pub trait ConsensusModuleExtension: Send {
    fn on_start(
        &mut self,
        control: &mut dyn ConsensusModuleControl,
        snapshot_image: Option<&Image>,
    ) -> Result<()>;

    fn do_work(&mut self, now_ns: i64) -> Result<usize>;
    fn slow_tick_work(&mut self, now_ns: i64) -> Result<usize>;
    fn consensus_work(&mut self, now_ns: i64) -> Result<usize>;

    fn on_election_complete(&mut self, state: &ConsensusControlState) -> Result<()>;
    fn on_new_leadership_term(&mut self, state: &ConsensusControlState) -> Result<()>;
    fn on_prepare_for_new_leadership(&mut self) -> Result<()>;

    fn on_session_opened(
        &mut self,
        cluster_session_id: i64,
        ingress_image_correlation_id: Option<i64>,
    ) -> Result<()>;
    fn on_session_closed(&mut self, cluster_session_id: i64, reason: CloseReason) -> Result<()>;

    #[allow(clippy::too_many_arguments)]
    fn on_ingress_extension_message(
        &mut self,
        acting_block_length: usize,
        template_id: i32,
        schema_id: i32,
        acting_version: i32,
        data: &[u8],
        offset: usize,
        length: usize,
        header: &Header,
        ingress_image_correlation_id: i64,
    ) -> Result<ControlledAction>;

    #[allow(clippy::too_many_arguments)]
    fn on_log_extension_message(
        &mut self,
        acting_block_length: usize,
        template_id: i32,
        schema_id: i32,
        acting_version: i32,
        data: &[u8],
        offset: usize,
        length: usize,
        header: &Header,
    ) -> Result<ControlledAction>;

    fn on_take_snapshot(&mut self, snapshot_publication: &mut ExclusivePublication) -> Result<()>;
    fn close(&mut self);
}
