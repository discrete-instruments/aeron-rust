use std::cmp::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use aeron_client::{Aeron, AsyncRegistration, ExclusivePublication};
use aeron_common::bitutil::NULL_VALUE_I64;

use crate::codecs::ClusterTimeUnit;
use crate::error::{ClusterError, Result};

/// Cluster-wide timestamp clock abstraction matching upstream `ClusterClock`.
pub trait ClusterClock: Send + Sync {
    fn time_unit(&self) -> ClusterTimeUnit;
    fn time(&self) -> i64;
    fn time_nanos(&self) -> i64;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MillisecondClusterClock;

impl ClusterClock for MillisecondClusterClock {
    fn time_unit(&self) -> ClusterTimeUnit {
        ClusterTimeUnit::Millis
    }

    fn time(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    fn time_nanos(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MicrosecondClusterClock;

impl ClusterClock for MicrosecondClusterClock {
    fn time_unit(&self) -> ClusterTimeUnit {
        ClusterTimeUnit::Micros
    }

    fn time(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as i64)
            .unwrap_or(0)
    }

    fn time_nanos(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NanosecondClusterClock;

impl ClusterClock for NanosecondClusterClock {
    fn time_unit(&self) -> ClusterTimeUnit {
        ClusterTimeUnit::Nanos
    }

    fn time(&self) -> i64 {
        self.time_nanos()
    }

    fn time_nanos(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0)
    }
}

/// Representation of a member node in a consensus cluster.
pub struct ClusterMember {
    pub id: i32,
    pub ingress_endpoint: String,
    pub consensus_endpoint: String,
    pub log_endpoint: String,
    pub catchup_endpoint: String,
    pub archive_endpoint: String,
    pub archive_response_endpoint: Option<String>,
    pub egress_response_endpoint: Option<String>,
    pub is_leader: bool,
    pub is_ballot_sent: bool,
    pub vote: Option<bool>,
    pub candidate_term_id: i64,
    pub leadership_term_id: i64,
    pub log_position: i64,
    pub time_of_last_append_ns: i64,
    pub has_terminated: bool,
    pub catchup_replay_session_id: i64,
    pub publication: Option<ExclusivePublication>,
    pub pub_reg: Option<AsyncRegistration<ExclusivePublication>>,
}

impl ClusterMember {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: i32,
        ingress_endpoint: String,
        consensus_endpoint: String,
        log_endpoint: String,
        catchup_endpoint: String,
        archive_endpoint: String,
        archive_response_endpoint: Option<String>,
        egress_response_endpoint: Option<String>,
    ) -> Self {
        Self {
            id,
            ingress_endpoint,
            consensus_endpoint,
            log_endpoint,
            catchup_endpoint,
            archive_endpoint,
            archive_response_endpoint,
            egress_response_endpoint,
            is_leader: false,
            is_ballot_sent: false,
            vote: None,
            candidate_term_id: NULL_VALUE_I64,
            leadership_term_id: NULL_VALUE_I64,
            log_position: aeron_archive::NULL_POSITION,
            time_of_last_append_ns: NULL_VALUE_I64,
            has_terminated: false,
            catchup_replay_session_id: NULL_VALUE_I64,
            publication: None,
            pub_reg: None,
        }
    }

    pub fn reset(&mut self) {
        self.is_ballot_sent = false;
        self.is_leader = false;
        self.has_terminated = false;
        self.vote = None;
        self.candidate_term_id = NULL_VALUE_I64;
        self.leadership_term_id = NULL_VALUE_I64;
        self.log_position = aeron_archive::NULL_POSITION;
        self.time_of_last_append_ns = NULL_VALUE_I64;
    }

    #[inline]
    pub fn is_active(&self, now_ns: i64, timeout_ns: i64) -> bool {
        self.time_of_last_append_ns != NULL_VALUE_I64
            && now_ns.saturating_sub(self.time_of_last_append_ns) <= timeout_ns
    }

    /// Parses `"0,in,cons,log,catchup[,arch[,archResp[,egressResp]]]|1,..."`.
    pub fn parse(value: &str) -> Result<Vec<Self>> {
        if value.trim().is_empty() {
            return Ok(Vec::new());
        }
        let mut members = Vec::new();
        for item in value.split('|') {
            let parts: Vec<&str> = item.split(',').collect();
            if parts.len() < 5 || parts.len() > 8 {
                return Err(ClusterError::Configuration(format!(
                    "invalid cluster member entry '{item}' in '{value}'"
                )));
            }
            let id = parts[0].trim().parse::<i32>().map_err(|e| {
                ClusterError::Configuration(format!("invalid member id '{}': {e}", parts[0]))
            })?;
            members.push(Self::new(
                id,
                parts[1].trim().to_string(),
                parts[2].trim().to_string(),
                parts[3].trim().to_string(),
                parts[4].trim().to_string(),
                parts.get(5).map(|s| s.trim().to_string()).unwrap_or_default(),
                parts
                    .get(6)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                parts
                    .get(7)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            ));
        }
        Ok(members)
    }

    pub fn encode_as_string(members: &[Self]) -> String {
        members
            .iter()
            .map(|m| {
                let mut s = format!(
                    "{},{},{},{},{},{}",
                    m.id,
                    m.ingress_endpoint,
                    m.consensus_endpoint,
                    m.log_endpoint,
                    m.catchup_endpoint,
                    m.archive_endpoint
                );
                match (&m.archive_response_endpoint, &m.egress_response_endpoint) {
                    (Some(ar), Some(er)) => {
                        s.push(',');
                        s.push_str(ar);
                        s.push(',');
                        s.push_str(er);
                    }
                    (Some(ar), None) => {
                        s.push(',');
                        s.push_str(ar);
                    }
                    (None, Some(er)) => {
                        s.push_str(",,");
                        s.push_str(er);
                    }
                    (None, None) => {}
                }
                s
            })
            .collect::<Vec<_>>()
            .join("|")
    }

    /// Encodes client-facing ingress endpoints `"leaderId=ep,otherId=ep,..."` with leader first.
    pub fn encode_ingress_endpoints(members: &[Self], leader_member_id: i32) -> String {
        let mut parts = Vec::with_capacity(members.len());
        if let Some(leader) = members.iter().find(|m| m.id == leader_member_id) {
            parts.push(format!("{}={}", leader.id, leader.ingress_endpoint));
        }
        for m in members {
            if m.id != leader_member_id {
                parts.push(format!("{}={}", m.id, m.ingress_endpoint));
            }
        }
        parts.join(",")
    }

    pub fn ensure_consensus_publication(
        &mut self,
        aeron: &Aeron,
        stream_id: i32,
        local_member_id: i32,
    ) {
        if self.id == local_member_id || self.publication.is_some() {
            return;
        }
        if let Some(reg) = self.pub_reg.take() {
            match reg.poll() {
                Ok(Some(pub_)) => {
                    self.publication = Some(pub_);
                }
                Ok(None) => {
                    self.pub_reg = Some(reg);
                }
                Err(_) => {}
            }
            return;
        }
        let ch = format!("aeron:udp?endpoint={}", self.consensus_endpoint);
        if let Ok(reg) = aeron.async_add_exclusive_publication(&ch, stream_id) {
            self.pub_reg = Some(reg);
        }
    }

    pub fn close_publications(&mut self) {
        self.pub_reg = None;
        if let Some(mut p) = self.publication.take() {
            let _ = p.close();
        }
    }

    /// Returns `(member_id, field_name, endpoint)` for every member endpoint formatted as an IP literal.
    pub fn find_ip_literal_endpoints(members: &[ClusterMember]) -> Vec<(i32, &'static str, &str)> {
        let mut hits = Vec::new();
        for m in members {
            let fixed = [
                ("ingress_endpoint", m.ingress_endpoint.as_str()),
                ("consensus_endpoint", m.consensus_endpoint.as_str()),
                ("log_endpoint", m.log_endpoint.as_str()),
                ("catchup_endpoint", m.catchup_endpoint.as_str()),
                ("archive_endpoint", m.archive_endpoint.as_str()),
            ];
            for (field, ep) in fixed {
                if is_ip_literal_endpoint(ep) {
                    hits.push((m.id, field, ep));
                }
            }
            if let Some(ep) = m.archive_response_endpoint.as_deref() {
                if is_ip_literal_endpoint(ep) {
                    hits.push((m.id, "archive_response_endpoint", ep));
                }
            }
            if let Some(ep) = m.egress_response_endpoint.as_deref() {
                if is_ip_literal_endpoint(ep) {
                    hits.push((m.id, "egress_response_endpoint", ep));
                }
            }
        }
        hits
    }
}

/// Returns `true` if `endpoint` specifies a raw IPv4 or IPv6 address literal rather than a hostname.
pub fn is_ip_literal_endpoint(endpoint: &str) -> bool {
    let s = endpoint.trim();
    if s.is_empty() {
        return false;
    }
    let host = if let Some(rest) = s.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return false;
        };
        let tail = &rest[end + 1..];
        if !tail.is_empty() && !tail.starts_with(':') {
            return false;
        }
        &rest[..end]
    } else if s.matches(':').count() == 1 {
        let idx = s.find(':').expect("colon count == 1");
        &s[..idx]
    } else {
        s
    };
    host.parse::<std::net::IpAddr>().is_ok()
}

#[inline]
pub fn quorum_threshold(member_count: usize) -> usize {
    (member_count >> 1) + 1
}

/// Computes highest log position acknowledged by a majority quorum of cluster members.
pub fn quorum_position(members: &[ClusterMember], rank_buf: &mut Vec<i64>) -> i64 {
    let n = members.len();
    if n == 0 {
        return 0;
    }
    rank_buf.clear();
    for m in members {
        rank_buf.push(m.log_position);
    }
    rank_buf.sort_unstable();
    let quorum = quorum_threshold(n);
    rank_buf[n - quorum]
}

pub fn has_active_quorum(members: &[ClusterMember], now_ns: i64, timeout_ns: i64) -> bool {
    let mut remaining = quorum_threshold(members.len());
    for m in members {
        if m.is_active(now_ns, timeout_ns) {
            remaining -= 1;
            if remaining == 0 {
                return true;
            }
        }
    }
    false
}

pub fn has_quorum_votes(members: &[ClusterMember], leader_id: i32, candidate_term_id: i64) -> bool {
    let mut yes_votes = 0usize;
    let threshold = quorum_threshold(members.len());
    for m in members {
        if m.id == leader_id || (m.candidate_term_id == candidate_term_id && m.vote == Some(true)) {
            yes_votes += 1;
        }
    }
    yes_votes >= threshold
}

pub fn has_majority_rejections(
    members: &[ClusterMember],
    candidate_term_id: i64,
) -> bool {
    let mut no_votes = 0usize;
    let threshold = quorum_threshold(members.len());
    for m in members {
        if m.candidate_term_id == candidate_term_id && m.vote == Some(false) {
            no_votes += 1;
        }
    }
    no_votes >= threshold
}

#[inline]
pub fn compare_log(
    lhs_term_id: i64,
    lhs_pos: i64,
    rhs_term_id: i64,
    rhs_pos: i64,
) -> Ordering {
    match lhs_term_id.cmp(&rhs_term_id) {
        Ordering::Equal => lhs_pos.cmp(&rhs_pos),
        other => other,
    }
}

pub(crate) fn has_active_quorum_in_term(
    members: &[ClusterMember],
    leadership_term_id: i64,
    now_ns: i64,
    timeout_ns: i64,
) -> bool {
    let mut remaining = quorum_threshold(members.len());
    if remaining == 0 {
        return true;
    }
    for m in members {
        if m.leadership_term_id == leadership_term_id && m.is_active(now_ns, timeout_ns) {
            remaining -= 1;
            if remaining == 0 {
                return true;
            }
        }
    }
    false
}

pub(crate) fn quorum_position_in_term(
    members: &[ClusterMember],
    leadership_term_id: i64,
    now_ns: i64,
    timeout_ns: i64,
    rank_buf: &mut Vec<i64>,
) -> i64 {
    let n = members.len();
    if n == 0 {
        return 0;
    }
    rank_buf.clear();
    for m in members {
        let pos = if m.leadership_term_id == leadership_term_id && m.is_active(now_ns, timeout_ns) {
            m.log_position
        } else {
            aeron_archive::NULL_POSITION
        };
        rank_buf.push(pos);
    }
    rank_buf.sort_unstable();
    let quorum = quorum_threshold(n);
    rank_buf[n - quorum]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_member(id: i32, term: i64, pos: i64, last_append_ns: i64) -> ClusterMember {
        let mut m = ClusterMember::new(
            id,
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            None,
            None,
        );
        m.leadership_term_id = term;
        m.log_position = pos;
        m.time_of_last_append_ns = last_append_ns;
        m
    }

    #[test]
    fn in_term_quorum_excludes_stale_and_inactive_peers() {
        let now = 1_000_000_000;
        let timeout = 500_000_000;
        let members = vec![
            test_member(0, 5, 100, now),               // leader in term 5
            test_member(1, 4, 200, now),               // wrong term!
            test_member(2, 5, 50, now - timeout - 1),  // expired!
        ];
        assert!(!has_active_quorum_in_term(&members, 5, now, timeout));
        let mut rank = Vec::new();
        assert_eq!(
            quorum_position_in_term(&members, 5, now, timeout, &mut rank),
            aeron_archive::NULL_POSITION
        );

        let members_ok = vec![
            test_member(0, 5, 100, now),
            test_member(1, 5, 80, now - 10),
            test_member(2, 4, 200, now),
        ];
        assert!(has_active_quorum_in_term(&members_ok, 5, now, timeout));
        assert_eq!(
            quorum_position_in_term(&members_ok, 5, now, timeout, &mut rank),
            80
        );
    }

    #[test]
    fn ip_literal_endpoint_detection() {
        assert!(is_ip_literal_endpoint("127.0.0.1:8010"));
        assert!(is_ip_literal_endpoint("10.0.0.1"));
        assert!(is_ip_literal_endpoint("[::1]:8010"));
        assert!(is_ip_literal_endpoint("[2001:db8::1]"));
        assert!(is_ip_literal_endpoint("::1"));
        assert!(is_ip_literal_endpoint("2001:db8::1"));
        assert!(!is_ip_literal_endpoint("node-0.cluster.internal:8010"));
        assert!(!is_ip_literal_endpoint("localhost:8010"));
        assert!(!is_ip_literal_endpoint(""));

        let members = ClusterMember::parse(
            "0,node-0:9010,node-0:9020,node-0:9030,node-0:9040,127.0.0.1:8010",
        )
        .unwrap();
        let hits = ClusterMember::find_ip_literal_endpoints(&members);
        assert_eq!(hits, vec![(0, "archive_endpoint", "127.0.0.1:8010")]);
    }
}
