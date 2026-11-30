//! Process-wide capacity measurements.
//!
//! The JSON parser slots, the quorum retention pool and the READ call path are shared by the
//! whole process and have no [`crate::PillarMetrics`] handle in reach, so they record here and
//! `/metrics` renders what was recorded. They exist so that the limits those paths enforce (how
//! long a response body may take, how much a quorum vote may retain, how much of a chain's RPC
//! lane one kind of caller may hold) can be set from what a deployment shows rather than from a
//! guess. Every series is keyed by a configured chain or by a closed label set: nothing here is
//! keyed by a request, an address or any caller-chosen text.

use crate::primitives::{CounterMetric, GaugeMetric, HistogramMetric, Labels};
use indexmap::IndexMap;
use pillar_core::execution::{BudgetSnapshot, Outcome};
use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex, MutexGuard, PoisonError},
};
use tokio::time::Instant;

/// Up to the 55 s RPC timeout: a body that reaches the last bucket was cut off by it.
const PROVIDER_BODY_BUCKETS: &[f64] =
    &[0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 20.0, 40.0, 60.0];
/// 1 KiB to 8 MiB by powers of four: the retained-value limit is the last bucket.
const QUORUM_CANDIDATE_BUCKETS: &[f64] = &[
    1024.0, 4096.0, 16384.0, 65536.0, 262144.0, 1048576.0, 4194304.0, 8388608.0,
];
/// Chains come from the operator's configuration, so their count is bounded; a chain past this
/// many series is recorded under `other` rather than growing the exposition.
const MAX_BODY_SERIES: usize = 256;
/// READ lanes are acquired only for configured lanes; this bounds the map regardless.
const MAX_READ_LANES: usize = 1024;

/// How a provider response body ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyOutcome {
    /// The whole body arrived.
    Ok,
    /// No data arrived within the body idle limit.
    Stalled,
    /// The transport failed or the body went over a size limit.
    Error,
    /// The read was abandoned before it ended: the RPC timeout, a dropped request, or a parser
    /// that refused the body first.
    Cancelled,
}

impl BodyOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Stalled => "stalled",
            Self::Error => "error",
            Self::Cancelled => "cancelled",
        }
    }
}

/// The cap that kept a JSON quorum candidate out of the retention pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionScope {
    /// One candidate alone is over the per-value limit.
    Value,
    /// The provider entity's share of its chain is full.
    Entity,
    /// The chain's share of the pool is full.
    Chain,
    /// The whole pool is full.
    Process,
}

impl RetentionScope {
    const ALL: [Self; 4] = [Self::Value, Self::Entity, Self::Chain, Self::Process];

    fn as_str(self) -> &'static str {
        match self {
            Self::Value => "value",
            Self::Entity => "entity",
            Self::Chain => "chain",
            Self::Process => "process",
        }
    }
}

struct Capacity {
    provider_body_seconds: HistogramMetric,
    quorum_candidate_bytes: HistogramMetric,
    quorum_retention_refused_total: CounterMetric,
    quorum_retained_bytes: usize,
    quorum_retained_bytes_peak: usize,
    /// Per RPC lane: permits held by READ target calls now, and the most held at once.
    read_lanes: HashMap<String, (usize, usize)>,
}

impl Capacity {
    fn new() -> Self {
        let mut refused = CounterMetric::new(
            "pillar_quorum_retention_refused_total",
            "JSON quorum candidates not retained, by the cap that refused them: value (one candidate over the per-value limit), entity, chain or process.",
        );
        // Rendered from the start so `increase()` sees the first refusal of a series.
        for scope in RetentionScope::ALL {
            refused.inc(scope_labels(scope), 0.0);
        }
        Self {
            provider_body_seconds: HistogramMetric::new(
                "pillar_provider_body_seconds",
                "Seconds spent receiving one provider response body, by configured chain and outcome; a JSON parser slot is held for this long.",
                PROVIDER_BODY_BUCKETS,
            ),
            quorum_candidate_bytes: HistogramMetric::new(
                "pillar_quorum_candidate_bytes",
                "Estimated bytes one provider JSON answer retains while its quorum vote is open; only answers under the per-value limit are measured.",
                QUORUM_CANDIDATE_BUCKETS,
            ),
            quorum_retention_refused_total: refused,
            quorum_retained_bytes: 0,
            quorum_retained_bytes_peak: 0,
            read_lanes: HashMap::new(),
        }
    }

    fn observe_body(&mut self, chain: &str, outcome: BodyOutcome, seconds: f64) {
        let mut labels = IndexMap::from([
            ("chain".to_string(), chain.to_string()),
            ("outcome".to_string(), outcome.as_str().to_string()),
        ]);
        if self.provider_body_seconds.series_count() >= MAX_BODY_SERIES
            && !self.provider_body_seconds.has_series(&labels)
        {
            labels.insert("chain".to_string(), "other".to_string());
        }
        self.provider_body_seconds.observe(labels, seconds);
    }
}

fn scope_labels(scope: RetentionScope) -> Labels {
    IndexMap::from([("scope".to_string(), scope.as_str().to_string())])
}

static CAPACITY: LazyLock<Mutex<Capacity>> = LazyLock::new(|| Mutex::new(Capacity::new()));

fn capacity() -> MutexGuard<'static, Capacity> {
    CAPACITY.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Times one provider response body from the first read to its end. A timer dropped before
/// [`ProviderBodyTimer::finish`] records the body as `cancelled`, so a read that the RPC timeout
/// cuts off is counted rather than lost.
pub struct ProviderBodyTimer {
    chain: String,
    started: Instant,
    finished: bool,
}

impl ProviderBodyTimer {
    pub fn start(chain: &str) -> Self {
        Self {
            chain: chain.to_string(),
            started: Instant::now(),
            finished: false,
        }
    }

    pub fn finish(mut self, outcome: BodyOutcome) {
        self.finished = true;
        self.record(outcome);
    }

    fn record(&self, outcome: BodyOutcome) {
        let seconds = self.started.elapsed().as_secs_f64();
        capacity().observe_body(&self.chain, outcome, seconds);
    }
}

impl Drop for ProviderBodyTimer {
    fn drop(&mut self) {
        if !self.finished {
            self.record(BodyOutcome::Cancelled);
        }
    }
}

/// The estimated retained size of one provider JSON answer entering a quorum vote.
pub fn record_quorum_candidate(bytes: usize) {
    capacity()
        .quorum_candidate_bytes
        .observe(Labels::new(), bytes as f64);
}

/// A candidate the retention pool turned away, and the cap that did.
pub fn record_quorum_refusal(scope: RetentionScope) {
    capacity()
        .quorum_retention_refused_total
        .inc(scope_labels(scope), 1.0);
}

/// What the pool holds now; the high-water mark follows it.
pub fn set_quorum_retained(bytes: usize) {
    let mut capacity = capacity();
    capacity.quorum_retained_bytes = bytes;
    capacity.quorum_retained_bytes_peak = capacity.quorum_retained_bytes_peak.max(bytes);
}

/// Marks one RPC permit of `lane` as held by a READ target call until the guard drops.
pub fn enter_read_lane(lane: &str) -> ReadLaneGuard {
    let mut capacity = capacity();
    let tracked = capacity.read_lanes.contains_key(lane);
    if !tracked && capacity.read_lanes.len() >= MAX_READ_LANES {
        return ReadLaneGuard { lane: None };
    }
    let (active, peak) = capacity.read_lanes.entry(lane.to_string()).or_default();
    *active += 1;
    *peak = (*peak).max(*active);
    ReadLaneGuard {
        lane: Some(lane.to_string()),
    }
}

pub struct ReadLaneGuard {
    lane: Option<String>,
}

impl Drop for ReadLaneGuard {
    fn drop(&mut self) {
        if let Some(lane) = &self.lane {
            if let Some((active, _)) = capacity().read_lanes.get_mut(lane) {
                *active = active.saturating_sub(1);
            }
        }
    }
}

fn lane_labels(lane: &str) -> Labels {
    IndexMap::from([("lane".to_string(), lane.to_string())])
}

/// The exposition lines of every capacity family. `rpc_lanes` is the RPC budget's per-lane
/// snapshot, present once the execution resources are attached.
pub(crate) fn render(rpc_lanes: Option<&[BudgetSnapshot]>) -> Vec<String> {
    let capacity = capacity();
    let mut lines = Vec::new();
    lines.extend(capacity.provider_body_seconds.render());
    lines.extend(capacity.quorum_candidate_bytes.render());
    let mut retained = GaugeMetric::new(
        "pillar_quorum_retained_bytes",
        "Bytes the process retains now for open JSON quorum votes, against the process pool.",
    );
    retained.set(Labels::new(), capacity.quorum_retained_bytes as f64);
    lines.extend(retained.render());
    let mut peak = GaugeMetric::new(
        "pillar_quorum_retained_bytes_peak",
        "The highest pillar_quorum_retained_bytes since the process started.",
    );
    peak.set(Labels::new(), capacity.quorum_retained_bytes_peak as f64);
    lines.extend(peak.render());
    lines.extend(capacity.quorum_retention_refused_total.render());

    let Some(snapshots) = rpc_lanes else {
        return lines;
    };
    let mut active = GaugeMetric::new(
        "pillar_rpc_lane_active",
        "RPC permits one chain's lane holds now; lanes are the configured chains plus background and extra_context.",
    );
    let mut active_peak = GaugeMetric::new(
        "pillar_rpc_lane_active_peak",
        "The most RPC permits the lane has held at once since the process started.",
    );
    let mut read_peak = GaugeMetric::new(
        "pillar_rpc_lane_read_active_peak",
        "The most RPC permits the lane has held at once for READ target calls since the process started.",
    );
    let mut refused = CounterMetric::new(
        "pillar_rpc_lane_refused_total",
        "RPC admissions the lane turned away, by reason: wait_expired (no permit within the admission wait) or overloaded (its queue was full).",
    );
    for snapshot in snapshots {
        active.set(lane_labels(&snapshot.lane), snapshot.active as f64);
        active_peak.set(lane_labels(&snapshot.lane), snapshot.peak_active as f64);
        read_peak.set(
            lane_labels(&snapshot.lane),
            capacity
                .read_lanes
                .get(&snapshot.lane)
                .map_or(0, |(_, peak)| *peak) as f64,
        );
        for (reason, outcome) in [
            ("wait_expired", Outcome::WaitExpired),
            ("overloaded", Outcome::Overloaded),
        ] {
            let mut labels = lane_labels(&snapshot.lane);
            labels.insert("reason".to_string(), reason.to_string());
            refused.inc(labels, snapshot.outcomes[outcome as usize] as f64);
        }
    }
    lines.extend(active.render());
    lines.extend(active_peak.render());
    lines.extend(read_peak.render());
    lines.extend(refused.render());
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text() -> String {
        render(None).join("\n")
    }

    fn value(text: &str, series: &str) -> f64 {
        text.lines()
            .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
            .unwrap_or_else(|| panic!("no series {series}\n{text}"))
            .parse()
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_timer_that_is_dropped_records_a_cancelled_read() {
        let finished = ProviderBodyTimer::start("unit-body-finished");
        tokio::time::advance(std::time::Duration::from_secs(3)).await;
        finished.finish(BodyOutcome::Ok);
        let abandoned = ProviderBodyTimer::start("unit-body-dropped");
        tokio::time::advance(std::time::Duration::from_secs(30)).await;
        drop(abandoned);

        let text = text();
        assert_eq!(
            value(
                &text,
                "pillar_provider_body_seconds_count{chain=\"unit-body-finished\",outcome=\"ok\"}"
            ),
            1.0
        );
        assert_eq!(
            value(
                &text,
                "pillar_provider_body_seconds_bucket{chain=\"unit-body-finished\",le=\"2.5\",outcome=\"ok\"}"
            ),
            0.0
        );
        assert_eq!(
            value(
                &text,
                "pillar_provider_body_seconds_bucket{chain=\"unit-body-finished\",le=\"5\",outcome=\"ok\"}"
            ),
            1.0
        );
        assert_eq!(
            value(
                &text,
                "pillar_provider_body_seconds_bucket{chain=\"unit-body-dropped\",le=\"20\",outcome=\"cancelled\"}"
            ),
            0.0
        );
        assert_eq!(
            value(
                &text,
                "pillar_provider_body_seconds_bucket{chain=\"unit-body-dropped\",le=\"40\",outcome=\"cancelled\"}"
            ),
            1.0
        );
    }

    #[test]
    fn every_retention_scope_renders_at_zero_before_its_first_refusal() {
        let text = text();
        for scope in RetentionScope::ALL {
            let series = format!(
                "pillar_quorum_retention_refused_total{{scope=\"{}\"}}",
                scope.as_str()
            );
            assert!(value(&text, &series) >= 0.0, "{series}");
        }
    }

    #[test]
    fn the_retained_gauge_follows_the_pool_and_its_peak_never_falls() {
        set_quorum_retained(7 * 1024 * 1024);
        let held = value(&text(), "pillar_quorum_retained_bytes_peak");
        assert!(held >= (7 * 1024 * 1024) as f64);
        set_quorum_retained(0);
        let text = text();
        assert!(value(&text, "pillar_quorum_retained_bytes_peak") >= held);
    }

    #[test]
    fn read_lane_holds_count_up_and_down_and_keep_their_peak() {
        let first = enter_read_lane("unit-read-lane");
        let second = enter_read_lane("unit-read-lane");
        drop(first);
        let third = enter_read_lane("unit-read-lane");
        let lanes = capacity().read_lanes["unit-read-lane"];
        assert_eq!(lanes, (2, 2));
        drop((second, third));
        assert_eq!(capacity().read_lanes["unit-read-lane"], (0, 2));
    }

    #[test]
    fn the_body_series_are_bounded_by_collapsing_further_chains() {
        // A local instance: the process-wide one is shared by every test in the binary.
        let mut local = Capacity::new();
        for index in 0..MAX_BODY_SERIES + 8 {
            local.observe_body(&format!("unit-bound-{index}"), BodyOutcome::Ok, 0.1);
        }
        local.observe_body("unit-bound-0", BodyOutcome::Ok, 0.1);
        let lines = local.provider_body_seconds.render();
        let counts = lines
            .iter()
            .filter(|line| line.starts_with("pillar_provider_body_seconds_count{"))
            .collect::<Vec<_>>();
        assert_eq!(counts.len(), MAX_BODY_SERIES + 1);
        // The first chains keep their own series, the rest share one.
        assert!(counts
            .iter()
            .any(|line| line.contains("chain=\"unit-bound-0\"") && line.ends_with(" 2")));
        assert!(counts
            .iter()
            .any(|line| line.contains("chain=\"other\"") && line.ends_with(" 8")));
    }
}
