use async_trait::async_trait;
use indexmap::IndexMap;
use pillar_core::{SignStageObserver, SignStageStatus};
use std::sync::Arc;
use tokio::sync::Mutex;

pub mod capacity;
mod http_accounting;
mod primitives;
pub use http_accounting::{normalized_method, HttpOutcomeGuard};

use primitives::{normalize_path, CounterMetric, DerivedAgeGauge, GaugeMetric, HistogramMetric};

/// Handle a background loop stamps once per iteration. The age it implies is
/// computed when `/metrics` is scraped, so a loop that stopped is visible.
pub use primitives::AgeSource;

const HTTP_DURATION_BUCKETS: &[f64] = &[0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0];
const SIGN_STAGE_DURATION_BUCKETS: &[f64] = &[0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];
/// Source and destination names are caller-selected from the roster, so their pairs grow with the
/// square of it; past this many series a new pair is recorded under `other`.
const MAX_SIGN_STAGE_SERIES: usize = 1024;
/// Stage records waiting for the metrics lock after their request was cancelled.
const MAX_DEFERRED_STAGE_RECORDS: usize = 4096;
static DEFERRED_STAGE_RECORDS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// The closed label set of `pillar_dvn_authorizations_total`, in the order the policy gate
/// reaches them: the request was permitted, refused by policy, held back because the registry is
/// not acknowledged, could not be turned into an authorization request, failed at the Gate
/// (transport, HTTP status or response), or came back with a permit that did not verify.
pub const DVN_AUTHORIZATION_OUTCOMES: &[&str] = &[
    "allow",
    "deny",
    "not_ready",
    "facts",
    "gate_error",
    "invalid_permit",
];

fn dvn_outcome_labels(outcome: &str) -> IndexMap<String, String> {
    IndexMap::from([("outcome".to_string(), outcome.to_string())])
}

pub struct PillarMetrics {
    http_requests_total: CounterMetric,
    provider_single_entity_chains: GaugeMetric,
    http_request_duration_seconds: HistogramMetric,
    build_info: GaugeMetric,
    sign_stage_duration_seconds: HistogramMetric,
    provider_config_refresh_total: CounterMetric,
    /// Derived at scrape time, not written by the refresh loop - see
    /// [`primitives::AgeSource`].
    provider_config_age_seconds: DerivedAgeGauge,
    background_task_heartbeat_age_seconds: DerivedAgeGauge,
    signer_errors_total: CounterMetric,
    dvn_authorizations_total: CounterMetric,
    provider_request_errors_total: CounterMetric,
    http_accounting: http_accounting::HttpAccounting,
    execution: Option<Arc<pillar_core::execution::ExecutionResources>>,
    audit_health: Option<Arc<std::sync::atomic::AtomicBool>>,
}

pub struct PillarMetricsStageObserver {
    metrics: Arc<Mutex<PillarMetrics>>,
}

impl PillarMetricsStageObserver {
    pub fn new(metrics: Arc<Mutex<PillarMetrics>>) -> Self {
        Self { metrics }
    }
}

#[async_trait]
impl SignStageObserver for PillarMetricsStageObserver {
    async fn observe_stage(
        &self,
        stage: &str,
        src_chain: &str,
        dst_chain: &str,
        status: SignStageStatus,
        duration_seconds: f64,
    ) {
        let status = status.as_str();
        if let Ok(mut metrics) = self.metrics.try_lock() {
            metrics.record_sign_stage_duration(
                stage,
                src_chain,
                dst_chain,
                status,
                duration_seconds,
            );
            return;
        }
        // A request can be cancelled while it waits for the lock, and a completed stage must
        // still be counted: the record is handed to a task the request does not own.
        use std::sync::atomic::Ordering;
        if DEFERRED_STAGE_RECORDS.fetch_add(1, Ordering::AcqRel) >= MAX_DEFERRED_STAGE_RECORDS {
            DEFERRED_STAGE_RECORDS.fetch_sub(1, Ordering::AcqRel);
            return;
        }
        let metrics = self.metrics.clone();
        let (stage, src_chain, dst_chain, status) = (
            stage.to_string(),
            src_chain.to_string(),
            dst_chain.to_string(),
            status.to_string(),
        );
        tokio::spawn(async move {
            metrics.lock().await.record_sign_stage_duration(
                &stage,
                &src_chain,
                &dst_chain,
                &status,
                duration_seconds,
            );
            DEFERRED_STAGE_RECORDS.fetch_sub(1, Ordering::AcqRel);
        });
    }
}

impl Default for PillarMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl PillarMetrics {
    pub fn new() -> Self {
        Self {
            http_accounting: http_accounting::HttpAccounting::default(),
            execution: None,
            audit_health: None,
            http_requests_total: CounterMetric::new(
                "pillar_http_requests_total",
                "Total HTTP requests handled by Pillar.",
            ),
            http_request_duration_seconds: HistogramMetric::new(
                "pillar_http_request_duration_seconds",
                "HTTP request duration in seconds.",
                HTTP_DURATION_BUCKETS,
            ),
            build_info: GaugeMetric::new(
                "pillar_build_info",
                "Build and environment metadata for the running Pillar process.",
            ),
            sign_stage_duration_seconds: HistogramMetric::new(
                "pillar_sign_stage_duration_seconds",
                "Duration of internal /v2/resolve-and-sign stages in seconds.",
                SIGN_STAGE_DURATION_BUCKETS,
            ),
            provider_config_refresh_total: CounterMetric::new(
                "pillar_provider_config_refresh_total",
                "Provider config refresh outcomes recorded by Pillar.",
            ),
            provider_single_entity_chains: GaugeMetric::new(
                "pillar_provider_single_entity_chains",
                "Number of configured provider chains whose quorum can be met by a single entity.",
            ),
            provider_config_age_seconds: DerivedAgeGauge::single(
                "pillar_provider_config_age_seconds",
                "Seconds since the last successful provider config snapshot in Pillar.",
            ),
            background_task_heartbeat_age_seconds: DerivedAgeGauge::keyed(
                "pillar_background_task_heartbeat_age_seconds",
                "Seconds since each Pillar background loop last stamped its heartbeat.",
                "task",
            ),
            signer_errors_total: CounterMetric::new(
                "pillar_signer_errors_total",
                "Signer failures recorded by backend in Pillar.",
            ),
            dvn_authorizations_total: CounterMetric::new(
                "pillar_dvn_authorizations_total",
                "DVN Control Gate authorization outcomes in Pillar; every signing request that reaches the policy gate counts once.",
            ),
            provider_request_errors_total: CounterMetric::new(
                "pillar_provider_request_errors_total",
                // Names what it counts rather than implying every provider
                // failure. Only source-event resolution reports here, and only
                // when quorum was unreachable; per-stage failures, validation
                // included, surface as
                // pillar_sign_stage_duration_seconds{status="error"}.
                "Source-event resolution failures by chain and kind in Pillar; kind=quorum means provider quorum was not reached.",
            ),
        }
    }

    pub fn begin_http_request(
        &mut self,
        method: &str,
        path: &str,
        request_id: &str,
        context: pillar_core::execution::RequestContext,
    ) -> HttpOutcomeGuard {
        self.http_accounting
            .begin(method, path, request_id, context)
    }
    pub fn attach_execution(&mut self, resources: Arc<pillar_core::execution::ExecutionResources>) {
        self.execution = Some(resources);
    }
    pub fn attach_audit(&mut self, health: Option<Arc<std::sync::atomic::AtomicBool>>) {
        self.audit_health = health;
    }

    pub fn record_http_request(
        &mut self,
        method: &str,
        path: &str,
        status_code: u16,
        duration_seconds: f64,
    ) {
        let upper_method = method.to_ascii_uppercase();
        let normalized_method = match upper_method.as_str() {
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" => upper_method,
            _ => "other".to_string(),
        };
        let labels = IndexMap::from([
            ("method".to_string(), normalized_method),
            ("path".to_string(), normalize_path(path)),
            ("status".to_string(), status_code.to_string()),
        ]);
        self.http_requests_total.inc(labels.clone(), 1.0);
        self.http_request_duration_seconds
            .observe(labels, duration_seconds);
    }

    pub fn record_sign_stage_duration(
        &mut self,
        stage: &str,
        src_chain: &str,
        dst_chain: &str,
        status: &str,
        duration_seconds: f64,
    ) {
        let mut labels = IndexMap::from([
            ("stage".to_string(), stage.to_string()),
            ("src_chain".to_string(), src_chain.to_string()),
            ("dst_chain".to_string(), dst_chain.to_string()),
            ("status".to_string(), status.to_string()),
        ]);
        if self.sign_stage_duration_seconds.series_count() >= MAX_SIGN_STAGE_SERIES
            && !self.sign_stage_duration_seconds.has_series(&labels)
        {
            labels.insert("src_chain".to_string(), "other".to_string());
            labels.insert("dst_chain".to_string(), "other".to_string());
        }
        self.sign_stage_duration_seconds
            .observe(labels, duration_seconds);
    }

    pub fn record_provider_config_refresh(&mut self, result: &str) {
        self.provider_config_refresh_total.inc(
            IndexMap::from([("result".to_string(), result.to_string())]),
            1.0,
        );
    }
    pub fn set_provider_single_entity_chains(&mut self, count: usize) {
        self.provider_single_entity_chains
            .set(IndexMap::new(), count as f64);
    }

    /// Stamps a successful provider config load. The age itself is computed
    /// when `/metrics` is scraped, so a refresh loop that dies cannot leave this
    /// reading zero.
    pub fn record_provider_config_success(&mut self) {
        self.provider_config_age_source().stamp();
    }

    /// The source the startup path stamps, and the refresh loop re-stamps.
    pub fn provider_config_age_source(&mut self) -> AgeSource {
        self.provider_config_age_seconds.register("")
    }

    /// Registers a background loop's heartbeat and hands back the handle it
    /// stamps once per iteration. Registering the same `task` twice returns the
    /// same source rather than rendering two samples.
    pub fn register_background_task(&mut self, task: &str) -> AgeSource {
        self.background_task_heartbeat_age_seconds.register(task)
    }

    pub fn record_signer_error(&mut self, backend: &str) {
        self.signer_errors_total.inc(
            IndexMap::from([("backend".to_string(), backend.to_string())]),
            1.0,
        );
    }

    /// Renders every outcome at zero from the start, so `increase()` and `rate()` see the first
    /// refusal of a series that did not exist before it. Called only when a Gate is configured.
    pub fn seed_dvn_authorizations(&mut self) {
        for outcome in DVN_AUTHORIZATION_OUTCOMES {
            self.dvn_authorizations_total
                .inc(dvn_outcome_labels(outcome), 0.0);
        }
    }

    /// `outcome` is one of [`DVN_AUTHORIZATION_OUTCOMES`]; an unknown value is recorded as
    /// `other` so the label set stays closed.
    pub fn record_dvn_authorization(&mut self, outcome: &str) {
        let outcome = DVN_AUTHORIZATION_OUTCOMES
            .iter()
            .find(|known| **known == outcome)
            .unwrap_or(&"other");
        self.dvn_authorizations_total
            .inc(dvn_outcome_labels(outcome), 1.0);
    }

    pub fn record_provider_request_error(&mut self, chain: &str, kind: &str) {
        self.provider_request_errors_total.inc(
            IndexMap::from([
                ("chain".to_string(), chain.to_string()),
                ("kind".to_string(), kind.to_string()),
            ]),
            1.0,
        );
    }

    pub fn render_prometheus(&mut self, environment: &str, version: &str) -> String {
        self.build_info.set(
            IndexMap::from([
                ("environment".to_string(), environment.to_string()),
                ("version".to_string(), version.to_string()),
            ]),
            1.0,
        );
        let mut lines = Vec::new();
        lines.extend(self.build_info.render());
        lines.extend(self.http_requests_total.render());
        lines.extend(self.http_request_duration_seconds.render());
        lines.extend(self.http_accounting.render());
        lines.push(
            "# HELP pillar_signing_audit_enabled Whether durable signing audit is configured."
                .into(),
        );
        lines.push("# TYPE pillar_signing_audit_enabled gauge".into());
        lines.push(format!(
            "pillar_signing_audit_enabled {}",
            u8::from(self.audit_health.is_some())
        ));
        lines.push("# HELP pillar_signing_audit_ready Last observed durable store connectivity and retained-evidence capacity.".into());
        lines.push("# TYPE pillar_signing_audit_ready gauge".into());
        lines.push(format!(
            "pillar_signing_audit_ready {}",
            u8::from(
                self.audit_health
                    .as_ref()
                    .is_some_and(|health| health.load(std::sync::atomic::Ordering::Acquire))
            )
        ));
        if let Some(resources) = &self.execution {
            lines.push("# HELP pillar_admission_total Registered resource operations by terminal outcome; local rejections are not upstream faults.".into());
            lines.push("# TYPE pillar_admission_total counter".into());
            lines.push("# HELP pillar_admission_active Currently held resource permits.".into());
            lines.push("# TYPE pillar_admission_active gauge".into());
            lines.push("# HELP pillar_admission_waiting Queued resource registrations, including quiet-lane reservations.".into());
            lines.push("# TYPE pillar_admission_waiting gauge".into());
            lines.push("# HELP pillar_admission_started_total Registered resource operations, excluding skipped speculative hedges.".into());
            lines.push("# TYPE pillar_admission_started_total counter".into());
            lines.push("# HELP pillar_kms_hedge_skipped_total Speculative KMS calls skipped without waiting or provider execution.".into());
            lines.push("# TYPE pillar_kms_hedge_skipped_total counter".into());
            let totals = [
                ("sign", &resources.signing),
                ("rpc", &resources.rpc),
                ("kms", &resources.kms),
                ("parser", &resources.parser),
            ]
            .map(|(name, budget)| (name, budget.totals()));
            for (name, totals) in &totals {
                lines.push(format!(
                    "pillar_admission_active{{budget=\"{name}\"}} {}",
                    totals.active
                ));
            }
            for (name, totals) in &totals {
                lines.push(format!(
                    "pillar_admission_waiting{{budget=\"{name}\"}} {}",
                    totals.waiting
                ));
            }
            for (name, totals) in &totals {
                lines.push(format!(
                    "pillar_admission_started_total{{budget=\"{name}\"}} {}",
                    totals.started
                ));
            }
            for (name, totals) in &totals {
                for outcome in pillar_core::execution::Outcome::ALL {
                    lines.push(format!(
                        "pillar_admission_total{{budget=\"{name}\",outcome=\"{}\"}} {}",
                        outcome.as_str(),
                        totals.outcomes[outcome as usize]
                    ));
                }
            }
            for (name, totals) in &totals {
                if *name == "kms" {
                    lines.push(format!("pillar_kms_hedge_skipped_total {}", totals.skipped));
                }
            }
        }
        let rpc_lanes = self
            .execution
            .as_ref()
            .map(|resources| resources.rpc.snapshot());
        lines.extend(capacity::render(rpc_lanes.as_deref()));
        lines.extend(self.sign_stage_duration_seconds.render());
        lines.extend(self.provider_config_refresh_total.render());
        lines.extend(self.provider_single_entity_chains.render());
        lines.extend(self.provider_config_age_seconds.render());
        lines.extend(self.background_task_heartbeat_age_seconds.render());
        lines.extend(self.signer_errors_total.render());
        lines.extend(self.dvn_authorizations_total.render());
        lines.push("# HELP pillar_signer_late_failures_total Backend signing failures that completed after their caller had gone.".into());
        lines.push("# TYPE pillar_signer_late_failures_total counter".into());
        lines.push(format!(
            "pillar_signer_late_failures_total {}",
            pillar_core::audit::late_signer_failures()
        ));
        lines.extend(self.provider_request_errors_total.render());
        lines.push(String::new());
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::PillarMetrics;

    #[test]
    fn metrics_parity_renders_exact_pillar_families_and_labels() {
        let mut metrics = PillarMetrics::new();
        metrics.record_http_request("GET", "/provider-health", 200, 0.125);
        metrics.record_sign_stage_duration("get_sent_event", "bsc", "arbitrum", "ok", 0.75);

        let text = metrics.render_prometheus("mainnet", "test-version");
        assert!(text.contains(
            "pillar_http_requests_total{method=\"GET\",path=\"/provider-health\",status=\"200\"} 1"
        ));
        assert!(text.contains(
            "pillar_http_request_duration_seconds_count{method=\"GET\",path=\"/provider-health\",status=\"200\"} 1"
        ));
        assert!(text.contains(
            "pillar_sign_stage_duration_seconds_bucket{dst_chain=\"arbitrum\",le=\"1\",src_chain=\"bsc\",stage=\"get_sent_event\",status=\"ok\"} 1"
        ));
        assert!(
            text.contains("pillar_build_info{environment=\"mainnet\",version=\"test-version\"} 1")
        );
    }
    #[tokio::test(start_paused = true)]
    async fn new_metric_families_render_with_contract_labels() {
        let mut metrics = PillarMetrics::new();
        metrics.record_provider_config_refresh("ok");
        metrics.record_provider_config_refresh("error");
        metrics.record_provider_config_success();
        tokio::time::advance(std::time::Duration::from_millis(300_250)).await;
        metrics.record_signer_error("kms_aws");
        metrics.record_provider_request_error("ethereum", "timeout");
        let text = metrics.render_prometheus("mainnet", "test-version");
        assert!(text.contains("# HELP pillar_provider_config_refresh_total Provider config refresh outcomes recorded by Pillar."));
        assert!(text.contains("# TYPE pillar_provider_config_refresh_total counter"));
        assert!(text.contains("pillar_provider_config_refresh_total{result=\"ok\"} 1"));
        assert!(text.contains("pillar_provider_config_refresh_total{result=\"error\"} 1"));
        assert!(text.contains("pillar_provider_config_age_seconds 300.25"));
        assert!(text.contains("pillar_signer_errors_total{backend=\"kms_aws\"} 1"));
        assert!(text.contains(
            "pillar_provider_request_errors_total{chain=\"ethereum\",kind=\"timeout\"} 1"
        ));
    }

    #[test]
    fn dvn_authorization_outcomes_render_at_zero_once_seeded_and_keep_a_closed_label_set() {
        let mut metrics = PillarMetrics::new();
        // Without a Gate there is nothing to count: only the family header renders.
        let text = metrics.render_prometheus("mainnet", "test-version");
        assert!(text.contains("# TYPE pillar_dvn_authorizations_total counter"));
        assert!(!text.contains("pillar_dvn_authorizations_total{"));

        metrics.seed_dvn_authorizations();
        metrics.record_dvn_authorization("deny");
        metrics.record_dvn_authorization("deny");
        metrics.record_dvn_authorization("invalid_permit");
        metrics.record_dvn_authorization("a caller-chosen value");
        let text = metrics.render_prometheus("mainnet", "test-version");
        for (outcome, count) in [
            ("allow", 0),
            ("deny", 2),
            ("not_ready", 0),
            ("facts", 0),
            ("gate_error", 0),
            ("invalid_permit", 1),
            ("other", 1),
        ] {
            assert!(
                text.contains(&format!(
                    "pillar_dvn_authorizations_total{{outcome=\"{outcome}\"}} {count}\n"
                )),
                "{outcome}"
            );
        }
        assert!(!text.contains("caller-chosen"));
    }

    fn lane_budget(lanes: &[&str]) -> pillar_core::execution::FairBudget {
        pillar_core::execution::FairBudget::new(
            lanes.iter().map(|lane| lane.to_string()).collect(),
            pillar_core::execution::BudgetLimits {
                active: 8,
                per_lane: 3,
                waiting: 8,
                per_lane_waiting: 2,
                wait: std::time::Duration::from_millis(50),
            },
        )
        .unwrap()
    }

    /// GA-383: whether one chain's RPC lane reaches its cap, and whether callers are turned away
    /// at it, has to be visible per lane. The budget-wide gauges add every chain together.
    #[tokio::test(start_paused = true)]
    async fn rpc_lane_occupancy_peaks_and_refusals_render_per_lane() {
        let rpc = lane_budget(&["ethereum", "background"]);
        let mut metrics = PillarMetrics::new();
        metrics.attach_execution(std::sync::Arc::new(
            pillar_core::execution::ExecutionResources {
                signing: lane_budget(&["ethereum", "background"]),
                rpc: rpc.clone(),
                kms: lane_budget(&["ethereum", "background"]),
                parser: lane_budget(&["ethereum", "background"]),
            },
        ));
        let held = [
            rpc.acquire("ethereum").await.unwrap(),
            rpc.acquire("ethereum").await.unwrap(),
            rpc.acquire("ethereum").await.unwrap(),
        ];
        // The lane is full: the fourth caller waits out the admission wait and is refused.
        assert!(rpc.acquire("ethereum").await.is_err());
        let mut held = held.into_iter();
        drop((held.next(), held.next()));

        let text = metrics.render_prometheus("mainnet", "test-version");
        for line in [
            "pillar_rpc_lane_active{lane=\"ethereum\"} 1\n",
            "pillar_rpc_lane_active_peak{lane=\"ethereum\"} 3\n",
            "pillar_rpc_lane_active{lane=\"background\"} 0\n",
            "pillar_rpc_lane_active_peak{lane=\"background\"} 0\n",
            "pillar_rpc_lane_refused_total{lane=\"ethereum\",reason=\"wait_expired\"} 1\n",
            "pillar_rpc_lane_refused_total{lane=\"ethereum\",reason=\"overloaded\"} 0\n",
            "pillar_rpc_lane_refused_total{lane=\"background\",reason=\"wait_expired\"} 0\n",
        ] {
            assert!(text.contains(line), "{line}\n{text}");
        }
    }
}
