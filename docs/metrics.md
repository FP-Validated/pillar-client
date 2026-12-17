# Metrics

- `pillar_http_requests_total{method,path,status}` — the `method` label is
  normalised to a fixed allowlist so unknown request methods cannot create new
  series
- `pillar_http_request_duration_seconds{method,path,status}`
- `pillar_sign_stage_duration_seconds{stage,src_chain,dst_chain,status}` where
  `stage` is one of `get_sent_event`, `validate`, `build_hash_call_data`, `sign`
- `pillar_build_info{environment,version}`
- `pillar_provider_config_refresh_total{result}` — remote provider-config
  refresh outcomes: `ok` (a new snapshot is serving), `rejected` (the read
  succeeded but the snapshot could never sign, so the previous one still
  serves) and `error` (the read itself failed). Alert on `rejected` and
  `error`; both mean the configuration in the bucket is not the one in use.
- `pillar_provider_config_age_seconds` — seconds since the last *accepted*
  snapshot, computed when you scrape rather than written by the refresh loop, so
  a loop that has stopped reads as growing rather than as its last written
  value; alert above ~300. Absent under `PROVIDER_CONFIG_TYPE=LOCAL`, which runs
  no refresh loop.
- `pillar_provider_single_entity_chains` — number of serving chains whose
  quorum strategy one provider entity can satisfy alone; set at startup and on
  every accepted refresh. Alert above 0 unless a chain is single-entity on
  purpose.
- `pillar_background_task_heartbeat_age_seconds{task}` — seconds since each
  background loop last stamped its heartbeat: `provider_config_refresh` (60s
  interval, remote provider config only) stamps after each refresh attempt
  finishes, while `provider_rank_refresh` (150s) and
  `provider_health_cache_refresh` (15s) stamp as each iteration starts.
  `dvn_registry_refresh` (about 10s) stamps every Gate registry refresh attempt,
  successful or not, while `dvn_registry_ack` stamps only an attempt that applied
  and acknowledged a registry: its age is how long this instance has gone without
  a confirmed acknowledgement. A failed refresh already refuses signing, as does an
  age past 25s, so alert above about 15s. Also
  computed at scrape time, which is what makes a loop that panicked, hung or was
  never started visible at all: alert above roughly three times the interval. A
  value bounded under its interval is a loop keeping up. It does not tell you
  *why* a loop stopped — a panic, a hung RPC and a task that never started all
  read as a growing age, deliberately, because the operator's next step is the
  same for all three. A failing refresh is a different fact and has its own
  metrics: the loop stays healthy here while
  `pillar_provider_config_refresh_total{result}` and
  `pillar_provider_config_age_seconds` carry the failure.
- `pillar_dvn_authorizations_total{outcome}` — every signing request that reaches
  the Control Gate counts once, by `outcome`: `allow`; `deny` (Control refused by
  policy); `not_ready` (registry not acknowledged, or changed during the call);
  `facts` (the request could not be built from the verified packet); `gate_error`
  (transport, HTTP status or response); `invalid_permit` (a permit that did not
  verify: wrong key, binding, lifetime or superseded). All six render from startup
  when a Gate is configured. A Pod holding the wrong Gate key is ready and counts
  `invalid_permit`, so alert on `increase()` of `gate_error`, `invalid_permit` and
  `not_ready`; `deny` is the policy working. See SECURITY.md,
  "Gate transport, timing and outcomes".
- `pillar_signer_errors_total{backend}` — signing and key-fetch failures per
  signer backend
- `pillar_provider_request_errors_total{chain,kind}` — source-event resolution
  failures; `kind=quorum` means provider quorum was not reached for that chain,
  and every quorum path reports it, EVM and non-EVM alike. This family is
  deliberately not a catch-all: a provider failure during validation shows up as
  `pillar_sign_stage_duration_seconds{stage="validate",status="error"}`, and
  the stage a request died in is the more useful signal there.
- `pillar_http_started_total{method,path}`,
  `pillar_http_outcomes_total{method,path,outcome}` and
  `pillar_http_outcome_duration_seconds{method,path,outcome}` — requests
  entering the middleware and their terminal application outcome, including a
  request future dropped before completion; `path` is a fixed route allowlist
  with `<unmatched>` for everything else
- `pillar_signing_audit_enabled` and `pillar_signing_audit_ready` — whether
  durable signing audit is configured, and its last observed store connectivity
  and retained-evidence capacity
- `pillar_admission_active{budget}`, `pillar_admission_waiting{budget}`,
  `pillar_admission_started_total{budget}` and
  `pillar_admission_total{budget,outcome}` for the `sign`, `rpc`, `kms` and `parser`
  (JSON parse slots) budgets, plus `pillar_kms_hedge_skipped_total` for speculative KMS
  calls skipped without waiting (see SECURITY.md, Admission). These carry the budget only,
  not the chain, lane or provider entity.
- Capacity measurements for setting the limits those budgets enforce (see SECURITY.md,
  Capacity measurements). Labels are a configured chain or a closed set, never a request,
  address or provider URL:
  - `pillar_provider_body_seconds{chain,outcome}` (histogram) — seconds from the first read
    of a provider response body to its end, with `outcome` one of `ok`, `stalled` (no data
    within the idle limit), `error` (transport failure or size limit) and `cancelled` (the
    read was abandoned: the RPC timeout, a dropped request, or a parser that refused the
    body first). A JSON parser slot is held for this long. A read outside any chain's scope
    is `unscoped`, and a chain past 256 series is recorded as `other`.
  - `pillar_quorum_candidate_bytes` (histogram), `pillar_quorum_retained_bytes`,
    `pillar_quorum_retained_bytes_peak` and
    `pillar_quorum_retention_refused_total{scope}` — the estimated size of each provider
    JSON answer entering a quorum vote, what the process retains for open votes now and at
    its highest since start, and the candidates turned away by the cap that refused them:
    `value`, `entity`, `chain` or `process`. All four scopes render at zero from the start.
  - `pillar_rpc_lane_active{lane}`, `pillar_rpc_lane_active_peak{lane}`,
    `pillar_rpc_lane_read_active_peak{lane}` and
    `pillar_rpc_lane_refused_total{lane,reason}` — per RPC lane (the configured chains plus
    `background` and `extra_context`): permits held now, the most held at once since start,
    the most held at once by READ target calls, and admissions turned away
    (`wait_expired`, `overloaded`).
