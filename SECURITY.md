# Security Policy

## Scope

This repository contains a LayerZero DVN client that holds signing authority.
A defect here can produce a valid signature over an attestation the operator did
not intend, so we treat correctness bugs in the following areas as security
issues, not ordinary bugs:

- source-event resolution and trusted-emitter filtering
  (`crates/pillar-runtime/src/layerzero_runtime/packet_resolver.rs`)
- request-to-packet binding and chain/environment resolution
  (`crates/pillar-runtime/src/layerzero_runtime/**`, `crates/pillar-core/src/lib.rs`)
- destination ULN call-data construction, per chain family
  (`crates/pillar-layerzero/src/**`)
- signer backends, key selection and signature normalisation
  (`crates/pillar-signer/src/**`)
- provider quorum accounting (`crates/pillar-runtime/src/provider_health/**`)
- anything that causes provider configuration, deployment addresses or endpoint
  ids to be selected for the wrong environment

## Reporting a vulnerability

Report privately. Do not open a public issue, and do not include a working
exploit against a production deployment.

Use GitHub's private vulnerability reporting for this repository:
**[Security → Report a vulnerability](../../security/advisories/new)**. The
report stays private to the maintainers until an advisory is published, and it
gives us a place to coordinate a fix and a CVE with you.

- Include: affected version or commit, configuration needed to reproduce, the
  observable impact, and whether a signature can be produced or forced
- Acknowledgement target: 2 business days; triage decision: 5 business days
- Credit: tell us the name or handle you want in the advisory, or that you
  prefer none

If you believe a production key or attestation is already affected, say so in
the first line of the report so it can be escalated before analysis.

## Operator responsibilities

The following are deployment-side controls the software cannot enforce for you:

- Keep `PILLAR_API_AUTH_TOKENS` secret and rotate it on staff changes. With
  `PILLAR_API_AUTH_ENABLED=true` (the default) the signing endpoints authorise
  on that token alone, unless you set `PILLAR_PUBLIC_SIGN_ROUTES=true`, in which
  case they authorise no caller at all: anyone who can reach the port can spend
  your signer. Set it only where LayerZero DVN traffic must land, and keep the
  rate limiting and network controls in front of it accordingly. `/signer-info`,
  `/provider-health/report` and `/metrics` stay behind the token in both of those
  modes.
- `PILLAR_API_AUTH_ENABLED=false` opens every route, including `/signer-info`,
  `/provider-health/report` and `/metrics`, and makes tokens optional. Use it only
  behind network controls that admit nothing but the intended callers.
- Never expose the service directly to the public internet. Terminate TLS in
  front of it; the process speaks plain HTTP by design.
- Use `SIGNER_TYPE=KMS` in production and scope the KMS key policy to this
  workload only. Mnemonic backends keep key material in process environment.
- Rotate KMS keys by restarting replicas. Each signer resolves its key on first
  use and keeps that identity for the process lifetime: AWS ECDSA signs with the
  immutable key ARN an alias resolved to, Azure with the key version a versionless
  id resolved to, and GCP with key version `1` of the configured key, so a GCP
  rotation is a new key id rather than a new version
  (`crates/pillar-signer/src/{aws.rs,azure/adapter.rs,gcp.rs}`). Roll replicas in
  the same change that updates the DVN's registered signer, and configure
  versioned key ids so every replica resolves the same key. A sign response
  naming another key is refused (`signing key identity changed`). GCP and Azure
  compare the key named in the response; with durable audit enabled they also
  require the response to name a key.
- Require at least two distinct entities for every chain's `rpc` strategy, for
  example `{ "allOf": [{ "any": 2 }] }`. A strategy that one entity can satisfy
  makes that operator the trust root for the event you attest to. Startup flags
  such chains as `single-provider-trust-root`, a refresh that changes the set of
  such chains to a non-empty one logs a warning naming them, and
  `pillar_provider_single_entity_chains` reports how many the serving
  configuration has.
- Label entities truthfully. Votes are counted per `(category, entity)` as
  upstream `gasolina-audit` `213cd500` counts them
  (`packages/common-utils/src/multiFallbackQuorum.ts:107-147`), so two URIs of one
  entity are one vote; but the labels are yours, and two URIs of one operator
  under two entity names are counted twice. Differing answers never merge: if two
  answers could each meet the strategy the call fails closed, which is stricter
  than upstream's first-satisfied resolution.
  A provider not called because of local admission still counts as a possible
  competing voter. If it could make a second quorum, the request is refused.
- A TON `rpc` entry names two hosts. The URI itself is the v2 JSON-RPC endpoint;
  every source read (events, traces, transactions) goes to the host in its
  `v3-endpoint` query parameter, for example
  `https://v2.example/api/v2?v3-endpoint=https%3A%2F%2Fv3.example&api-key=KEY`
  (`api-key` is also sent as `X-API-Key`). An entry without `v3-endpoint` cannot
  serve those reads. The entity label must describe the v3 host: two entries that
  share a v3 host are one operator for source reads whatever their v2 hosts.
  Startup shows the v3 origin of each TON entry as `v3=<origin>`, without its path
  or query.
- An S3 or GCS configuration is two objects, and no bucket operation replaces both
  atomically. A rollout that writes `providers-v2.json` and `quorum-strategy.json`
  one after the other can be read half-way: the pair validates, yet it can put a
  different set of providers in the required quorum than either final state does.
  Set `_providersSha256` in `quorum-strategy.json` to the lowercase hex SHA-256 of
  the exact bytes of the `providers-v2.json` it is written for. A pair that does
  not match, or a malformed digest, is refused: startup fails, and a refresh keeps
  the serving configuration and retries, so the writes can happen in either order.
  Without the key the pair is loaded as before and one warning is logged.
- Provider configuration differs from upstream `213cd500` where it would
  otherwise weaken or silently misread a quorum: unknown fields are refused, except
  the `_`-prefixed top-level documentation keys upstream passes through in
  `quorum-strategy.json` (`dynamic-config/src/providerConfig/index.ts:102-104`), so a
  misspelled `allOf` cannot become an empty requirement; a category key other
  than `internal`, `dedicated_external`, `shared_external` or `any` is refused, so
  a misspelled category with `"max"` cannot resolve to zero; strategy chain or
  endpoint keys that match no configured provider are named in a warning each time
  the configuration loads (a chain outside the roster shows as `<unlisted chain>`);
  a strategy that zero
  entities satisfy (`{}`, `{ "any": 0 }`) is refused (upstream treats the empty
  strategy as trivial); only the `rpc` pool is dispatched, so upstream's TON
  `v2`/`v3`, Aptos/Initia `eventIndexer`, Sui `grpc`/`graphql` and TRON `tronWeb`
  pools are still not used as secondary provider pools; for `sui`, operators must
  point each `rpc` URI at GraphQL instead of JSON-RPC. The GraphQL query path
  retains the configured provider quorum and exact-value fingerprint checks. This
  is a deliberate divergence from upstream gasolina, which still uses `sui_*` and
  `suix_*` JSON-RPC, forced by Sui Foundation's decommission of fullnode JSON-RPC.
  GraphQL errors, null data and JSON-RPC error envelopes are provider failures:
  they never vote on events, transactions, objects or readiness, and in timestamp
  checks they count as `Missing`, as any unavailable provider does. Structured
  Aptos REST lookup absence is a separate vote; a by-version lookup must supply
  ledger progress covering that version and must not be pruned. A provider whose
  probe failed is dispatched after the healthy ones, interleaved by entity before
  redundant URLs, instead of dropped. A probe that only times out ranks as slow,
  not unhealthy. A request is refused before any provider is called when fewer healthy
  providers than the quorum needs remain. A live mainnet capture showed that
  `simulateTransaction` still succeeds
  with a wrong shared `version`, so that field is advisory (fixture:
  `sui-mainnet-graphql-shared-version.json`).
  Event `vector<u8>` fields are read as base64, as GraphQL renders them, or as an
  explicit `0x` hex string; a value that does not decode fails that provider's
  answer, so upstream's JSON-RPC digit-string options form is not supported here.
  Configuration errors name the file, the JSON line and column, schema field names, and only
  chain, endpoint-type and category names this build defines; an unknown key, an
  entity, a header or any other value from the file appears as a placeholder or
  not at all, because a misplaced credential would otherwise reach startup errors
  and refresh logs.
- The signed `vId` is the destination's EndpointV1 id where one exists, otherwise its
  EndpointV2 id modulo 30000. Upstream `213cd500` folds the V2 id for every chain
  (`static-config/src/index.ts:191-195`), which differs on testnet `doma`, `lineasep`,
  `scroll` and `zksyncsep` (and on no mainnet chain). The deployed LayerZero Labs DVNs
  on `doma`, `lineasep` and `zksyncsep` return the EndpointV1 id from `vid()`
  (`crates/pillar-runtime/tests/onchain_provenance/dvn_vid.json`); `scroll` could not be
  read on chain and keeps its EndpointV1 id as an unconfirmed corrected input. The live
  FurtherFP DVNs on mainnet return the same value this service signs: 17 EVM chains, Aptos
  (`get_vid`) and Sui (`dvn::vid`), read on 2026-11-02
  (`crates/pillar-runtime/tests/onchain_provenance/dvn_vid_mainnet.json`).
- TON BOCs differ from upstream `@ton/core`. A valid pruned branch with a sparse
  level mask (for example `0b010`, inside nested Merkle proofs) parses here, so a
  source trace carrying one in any message still reaches quorum; `@ton/core` 0.63.1
  reads one stored hash per level, refuses it and fails the trace. Separately, a cell
  the TON node refuses (inconsistent level mask or Merkle hash, any declared cell
  deeper than 1,024, reachable or not) is refused here and is that provider's
  non-vote, whatever `@ton/core` would do with it.
- `ReadV1002` results are capped where upstream has no cap: more than 1 MiB of
  returned data in one request result, in one decoded lzMap or lzReduce result, in
  all request results together or in all lzMap results together is the
  non-retryable `UNRESOLVABLE_COMMAND` once the quorum agrees, so no signature. A
  no-compute payload that large could not be delivered by `lzReceive` in a
  geth-family transaction (128 KiB limit) anyway. READ calls are also admitted four
  per target chain and per command phase and sixteen per process, where upstream
  issues every call of a command at once, so a large command takes longer here: 256
  requests with lzMap and lzReduce stay inside the 58 s request deadline while a
  call's quorum resolves in about 0.45 s.
- A Move already-signed check (Aptos, Movement and Initia V302, Aptos V301) treats
  this DVN's confirmation count of 0 as unsigned. Upstream compares `count >=
  required`, so on a pathway requiring 0 confirmations it refuses every
  `dvnAddress` request; the view answers 0 for a DVN with no record and the chain's
  `is_verified` treats that as unverified. The worst case here is one redundant
  signature for a DVN that stored 0. On Sui and IotaL1 the view aborts
  `EConfirmationsNotFound` without a record; upstream reads that as 0 and refuses
  the same way, while here it is unsigned, as the chain's `verified` reads it, and a
  stored count, 0 included, is compared with `>=`. The view is keyed by
  `keccak256(packetHeader)`, as upstream sends it.
- Alert on `pillar_provider_config_age_seconds` (stale provider configuration),
  `pillar_provider_config_refresh_total{result!="ok"}`,
  `pillar_provider_single_entity_chains > 0`, `pillar_signer_errors_total` and
  `pillar_provider_request_errors_total`.
- Rate-limit signing routes upstream of the process. Fair signing/RPC/KMS budgets
  bound active work and waiting registrations, but are per process and are not
  fleet-wide rate limits. RPC permits account for the actual target chain rather
  than the source label; KMS permits are counted per supplied key reference
  string (for Azure signing, the resolved key reference), not per physical key.
  The CLI remains HTTP/1.1-only with `PILLAR_MAX_CONNECTIONS` (default 1024) and
  one 58s absolute request deadline. A deadline closes the connection without an
  HTTP timeout envelope. Local overload/wait failures retain legacy 500 envelopes
  and are admission outcomes, not provider-health/quorum or signer backend faults.
- Decide deliberately which routes your ingress publishes. `GET /`,
  `GET /ready`, `GET /environment`, `GET /available-chains`, `GET /version` and
  `GET /provider-health` require no credential by design. The chain roster and
  the per-chain health map tell a reader which pathways this DVN serves and
  which of them it currently cannot verify on.
- Point the readiness probe at `/ready`, not `/`. `/` remains a constant
  liveness response (`200 HEALTHY`) during drain, while `/ready` returns 503
  from T0. The listener continues accepting until E = T0 +
  `PILLAR_SHUTDOWN_WITHDRAWAL_SECONDS`; this interval is carved out of, not
  added to, the total `PILLAR_SHUTDOWN_GRACE_SECONDS` ending at D = T0 + G. Set
  the orchestrator termination grace period longer than G. Kubernetes
  SIGTERM/preStop behavior has not been exercised, so withdrawal races are
  reduced rather than eliminated.
- Give the Prometheus scrape a token while API auth is enabled. `GET /metrics` is
  then authenticated, so a scrape job without `Authorization` receives 401 and
  monitoring goes dark.
- Serve `ReadV1002` targets from providers that implement EIP-1898 block
  parameters with `requireCanonical`. Every READ `eth_call` is pinned to the
  block hash readiness validated and is never retried by number, so a provider
  that cannot read the pin is counted as having lost its vote unless it supplies
  same-provider canonical evidence that contradicts the pin. A missing height
  requires proof that its tip reached that height. There is no data read by
  number as a fallback. Probe every endpoint, and any proxy in front of it:
  an `eth_call` with `{"blockHash": <a recent canonical hash>, "requireCanonical": true}`
  must return a result; the same call with an unknown hash must return an error.
  Reth answers both ways as required; on public mainnet Reth endpoints the
  unknown hash returns `block not found: canonical hash ...`.

## RPC and signing-input cost limits

RPC response bytes are untrusted even when a provider belongs to the configured
quorum. Limits apply together; a response below the wire cap is not necessarily
accepted.

| Boundary | Limit |
| --- | --- |
| One HTTP JSON/text response, including embedded JSON | 4 MiB, except TON `getAddressInformation` at 32 MiB and Canton packet scans and ledger updates at 16 MiB (the Canton APIs cannot select one packet or one sender) |
| Sui/IotaL1 event pagination | 16 MiB cumulative serialized bytes, 1,024 events and 131,072 structural units across all pages; individual pages also obey response limits |
| JSON pre-allocation scan | 131,072 structural parse-cost units; 524,288 for TON and Canton responses. A cost estimate, not an exact element/heap-byte count |
| JSON container nesting | 128 normally; 512 for TON and Canton responses |
| TON trace message bodies | 65,536 declared cells in all; a trace over it has no fingerprint and cannot win a vote. Every decode of a trace (fingerprint, event read, extra-context sender) runs on a shared pool of four blocking threads and waits at most until the request deadline, then is a local admission refusal rather than a lost vote |
| TON account storage observations | Four active and eight waiting; admission precedes download and is held while the observation owns its cells. Up to 32 MiB encoded per response and 64 MiB total per observation; both trace and account decode use the same four blocking slots |
| Retained JSON quorum candidate | 8 MiB estimated per representative and per entity within a chain, 16 MiB per chain (also bounds any single quorum), 64 MiB process-wide |
| READ returned data | 1 MiB per request result, per decoded lzMap/lzReduce result, per command for all request results and for all lzMap results; READ calls in flight: 4 per target chain and per command phase, 16 per process, chain permits granted in arrival order, each holding its providers' votes until its quorum resolves |
| Configured parser waiting | Eight shared registrations plus quiet-lane reservations (at most eight plus the fixed lane count); two queued per lane; two-second admission wait |
| Calls without execution resources | Four shared active slots, at most eight waiting registrations |
| Canton numeric input | 1,024 bytes before trimming/conversion; decimal parsing is linear |
| Canton committee response | At most 64 signatures, at most 130 hex characters each; configured quorum cannot exceed 64 |
| READ command / caller resolutions | 1–256 requests plus an optional compute marker; at most 257 caller timestamp markers; command, request and compute codec version 1 only |
| Provider health response text | Linear, case-insensitive HTTP(S) URL redaction before UTF-8-safe truncation; at most a 64 KiB prefix plus a byte-count marker per diagnostic string |

An object containing an HTTP(S) URL in a key is compact-serialized and redacted as
one bounded diagnostic string, avoiding both key disclosure and redacted-key
collisions. Other objects and arrays retain their shape. This is a string bound,
not a whole-report bound, and URL redaction is not a general secret scrubber:
non-URL secrets and non-HTTP(S) forms are outside it.

The structural limits come from recorded provider responses and the deployment's
memory budget. The largest recorded non-TON response (a Solana `jsonParsed`
transaction) costs 2,150 units and an EVM receipt about 43 per log, so 131,072
leaves roughly 60x headroom (about 3,000 logs). A recorded 19-transaction mainnet
TON LayerZero trace costs 10,055; filled to the 512-transaction trace-preflight cap
it costs about 443k at 4.1 MB, inside the 4 MiB wire limit, hence 524,288 for TON.
Measured on a debug build (macOS `/usr/bin/time -l`, single process): a payload of
single-key objects just under each limit raised peak RSS by about 19 MB (general)
and 80 MB (TON), and the worst admissible mix (three TON parses plus one general
parse, held to arrive together) peaked at 286 MB against a 38 MB idle baseline.
These historical measurements used the 4 MiB response limit; peak memory for the
32 MiB TON account-state limit and the 16 MiB Canton limit has not been measured.
The mainnet pod requests 512 MiB and is limited to 2 GiB. Payloads one unit over
either limit are refused before allocation.

The transport holds a parser permit while downloading/buffering a body; Lambda
holds it through the invocation. Moving the permit after download would leave
those buffers outside the shared bound. This deliberately trades concurrency for
bounded work: each configured entity may hold two parser slots, each target at
most three in the configured or READ pool, and several slow entities can still
exhaust a pool. A body that produces no data for five seconds loses its slot;
the request deadline still bounds the total. Local capacity or drain failures
remain admission outcomes, not provider-health faults. Background RPC admission
is capped to fit one background parser slot and two waiters; foreground
saturation can still defer probes and reduce health freshness.
For configured signing resources, use `pillar_admission_active{budget="parser"}`
and `pillar_admission_waiting{budget="parser"}` to distinguish saturation from
remote provider errors.

Quorum retains one JSON representative per fingerprint and streams fingerprints
instead of storing a second full JSON string. The pool is an estimate, **not a
hard allocator or process RSS ceiling**. Returned consumer values, SDK/network
buffers and signer state are outside it; READ data has its own limits above, and a
READ vote keeps a SHA-256 fingerprint, not a second copy. Embedded Initia event/view
JSON obeys the same byte/structural/depth checks but is decoded synchronously in
its existing transaction pipeline, without a separate parser permit. Sui/IotaL1
event pages are parsed one at a time but their events are kept until the last
page, outside the parser permit, so the kept events share one response's
131,072-unit structural budget; pagination stops at the page that crosses it.
On the same debug build, a provider serving 21 pages each just under the
per-response limit peaked at 427 MB for one request and 1.6 GB for four before
this budget, and 73 MB, 152 MB and 173 MB for one, four and eight requests after
it. Pagination and retained-value limits are independent: an aggregate below
16 MiB can still exceed the retained-value estimate. Complex but otherwise valid
provider responses can therefore lose their vote; verify representative
workloads before upgrading.

READ context is accepted only for `ReadV1002`, and vice versa. Each caller
timestamp resolution must match an actual command marker; extra, conflicting or
out-of-range resolutions are refused before readiness RPC. Identical resolutions
do not repeat RPC work. Message confirmations cannot be replaced by a caller's
READ marker list.

Starknet readiness binds the accepted source receipt to the selected event and
canonical block. `ACCEPTED_ON_L2` and `ACCEPTED_ON_L1` are accepted; L1-only
finality is not enabled by this change. Missing/malformed status fields do not
vote. `PRE_CONFIRMED` is not accepted, and selected event JSON must remain exactly
equal: harmless alternate felt spellings inside that event can still cause a
fail-closed refusal.

TON policy uses the trace root's `in_msg.destination`, not a nested controller
and not an unconditional `in_msg.source` substitution. The recorded external-in
root is the wallet transaction. Every trace node, including null-message nodes,
must carry a valid 32-byte hash; map keys and node hashes must agree. Exactly 64
hex digits (with or without `0x`) are read as hex; anything else is decoded as
base64 or base64url, because standard base64 of a hash can itself begin with `0x`
(about one hash in 2,048). Representations compare by decoded bytes, and
the requested transaction must occur somewhere in the trace. Extra-context
lookup repeats that binding before evaluating a strictly parsed principal.

Any non-null `walletRestrictions` is refused at startup and signer conversion.
Omission or null means **no wallet restriction**, not an implemented allowlist.
Unknown wallet fields are refused, so a misspelled `supportedChainNames` cannot
widen a key's scope. In KMS mode `LAYERZERO_WALLETS` and
`LAYERZERO_WALLETS_FILE_PATH` are refused: every `LAYERZERO_KMS_IDS` key signs
every configured chain, and a chain-scoped wallet file would be silently ignored.

## Mandatory DVN Control Gate

All policy-aware runtime signing requires an online authorization from the
configured Control Gate, independently of the optional durable audit below.
Registry signatures and permits use distinct Ed25519 domain prefixes. Permits bind
the exact authorization body hash, signing intent, workload, instance and process
boot; expiry is checked before the signing effect. Missing configuration, unknown
required facts, stale registry, invalid signature or Gate failure denies signing.

The operator must maintain the asset/pathway registry from verified deployments.
`assetGroup` is a reusable label (Ethena is one possible group), not an on-chain
fact inferred from a token name. Chain-wide and OApp rules do not require a token
codec. Token amount/recipient rules require a supported binding; token-sender
rules require authenticated source evidence and must not substitute `tx.from`.
The canonical packet address is distinct from a chain's human-readable address.
Incomplete classification can deny otherwise unrelated traffic rather than
silently bypass a restriction.

Rate limits count first-authorized unique messages across Client instances and
wallets, using the Control database clock and atomic admission ledger. They do
not measure completed signatures or destination execution. Ambiguous KMS results
consume admission; there is no refund that could exceed a configured limit.
New restrictions are evaluated again on retry even for an admitted message.

An emergency pause is a separate latch. Publishing another policy does not clear
it; resuming requires administrator authorization and recent verified MFA.
Authorization and pause serialize in Control, but this is not instantaneous
revocation of already-issued permits or dispatched KMS calls. The permit lifetime
is at most two seconds. Clock accuracy and bounded request deadlines are operational
requirements; an in-flight backend may still finish after the pause.

This controls this Client's DVN signatures, not every DVN or the destination
protocol's verification threshold. A compromised process or another principal
with direct KMS access is outside the in-process policy boundary: isolate KMS
credentials and prohibit alternate ungated signing paths. Shared workload tokens
authenticate a trust domain, not a Kubernetes Pod UID. Control availability is now
part of signing availability; there is no offline-allow mode. Provision Control,
credentials, trusted keys and a reviewed policy before replacing a live Client.

### Gate transport, timing and outcomes

The Gate client sends its bearer token only to the configured origin: redirects are
refused, each request has a five-second total deadline, and a response over 2 MiB is
refused. A literal loopback origin (the only plain-HTTP form) and `localhost` are
never sent through an environment proxy, the same rule every other HTTP path uses;
any other origin follows `HTTPS_PROXY` and `NO_PROXY`, so a proxy between a Client
and Control sees the Gate's destination and traffic volume (not the TLS content).
`PILLAR_DVN_GATE_CA_FILE` replaces the public roots for the Gate only. `sandbox` and
`localnet` are not accepted environments: the Gate check fails at startup. The
`PILLAR_DVN_*` and `PILLAR_DVN_GATE_CA_FILE` values are trimmed of surrounding
whitespace, so a trailing newline from a mounted Secret is harmless. The token is held in
memory that is wiped on drop; the environment it was read from and the header copy
`reqwest` makes for each request are not.

A Client that cannot reach the Gate, or finds no registry revision, does not start.
While running, the registry is re-read and acknowledged every 10 seconds and at once
after an accepted provider-config change. A failed refresh ends readiness
immediately and revokes issued permits; an acknowledgement older than 25 seconds ends
it too. A permit is valid for at most 2,000 ms on the Client's monotonic clock and
its wall-clock expiry, and may be issued up to 250 ms ahead of the Client's clock.
Those two seconds run on through the Client's own queueing: the KMS admission wait
(`PILLAR_ADMISSION_WAIT_MS`, default 2000) and, with durable audit, the attempt write
(`PILLAR_AUDIT_TIMEOUT_MS`, default 2000) are each as long as the whole permit. A call
that reaches its backend after the permit ran out fails with `DVN permit expired
before backend invocation` although Control allowed it. With durable audit, a permit
already spent when the call reaches the signer is refused before an attempt is armed
and leaves no `outcome_unknown` record; one that runs out during the attempt write
still leaves one. The retry is authorized again and is not counted twice against a
count limit.

Every refusal is HTTP 500, but not with the same body. The response carries a fixed
message that names the stage: `DVN signing denied by policy`, `DVN registry is not
acknowledged or is stale`, `DVN Gate HTTP error <status>`, `DVN authorization
unavailable (timeout|connect|request)`, `Invalid DVN signature`, `DVN permit binding,
revision or lifetime mismatch`, and so on. On a public signing route
(`PILLAR_PUBLIC_SIGN_ROUTES=true`) the caller is anyone who can reach the port, so only
a policy refusal keeps its message: every other refusal (stale registry, Gate failure
or rejected token, a permit whose signature or binding does not verify, a request the
policy could not build from the packet) reads `DVN authorization unavailable`. A caller can still tell
"Control said no" from "try again later", but not a revoked token, a key mismatch or
a Control outage from one another. With the switch off every caller has presented a
bearer token and sees the stage; `PILLAR_API_AUTH_ENABLED=false` alone does not change
the body, since it is for callers an edge already restricts. Control's
own reason for a refusal is neither returned nor logged, because it can carry policy
facts. Operators have `pillar_dvn_authorizations_total{outcome}` (`allow`, `deny`,
`not_ready`, `facts`, `gate_error`, `invalid_permit`, all rendered from startup) and a
log line with the stage and a `reason` for every failure, which for a Gate error
includes the HTTP status or the transport class. The `facts` outcome, where the request
could not be built from the verified packet, logs only its class, because that error
can carry provider text. `/ready` answers 503 only while the registry cannot be
confirmed: a Pod that holds the wrong key reports ready and counts `invalid_permit`.
Watch `pillar_background_task_heartbeat_age_seconds{task="dvn_registry_ack"}` for the
registry side.

Every permit that is accepted logs `DVN signing permit verified` at INFO, inside the
request's log span, with the permit's `decision_id`, policy revision and safety epoch.
That id is the key of Control's own audit trail, so it is how a signature in this
Client's log is tied to the decision that allowed it. The durable signing-attempt audit
record does not carry it; adding it is a change to that record's schema and was not made.

The registry and permit signatures are verified with `ed25519-dalek` 3.0.0, which uses
`curve25519-dalek` 5.1.0. 5.1.0 fixes RUSTSEC-2026-0620 (2026-11-29), a
scalar-multiplication error in the AVX-512 backend of earlier releases, so `cargo audit`
and `cargo deny` run with no ignored advisory. The Ed25519 contract the Gate depends on
(strict verification, non-canonical scalars and small-order keys refused) is pinned in
`crates/pillar-core/src/dvn/tests.rs` to a signature made by OpenSSL, and the Solana
program-address derivation, which uses the same point decoder, to the SDK's addresses.

### Rotating the Gate key, token and CA

The Client trusts exactly one registry/permit key, `PILLAR_DVN_GATE_KEY_ID` with
`PILLAR_DVN_GATE_PUBLIC_KEY`. Rotating it opens a window in which signing is denied
by design: a Client pinned to the old key refuses everything Control signs with the
new one, and the reverse. The order recorded by the 2026-11-17 change review (F-01)
is: roll the new signing key to every Control instance, publish the same policy
again through Control so that the registry and the policy are resealed under it,
then roll the new key ID and public key to every Client. Control's own deployment
guide is authoritative for its steps. An unchanged registry revision is **not**
evidence that the Client rollout finished, because a content-identical reseal keeps
the revision and digest, and `/ready` is not either: a Pod still pinned to the old key
either keeps the registry it already applied and reports ready, or fails its refresh
and reports not ready (which one depends on whether Control re-sends an unchanged
revision), and in both cases refuses every permit signed with the new key. Confirm that
each Pod was restarted with the new key ID and public key, answers `/ready`, and counts
`allow` rather than `invalid_permit` in `pillar_dvn_authorizations_total`.

`PILLAR_DVN_GATE_TOKEN` and the CA bundle are read once at startup, so a rotation
takes a restart; Pods authenticate independently, so a rolling restart keeps the
others signing. When the Gate's server certificate changes issuer, put the old and
the new CA in the bundle for the overlap.

### Restoring or rebuilding Control

A Client never lowers what it has seen from Control. The highest policy revision and
safety epoch of any permit it accepted, and the registry revision it applied, are held
for the life of the process: a permit below either is refused as `DVN permit binding,
revision or lifetime mismatch`, and a registry with a lower revision, or the same
revision with another digest, is refused as `rollback or conflicting revision`.
Restoring Control's database from a backup, or rebuilding it, to a state older than a
running Client has seen therefore makes that Client refuse every permit until it is
restarted. Restart the Clients after such a restore, once Control is serving. Whether
Control re-sends a lower registry to a Client that asks for what follows a higher
revision is Control's behavior and was not checked from this repository.

## Durable signing audit (default disabled)

`PILLAR_AUDIT_ENABLED=false` is the default. Enabling it preserves synchronous
`{statusCode, body}` responses: there is no 202, cached signature, replay,
exactly-once claim, recovery engine, or permanent generic nonce lock.

Each wallet attempt follows these gates:

1. Complete ordinary request validation and payload construction. Bind the
   canonical caller request hash, validated event/read-block-pin fingerprint,
   provider configuration generation, chains, expiry, immutable effective key
   reference/version and public-key fingerprint to the actual transformed
   32-byte signer input. Missing or conflicting identity fails closed.
2. COMMIT the retained attempt before the SDK signing future can be polled.
   Namespace quota and identity conflicts are checked transactionally; concurrent
   cold starts serialize schema setup. No database lock is held across signing.
3. COMMIT returned-signature fingerprints and result metadata before 200. Any
   wallet or evidence failure returns the legacy error envelope, never partial
   signatures. Store admission/connect/write failures never authorize an effect.

The store retains hashes and identity metadata, not raw signatures, READ command
bytes or debug payloads. `external_returned` fingerprints are Keccak256 of raw
SDK-returned bytes; `wallet_returned` fingerprints are Keccak256 of the UTF-8
rendered signature field. These are different domains and are not interchangeable.
SDK bytes returning is not proof of a valid attestation or HTTP delivery.

An attempt without positive completion evidence is unresolved, not proof that no
signature exists. Caller drop records `outcome_unknown`; a bounded, runtime-owned
worker can append late evidence while holding the physical KMS permit. Dropping
the runtime aborts unfinished workers without asserting remote failure. Audit-on
disables Azure hedging. A fresh retry repeats validation and appends a new attempt;
it neither deletes old uncertainty nor returns a retained signature. The same
caller request and immutable key identity cannot silently change its signing
input/public key; a different immutable key version has a distinct intent. Every
attempt counts against `PILLAR_AUDIT_MAX_ATTEMPTS`, including repeated deliveries
of the same packet, so with audit enabled keep the signing routes authenticated or
rate-limited at the edge.

Configuration is listed in `docs/configuration.md`. PostgreSQL operations have bounded
connect/lock/COMMIT deadlines and explicitly use `synchronous_commit=on`.
Session-queue timeout refuses only that waiter. After acquiring the mutex, an
operation timeout/unavailable response invalidates only its owned session generation
and aborts that driver; a subsequent operation reconnects.
Session startup sets server lock, statement and idle-transaction timeouts plus TCP
keepalive/user timeouts. Remote DSNs use `sslmode=require` with rustls hostname
and WebPKI-root certificate verification; tokio-postgres does not accept
`verify-full` or `verify-ca` DSN spellings here. Plaintext is limited to literal
loopback addresses or Unix sockets, and every `hostaddr`, which tokio-postgres
dials in place of `host`, must also be literal loopback. The DSN is redacted; credentials must not be
placed in logs or release artifacts. `PILLAR_AUDIT_MAX_ATTEMPTS` is a retained-row
quota, not a byte/disk quota. There is no TTL, automatic cleanup or reconciliation.
Unknown and partial attempts must survive any operator-approved retention plan.

Each process serializes audit writes through one session mutex. Readiness uses a
second, separate connection, so a probe never holds the write session; probes
queue for that one readiness connection, and the whole probe (waiting, connecting
and querying) shares one `PILLAR_AUDIT_TIMEOUT_MS` budget. A probe result is reused
for 250 ms, including by probes that queued behind it, so concurrent `/ready`
calls cost one query. A probe whose budget runs out while it waits does not dial
and reports not ready. A cancelled or timed-out probe drops its connection.
Participating
replicas also serialize namespace quota updates on one PostgreSQL row; KMS
execution holds no such row lock. There is no measured production TPS, capacity
calibration, pool, pruning or automatic quota reset. The permanent row cap is not
a sustainable retention policy: absent an approved archival/retention procedure,
audit-on eventually exhausts it and refuses signing/readiness. Keep audit off
until operators verify peak latency/throughput, lock contention, disk/WAL growth,
namespace quota lifetime and a retention plan preserving unknown attempts.

Startup refuses inaccessible stores or unresolved signing identities. Audit
capacity/connectivity also gates `/ready`; `pillar_signing_audit_enabled` and
`pillar_signing_audit_ready` expose the configured mode and last observed store
state. Readiness probes check reachability/capacity, not every write permission or
future COMMIT: a read probe can become healthy after a write-only failure, while
the actual sign still fails closed. Do not use readiness as a durability certificate.

Before any separately approved production activation, establish database
permissions/schema ownership, disk/WAL capacity, backups, failover durability and
retention; exercise write failures and immutable identity binding against that
deployment. A primary COMMIT does not prove synchronous replica failover safety,
and application append-only writes are not administrator-proof immutability.
Do not mark a rollout fully audited while old audit-off replicas still serve work.
To roll back, drain signing traffic and switch the mode off without deleting
evidence; subsequent audit-off effects will not have these guarantees.

Real PostgreSQL E2Es cover pre-COMMIT failure, post-effect evidence failure,
multi-wallet partial failure, same-namespace quota races, unresolved/conflicting
identity, process crashes, caller drop, late completion, and runtime-owner drop.
They run `RuntimeServerApp` validation/build/control/store and the API router on
a test `axum::serve` listener, not the CLI socket driver, with a synthetic
Azure SDK seam and local software ECDSA, not real cloud KMS. They are `#[ignore]`
and opt-in (`docs/development.md`, "Opt-in tests"); CI does not run them. Live peak calibration,
production database permissions/HA and live cloud-wire retry behavior remain
unverified.

### Admission accounting and bounded waiting

The budget metric labels are `sign`, `rpc`, `kms` and `parser`; metric labels do not
carry chain/URI/key values. `pillar_admission_started_total` equals all terminal
`pillar_admission_total{outcome}` plus `pillar_admission_active` and
`pillar_admission_waiting` in a coherent snapshot. Started external work abandoned
by a caller, a losing hedge or shutdown is `outcome_unknown`, not cancellation.
An unstarted speculative hedge increments `pillar_kms_hedge_skipped_total` instead.

With shared waiting allowance Q and N fixed lanes, the global waiting bound is
Q + N: each quiet lane may reserve its first waiting registration beyond Q, while
its per-lane queue cap still applies. Q=0 disables both waiting and reservations.
There are source lanes plus one KMS background lane, or RPC background and
extra-context lanes. Background RPC rounds own a finite 10s deadline independent
of the caller that noticed staleness; stale/failed admission does not overwrite
cached healthy reports. Custom target/key caps of one cannot reserve a second
physical foreground slot; calibrate all caps together. SDK retries are disabled;
the optional audit-off Azure hedge is an explicitly budgeted second attempt.

Both successful GET/HEAD terminal records use debug level. Error records remain
visible and use fixed classifications, never caller-controlled message hashes.

## Where responses still differ from upstream

Requests are answered as `gasolina-audit` 1.2.66 (manifest sha256 `8ad87eb6…`)
answers them - status, body and order - except in these cases, each kept because
it protects credentials, authentication, signing keys or the payload being signed,
because the input cannot be represented, because a dependency is unavailable, or
because it is HTTP-framework behaviour of Express and Node that this service does
not reproduce:

- The response-cost and READ-context limits above reject work upstream may accept.
  Canton verifies the committee before expensive shape parsing; malformed input
  can consequently fail at a different validation stage. Solana source quorum
  ignores unrelated program/parser metadata while binding slot, fee payer,
  `meta.err`, trusted instruction data and the consumed block timestamp.
  TON transaction identity and Starknet canonical source binding are stricter
  than the reference. Unsupported wallet restrictions fail startup rather than
  being silently ignored. A READ command whose command, request or compute
  version is not 1 is a 400 before any READ-target RPC; upstream's
  `Command.decode` (`lz-v2-utilities` 3.0.168) reads every version with the V1
  layout, while the on-chain `ReadCmdCodecV1` reverts with `InvalidVersion`.
  Other malformed READ commands are also a 400 rather than a 500.
  Zero-request and compute-only commands are also refused before READ-target RPC
  or signing, as the on-chain codec requires at least one request.
- Authentication is available and on by default; the mainnet deployment turns it
  off (`PILLAR_API_AUTH_ENABLED=false`, ingress allowlist), where no route differs.
- A `srcTxHash` outside `[0-9a-zA-Z_-]{1,128}` (optional `0x`) is a 400 just before
  the source read, after every RPC-free check upstream makes except its V1-sdk
  factory errors for a `V2` request (`Unknown ULN version`, `Unsupported chain
  type`), because Move and TON splice it into a provider URL path. Every chain's
  real transaction id passes; upstream sends such a value to its provider and
  returns whatever it answers.
- Fields the typed request cannot hold are a serde 400 where upstream carries on:
  a non-integer number in any v2 integer field (`nonce`, `expiration`,
  `blockConfirmation`, time-marker fields), a negative `nonce`, an out-of-range
  number; on the v1 route a `nonce` JavaScript reads as NaN, negative or past
  2^64 (`lzMessageId.nonce ... is not a uint64`), and a wrong JSON type for
  `srcTxHash`, `expiration`, `blockConfirmation`, `messageHash`, `dvnAddress` or
  `skipVId`. Numbers are otherwise read as `JSON.parse` reads them (`7.0` is 7,
  integers past 2^53 round), and v1 chain ids, nonce and addresses take
  upstream's own `parseInt`/`toString` coercions. An unknown v1 chain id is
  refused as HTTP 400 with the unchanged `Invariant failed: Invalid endpointId: <n>`
  message, rather than upstream's 500, during request conversion and before any
  provider RPC; an object-valued v1 sender or receiver is echoed in error bodies
  with sorted keys, where `JSON.stringify` keeps insertion order.
- `skipVId: true` is refused with HTTP 400 on both signing routes (`POST /`,
  `POST /v2/resolve-and-sign`) before any provider read, except on the v2 route
  for a `V2` send to `aptos`; upstream signs a digest without the vId everywhere.
  The DVN source in `lz-evm-sdk-v2` always hashes the vid and skips a mismatching
  one, so on that verifier such a signature is void; other verifiers are
  unverified. The builders refuse it again on every route but that one.
- A `V2` send from an EVM source to an `aptos` receiver still on ULN V2 is signed
  as upstream signs it, with `skipVId`: `hashPropose(sha3_256(packet), confirmations,
  expiration)` for the V1 oracle, the bare V1 packet being Aptos's feather proof of
  utils version 2. Served only for the two pinned oracles (mainnet
  `0xc2846ea0…94eb`, testnet `0x8ab85d94…6c63`) with the packet naming that oracle's
  EndpointV1 id (108 / 10108), a 32-byte receiver and a 20-byte EVM sender; anything else
  is a 400 before the signer. Routing reads `endpoint_view::get_receive_msglib` as
  upstream does (`(2, 0)` is ULN301, otherwise ULN V2). The digest layout agrees
  with a static decoding of the deployed oracle module; that the oracle accepts
  the signature on chain has not been observed, and it verifies secp256k1 only,
  so a local-mnemonic (Ed25519) signature could not pass it.
- The Solana signer address equals upstream 1.2.66 for a mnemonic, AWS or GCP key:
  `base58` of the first 32 bytes of SEC1 `04‖X‖Y`. For an Azure key this service
  answers `base58(X)` (`signer_address_for_provider`,
  `crates/pillar-signer/src/chain_address/chains.rs`). Upstream 1.2.66 has no Azure
  adapter, so there is no upstream value to compare. On 2026-10-08, a read-only
  probe matched the immutable Azure key version public key, the operating Pillar
  signer public key and the finalized Solana DVN config signer as 64-byte `X||Y`.
  The config slot was `454395711`; its owner is executable and upgradeable, with
  program-data deployment slot `432734589`. The deployed program has not been
  reproducibly linked to source, and no live Azure KMS signature or on-chain
  signature verification has been observed. Audit closure of Azure-backed Solana
  binding requires these three evidence classes. The address is a response label,
  not the Solana DVN config account address; public-key and signature bytes are unchanged.
- Error bodies also mask AWS ARNs and GCP key-ring paths; URL masking is upstream's.
- Extra-context policies must answer the boolean `true` (only when configured).
- ReadV1002 reads are pinned to the validated block hash, source receipts are
  re-bound at readiness, and the EVM receive library is checked even without a
  `dvnAddress`. Outputs differ on a reorg, an unsupported receive library, an RPC
  failure inside those extra reads, or a READ provider without EIP-1898.
- A `V2` send's receive library is read before resolution over the requested
  pathway, as 1.2.66 does, but by exact provider quorum over the library address;
  a provider disagreement is a 500. Unknown libraries and endpoint-rejected
  overrides are upstream's own 500s, and every recognised non-V3 library keeps the
  V2 builder.
- A ULNv2 feather proof is signed only when the destination proof library's
  `getUtilsVersion()` is 1, and then as `bytes32(packetEmitAddress) || packet`.
  Every `FPValidator` deployment in `@layerzerolabs/lz-evm-sdk-v1` 3.1.15 that
  ships source (414 of 429, three source variants) hard-codes
  `utilsVersion = 1` with no setter and reads the first 32 bytes of the proof as
  the `ulnAddress` that `UltraLightNodeV2.validateTransactionProof` requires to
  equal `ulnLookup[srcChainId]`; the 15 zkSync-family deployments ship none. Any
  other value is a 400 before anything is signed. Upstream's `getFeatherProof`
  signs the bare packet for 2 and throws for anything else; 2 has no deployed
  verifier source, so its meaning cannot be checked and it is not imitated.
  The `lookupHash` and `blockData` of the proof this service reports are one value, the
  hash of the feather proof (`derive_evm_feather_hash_info`,
  `crates/pillar-layerzero/src/packet.rs`), as before. Whether upstream's `getFeatherProof`
  reports the same pair has not been checked against its source, and how a destination
  verifier uses the two fields on chain has not been observed (GA-364).
- A trusted `PacketSent` whose destination EID this deployment cannot name is a
  non-match, so a later event in the same transaction can still resolve. Move,
  Sui, IotaL1, Starknet and Stellar consult the chain-name map and then the legacy
  cross-stage table, where upstream raises a 500 `Invariant failed: Invalid
  endpointId`; EVM, Solana and TON consult the map only, as before. No pathway to
  such a destination can be signed here, so skipping it never admits a packet the
  request did not name. A missing source EID, or a Move/Sui event whose source maps
  to another chain, stays an `Internal` fault but is reported only when no event
  matches; on EVM this was a 400 miss before, and on TON it aborted the scan. EVM
  `ReadV1002` applies the source rule to the emitting chain after the endpoint
  flip. Move, Sui, IotaL1, Starknet and Stellar still convert every event before
  matching, so any other conversion error fails the read as upstream does. TON's
  decoder still drops destination-unmapped events before the source check, so a
  source-EID gap on such an event shows as a miss. The Aptos V1 `OutboundEvent`
  path (`resolve_aptos_v1_packet`) keeps upstream's behaviour unchanged.
- A resolved packet must also agree with the request's destination chain name
  and `ulnSendVersion`, and, except on Aptos, Movement and Initia sources, with
  its source chain name; upstream's `lzMessageIdMatches` compares only eids,
  sender, receiver and nonce. On Aptos, Movement and Initia sources the
  requested version picks the event token, and the event's version is read from
  its `send_library` as upstream reads it
  (`lz-v2-sdk/src/endpoint/aptos/decoders/index.ts:123`); when the two disagree
  the request is a 400 `resolved PacketSent ULN version <resolved> does not match
  requested ULN version <requested>`, where upstream resolves. A Movement `V301` send
  is refused before any read, Movement having no V301 capability. On Sui and
  IotaL1 a version disagreement (a `V301` request, or an event without
  `send_library`) and a packet version other than 1 are refused where upstream
  resolves; on Starknet and Stellar a `V301` request for their always-`V302`
  packet is too, and on Stellar only a `CONTRACT` event is read where upstream
  also reads a host `SYSTEM` event.
  On an EVM source a `V301`/`V302` mismatch answers the same either way:
  upstream searches the logs of the send contract the requested version names
  (`SendUln301` for `V2`/`V301`, `EndpointV2` for `V302`/`ReadV1002`;
  `lz-v2-sdk/src/endpoint/evm/index.ts:200-209`), so a `V301` request for a
  `V302` packet is its 400 `cannot find packet event ...` too. Outputs differ
  where upstream finds the event anyway and builds with the requested version:
  `V302` and `ReadV1002` swapped on an EVM source (both `EndpointV2` logs), and a
  `V301` label on a Solana source, whose sdk ignores the label and whose `V301`
  and `V302` builders are one object, so upstream signs what the `V302` request
  would. A `dstChainName` other than the packet's destination is refused because
  upstream builds call data for the packet's chain but picks the signer, the
  expiration check and the duplicate-signature query by the request's name
  (`apps/gasolina/src/app/app.ts:498-507,525`).
- Sender and receiver are compared with `===` against upstream's own rendering
  of the packet's addresses (`getAddressEncodedByChain`), except that an EVM- or
  TRON-rendered address whose upper 12 bytes are not zero is refused, where
  upstream keeps only its last 20 bytes. This is a policy choice, not a protocol
  requirement; see the receiver-narrowing entry below.
- An EndpointV2 `PacketSent` whose send library is a receive library
  (`ReceiveUln302`) is a 400 here: EndpointV2 events are bound to send libraries
  only. Upstream's `MESSAGE_LIB_GETTERS` also lists receive libraries
  (`lz-v2-sdk/src/endpoint/evm/decoders/index.ts:49-74`), so it resolves the
  event as `V302`. Not expected from an honest send, since EndpointV2 sets only
  send-capable libraries (inferred, not executed).
- The extra-context request body is built with `serde_json::json!` without
  `preserve_order`, so its object keys are sorted; upstream sends them in
  insertion order. The replays compare content, not key order. A policy that
  compares the raw body text would see a difference.
- TON destination, MESSAGE requests: an existing attestation counts as already
  signed only at `confirmations >= required`, the requirement resolved as the
  deployed `UlnConnection` resolves it (the OApp's value unless its
  `confirmationsNull` is set, then the ULN default's value regardless of the
  default's own flag). Upstream compares the hash alone
  (`lz-v2-sdk/src/uln/ton/index.ts:194-206`) and throws when both flags are set.
  A request whose `blockConfirmation` is below the requirement is a 400 before any
  source read; upstream signs it. Pinned against the deployed code in a TVM
  emulator (`tests/ton_contract_semantics/confirmations.json`).
- Starknet destination, MESSAGE requests: the already-signed check is the ULN302's
  own `_verified` (`submitted && confirmations >= required`), read from storage;
  upstream calls `has_payload_signed`, which ignores confirmations. A request whose
  `blockConfirmation` is below the OApp's receive confirmations is a 400; upstream
  signs it.
- A Canton sequencer provider without `sequencer-validators` and `sequencer-quorum`
  is refused; upstream accepts it with `NoopQuorumVerifier`.
- A READ provider's `eth_call` that has not answered in 10 s loses its vote; upstream
  waits for its provider timeout.
- Every destination, MESSAGE requests: a `blockConfirmation` below the destination's
  effective receive confirmations is a 400; upstream signs it.
- A `V2` send (legacy ULNv2, which carries no guid) is held to the same floor: the
  receiver's `inboundBlockConfirmations`, read with the `getAppConfig` call that
  proof-library discovery already makes and bound into the providers' agreed observation.
  A `blockConfirmation` below it is a 400 before anything is signed. Whether upstream
  applies it was not checked (GA-364).
- Sui and IOTA: an abort counts as "no confirmation record" only when raised by the
  ULN package's `receive_uln::get_confirmations`; upstream reads only the abort code.
- A READ target body over the transport limit is an oversized-result vote; upstream
  treats it as a provider failure.
- A JSON object whose key is `$serde_json::private::RawValue` or
  `$serde_json::private::Number`, at any depth, in a request body, body envelope or
  provider response is a parse error here; upstream's `JSON.parse` accepts it as an
  ordinary key.
- Solana `PacketSent` events from a send library other than the configured ULN are
  skipped; upstream has no such filter. Upstream also re-reads the block (failing
  with `Block not found` when the node has no such block); this service does not.
- Stellar and Canton: Stellar pins upstream's generation-two contracts and refuses
  per request should LayerZero's published deployment ever disagree; its
  already-signed reads follow the contract source with stellar-sdk 16.0.1
  encodings, because upstream's own Stellar bindings are not generated in the
  1.2.66 snapshot and could not be run. Canton's sequencer path (provider entry,
  committee verification, source resolution, readiness, already-signed) replays
  upstream's own run of it (`tests/gasolina_parity/canton_sequencer.json`), except:
  the extra-context sender of a Canton source follows the published `common-canton`
  1.2.66 source (ledger read, `createTokenProvider`, OAuth2 client credentials with
  its in-memory cache), tested only with a synthetic ledger, identity provider and
  token. It refuses (500) before any request when the `rpc` URI lacks `token-url`
  or `client-id`, or no `client-secret`/`CANTON_CLIENT_SECRET` is set, and always
  on `sandbox`/`localnet`, where upstream would self-sign an admin JWT. A token
  response without `access_token` is refused, where upstream would send the ledger
  request with no token. Prefer `CANTON_CLIENT_SECRET` to a URI `client-secret`. A
  scan event's
  `options` are kept as given, so a malformed blob upstream's `Options.fromOptions`
  rejects resolves here, and a malformed `encodedPayload` fails with this service's
  packet-decoder text; a sequencer body `JSON.parse` accepts but serde does not
  (lone-surrogate escapes, nesting past 128, numbers beyond a double) is the
  `HTTP <method> failed` error; the request deadline is this service's, not
  upstream's 30 s; and Canton's provider health is not measured. On the Move family,
  ULN V2 is refused as a destination except as described above for `aptos`
  (movement and initia have no V2 upstream; with a vId upstream answers its 500
  `VId is not supported on aptos yet`, as this service does), and a `V301` source on Initia or
  Movement is refused (no EndpointV1 id). Aptos `V301` resolves as a source and,
  through EndpointV1 id 108/10108, as an EVM `V301` destination whose already-signed
  check matches upstream's own chain read for read over offline scenarios. Its reads
  use the argument types the public Aptos fullnodes accept and decode responses recorded
  from them; no signing request has run against a live node, and the recorded
  verification-state answers are for a synthetic packet header. A non-ULN301 receive
  library on that path is a 400 where upstream throws. None of them is in the mainnet
  roster. An Initia event whose `data` is not JSON is a 500 on both sides, but the
  text here is `Invalid JSON in event data: ...`, not V8's `JSON.parse` message.
- Solana source reads ask for transaction version 1; upstream's default (0)
  makes its provider reject a v1 transaction.
- `GET /ready`, HTTP/1.1-only connections, deadlines, the shutdown drain and the
  KMS same-source limit act only during shutdown, overload or misuse.
- The roster is `LAYERZERO_AVAILABLE_CHAIN_NAMES` at startup; upstream uses every
  key of the provider configuration as it refreshes.
- HTTP framework errors keep upstream's status but not its body: a malformed or
  non-object JSON body, an unsupported charset or content encoding and a body
  over 100 KiB get a JSON envelope instead of Express's HTML stack-trace page, and
  a `{ "body": "..." }` envelope whose string is not JSON is a 500 carrying serde's
  message, not V8's.
- Body reading follows Express 5.1's `express.json()` (body-parser 2.2.2, iconv-lite
  0.7.2) in order and outcome (`crates/pillar-api/fixtures/http_framework_golden.json`:
  an unparsed body leaving `req.body` undefined, gzip, deflate, multi-member and
  corrupt streams, the 100 KiB limit on inflated bytes, every iconv-lite `utf-*`
  decoder, BOMs, charset and encoding refusals) except: a `br` body is always a 400,
  because no brotli decoder is available here, where upstream inflates a valid one; the
  compressed bytes themselves are also capped at 100 KiB, which upstream does
  not do (a body that only gzip header padding makes larger is a 413 here); a
  gzip `FNAME` or `FCOMMENT` over 65,535 bytes is a 400 (flate2's header bound)
  where upstream accepts it; a stream that inflates past 100 KiB and then fails
  its checksum is a 413 here, where upstream answers 400 when the failure falls
  in the 16 KiB zlib output round that crosses the limit;
  `utf-16` without a BOM is told apart on the first 64 bytes of the whole body,
  where upstream uses its first network chunk of at least 16 bytes; a lone UTF-16
  surrogate becomes U+FFFD, and a lone-surrogate `\u` escape or nesting past 128
  levels, which `JSON.parse` accepts, is a 400 (serde's recursion bound);
  a UTF-7 body is decoded as one chunk, where upstream's per-chunk base64
  carry and BOM stripping follow network chunk boundaries;
  `Content-Type` parameters are not held to media-typer's grammar
  (`application/json;` is parsed here, ignored upstream; obs-text there makes the
  header absent here); and only the two signing routes read a body at all, where
  upstream parses every route's body before routing (a malformed body on
  `GET /signer-info` is a 400 upstream).
- Routing is axum's, not Express's: paths are exact and case-sensitive (Express
  also matches `/V2/Resolve-And-Sign` and a trailing `/`), a known path with
  another method is a 405 instead of Express's 404, there is no automatic
  `OPTIONS` answer, and responses carry no `ETag` nor answer a conditional
  request with 304; an unknown path is a 404 without Express's HTML page.
- `/metrics` exposes this service's `pillar_*` families, not upstream's `gasolina_*`
  (`CHANGELOG.md`, 2.1.0), and response headers differ: no `X-Powered-By: Express`,
  no Node `Keep-Alive: timeout=60`, and a 405 carries `Allow`.
- [unverified] Upstream's V1-sdk constructor also loads ULN V2 and Endpoint V1
  deployment artifacts for a `V2` request's EVM or TRON source; a roster chain
  without them would fail there before RPC, where this service reads the source.

## Known caveats

These are known, unresolved weaknesses. They are documented here rather than in
an issue tracker because each one can change whether a signature is correct.

### Which upstream tree the `TS:` citations refer to

This workspace ports an upstream TypeScript service, and its source carries
citations of the form `TS: <path>:<lines>`. They all refer to one tree: the one
whose `packages/static-config/src/chainNames/{mainnet,testnet,sandbox}.ts` hash
to the three `sha256` values in the provenance header of
`crates/pillar-config/src/generated_layerzero_environment.rs`. The upstream
source is not a published package, so content hashes are the identity — quoting
those three values is how you confirm you are reading the bytes these citations
were written against.

This matters because a claim about "upstream" is only as good as the tree it was
read from. Two behaviours are absent from the tree identified above and present
in the later snapshot `gasolina-audit` `213cd500`
(`apps/gasolina/src/app/app.ts:254-273`,
`packages/dynamic-config/src/providerConfig/index.ts:21-95`): the entity/category
provider trust model, and the switch of the hash-call-data builder from V2 to V3
when a ULN V2-sent packet's destination receiver has migrated. This service
implements both: the builder switch (see the `V2` send bullet under "Where
responses still differ from upstream") and the entity/category trust model of
`providers-v2.json`.

### Stellar deployment addresses

The pinned Stellar contracts are generation two: the values upstream 1.2.66's own
contract getters name, which are also the values LayerZero's deployment metadata
publishes. Older upstream packages named generation one, which disagrees with that
metadata.

| Value | mainnet | testnet |
| --- | --- | --- |
| ULN302 | `CCV4HEII3UC65THWGSRM2DVIJLB6HS6YMUHDTTHUECX2RHTP5FA2GOBA` | `CCMLPCAWCPIIMXOHJJKU3NZLOFTT2O6QTB2UUFPN6SEHLK35QRHVKKMB` |
| EndpointV2 (trusted emitter) | `CCQLLRE5JBAWYCW3KTWOIWLMFDUOKROQVZNSALQMGOSXNW3ERUOWTZGK` | `CALTBA5S6GRJEHAXFP45LGGLKWWAF7HTZCPNUBUJF2HWWRRLQNV35AIV` |
| LayerZeroViews | `CBCH6XLCAVY2KPWGJYDY4ATDHMJCNLISINKB5JAOHPAAXZXLTBMU43ZB` | `CAWX6SA2NX7HD2IBAARR5KP65C47N4GCCTWXTPZ7KH2WIGUOFQGS3ZHO` |

The ULN302 id is hashed into the attestation, so a guard remains: should the
published deployment and the pinned table disagree, the destination builder
refuses per request (`stellar_pins_equal_the_published_deployment_where_one_exists`
checks that they agree). `layerzero_rollout_block_reason` does not block Stellar;
it blocks only `moninet` and `ton`, both on `testnet`. For TON testnet, a delivered
packet on a `UlnConnection` was read with a `VERIFIED` verdict and offline tests
replay it; the gate stays until the operator decides the rollout.

During a library migration the pinned ULN302 remains usable only if EndpointV2
reports it as valid for the receiver and source endpoint. Validation still reads
the pinned library's config and confirmations. This behavior is covered by
offline Soroban XDR tests, not by a live migration or signature.

Confirm with:

```bash
curl -s https://metadata.layerzero-api.com/v1/metadata/deployments \
  | jq '."stellar-mainnet".deployments[] | {version, eid, endpointV2, sendUln302, receiveUln302}'
```

Addresses live in `stellar_uln_302_for_environment`,
`stellar_endpoint_v2_for_environment` and `stellar_layerzero_views_for_environment`
(`crates/pillar-runtime/src/layerzero_runtime/config/evm.rs`).

### Audit findings with a residual risk

These come from the `pillar-client-action-required` audit. What remains is limited by a
dependency, by a protocol this service does not define, or by the deployment's edge; the
operator-side control is named where one exists.

- Provider configuration fetched from S3 or GCS must carry `_providersSha256` in
  `quorum-strategy.json`, the SHA-256 of the exact `providers-v2.json` text, and a pair
  without it is refused at startup and on refresh (the serving configuration stays). Publish
  the strategy with the digest of the new providers file in the same step order you already
  use: the digest key is ignored by earlier releases, so add it before upgrading. LOCAL
  configuration keeps the key optional. `provider_config validate` reports a missing digest
  and `provider_config convert` writes one (M-105).
- Move V301 and V302 sends carry the source block identity (`blockHash`, `blockNumber`)
  beside `onChainTxHash`, read through the provider quorum: by ledger version on Aptos and
  Movement, by transaction height on Initia, where the hash is the block id converted from
  base64 to `0x` hex (M-111).
- Upload bodies queue for a permit in arrival order and a stalled upload gives its permit
  back after three seconds. One TCP peer (IPv6 by /64) holds or queues for at most a quarter
  of the permits. Behind an ingress or load balancer every client is the same peer, so limit
  connections and request rate per client at the ingress (M-121).
- Compressed bodies are decoded in 1 KiB steps and refused once a stream has consumed input
  well beyond its output (padding with empty DEFLATE blocks); streams that Node's zlib
  would accept but no encoder produces are therefore refused (M-125).
- RPC admission keys on the provider entity of the dialled endpoint when the request has
  planned its dispatch, and one entity may hold at most three quarters of a chain's lane, so
  independent voters keep slots. Endpoints the dispatch did not plan (health probes,
  derived hosts) are keyed by chain with the same cap (M-133, M-134).
- The 400 "block confirmations not met" body names the depth the caller asked for. The depth
  a provider observed is one reading no quorum agreed on and is logged at debug level, as
  `observed` (I-03).
- The audit intent's conflict domain is the effective key (backend, reference, version), not
  the wallet name, so renumbering positional KMS wallets no longer restarts input binding.
  Attempt rows keep the wallet hash as attribution; intents written by earlier releases
  carry the old name hash, so a request already in flight across the upgrade is bound afresh
  once (I-09).
- Provider-config and background-heartbeat ages add the host's suspended time on Linux; on
  other systems they use monotonic time, which stops while the host sleeps (I-30).
- The `address` of Aptos, Movement, Sui and IotaMove mnemonic wallets comes from the key that
  signs. Upstream derives it from the BIP-32 key, so a registry keyed by an address recorded
  from an earlier release or from upstream must be updated (L-05).
- Polygon and Tron finality reads bind the canonical header at the receipt height, and assume
  that one provider URI gives a consistent node view across the receipt, `latest`,
  `finalized` and receipt-height reads (L-57).
- A Canton committee signs `Keccak(type, request, response)`, which names no deployment, so
  its answers are portable between deployments that share committee keys. Readiness now binds
  the scanned event to the resolved packet, but the preimage is the committee's: give every
  Canton deployment its own committee key set (L-55).
- A request is refused with the `Expiration has already passed` 400 if the signing window,
  `expiration` plus the maximum-expiration grace period counted from the start of the
  block-time read the expiry check made (through the whole second that equals that bound, as
  the check accepts it), has closed on the local monotonic clock when the key is about to be
  used. The check runs after readiness and before the policy gate, and again before each
  wallet. The block time is read from the destination chain's providers, so this bounds the
  time between that reading and signing; it does not shorten the grace period. Counting from
  the start of the read means a slow provider quorum cannot stretch the window. The head's own
  age is still counted as window the destination may already have used: up to one block
  interval, and up to a second more for a chain whose timestamp is a truncated wall clock
  (Canton). The window is therefore slightly longer than the destination's, never shorter
  (GA-366).
- Dependency limits. An AWS profile's `duration_seconds` is sent only when this service
  assumes the role itself: a role with `source_profile` or `credential_source`; a profile
  that sets it with `web_identity_token_file` or `mfa_serial` is refused (I-07). The SSO token
  cache is written non-atomically by the SDK; S3 loads reuse one client per region, so its
  cached credentials spare most renewals, and an isolated cache or workload credentials remove
  the exposure (I-08). Provider TLS refuses more than six presented intermediates before
  `rustls-webpki` searches paths; within that bound its search still runs on the handshake's
  worker (I-33). The HTTP/1 decoder (hyper) accepts unbounded zero padding and whitespace in
  a chunk-size line, and reqwest gives no hook below the decoder, so a provider that streams
  framing instead of data can spend decoder time up to the request deadline; a shorter cut
  would also cut slow but honest providers (L-98).
- Parser slots, retained votes and RPC lanes under a slow provider. A provider that sends one
  body byte every few seconds is not stopped by the five-second no-data limit; it holds the
  parser slots of its entity (two per chain) until the request deadline (GA-345). Retained
  JSON votes are capped per entity of a chain (8 MiB), per chain (16 MiB) and per process
  (64 MiB); one entity name configured on eight or more chains could still fill the process
  pool while about eight hostile requests are in flight (GA-348). `FairBudget` has no
  per-request quota, so one READ command whose four target calls are slow holds a chain's whole
  RPC lane (`PILLAR_RPC_CHAIN_CONCURRENCY`, default 8) for up to the 10-second READ call
  timeout, and MESSAGE requests for that chain wait out the 2-second admission wait
  (GA-383). Raising `PILLAR_RPC_CHAIN_CONCURRENCY` (up to `PILLAR_RPC_CONCURRENCY`) leaves the
  other requests headroom; rate-limit READ callers at the ingress.
- Aptos names the receive library a V3 request is signed over by the destination endpoint id,
  and validates payload state on the library of the send version. The two agree for every send
  an endpoint makes; a V302 packet that names an EndpointV1 id (below 30000) is refused with
  HTTP 400 in the builder instead of being validated on ULN302 and signed over ULN301
  (GA-382). The refusal sits in the builder because the recorded upstream capture
  `upstream_aptos_transport.json` holds ULN302 read arguments for a V302 header that names
  eid 108 (the SDK calls were captured below `App`, so it is wire-shape evidence, not a case
  upstream's service is shown to serve), and a validator that followed the eid would not
  reproduce it. Upstream's source is not available here, so whether its validator reads
  ULN302 for that input was not checked.
- Closed here that a dependency would have left open: S3 configuration reads no longer ask
  for a response checksum (`aws-smithy-checksums` trailer panic, L-92); the audit database
  connector computes its own RFC 5929 channel binding, so SCRAM-SHA-256-PLUS is offered
  where the certificate's signature algorithm has a hash (L-62); GCP credential headers are
  fetched at most once a second and dropped after a KMS 401 (I-37); executable-sourced GCP
  credentials are refused at start (I-12).

### Capacity measurements

Three limits above are set from a guess until a deployment shows what its traffic needs. These
series (`docs/metrics.md`) are what to read before changing any of them. They are recorded in
process, reset on restart, and carry a configured chain or a closed label, never a request.

- Body time and parser slots (GA-345): `pillar_provider_body_seconds{chain,outcome}`. The
  five-second no-data limit does not bound a body that keeps trickling; only the RPC timeout
  does. Read the `ok` quantiles per chain, and the `stalled` and `cancelled` counts, before
  capping total body time: a cap under an honest chain's tail refuses its answers. The
  `parser` rows of `pillar_admission_*` show whether the slots themselves run out.
- Retention pool (GA-348): `pillar_quorum_candidate_bytes`, `pillar_quorum_retained_bytes`,
  `pillar_quorum_retained_bytes_peak` and `pillar_quorum_retention_refused_total{scope}`. A
  candidate's size is its estimated retained memory, not its wire bytes. A refusal under
  `entity` or `chain` means that share is too small for real answers or one provider is
  filling it; under `process`, the pool is; under `value`, an answer is over the per-value
  limit.
- RPC lanes (GA-383): `pillar_rpc_lane_active_peak{lane}` against the lane limit,
  `pillar_rpc_lane_read_active_peak{lane}` for how much of it READ target calls took, and
  `pillar_rpc_lane_refused_total{lane,reason}` for callers turned away. A per-request quota
  needs all three together: a lane that never reaches its limit, or never turns a caller
  away, needs none.

### Other known gaps

- `crates/pillar-layerzero/tests/gasolina_parity/ton_dvn_verify.json` holds, for
  `vec-a` and `vec-b`, the output of upstream's `buildDvnVerifyCallData`,
  `buildULNCallData` and its two address constructors, regenerated by
  `scripts/gasolina-parity/emit-ton-dvn-verify.ts`. `vec-c`, a 200-byte message,
  follows 1.2.66 `hexToCells` (1016-bit byte-aligned cells,
  `packages/common-ton/src/cells.ts:8-11`, whose own spec pins 127, 128, 254 and
  255-byte shapes); its values are computed by this repository's builder. Both
  sides of these fixtures read the same recorded proxy state, so the TON quorum
  fetch's consensus rule is covered by the runtime TON tests.
- `movement` currently resolves to the same Move addresses as `aptos` on both
  environments. That is what the pinned upstream deployment artifacts publish,
  and the tables deliberately keep separate rows so a future Movement
  deployment cannot silently alias Aptos
  (`crates/pillar-runtime/src/layerzero_runtime/config/non_evm.rs`). If
  Movement redeploys, this repository will keep signing against the Aptos
  addresses until the tables are regenerated.
- ULN `ReadV1002` is EVM-only. TON and Starknet read paths return an explicit
  error rather than a signature
  (`crates/pillar-layerzero/src/other_non_evm/ton/mod.rs`,
  `crates/pillar-layerzero/src/other_non_evm/starknet.rs`).
- On EVM the *signing target* is derived from the destination endpoint id -
  below `30000` means ULN301, otherwise ULN302
  (`evm_receive_version_from_dst_eid`, `crates/pillar-layerzero/src/evm.rs`).
  That matches upstream, which derives it the same way
  (`apps/gasolina/src/app/sdks/gasolinaSdk/evm/index.ts:137-145`).
  The payload-already-signed check does not derive it: it reads the receiver's
  actual receive library from the destination endpoint, and refuses when that
  library is not `ReceiveUln302`, `ReceiveUln301` or `ReadLib1002`, or when a
  non-default one fails `isValidReceiveLibrary`. Each provider resolves the
  library itself and the quorum agrees on the library as well as on the
  verdict, so one compromised RPC cannot redirect the check to a contract of
  its choosing.
  The derived version alone would read the wrong contract for an OApp on a
  non-default library, which is why the check reads the actual library.
  Two consequences to know before deploying:
  - A receiver on a message library outside those three is refused, not signed.
    That is deliberate - the service cannot tell whether such a payload is
    already verified - but an OApp on a custom library will get errors rather
    than signatures. The exception is a `V2` send to a receiver still on
    UltraLightNodeV2: the routing lookup has already agreed on that library, and
    the event has no guid, so the check is skipped as upstream skips it for V1
    events (`app.ts:399-407`). No already-signed refusal exists on that path,
    even with a `dvnAddress`.
  - The check costs one extra `eth_call` per provider, two when the receiver
    overrides the default library. A `V2` send pays one more lookup round
    before validation, so a migrated one reads the receive library twice.
- The other destination families refuse a receiver whose effective receive library is
  not the pinned ULN302, as the endpoint would when the verify lands, instead of
  reading the pinned contract's state for it (an `UnsupportedReceiveLibrary` 400). A
  grace period after a library change keeps the replaced ULN valid until it ends.
  - Solana reads the endpoint's `ReceiveLibraryConfig` of the receiver and of the
    srcEid default in the same `getMultipleAccounts` call and applies the endpoint's
    `is_valid_receive_library` at the slot of that read. A missing config is
    refused, because the endpoint's `verify` takes both as initialized accounts.
    Layout and PDAs were read from mainnet on 2026-11-02.
  - Sui and IOTA ask the endpoint's `is_valid_receive_library` about the pinned ULN302
    package, which is the library's identity, at the Clock. The pinned package must
    stay the original package id of `uln_302`; a different id refuses every request.
  - Stellar refuses a library, default or not, other than the pinned ULN302.
  - Starknet does not resolve a library. Besides the per-DVN record it asks the ULN's
    `verifiable` when that record does not show the packet signed, and `Verified`
    counts as signed: `commit` reclaims the DVN's record.
- A pathway names the receiver as `bytes32`, and the packet header that gets
  signed keeps that padded form, so EVM `address` arguments are narrowed at the
  lookup input instead (`evm_address_from_pathway_value`). Upstream narrows with
  `hexZeroPad(address, 32).slice(-40)`
  (`packages/static-config/src/index.ts:723-727`), which silently discards the
  leading 12 bytes. This repository refuses when they are non-zero. That is
  stricter than the destination itself: LayerZero's EVM
  `ReceiveUln302.commitVerification` takes the receiver as `receiverB20()`,
  i.e. `address(uint160(...))` (`AddressCast.toAddress`), so the chain also
  resolves such a receiver to its last 20 bytes, and the signed header carries
  all 32 bytes either way. This was read from LayerZero-v2 `main` source, not
  verified against the bytecode deployed on each roster chain. Only a packet whose
  sending OApp encoded its peer with non-zero upper bytes reaches it - an EVM
  source always zero-pads its sender (`PacketV1Codec.encode`) - and such a
  pathway, which upstream accepts by truncation, is rejected here.
- The generated LayerZero tables are pinned snapshots of a private upstream
  checkout, and no automated check compares them against upstream. Public CI
  cannot: the generators need `PILLAR_AUDIT_ROOT` plus the pinned npm packages,
  and the upstream service is not public. The pinned provenance is recorded in
  each generated file's header (`@layerzerolabs/lz-definitions` and
  `@layerzerolabs/lz-ton-sdk-v2` versions with input sha256s) and nowhere else.
  Treat a chain, deployment or status that changed upstream as unsupported here
  until a maintainer regenerates and the diff is reviewed.
- EVM source resolution binds the transaction hashes of the receipt and every log to the requested source transaction.
  The log's block hash and number must also match the receipt. An omitted `removed` is normalized to false.
  true, null, and values of the wrong type are rejected. Normalized log indices must be unique.
  The quorum compares normalized typed receipts and logs. It does not compare extra metadata such as `l1Fee`.
  Resolution stores the transaction hash, block hash and number, execution status,
  and the index, address, topics, and data of the PacketSent log in `EvmSourceEvidence`.
  Readiness and the ULNv2 MPT builder's re-query must match this evidence.
  Therefore, no signature is produced even if the same transaction is re-included with a different log.
  `polygon` and `tron` must meet both the latest confirmation count and the finalized height.
  The canonical header number and hash at the receipt height must also match.
  Finalized RPC failures, null values, and canonical header number mismatches do not vote.
  A canonical hash mismatch is a SourceChanged vote and rejects signing if the quorum is met.
  There is no latest-only fallback.
  This finalized policy is not added to other EVM chains or `amoy`.
  Canonical header binding is a stricter fail-closed policy than upstream.
  Transaction hash comparisons normalize an optional `0x` prefix and letter case. RPC request values are unchanged.
  The validation audit hash cannot be compared byte-for-byte with the previous version because the Evidence fields were extended.
- The TON-specific decoder allows `getAddressInformation` responses up to 32 MiB, other responses up to 4 MiB, and JSON container nesting up to 512.
  Trace conversion rejects duplicate transaction hashes and invalid topology before assembly.
  Converted trees cannot exceed 512 nodes or a JSON container depth of 512.
  Projection retains only scalar fields needed for signing and confirmation.
  Deep unused metadata is not copied or reserialized.
  Omitted leaf children are normalized to an empty array. Original JSON decoding is iterative.
  This normalization intentionally differs from the upstream quorum function, which errors when children are omitted.
  Legacy `/transactionTrace` also rejects duplicate hashes and hashes that are not strings.
  Container cost is limited separately by the node cap. The projected string byte cap is 4 MiB.
- TON block confirmations count from the masterchain seqno of the `PacketSent`
  transaction itself. That seqno is part of the per-message fingerprint the
  provider quorum agrees on during resolution, so readiness compares it with the
  current masterchain seqno and does not re-resolve a provider-supplied
  transaction hash. Upstream reads the trace root's `mc_block_seqno`
  (`packages/sdks/rpc-sdk/src/ton/index.ts:175-187`), which can be an earlier
  block than the emission and so overstates the depth. This is a deliberate
  fail-closed divergence.
- A `ReadV1002` read is pinned to the block readiness validated, which
  upstream does not do. Upstream agrees on a time marker's block through a
  quorum and then fetches the payload with `eth_call` against the block
  *number* alone
  (`packages/sdks/lz-v2-sdk/src/read/cmdResolver/chain/evm/base.ts:22-28`), so
  a reorg between the two phases can answer the read from a different block at
  the same height, and the exact-value quorum over the returned bytes cannot
  see it because every honest provider follows the reorg. Readiness here
  returns the hash it agreed on for every marker - timestamp markers and the
  command's own block-number markers, which upstream only checks for depth and
  never looks up (`ReadBlockPin`, `crates/pillar-core/src/lib.rs`;
  `crates/pillar-runtime/src/layerzero_runtime/validation_read_markers.rs`) -
  and every `eth_call` for that marker is issued as EIP-1898
  `{"blockHash": ..., "requireCanonical": true}`
  (`crates/pillar-runtime/src/layerzero_runtime/read_payload.rs`). A provider
  whose canonical chain no longer holds that block errors and loses its vote,
  and there is no number-tagged fallback. A marker readiness did not pin is
  refused before any RPC, and two reads of one height that disagree during
  readiness are refused rather than resolved by picking one. What this does
  not change: the read is still only as final as the marker's
  `blockConfirmation` makes it, and a reorg deeper than that *after* signing is
  a finality question this service cannot answer.
- READ accepts DATA only as a JSON string with an exact `0x` prefix and even-length hex octets from `eth_call` and `eth_getCode`.
  If `eth_call` returns `0x`, `eth_getCode` is queried with the same provider and headers.
  Both requests use the same EIP-1898 block hash validated by readiness and `requireCanonical:true`.
  If the code is exactly `0x`, the runtime records a `NoCode` observation as a vote in the entity quorum.
  Code containing bytes, such as `0x00`, allows a normal empty return. There is no separate call/code quorum.
  The runtime classifies only numeric error code `3`, or code `-32000` combined with a case-insensitive `execution reverted` message, as `ExecutionRevert`.
  The runtime validates the type and hex octets of supplied revert DATA and normalizes letter case.
  Omitted DATA and valid `0x` are the same observation of no return bytes. Different nonempty DATA values are not the same vote.
  The runtime converts only a unique entity quorum of `NoCode` or `ExecutionRevert` into a non-retryable domain refusal.
  The API returns HTTP 400 for this refusal, with `code=UNRESOLVABLE_COMMAND` and `retryable=false`, and does not enter the signer.
  Timeouts, transport failures, malformed DATA, and ordinary RPC errors do not vote. An insufficient quorum is an existing internal error, not a domain refusal.
  Even with one bad provider, two distinct healthy entities sign normally with quorum 2.
  If both positive and negative observations each meet quorum, the runtime rejects the ambiguous result.
  Operators must configure only providers that honor hash pinning on the READ route and block failover to noncompliant providers. Sending EIP-1898 parameters alone does not prove provider compliance. The `retryable=false` decision also depends on this assumption.
- HTTP and Lambda requests for Extra-context include `sentEvent`, `from`, and typed `signingContext`.
  They preserve the existing Serde formats and optional omission for MESSAGE and READ.
  Closed-schema policy handlers must accept the new fields.
  This forwarding does not replace on-chain state validation and does not change paths where no policy is configured.
- The extra-context `sentEvent` is rendered for the policy, not copied from the
  request. `lzMessageId.pathwayId.sender`/`receiver` use each chain's own
  address form (20-byte hex on EVM, not bytes32). EVM `sendLibrary` and
  `packetEmitAddress` are EIP-55, except a `SendUln301` library, which is
  lowercase as upstream sends it. `onChainEvent.txHash` is the resolved
  transaction's identity: the receipt hash on EVM, the ledger version on
  Aptos/Movement, the node `txhash` on Initia. `onChainEvent.blockHash` and
  `blockNumber` come from the agreed source evidence; a source family that
  cannot supply a real block hash is refused before the policy is called, never
  sent `0` or an empty string. Canton has no blocks: its hash is the empty string
  upstream sends, beside the sequencer event nonce. `from` is canonical per family
  (Aptos/Movement `0x` plus 64 lowercase hex, Starknet a range-checked felt, Initia
  derived from the signer key, a signed message, or authenticated ante evidence,
  Canton only a sender the same ledger event's `signatories` or `actingParties`
  authorize). Initia omitted-key transactions with an unknown first message and
  no applicable ordered-sequence or default-fee-payer evidence fail closed; an
  explicit payer or granter is not evidence of the first signer.
- The extra-context `sentEvent` is the resolver's own event, not a projection onto
  upstream's per-family key set, so its keys depend on the source family. Beyond
  upstream's keys it carries `packetEmitAddress` on the EVM V3, Move, Initia, Sui,
  Starknet, Stellar and Canton families (upstream sends it only for EVM V1/V2 and
  Aptos V1 events), `slot` and `blockTimestamp` on Solana, and top-level
  `blockNumber` and `blockHash` on TON. The V2 to V3 hydrate path keeps
  `packetEmitAddress`, which upstream's hydrated event drops. A policy that
  validates `sentEvent` against a closed schema must accept these keys.
- The 400 body is `block confirmations not met, required block confirmation: N`, where N is
  the caller's own `blockConfirmation`. Upstream reports the depth one provider observed
  (`current block confirmation: N`); honest providers read different chain heads, so the
  quorum agrees on the verdict only, and that reading is logged at debug level instead.
- With a policy configured, a ULNv2 MPT proof is refused: it attests every packet
  of its source block, so a per-message verdict cannot cover it.
- An external extra-context policy must answer `true`, and the two transports
  wrap that verdict differently. **The shapes are not interchangeable** - a
  policy service migrated from one form to the other will be refused.
  - `EXTRA_CONTEXT_REQUEST_URL`: the HTTP response body *is* the verdict and
    must be the JSON literal `true`.
  - `EXTRA_CONTEXT_AWS_LAMBDA_NAME`: the function must return a JSON **object**
    carrying the verdict under `body`, so `{"body":true}` or
    `{"statusCode":200,"body":true}`. A bare `true` is refused because the
    envelope is what upstream reads (`parsedResponse.body`,
    `apps/gasolina/src/app/app.ts:724`); that requirement is not new. When
    `statusCode` is present it must be 2xx, and an SDK function error or a
    non-success SDK status is a refusal before the payload is examined
    (`crates/pillar-runtime/src/provider_health/transport.rs`).

  On both paths the verdict must be the JSON boolean `true` and nothing else.
  The strings `"true"` and `"false"`, `{}`, `[]`, `{"allow":false}`, numbers and
  `null` are all refusals
  (`crates/pillar-runtime/src/layerzero_runtime/validation_extra_context.rs`).
  Upstream decides both paths with JavaScript truthiness (`app.ts:707`,
  `:724`), where `{"statusCode":403,"body":"false"}` approves the request and a
  string body of any content approves it too - this is a deliberate
  fail-closed divergence. **A Lambda that returns `body` as a JSON-encoded
  string is a common shape and is refused**; confirm the returned type, not
  just the value, before deploying.
- The receiver's receive-library check does not depend on caller input. Library
  resolution and the refusal of an unsupported or invalid receive library run for
  every EVM sign request; only the `hashLookup` duplicate query is conditional on
  the caller supplying `dvnAddress`
  (`crates/pillar-runtime/src/layerzero_runtime/validation_payload.rs`). A
  request that omits `dvnAddress` therefore cannot reach a receiver on a
  library this service does not support.

  **The duplicate-signature refusal itself remains caller-selected, and that is
  an accepted operational assumption rather than an oversight.** The query asks
  whether *this* DVN has already attested the payload, which has no subject
  without an address; a caller may also name a different DVN's address and so
  read a different verification slot. This service holds no per-chain DVN
  contract identity to substitute - the signer's public-key address is a
  different object from the DVN contract the ULN records against - so enforcing
  it server-side means new configuration and a new trust model, not a bug fix.
  Upstream gates the same call the same way
  (`signingContext.dvnAddress && this.validatePayloadSigned(...)`,
  `apps/gasolina/src/app/app.ts:494`). Note that a global verification state of
  `Verified` can still refuse the request, so omitting the address does not
  remove every duplicate defence. If your requirement is "never sign a message
  this DVN already attested, whatever the caller sends", that is a change
  request against the configuration surface - file it rather than assuming the
  current behaviour covers it.

  On a chain-native destination with no address the check is skipped, matching
  upstream. Solana, Stellar and TON hash the address into what they sign and
  so refuse the request in their builders regardless; like upstream, Solana and
  Stellar report a missing or empty address as a `500` at the build stage, after
  resolution and validation.
- At the 300s connection lifetime the server stops taking new requests on that
  connection and closes it after the in-flight response (`Connection: close`).
  The absolute IO ceiling is 300s plus the 10s header-read deadline plus the 58s
  request deadline. It is checked before each read and write rather than only
  when the underlying socket returns `Pending` (`IdleTimeoutIo`,
  `crates/pillar-cli/src/main.rs`), so a client that keeps the socket
  continuously readable cannot renew the sliding idle window past it.
  `poll_flush` and `poll_shutdown` delegate straight to the socket, so the
  guarantee is that no application-level read or write is serviced after the
  ceiling, not that every syscall stops.
- `srcChainName` and `dstChainName` are checked at the HTTP boundary, before
  anything logs them, against the roster and the shape 1-128 characters of
  `[0-9a-zA-Z_-]` (`crates/pillar-api/src/lib.rs`), and a caller-supplied
  `x-request-id` carrying control characters is replaced with a generated id.
  The installed `tracing-subscriber` formatter does not escape control characters
  in ordinary Display-formatted fields, so an unvalidated name containing a
  newline could forge a log record. Any name that fails either check gets
  upstream's unavailable-chain `500`, source first. All 272 chain names in the
  generated roster satisfy the shape.

## Supported versions

Only the latest released tag receives fixes. Security fixes are published as a
new patch tag with an entry in `CHANGELOG.md`.
