# Changelog

All notable changes to this project are documented here. This project follows
semantic versioning for the HTTP surface, the environment-variable contract and
the Prometheus metric names.

## Unreleased

Findings are those of the `pillar-client-action-required` audit (131 items); its numbers differ from the same-named entries of earlier releases below.

### Breaking

- The environment-variable contract changes. `PILLAR_DVN_GATE_URL`, `PILLAR_DVN_GATE_TOKEN`, `PILLAR_DVN_GATE_KEY_ID`, `PILLAR_DVN_GATE_PUBLIC_KEY`, `PILLAR_DVN_WORKLOAD_ID` and `PILLAR_DVN_INSTANCE_ID` are required, and `LAYERZERO_ENVIRONMENT` must be `mainnet` or `testnet`: `sandbox` and `localnet` no longer start. A Client that cannot reach a Control Gate holding a signed registry does not start, and one that loses it stops signing. This project versions that contract (see the top of this file), so the release that ships it must not be a patch or minor release.

### Security

- Require an online DVN Control Gate before signing through any runtime backend. Signed registry enrollment and intent-bound, short-lived permits enforce chain/direction, asset-group, address-role and fleet-wide admission policies. Missing Gate configuration or unavailable policy authority now fails closed; provision Control and the `PILLAR_DVN_*` settings before upgrading a live Client.
- An HTTPS DVN Gate with a private CA can use `PILLAR_DVN_GATE_CA_FILE`. The configured CA bundle replaces public roots only for Gate requests; an unreadable or invalid bundle prevents signing startup.
- Update locked `quinn-udp` to 0.5.16 and `rustix` to 1.1.6 for RUSTSEC-2026-0538 and RUSTSEC-2026-0486 without adding advisory exceptions.
- H-06: a provider whose chain no longer holds the pinned READ block votes `source-changed`; an agreed answer is refused as "no longer canonical" instead of being dropped from the vote.
- H-07, M-124: a quorum candidate that cannot be retained (budget or size) is kept as a withheld competing vote, so a below-quorum candidate can no longer let a smaller one win. Stellar votes retain only the consumed fields.
- H-08: Starknet `TXN_HASH_NOT_FOUND` and `BLOCK_NOT_FOUND` are `source-changed`, not provider failures.
- H-09: Canton confirmation timestamps are read as seconds or milliseconds by magnitude, so a unit change cannot inflate the age past the finality delay.
- M-108: EVM receipt logs are re-indexed by position and the packet log is bound by sorted position.
- M-109, M-110: payload-signed checks without a `dvnAddress` use a null subject on Move, Starknet and Sui and a typed optional verifier on Canton; Canton's required confirmations are range-checked before use.
- M-106, M-112: chain-name lookups on the signing path use the environment's endpoint-id map; the legacy table is no longer a fallback there.
- M-113, M-114, M-118, M-119, M-132, M-135: a receive-library mismatch is a vote, READ marker matching no longer consumes slots, pins on one chain share one history, `SourceChanged` and `Missing` agree under one key, a nilified READ payload hash is not "signed", and a nilified or differing Solana `PayloadHash` makes the packet re-verifiable.
- M-115, M-116, M-117, M-130, M-131: Aptos default adapter params distinguish "not found" from errors, and an adapter-params resource without a table handle is refused instead of defaulting; TON trace dispatch uses the rank key; AWS mnemonic mode honours `LZ_WALLETS_FILE_PATH`; the Solana `from` vote binds the program sequence, not parser-dependent instruction data; both-probes-timed-out is a bare timeout.
- M-120, M-122, M-128: quorum strategy matching uses Hall's condition with incremental selection and a binary-searched prefix, not slot expansion with augmenting paths.
- M-123: projected JSON subtrees that are dropped are charged against their own 16 MiB / 4 M-node budget.
- M-127: a Canton response with fewer signatures than the committee quorum is refused before it is hashed, and committee hashing and recovery run on the blocking pool, four at a time process-wide.
- M-129: READ JSON parse admission is capped per target (3 of 4 slots) and waits at most 2 s, a local admission outcome rather than a lost vote.
- M-105: S3 and GCS configuration objects are read twice and used only when both reads agree (3 attempts), and a bucket pair whose strategy has no `_providersSha256` of its providers file is refused. Add the key before upgrading; earlier releases ignore it. `provider_config convert` writes it and `validate` reports its absence.
- M-107, L-80, I-21, I-36: a provider's TON storage BOC is parsed once and voted by its root hash; those pre-quorum builds run on the blocking pool, four at a time process-wide; BOCs with the `0x68ff65f3` and `0xacc3a728` magics and URL-safe or unpadded base64 are accepted.
- M-126: `localhost` bypasses the proxy like literal loopback addresses.
- M-136: already fixed in the current parser; no change.
- L-09, L-69, I-29, L-75, L-82, L-93, L-96, L-106, I-11, I-13, I-14, I-18, I-20, I-24, I-27, I-35: URL and key-id redaction handles IPv6 and short identifiers, indexer credentials stay on their origin, hop-by-hop headers are dropped, `NO_PROXY=*` is honoured, error classes survive, and status codes, content types and query values are handled as the wire carries them.
- L-52, L-58, L-59, L-65, L-67, L-74, L-86, L-88, L-89, L-99, L-104, I-34, L-107, I-25, I-16: assorted decoding and classification fixes (IOTA event cap, Besu revert text, canonical Starknet felts, static-family chain inference, Aptos trailing-slash probe, Stellar missing receiver, process rank tracker for TON, inactive-wallet scoping, case-insensitive Azure identity, sibling-packet disclosure, integral float spellings, null TON children, `0X` opcodes, bare Aptos hashes).
- M-111: Move V301 and V302 sends carry `blockHash` and `blockNumber` read through the provider quorum, as ULNv2 does: by ledger version on Aptos and Movement, by transaction height on Initia.
- L-55: Canton readiness binds the scanned event to the resolved packet (`PacketSent` name and commitment hash), not the nonce alone.
- L-60, L-72, L-76: an index-only DVN option entry is skipped; Sui/IOTA duplicate-state validation serves V301 sends; a Starknet `L1_HANDLER` is refused by name in extra-context validation.
- L-61, L-101 to L-103, L-105, I-05: audit database ALPN, idempotent index DDL, per-transaction timeouts, DSN `connect_timeout`, user fallback and Read Committed isolation.
- L-64, L-71, L-79, L-97: the CLI health check runs before a runtime exists, accept errors evict idle connections, the runtime shuts down within 1 s of the server, and stdout logging drops records instead of blocking a worker.
- L-70, L-91, I-06, I-38: GCP default credentials are bounded to 30 s; clients set a 10 s connect timeout; HTTP/2 is enabled.
- L-73, L-83, L-87, L-94, L-100, I-01: bounded schema-issue reports, metrics updated only under the lock, bounded sign-stage label cardinality, bounded TON address text (the TON sender already failed closed when missing or unparseable), and legacy pathway formatting only on the error path with a linear JSON writer.
- L-77, I-19, I-22, I-23, L-63: stage observations survive request cancellation, terminal request logs carry request id, method and route, `/metrics` families are grouped and HTTP histograms are consistent under concurrent scrapes, and late backend signing failures are counted in `pillar_signer_late_failures_total`.
- L-84: legacy-only EVM chains (testnet `harmony`, `kiwi`, `kiwi2`, `polygoncdk`, `alpen`; mainnet `sepolia`) are no longer advertised, as runtime assembly requires EndpointV2 and ULN302.
- L-53, L-92, I-15, I-28: S3 configuration loads are serialized and request no response checksum (the SDK's body wrapper panics on trailer frames), the GCS client is shared, and `startup_report_from_env_map_async` reports S3 and GCS configurations.
- L-54, L-78, L-85, I-10, I-17, I-26: the rank loop shares the cache's probe round, partial rounds persist observed failures, rank reports commit and dispatch plans read ranks under one lock, a past deadline is an admission refusal, reused health keeps its original observation time, and entry-time expiry is classified by the request deadline.
- L-66, L-68, L-56, M-133: READ calls use ranked, entity-interleaved dispatch; bounded READ command concurrency, digest fingerprints and `plan_dispatch` for Move reads were already in place.
- L-81, I-32: startup computes the single-entity metric under the metrics lock, and the inferred constructor forwards authentication settings and shares the handle's rank tracker.
- L-95, I-04, I-12: an over-limit Lambda policy body is refused with a clear error, the absolute shutdown deadline is checked before a response is released, and executable-sourced GCP credentials are refused at start.
- M-125: compressed request bodies are decoded in 1 KiB steps and refused once a stream has consumed input well beyond its output, which bounds the work empty DEFLATE blocks can cost; decompression slots also queue for up to 2 s before a 503.
- M-121: upload bodies queue for a permit in arrival order and a stalled upload gives its permit back after three seconds, instead of being refused at once. One TCP peer (IPv6 by /64) holds or queues for at most a quarter of the permits; its further uploads wait behind its own.
- M-133, M-134: RPC admission keys on the provider entity of the dialled endpoint, and one entity holds at most three quarters of a chain's lane.
- I-03: the 400 "block confirmations not met" body names the caller's `blockConfirmation` (`required block confirmation: N`); the observed depth is logged at debug level. This replaces upstream's `current block confirmation: N`.
- I-09: the audit intent's conflict domain is the effective key, not the wallet name.
- L-62: the audit database connection computes its own RFC 5929 channel binding, so SCRAM-SHA-256-PLUS is offered where the certificate's signature algorithm has a hash.
- I-37: GCP credential headers are fetched at most once a second, and a KMS 401 drops the paced headers so the next request fetches fresh ones.
- I-07: an AWS profile that sets `duration_seconds` on a role is assumed with that `DurationSeconds` (900 to 43200), from its `source_profile` or `credential_source`; one with `web_identity_token_file` or `mfa_serial` is refused at start rather than silently given STS's default.
- I-08: S3 configuration loads keep one client per region, so a refresh reuses its cached credentials instead of renewing the SSO session the SDK rewrites in place.
- I-30: provider-config and heartbeat ages add the time the host spent suspended (`CLOCK_BOOTTIME` minus `CLOCK_MONOTONIC`, Linux).
- I-31: Aptos, Sui and IOTA V3 debug output gives `targetContract` and the DVN argument as `0x` hex, as upstream does; digests are unchanged.
- I-33: provider TLS refuses a peer that presents more than six intermediate certificates before webpki searches its paths.
- L-05: the `address` of Aptos, Movement, Sui and IotaMove mnemonic wallets is derived from the key that signs, the one `publicKey` reports.
- L-90: the constructor that takes dependencies built outside the provider handle is test-only.
- Dependencies: `azure_security_keyvault_keys` 1.0.1 (RUSTSEC-2026-0439), `hyper` 1.12.0, `h2` 0.4.20.

### Remediation Review (GA-345 to GA-371)

Findings are those of the Remediation Review round, cited by submission ID because its `M-`, `L-` and `I-` numbers repeat earlier ones.
This list covers GA-345 to GA-349 and GA-359 to GA-371. No change in this repository addresses GA-350 to GA-358, and the review's disposition of those nine (fixed elsewhere, rejected or still open) is not recorded here; the Release A pull request states that its other 17 unresolved findings were left for later changes.

- GA-360 (L-01): a `oneOf` alternative that asks for no entity (`{ "internal": 0 }`, `{}`, or `{ "internal": "max" }` over a pool without that category) is refused when the strategy loads and again at dispatch. It was met by `allOf` alone, so listing it beside a demanding alternative let a single provider stand in for that alternative's requirement. Configurations that relied on it no longer start; fix the alternative or remove it.
- GA-369 (L-06): READ target calls decide proxy use with the same predicate as every other HTTP path, so `http://localhost` is no longer routed through the system proxy (with its provider headers and `eth_call` body) while a literal loopback address was not. The decision lives in `pillar_config::is_proxy_exempt_target`.
- GA-347 (M-03): an Initia V301 or V302 send carries `blockHash` and `blockNumber` again. The agreed Move transaction projection dropped the transaction's `height`, which the block lookup names the block by, so with extra-context validation enabled every Initia send was refused before the policy ran. Aptos and Movement look the block up by ledger version and are unchanged.
- GA-366 (I-02): the expiration check no longer ends at validation. It yields the monotonic instant at which the destination's acceptance window (expiration plus grace, counted from the block time it read, through the whole second that equals that bound as the check accepts it) closes, and the sign workflow refuses to use a key after that instant, before the policy gate and before each wallet. A slow readiness check could otherwise leave a signature the destination rejects as expired. `AppValidator::validate_expiration` now returns `Result<Option<Instant>, _>`.
- GA-364 (L-04): a V2 (legacy ULNv2) request whose `blockConfirmation` is below the receiver's `inboundBlockConfirmations` is refused with HTTP 400 before anything is signed. A V2 send has no guid, so the receive-config floor that guid sends already honoured never applied to it; the audit reports that the destination ULN rejects such an `updateHash`, which was not re-observed here. The floor comes from the `getAppConfig` read that proof-library discovery already makes and is part of the providers' agreed observation, so no request is added. This is stricter than before, when the caller's count was signed as given; whether upstream applies the same floor was not checked (its source is not public here). The Feather `lookupHash == blockData` encoding is unchanged: see SECURITY.md.
- GA-361 (I-01): `core_api_app_from_runtime_parts`, `CoreApiApp` and `ServerApp::execution_resources` document that the exported builder carries no RPC, signing or KMS admission, and `router_with_shutdown` logs a warning when public signing routes are served by an app that reports no execution resources. The service itself (`RuntimeServerApp`) is unaffected. Documentation and a log line only.
- GA-349 (M-05): the message bodies of a TON trace are decoded on a shared blocking pool (four at a time, waiting at most until the request deadline) instead of on the request's async worker, in the quorum fingerprint, the event decode after the vote and the extra-context sender read, and a trace whose bodies declare more than 65,536 cells in all has no fingerprint and cannot win a vote. A body costs about 94 ns per declared cell (0.77 ms for the 8,192-cell protocol maximum); the recorded mainnet trace declares 185 cells. A request that cannot get a pool slot in time is a local admission refusal, not a lost vote. `pillar_layerzero::boc_declared_cells` reads a BOC's declared cell count from its header. Decodes that start still run to completion when their request is cancelled; GA-362 and GA-370 cover the storage-read path.
- Dependencies: `url` 2.5.9 (RUSTSEC-2026-0592, a stack overflow in `Url::origin()` on nested `blob:` URLs) with `form_urlencoded` 1.2.3. The service calls `origin()` on provider, auxiliary-endpoint and key-vault URLs. `cargo audit` fails on the previous lock file.
- GA-346, GA-363, GA-368: provider attempts carry their configured entity into RPC and parser admission, including header-authenticated routes, TON v3 and distinct query routes. The unhealthy fallback tail tries independent entities before redundant URLs.
- GA-359, GA-365: typed Aptos lookup absence and an EVM provider's evidence that a READ pin is no longer canonical participate in quorum. Lagging, pruned or unavailable providers do not supply that evidence. READ data is still never fetched by block number as a fallback.
- GA-367: READ starts enough of the selected pool to rule out a competing quorum when possible, bounds fallback delays across serial batches, and preserves ambiguity when local admission prevents asking a voter.
- GA-345, GA-348: provider body reads have a five-second no-data limit under the existing parser guard. A configured entity gets at most two parser slots per pool. Retained JSON votes have per-chain and per-entity limits in addition to the process cap.
- GA-362, GA-370: TON account observations reserve capacity before fetching storage, drop unused response fields before decode, and share the bounded blocking decoder with traces. Cancellation stops queued work and signals account preflight; the bounded `ton_core` verification step itself cannot be interrupted.
- GA-371: Stellar checks the pinned ULN302 separately when the current receive library differs. The pinned library is usable only while EndpointV2 still accepts it, including a migration grace period.

### DVN policy audit follow-up

- The DVN Gate client decides proxy use with `pillar_config::is_proxy_exempt_target`, like every other HTTP path: a literal loopback Gate (the only plain-HTTP form) is no longer sent, with its bearer token and every signing request, through `HTTP_PROXY`. GA-369 had moved the other paths onto that predicate and left this one. Other origins still follow `HTTPS_PROXY` and `NO_PROXY`.
- A newly published provider generation is acknowledged to the Gate at once instead of at the next ten-second refresh. Readiness is tied to the generation the last acknowledgement covered, so every accepted provider-config change had denied signing, and answered `/ready` 503, for up to ten seconds.
- `pillar_background_task_heartbeat_age_seconds{task="dvn_registry_ack"}` is new: it ages while the Gate cannot confirm this instance. `dvn_registry_refresh` keeps stamping every attempt, so on its own it read healthy while the Gate refused. Alert on `dvn_registry_ack` above about 15 seconds.
- `PILLAR_DVN_*` and `PILLAR_DVN_GATE_CA_FILE` values are trimmed. A trailing newline from a mounted Secret or file passed the emptiness check, then made the bearer header invalid, so every Gate request failed to build and startup reported only "DVN instance registration unavailable"; a padded key ID or instance ID mismatched instead.
- RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3, AVX-512 backend, published 2026-11-29) failed `cargo audit` for every branch. `ed25519-dalek` is now 3.0.0, which resolves the patched `curve25519-dalek` 5.1.0, and `.cargo/audit.toml` and `deny.toml` carry no ignore entry (fourth round).
- Documented in README.md and SECURITY.md: the Gate key, token and CA rotation order, the wire fixture to compare with Control, the refresh and readiness timing, that a policy refusal and a Gate failure are both HTTP 500, and that `sandbox` and `localnet` cannot start.
- `pillar_dvn_authorizations_total{outcome}` is new (`allow`, `deny`, `not_ready`, `facts`, `gate_error`, `invalid_permit`, all rendered from startup when a Gate is configured). Every refusal is HTTP 500 and was logged only as `error_class="internal"`, so a Pod holding the wrong Gate key, which stays ready, was indistinguishable from a policy refusal or an outage. Failures now log their stage and `reason`; `facts` logs its class only.
- Gate errors carry the HTTP status (`DVN Gate HTTP error 401`, `registration refused (HTTP 403)`) and the transport class (`unavailable (timeout|connect|request)`), and the registry refresh failure log carries its reason. All of these are fixed strings; none contains the token or the Gate's address. The response body of a refusal is one of these messages; on a public signing route every refusal except a policy denial is collapsed into one (fourth round).
- A permit that has run out when a call reaches the signer is refused before the durable audit arms an attempt (`sign_effect`, `sign_owned_effect`). It used to leave a retained `outcome_unknown` attempt that counted against `PILLAR_AUDIT_MAX_ATTEMPTS` although no backend call was made. A permit that runs out during the attempt write still leaves one.
- CI: every job has a `timeout-minutes`, and `cargo clippy` runs with `--locked` like the test and MSRV jobs.
- Documented: the permit lifetime against the default KMS admission and audit timeouts, the Docker `HEALTHCHECK` through `/ready` during a Control outage, the rotation check (a Pod holding the old key can report ready), and that restoring Control to an older state needs the Clients restarted.

### DVN policy audit follow-up, third round

- Readiness and the acknowledgement are judged against the provider generation serving now, not the generation the calling request pinned. A request that began before a provider-config publish was refused for being older as soon as the new generation was acknowledged.
- Each accepted permit logs `DVN signing permit verified` with its `decision_id`, policy revision and safety epoch, so a signature can be tied to Control's audit trail. The durable signing-attempt record still does not carry the id.
- GA-366: the acceptance window is counted from the start of the block-time read, not from its return, so a slow provider quorum no longer lengthens it.
- A larger agreeing value from a second provider entity no longer marks a failed quorum as a local overload (`Admission`); it now reports the missing quorum. The vote counted before and still does.
- The signing-intent digest length-frames the hash and the scopes and uses the domain tag `pillar.dvn-intent/v2`. No collision of the earlier concatenation was found (JSON escaping keeps a scope string from imitating the structure that follows the data), so this is hardening, not a repair. Control never recomputes the digest (it checks its format and echoes it into the permit), so the Gate contract is unchanged.
- The Gate token is held in `Zeroizing` memory like the other bearer credentials.
- Removed: `pillar_core::dvn::DenySigningPolicy` (unused here and in `pillar-rpc`; `PillarApp::signing_policy` is a required field, so its comment about a default was wrong) and `pillar_config::ENV_VAR_NAMES` (no consumer, Rust constant names rather than variable names, and already missing `PILLAR_DVN_GATE_CA_FILE`, `PILLAR_AUDIT_*` and the admission and KMS limits). Both crates are `publish = false`.
- `clippy.toml` bans the type `futures::stream::FuturesUnordered` as well as `::new`, so `FuturesUnordered::default()` and `collect::<FuturesUnordered<_>>()` need the same explicit exemption as the constructor. Only `provider_health/quorum.rs`, the READ command ordering, the client's own fan-out and test code are exempt.
- CI: the container job also starts the image with every setting valid except the Gate's and requires the Gate refusal, because the existing preflight only showed that some setting is required.
- Tests added: the production assembly (`from_env_map_with_core_dependencies` without the test policy) against a Gate fixture, covering startup refusal, a permit-gated signature, a denial, and the background acknowledgement of a new roster; `EvmPacketSentResolver::verified_token_sender` over a voted receipt.

### DVN policy audit follow-up, fourth round

- Behaviour change on public signing routes. With `PILLAR_PUBLIC_SIGN_ROUTES=true`, a DVN policy refusal is still HTTP 500, but its body is `DVN signing denied by policy` only when the Control Gate denied, and `DVN authorization unavailable` for every other refusal: a stale registry, a Gate failure or rejected token, a permit that does not verify, a request the policy could not build from the packet. Callers of a public route that matched the old stage text (`DVN registry is not acknowledged or is stale`, `DVN Gate HTTP error <status>`, `Invalid DVN signature`, `DVN permit binding, revision or lifetime mismatch`, `DVN authorization unavailable (timeout|connect|request)`) must match `DVN authorization unavailable`. With the switch off the bodies are unchanged, and `PILLAR_API_AUTH_ENABLED=false` alone does not change them. Operators lose nothing: `pillar_dvn_authorizations_total{outcome}` and the log still name the stage.
- `pillar_core::AppCoreError` and `pillar_api::AppError` gain a `Policy { denied, message }` variant (both crates are `publish = false`); `policy_error` now builds it, and `policy_denied` is new. An exhaustive `match` over either enum needs an arm. The HTTP status, the `error_class="internal"` log field and the body outside public routes are unchanged.
- `ed25519-dalek` 3.0.0 replaces 2.2.0, and with it `curve25519-dalek` 5.1.0 replaces 4.1.3, which ends the RUSTSEC-2026-0620 ignore in `.cargo/audit.toml` and `deny.toml`. Its `VerifyingKey` differs from 2.2.0's only in multi-part message plumbing and trait bounds, and `sha2` 0.11 (already in the graph through `k256`) joins the workspace's 0.10 only inside `ed25519-dalek`, so no hashing code changed. Tests added: the Gate's Ed25519 contract pinned to a signature OpenSSL made (valid, other domain, altered payload, non-canonical scalar, identity and order-2 verification keys). The existing Solana program-address tests pin SDK addresses that are reached only after the on-curve check, the decoder's other use here, has rejected one to three candidates.

### Remediation Review, items still open after the fourth round (GA-380 to GA-382)

The submission IDs that the earlier lists above leave out, checked against this source in the fifth and sixth rounds. GA-383 (L-11, no per-request quota in the RPC admission) is not changed: the quota is a capacity choice that has to be made together with the READ call limits; see SECURITY.md.

- GA-380 (L-09): an Initia request that names no `dvnAddress` (or an odd-length one such as `0x1`) reads the confirmation view for the null subject `0x0`, which the BCS argument encoder refused for its odd digit count, so every Initia provider lost its observation and the request failed with a retryable 500. A Move address is a number: `0x0`, `0x1` and `0xabc` encode as the 32-byte address they name. A `dvnAddress` that is not a Move address at all is now a 400 (`dvnAddress is not a valid initia address`, the value is not echoed) instead of a failed provider quorum.
- GA-381 (L-10): the latest-ledger read of Aptos and Movement keeps the redirect-to-slash retry that the provider health probe already had. A gateway that serves `/v1/` and redirects `/v1` made the foreground read (source confirmation depth, destination expiration) a lost vote while the probe, which retries, reported the provider healthy. Both now go through `get_aptos_ledger_json`.
- GA-382 (I-03): an Aptos V302 packet that names an EndpointV1 destination id (below 30000, such as 108 or 10108) is refused with HTTP 400 before anything is signed. Payload-state validation reads the library the send version names (ULN302) while the builder picks the library to sign over from the destination id (ULN301), so such a request was validated on one library and signed over the other. EndpointV2 sends name EndpointV2 ids (the recorded mainnet V302 send to Aptos names 30108) and no recorded flow carries an EndpointV1 id on a V302 packet, so no known flow is affected. A V301 packet to an EndpointV1 id still signs over ULN301 and a V301 packet to an EndpointV2 id still validates and signs over ULN302.

### Capacity measurements (GA-345, GA-348, GA-383)

New metric families, so the limits those findings left open can be set from what a deployment shows. No limit and no behaviour changes. Labels are a configured chain or a closed set; none is keyed by a request, address or provider URL. Counts and peaks are per process and reset on restart.

- `pillar_provider_body_seconds{chain,outcome}` (histogram): seconds from the first read of a provider response body to its end, by `ok`, `stalled`, `error` or `cancelled`. The five-second no-data limit does not bound a body that keeps trickling, so this is the figure a total-time cap has to be set from. Both read loops are timed, the buffered one and the projected block one that streams to a blocking parser.
- `pillar_quorum_candidate_bytes` (histogram), `pillar_quorum_retained_bytes`, `pillar_quorum_retained_bytes_peak` and `pillar_quorum_retention_refused_total{scope}` with `scope` one of `value`, `entity`, `chain`, `process`: the estimated retained size of each provider JSON answer, the process pool's occupancy now and at its highest, and which cap turned a candidate away. Refusals are attributed to the narrowest cap that had no room.
- `pillar_rpc_lane_active{lane}`, `pillar_rpc_lane_active_peak{lane}`, `pillar_rpc_lane_read_active_peak{lane}` and `pillar_rpc_lane_refused_total{lane,reason}`: per RPC lane, permits held now, the most held at once, the most held at once by READ target calls, and admissions turned away (`wait_expired`, `overloaded`). `pillar_admission_*{budget="rpc"}` adds every lane together.
- `pillar_core::execution::BudgetSnapshot` gains `peak_active`; the new `pillar_metrics::capacity` module holds the process-wide recorders (`publish = false` crates).
- README's metric list now names the `parser` budget of `pillar_admission_*`, which was already exported.

### Changed

- `RuntimeAppValidator` Solana payload checks fetch eight accounts (the endpoint `PayloadHash` is the eighth).
- `/signer-info` and signature `address` for Aptos, Movement, Sui and IotaMove `LOCAL_MNEMONIC`/`MNEMONIC` wallets change to the signing key's address (L-05); KMS wallets are unchanged. This differs from upstream, whose address comes from the BIP-32 key.
- `canton_block_confirmations` takes an optional expected commitment hash.
- `ProviderHealthSource` gains `get_observed_provider_health`; `ProviderHealthReport.checked_at_unix_ms` is the time of the observation a reused verdict rests on.

### Documentation

- The Guardian security review of December 2026 (confidence ranking 5/5) is published under `audits/`.
- The README is now an overview. Configuration, HTTP API, metrics, chain support, deployment and development moved to `docs/`; the opt-in test instructions of the audit guide moved to `docs/development.md`.
- The audit guide (`AUDIT.md`), the audit responses, the retest and development history, and the acceptance matrix with its generator and CI check (`audit/`, `scripts/build-acceptance-matrix.mjs`) moved to a private maintainers' archive. Entries below that cite them describe the state at that release.
- The quick start now lists the `PILLAR_DVN_*` Gate variables, without which the process does not start.

### Not changed, documented in SECURITY.md

L-57, and the parts of L-55 (the committee's preimage) and L-98 (the HTTP/1 decoder's unbounded chunk-size line) that sit in a protocol or a dependency.

## 2.7.5 - 2026-11-04

### Security

- M-96: KMS completion evidence uses the configured audit persistence timeout instead of a fixed two-second cap.
- M-97: TON proxy storage must decode before voting; active storage and inactive contracts have distinct quorum fingerprints.
- M-98: `PillarClient` reads Canton signer identities from `address`.
- M-99: Aptos V301 treats a stored payload as signed only when its 32-byte hash matches the requested payload; malformed hashes are refused.
- M-100: Aptos-family health probes select the query and credentials belonging to the selected indexer URL.
- M-101: TON `getAddressInformation` responses have a separate 32 MiB cap for account code and storage; other responses retain their existing caps.
- M-102: Aptos V301 sends to an EndpointV2 destination use the V302 receive contract for destination validation.
- M-103: GCP KMS uses a ten-second HTTP connection deadline, including TLS establishment, and bounded responses.
- M-104: Initia policy sender resolution supports structured Legacy Amino multisig keys and authenticated omitted-key evidence; unresolved identities fail closed.
- M-105: Starknet transaction and receipt reads use named `transaction_hash` parameters.
- M-106: `oneOf` dispatch prioritizes a satisfiable provider group before optional providers.
- M-107: Tron health probes percent-decode URL credentials before constructing Basic authentication.
- M-108: native-drop receivers are aggregated in insertion order without quadratic searches.
- M-109: `quorum-strategy.json` may carry `_providersSha256`, the SHA-256 of the exact `providers-v2.json` text it is written for. A mismatched or malformed digest is refused: startup fails and a refresh keeps the serving configuration, so a half-written S3/GCS rollout is not served. Without the key the pair loads as before and one warning is logged.
- L-05, L-09: the first dispatch wave sends a named-category vote before unrelated URLs and reaches a second entity before more URLs of the first.
- L-06, L-32: AWS clients (signer assembly, S3 configuration, Lambda) share one HTTP client with a 10 s connect and 60 s operation timeout and a DNS resolver that keeps its slot until the lookup itself ends, so a cancelled or stalled call cannot leave lookups running.
- L-07, L-36: Canton token-endpoint bodies, sequencer and ledger response text and a rejected sequencer URI are no longer reflected into HTTP 500 bodies.
- L-08: provider-controlled JSON text no longer reaches error logs; a malformed EVM receipt fails with fixed text and a quorum vote error logs the provider index only.
- L-10: the provider stagger delay is capped at a quarter of the remaining request deadline.
- L-11: GCP KMS rebuilds credentials that gave up, such as after an interrupted WIF token-file read.
- L-12: GCS configuration reads never resume a failed read, which could exhaust the stack.
- L-13: the CLI log filter pins `aws_smithy_runtime::client::orchestrator` to `info`, so SSO bearer tokens are not logged at TRACE.
- L-14: Starknet readiness canonicalizes receipt felts before agreement.
- L-15: a signer dropped mid-effect records an `OutcomeUnknown` attempt instead of leaving the audit trail unfinished.
- L-16: provider-health cache ages use `elapsed_ms`; a clock that stepped backwards is the oldest.
- L-17: Canton packet scans and ledger updates are read up to 16 MiB (parse budget as TON); other responses keep 4 MiB.
- L-18: an Aptos V1 event to a destination the legacy table lacks no longer hides the requested packet; the `Invalid endpointId` refusal remains when no event matches.
- L-19: AWS Ed25519 signing always signs through the immutable key ARN and checks for a 64-byte signature.
- L-20: the Stellar already-signed check refuses a receive library other than the pinned ULN302 instead of reading the pinned contract's state for it.
- L-23: EVM receipt agreement keeps logs in index order without the `logIndex` values, so providers numbering logs from 0 or 1 agree.
- L-24: Azure and GCP KMS backend error text is logged, not returned in 500 responses.
- L-25: a provider whose probe only timed out ranks as slow, not unhealthy; SECURITY.md states the refusal when too few healthy providers remain.
- L-26: the Aptos V301 already-signed quorum key no longer carries the raw `inbound_nonce`.
- L-27: a 64-byte DER ECDSA signature from Azure KMS is no longer misread as raw `r || s`.
- L-28: provider strategy satisfiability uses augmenting paths instead of recursion, so a large policy cannot exhaust the worker stack.
- L-29, L-52: the Initia indexer diagnostic falls back to the REST check when the aggregate height is null or not numeric.
- L-30: a TON admin list headed by an empty cell with one reference is followed.
- L-31, L-39: configured provider headers replace the client's own, are deduplicated case-insensitively, and conflicting values are refused.
- L-33, L-50: Canton token providers are keyed by token URL, client id, scope and audience and replaced when the secret changes; a 401 or 403 drops the token and the read is retried once.
- L-34: Tron password-only URL userinfo is moved into Basic authentication.
- L-35: Azure Key Vault keys must be EC or EC-HSM on P-256K and a valid point.
- L-37: TON trace digests normalize source and destination addresses.
- L-38, L-48: derived provider endpoint paths are placed before the query; the Initia `auth` query credential moves into an `authorization` header.
- L-40: Solana health probes use `finalized`, as source signing does.
- L-41: the EVM health probe falls back to `net_version` on a JSON-RPC error from `eth_chainId`.
- L-43: a successful Stellar transaction without `events` is a provider failure naming `stellar-rpc` 23 instead of a packet mismatch.
- L-44: the generic provider-health constructor derives each chain's type instead of probing every chain as EVM.
- L-46: an Azure key URL on a vault other than the configured one is refused.
- L-47: SECURITY.md lists the extra keys the policy `sentEvent` carries per source family.
- L-49: `PillarClient` provider-health calls query every endpoint; a chain is healthy only if all report it healthy and chains an endpoint omits are left out.
- L-51: the Stellar `ScMap` reader accepts symbol keys only and refuses a name that also appears under another tag.
- I-02: SECURITY.md documents the TON `v3-endpoint` and that the entity label must cover it; the startup report shows each TON entry's v3 origin.
- I-03: SECURITY.md states that the confirmation count in the 400 body is one provider's observation, not an agreed value. The message is unchanged.
- L-21: the Solana already-signed check reads the endpoint's `ReceiveLibraryConfig` of the receiver and of the srcEid default and applies the endpoint's `is_valid_receive_library`, including the grace period, at the slot of the read; a receiver not on the pinned ULN, or one with a config missing, is refused.
- L-22: the Sui and IOTA already-signed check asks the endpoint's `is_valid_receive_library` about the pinned ULN302 and refuses a receiver on another library, whatever the verification state.
- L-45: the Starknet already-signed check also reads the ULN's `verifiable` and counts `Verified` as signed, since `commit` reclaims the per-DVN record the check read alone.
- Live DVNs: the FurtherFP DVNs on 17 mainnet EVM chains, Aptos and Sui return the `vid` this service signs (`tests/onchain_provenance/dvn_vid_mainnet.json`, read on chain 2026-11-02).
- L-42, I-01: no change needed; both already hold.

## 2.7.4 - 2026-10-29

### Security

- M-89: Solana readiness compares the slot of the re-fetched transaction with the slot resolution recorded (`SolanaSourceEvidence`) and refuses a different one before counting confirmations. A request whose event carries no Solana evidence is refused.
- M-90: a Stellar `Verified` view is "already signed" only when the endpoint has consumed the nonce (`inbound_nonce`) or already holds this payload hash (`inbound_payload_hash`), or this DVN's own confirmation is enough. `uln_verifiable` also answers `Verified` for a nonce more than 256 past `inbound_nonce` that nothing has verified, which was refused as "Payload already signed" until the window moved. The two endpoint reads happen only for a `Verified` view without this DVN's confirmation. This departs from upstream, which refuses on `Verified` alone.
- M-91: a stored ReadLib1002 `hashLookup` no longer counts as this DVN having signed. `verify` overwrites it and the chain commits only when every required DVN stores the expected hash, so a stale hash made Pillar refuse the replacement forever. The READ already-signed verdict rests on the view's `Verified` state; READ no longer issues the `hashLookup` call. A `dvnAddress` on a READ request is not validated.
- M-92: a provider configuration refresh that leaves the providers, rosters and strategy unchanged keeps the serving generation, so the 60-second remote poll no longer discards the health cache and the recent-healthy fallback that `/ready` leans on when probes are refused admission under signing load. When a chain's providers do change, only that chain's recent verdict is dropped.
- M-93: the readiness quorum key for a changed source no longer carries diagnostic prose. Two providers that saw a reorg differently (moved receipt, missing receipt) used to vote as two groups, so under `any: 2` the two providers still on the old receipt settled the quorum alone. The ULNv2 MPT re-read counts a changed or vanished receipt as that same vote instead of dropping the provider.
- M-94: requests to a literal loopback address (`127.0.0.0/8`, `::1`) bypass `HTTP_PROXY`/`HTTPS_PROXY` on both HTTP paths, so a process-wide proxy cannot answer provider or policy requests addressed to the local host or read their bearer token. Other hosts keep using the environment's proxy.
- M-95: READ timestamp resolution requires the block before the marker's block to be its parent (`parentHash`), not merely the block at the previous height. Block N and N-1 come from separate quorum rounds and could settle on different forks.
- I-01: no change needed. A TON policy `from` that is missing or unparseable is already refused.

## 2.7.3 - 2026-10-27

### Fixed

- Sui destinations: the already-signed check refused every request that named a `dvnAddress`. Sui GraphQL answers a successful `simulateTransaction` with `executionError: null`, and that null was read as an execution error, so each provider lost its vote and the quorum failed with a 500. Found against `graphql.mainnet.sui.io`; the recorded fixtures already carried the null.
- Stellar provider health: the probe now reads `getHealth`'s `latestLedger`. `getLatestLedger` returns the full ledger metadata, 2-3 MB per call on current Soroban RPC, which did not finish inside the 2 s background probe deadline, so every provider was unhealthy and every Stellar source and destination was refused with `Not enough healthy providers`.

## 2.7.2 - 2026-10-27

### Security

- Round 3 M-12: Aptos, Movement and Initia source reads reach quorum on the fields the resolver consumes — `hash`/`txhash`, `version`, `type`, `success` and `events` for transactions, `block_height` and `block_hash` for blocks — and keep only those fields. Honest nodes on different releases (`txn_limits_request`) or with the table-info indexer (`write_table_item.data`) answered the same transaction with different JSON, so a two-provider quorum refused every such source. Initia event attributes keep only `key` and `value`: the LCD's per-attribute `index` flag follows each node's own `index-events` setting, and it split both the source read and the extra-context sender read. A provider that disagrees on any consumed field still splits the quorum.
- Round 3 M-13: TON source readiness, TON destination timestamps and TON extra-context sender reads dispatch only providers with a `v3-endpoint`. A provider without one used to vote `Missing` in readiness without being asked, so a pool with as many v2-only entities as the quorum refused every TON source, and v2-only providers ranked first delayed the others by the 2 s stall timeout. A missing agreed packet seqno now fails before any RPC.
- Round 3 M-14: `/provider-health/report` returns the full report of the health round behind `/provider-health` and shares its cache and refresh. It used to probe every provider inside the request, and only cached a completed round, so a caller disconnecting mid-request restarted the fan-out on every reconnect. The newest round wins when the refresh and rank loops overlap. The health cache also no longer probes inside a caller when nothing is servable: it waits for a refresh task it owns. A REMOTE provider configuration publishes a new generation on every 60 s refresh, so this path was reached once a minute, by the public `/provider-health` too.
- Round 3 L-04: the Aptos/Movement and Initia indexer and TronWeb probes, which signing never reads, are reported as diagnostic entries and no longer decide a chain's health or `/ready`. Every primary entry must still be healthy. An Initia indexer request refused by JSON parser admission no longer fails the health round for every chain.
- Same class as M-12, outside the reported findings: the EVM ULNv2 refresh's `eth_getLogs`, Starknet source receipts and IOTA source events now reach quorum on the fields the resolver reads. `arb1.arbitrum.io` answers log `blockTimestamp` as `0x0` where other Arbitrum providers give the block time, so a two-provider quorum refused the reorg search on Arbitrum. Starknet providers move a block from `ACCEPTED_ON_L2` to `ACCEPTED_ON_L1` at different moments and both pass alike, so only acceptance is agreed; spec-dependent `execution_resources` and `actual_fee` are no longer compared. IOTA events keep `type` and `parsedJson`, dropping `bcs`, `bcsEncoding`, `timestampMs` and cursors. A provider that disagrees on a read field still splits the quorum.
- H-01: a TON BOC from a provider is refused unless every declared cell, reachable from the root or not, is at most 1,024 deep. Only the root was bounded, so one provider below quorum could return storage or a trace body holding an unreachable chain whose recursive drop overflowed the worker stack and aborted the process, every chain's signing with it.
- M-16: `ton_core` 0.3.7 replaces 0.1.3. A TON pruned branch stores one hash per set bit of its level mask; 0.1.3 read one per level, so a valid proof with a sparse mask in any message of a source trace failed that trace's quorum on every provider. Upstream `@ton/core` has the same defect, so the upstream DVN still refuses these traces while Pillar now attests them. 0.3.7 also checks exotic cells, level masks, every cell's depth, CRC32C and BOC length, and defers deep drops; DVN payload bytes are unchanged.
- H-02: a `ReadV1002` command holds at most 1 MiB of returned data per request result, per decoded lzMap or lzReduce result and per phase (request results, lzMap results). READ calls in flight are capped at four per target chain and per command phase and sixteen per process, chain permits granted in arrival order, each holding its providers' votes until its quorum resolves, so a large command cannot hold the permits a later command needs and up to three stalled chains leave a fourth its own four. Each count was bounded but not their product: 256 requests answering a legal 4 MiB each were held together, concatenated and decoded again before signing, about 1.75 GiB of RSS for one request. A result or phase over the limit is the non-retryable 400 `UNRESOLVABLE_COMMAND` once the quorum agrees, before signing; a single provider's oversized answer is only its vote. Votes keep a SHA-256 fingerprint rather than a second copy of the data, `resolvedPayloadHash` is hashed while decoding, and the response payload is moved out of the build details instead of copied when debug output is off.
- M-18: auxiliary health probes (Aptos/Movement and Initia indexers, TronWeb) no longer write provider rank. An indexer configured at its RPC's own base URL shared the RPC's rank key, so a failing indexer marked the signing RPC unhealthy and a one-provider pool refused every round before dialling it. TON v3 reads now rank providers by their v3 probe; they looked up the v2 probe's rank, so a dead v3 endpoint behind a live v2 one was dispatched first.
- M-19: provider rank is keyed by the identity dialled, the URL plus a digest of the entry's headers, in the health probe and in dispatch alike. Two entries for one URL with different header credentials, or Aptos/Movement entries differing only in `?auth=` (moved into a header), shared one rank, so a dead backup key listed after the live one refused every round on that chain. The key is never serialized.
- M-20: the IOTA (and Sui) extra-context sender lookup agrees on digest, sender, checkpoint and status only. It also bound the node-rendered PTB JSON, which a fullnode and `iota-indexer` render differently for an `Option<T>` pure input, so a mixed roster refused SDK-built OFT sends.
- M-21: a Move destination's already-signed check (Aptos, Movement and Initia V302, Aptos V301) counts this DVN's confirmations only when positive. The view answers 0 for a DVN with no record and the chain treats it as unverified, so on a pathway requiring 0 confirmations every `dvnAddress` request was refused as already signed. Sui and IotaL1 had the same defect through `EConfirmationsNotFound`, read as 0; that abort is now no record and unsigned, and a stored count is compared with `>=`. Their read also passed the raw packet header to `bytes32::from_bytes`, whose length abort is the same code 1, so no DVN confirmation was ever seen there; it now passes `keccak256(packetHeader)`, as upstream does.
- M-22: a TON destination's already-signed check counts this DVN's attestation only at the pathway's required confirmations — the OApp's value, or the ULN default's when the OApp's is unset, as the deployed `UlnConnection` resolves it. A hash match below that is unsigned, so the attestation the contract never counts can be replaced. A TON MESSAGE request whose `blockConfirmation` is below the requirement is now a 400 before any source read; such an attestation overwrites this DVN's usable one and can never be counted. Both depart from upstream, which compares the hash alone and signs any confirmation count.
- M-23: the Canton sequencer scan moves the verified events array out of the response instead of copying it. The committee check already ran before shape work and the digest was already streamed (`3985856`).
- M-24: READ chain and process permit waits end at the request deadline; they waited until a permit freed.
- M-25: request bodies, body envelopes, provider and client responses and configuration files are parsed with `pillar_core::json`, which refuses the `serde_json` private `RawValue` and `Number` object keys at any depth. `serde_json::Value` re-parsed a `RawValue`-keyed string with a fresh 128-level budget (the feature is enabled by `axum`), so a 70 KB body carried about 1,900 nested containers. Clippy refuses new direct `serde_json` parse calls.
- Starknet, same class as M-22: the already-signed check reads this DVN's stored verification from ULN302 storage and counts it only at the OApp's effective receive confirmations; `has_payload_signed`, which upstream calls, is true for any stored verification. New dependency `starknet-types-core` 1.0 for the Pedersen slot derivation.
- READ: one provider's `eth_call` loses its vote after 10 s, so stalled target chains cannot hold every process permit until the 55.2 s RPC timeout; a fifth chain's READ is admitted within that bound.
- Canton: a sequencer provider without `sequencer-validators` and `sequencer-quorum` is refused; upstream accepts it and trusts its answers unchecked.
- Every destination: a MESSAGE request whose `blockConfirmation` is below the destination's effective receive confirmations is a 400. The requirement is the one the already-signed quorum read, so no RPC is added; the TON- and Starknet-only floor reads are removed.
- Sui and IOTA: abort code 1 means "no confirmation record" only when `receive_uln::get_confirmations` in the configured ULN package raised it; `bytes32::from_bytes` aborts with the same code.
- READ: target `eth_call` bodies are parsed in their own pool, so stalled READ targets cannot hold the parser slots of a request's source reads. A READ body over the 4 MiB transport limit is the oversized-result vote, so agreement on it is a 400 rather than a 500.
- Aptos: the executor adapter-params config quorum compares only the table handle it reads.
- Dependencies: `k256` 0.14, `bip32` 0.6, `tokio` 1.54.1, `ctutils` 0.4.6, and the S3 `sigv4a` feature removed, clearing RUSTSEC-2026-0387, -0385 and -0386. S3 multi-region access points are no longer supported.
- C-01: an Initia event counts as the endpoint's `PacketSent` only when its first two attributes are the node-written `type_tag` naming the trusted endpoint and `data`. Initia appends a Move event's own fields after those two, so a contract could add a second `type_tag` naming the endpoint and pass the old any-attribute check.
- H-03: with an extra-context policy configured, a ULNv2 MPT proof is refused. It attests every packet in its source block, so one approved message would vouch for the others.
- H-04: READ confirmation depth is counted only from providers whose canonical block at the pinned height has the pinned hash; a head on another fork no longer counts.
- H-05: a Canton policy `from` is accepted only when the same ledger event authorizes it (`signatories` for a create, `actingParties` for an exercise). Fingerprints stream per event under a 4,096-event and 4 MiB bound (M-50).
- H-06: the Initia policy `from` is derived by key type, `ethsecp256k1` by Keccak over the uncompressed key and `secp256k1` by RIPEMD160(SHA-256); other key types are refused.
- Extra-context body (M-26, M-31, M-33, M-34, M-38, M-54, I-01): EVM `sendLibrary` and `packetEmitAddress` are EIP-55 except a `SendUln301` library; pathway sender/receiver use each chain's address form; `onChainEvent.txHash` is the resolved identity (receipt hash, Aptos/Movement version, Initia `txhash`); block hash and number come from agreed evidence or the request is refused before the policy; Aptos/Movement and Starknet senders are canonical before quorum; a missing or unparseable TON principal is refused.
- HTTP ingress (M-27, M-39, M-44, M-52, M-58): signing bodies are copied into one buffer with a 1 s progress and 3 s total upload deadline, at most 32 incomplete bodies (half the connection cap); gzip bodies are limited to 32 members and deflate runs in one bounded pass; a response writer gets 10 s, and every idle connection is evictable at the connection ceiling.
- KMS (M-28, M-46): `LAYERZERO_WALLETS`/`LAYERZERO_WALLETS_FILE_PATH` are refused with `SIGNER_TYPE=KMS`, and unknown wallet fields are refused in every mode. M-78: the Azure identity credential no longer retries inside the signing deadline.
- Credentials (M-32, M-57, M-59, M-63, M-29): reports show a provider URL as its scheme only, because vendors put keys in host names. TRON signing sends the primary provider's API key; auxiliary indexer and TronWeb endpoints get only their own credentials unless they share the primary's origin. TON destination reads dial the same `/jsonRPC` URL and headers as the health probe.
- Quorum and dispatch (M-36, M-42, M-65, M-77, M-64, M-86): a quorum that the pending providers can no longer meet stops at once and drops them; every source read goes through the dispatch planner, interleaving entities with a bounded first wave; Sui/IOTA payload reads allow two per provider entity; health rounds run chains up to the background capacity, each with a fixed share, and collect in completion order.
- Bounded reads (M-62, M-69, M-71, M-76, M-79, M-81, M-83, M-87): Stellar ledgers, EVM block headers and transactions, Starknet transactions, Aptos/Movement transactions and Initia transactions and blocks are streamed into the fields consumed, up to 64 MiB on the wire; MESSAGE confirmation height is read with `eth_blockNumber`; IOTA event pages halve their size when a page exceeds the response limit.
- Provider agreement (M-35, M-45, M-60, M-61, M-66, M-80, M-82): Sui/IOTA resolve each shared object and function signature once per observation and confirm by header hash; IOTA events, Starknet receipts and the Initia sender agree on consumed fields only; Stellar parameterless calls omit `params`.
- Source selection (M-55, M-67, M-68, M-70, M-74, M-48, M-51): an unrelated sibling event that fails to decode (Sui package impostor, TON node without a usable reference, Canton event with an unmapped eid, Solana or TON options) no longer hides a valid packet; Sui GraphQL bytes stay strings until the trusted event is decoded; a TON `NULL` options cell is empty options; Aptos executor settings bind to the raw receiver of a unique event.
- Destination checks (M-37, M-40, M-41, M-43, M-47, M-49, M-53, M-56, M-84): Solana optional accounts may be prefunded but foreign-owned ones are refused; Stellar accepts a G-account DVN; a Solana DVN over 44 base58 characters is refused before work; destination `eth_call`s carry a 1,000,000 gas limit; TON checks only the cells it consumes, decodes fee options at the contract's layout and keeps a positive receive value at zero gas; a Move receive library other than the configured ULN302 is refused rather than read as it.
- READ (M-30, M-73, M-85): resolved markers must match the command exactly, both ways, before any RPC; marker headers are read once with four in flight; a READ request body is cancelled with its response.
- M-75: an audit write cancelled mid-flight discards its PostgreSQL session instead of returning it to the next attempt.

### Fixes

- TON BOCs Pillar serializes (`runGetMethod` cell arguments, DVN call data) list cells in `@ton/core` `toBoc` order. `ton_core` ordered shared cells by `HashMap` iteration, in 0.1.3 as in 0.3.7, so a cell that shares subcells at different depths could serialize to different bytes from one run to the next. The cell, and so every hash Pillar signs, is unchanged.

### Upgrade / Breaking

- `/provider-health/report` provider entries gain `"diagnostic": true` on auxiliary probes; the field is omitted otherwise. The route answers 500 `provider health report is unavailable for the current provider generation` until a health round has succeeded for the serving configuration, and like `/provider-health` may serve a round up to 120 s old while refreshes fail.
- A TON pool whose `v3-endpoint` entities cannot meet the quorum strategy is refused before RPC with `TON provider pool needs quorum … parseable v3-endpoint` for readiness, timestamps and extra context. Previously readiness failed with a quorum or not-found error after dialling every provider.
- Rust consumers constructing `ProviderHealthEntry` must set `diagnostic`.
- A TON BOC containing a cell the TON node would refuse (inconsistent level mask or Merkle hash, any cell deeper than 1,024), or whose CRC32C or length does not match its header, is now that provider's non-vote; the CRC was previously checked only on trace message bodies. Honest providers cannot return one.
- `ReadV1002` results over 1 MiB of returned data in one `eth_call`, in all request results together or in all lzMap results together are refused with 400 `UNRESOLVABLE_COMMAND`, which upstream would sign. On geth-family chains a payload that large exceeds the 128 KiB transaction limit `lzReceive` is delivered in.
- A Move already-signed check with zero required confirmations and a zero count now signs where upstream answers `Payload already signed`; see `SECURITY.md`.
- `SIGNER_TYPE=KMS` with `LAYERZERO_WALLETS` or `LAYERZERO_WALLETS_FILE_PATH` set no longer starts. A wallet definition with an unknown field no longer starts in any mode.
- Extra-context policies receive a different body: EIP-55 EVM library addresses, chain-form pathway addresses, the resolved `txHash`, and real block identities; a source that cannot supply them is refused before the call. With a policy configured, ULNv2 MPT requests are refused.
- `/provider-health/report` and the startup report show provider URLs as `https://<redacted>`; tooling that matched host names must use another key.
- A Move destination whose effective receive library is not the configured ULN302 is refused instead of being checked against ULN302's state.

## 2.7.1 - 2026-10-21

### Security

- Round 2 M-11 follow-up: recognize HTTP(S) schemes case-insensitively and retain parentheses and apostrophes inside URL userinfo until redaction. Credential-bearing JSON keys are rendered as one redacted, bounded diagnostic string instead of being published unchanged or colliding in a rewritten map. Redaction remains linear and precedes UTF-8-safe truncation.
- Round 2 M-09 follow-up: refuse READ commands with zero requests, including compute-only commands, with HTTP 400 before READ-target RPC or signing, matching `ReadCmdCodecV1`.
- Round 2 M-08 follow-up: startup health and Canton sender lookup share one `CantonLedgerAuth` and token cache. `CANTON_CLIENT_SECRET` comes from the same environment map as the rest of the runtime configuration.
- Round 2 M-10 follow-up: require the Initia receive-library address/bool tuple and exactly one result for scalar views. Validate the complete Move ULN config, including address counts, 32-byte addresses, boolean flags and exact length. Record a registered Initia OApp's actual receive-library and config responses; retain Aptos/Movement array handling.

### Upgrade / Breaking

- A malformed provider response object containing an HTTP(S) URL key becomes a diagnostic string in `/provider-health/report`; other object/array shapes are unchanged. Each diagnostic retains at most a 64 KiB UTF-8 prefix plus its truncation marker, not a 64 KiB whole-report bound.
- Partial, trailing or malformed Move ULN config responses and invalid Initia return arities are non-votes. No valid RPC schema or operator configuration changes.

## 2.7.0 - 2026-10-21

### Security

- Round 1 M-01: bound RPC JSON structural cost before allocation, including Canton OAuth and embedded Initia event/view JSON; limit transport buffering/parsing admission and retained JSON quorum candidates. Fingerprints stream into SHA-256, duplicate votes retain one representative, and cancellation releases reservations. The structural limit is 131,072 units, or 524,288 for TON so a 512-transaction trace inside the 4 MiB wire limit still resolves. Sui/IotaL1 event pages kept until the last page share one 131,072-unit budget, and pagination stops at the page that crosses it. These are cost limits and accounting estimates, not a hard process RSS limit; see `SECURITY.md`.
- M-02: reject overflowing or negative Move ledger timestamps, invalid Initia calendar fields and negative/overflowing TON confirmation ranges without panicking.
- M-03: bound Canton BigInt input strings to 1,024 bytes, parse decimal input linearly, cap signatures at 64 with at most 130 hex characters each, and verify the committee before expensive response-shape parsing. Canonical committee JSON is hashed without cloning the response or recursively building full JSON strings.
- M-04 / M-06: filter trusted Solana programs before copying or Base58-decoding instruction data. Source quorum compares the consumed projection, not provider-specific fees, logs or parser metadata; normal `jsonParsed` instructions without raw data remain skippable.
- M-05: require `ReadV1002` and READ context in both directions before resolution. Cap caller timestamp markers at 257, bind them to the command, reject malformed/conflicting/extra resolutions before validation RPC, and deduplicate identical work.
- M-07: preserve Starknet source evidence and recheck transaction/block identity, selected event placement/content, execution/finality and canonical block hash before signing. Accepted L2-to-L1 finality progression remains valid; felt hash spelling is normalized for identity comparisons.
- M-08 / L-01: preserve TON's existing trace-root destination policy principal, reject malformed principal addresses and unrelated lookup traces, and bind every trace node's normalized 32-byte transaction hash into quorum. A hash is read as hex only when it is exactly 64 hex digits, so standard-base64 hashes that happen to begin with `0x` still resolve. The audit's proposed destination-to-source substitution is not applied: the recorded external-in trace root receives the originating wallet. Resolved transaction hashes use escaped debug logging.
- L-02: pass the quorum-resolved effective Aptos receive version into payload-signed validation for V2-to-V301 routing without rewriting the resolved source version.
- L-03: fail startup/config conversion for every non-null `walletRestrictions`, including `{}`. Omitted and null restrictions remain unrestricted; no restriction policy is implemented.
- Round 2 M-11: provider-health URL redaction is one linear pass. It rescanned the rest of the string for each URL, so one configured provider answering a 4 MiB string of URL tokens kept a health probe busy for 221.7 s (release build) past its 10 s deadline, and delayed startup, which probes before listening. Each redacted string in the report is cut to 64 KiB after redaction.
- Round 2 M-09: a READ command whose command, request or compute codec version is not 1 is refused with 400 before any READ-target RPC or signing, as the on-chain `ReadCmdCodecV1` reverts. Unsupported resolver/compute types, settings, timestamp flags, truncation, trailing bytes and a zero block number in a READ command are now 400 instead of 500.
- Round 2 M-10: Initia LegacyView answers a one-value view with the bare value, not an array, and every Initia destination payload-signed check was refused for it. Initia `data` is now read as upstream reads it, a non-array as a one-element result; Aptos `/view` still requires an array. Fixtures in `tests/gasolina_parity/initia_public_node/` are recorded from Initia mainnet.
- Round 2 M-08 (Canton provider health): Canton `rpc` entries are probed with `GET /v2/state/ledger-end` and the ledger's own OAuth2 token, as upstream ranks them. Without a probe every Canton ledger was reported unhealthy, a Canton-only roster was never ready, and the extra-context sender read was refused once startup seeded that rank. A Canton probe that cannot authenticate marks only Canton unhealthy.
- Update `quinn-proto` to 0.11.19, `rustls` to 0.23.46, `rustls-webpki` to 0.103.16 and `webpki-roots`/`webpki-root-certs` to 1.0.10 for RUSTSEC-2026-0338 to 0342, 0346 to 0349 and 0381 to 0383. Lockfile only; the `deny.toml` license exceptions follow the new root-certificate versions.

### Upgrade / Breaking

- Rust consumers must supply the effective receive version argument to `AppValidator::validate_payload_signed` / `RuntimeValidationChecks::validate_payload_signed`, implement the READ preflight contract, construct `SourceEvidence::Evm` or `SourceEvidence::Starknet`, and provide the new `ExecutionResources::parser` budget. No compatibility aliases are retained.
- Source-evidence encoding changes validation audit hashes; do not compare those hashes byte-for-byte with earlier versions. HTTP `{statusCode, body}` envelopes are unchanged.
- Admission metrics include `budget="parser"` in the existing metric families. Background RPC concurrency is capped at three so its work fits one parser slot and two queued registrations.
- Check the independent response-cost limits in `SECURITY.md` against provider workloads before rollout. Lambda extra-context work now shares parser admission: three active and two queued operations per target. Only remove `walletRestrictions` after explicitly accepting that this client does not enforce it.

## 2.6.2 - 2026-10-10

### Security

- Sui GraphQL event pagination checks every page for GraphQL `errors` (and a top-level `error`). A provider whose earlier page reports errors loses its vote, even when the last page is clean; before this change only the last page was checked, so events gathered after an erroring page could still vote. IotaL1 `iotax_queryEvents` pagination applies the same rule to a JSON-RPC `error` on any page.

## 2.6.1 - 2026-10-10

### Upgrade / Breaking

- The response from READ(`ReadV1002`) has the same `payload` as upstream (`app.ts:332`, `resolvedPayload || payload`). The resolved payload is hex without `0x`; if it is empty, the `message` from the request packet is returned unchanged. The signing input (`resolvedPayloadHash`) is unchanged.
- If the `ulnSendVersion` of the resolved `PacketSent` differs from the request, return 400 `resolved PacketSent ULN version <resolved> does not match requested ULN version <requested>` before signing. This response is newly produced for Aptos, Movement and Initia sources, where the event version is determined by `send_library`. Other families continue to return 400 `cannot find packet event …` as before.
- In Readiness, provider transport errors and JSON-RPC `error` envelopes do not vote in any chain family. For non-EVM families, 200 responses missing required fields or with values of the wrong type (for example, Aptos `version` and `block_height`) also do not vote; meaningful responses such as `result: null`, a pending transaction, and `NOT_FOUND` continue to vote as `Missing`. For EVM, a response without a `result` field does not vote, while a `null` receipt or a receipt with missing or changed binding fields continues to return 400 `source receipt binding changed`. If no EVM provider succeeds, the existing 500 `Transaction receipt or block not found for <tx>` is retained; other families return 500 `No block confirmation for chain <chain> quorum: …`. Local admission failures (overload, deadline, shutdown) continue to be reported as admission errors. This entry supersedes the Sui readiness description in 2.6.0 Upgrade and the EVM receipt RPC failure description in Security.
- Keys in `allOf`/`oneOf` in `quorum-strategy.json` may only be `internal`, `dedicated_external`, `shared_external` or `any`. Any other key causes startup to fail; refresh records `result="error"` and retains the previous configuration.
- If no wallet is assigned to a configured chain, startup fails and names the chain and the reason (no wallet defines that chain type, or `supportedChainNames` excludes it). A Mnemonic wallet is assigned to a chain only when its type is present in `byChainType`.
- The runtime stage of the container image contains no apt packages or `curl`. The CA bundle is copied from the builder whose digest is pinned. `HEALTHCHECK` runs `pillar healthcheck`, which exits 0 when `GET /ready` at `127.0.0.1:$SERVER_PORT` returns 200.
- `convert` in the `provider_config` example refuses to convert a legacy chain without `quorum`; the default strategy it generates is `{ "allOf": [{ "any": 2 }] }`.
- Empty strings for execution limits and durable audit environment variables (`PILLAR_*_CONCURRENCY`, `*_QUEUE_CAPACITY`, `PILLAR_ADMISSION_WAIT_MS`, `PILLAR_KMS_*`, `PILLAR_AUDIT_ENABLED`, `PILLAR_AUDIT_TIMEOUT_MS`, `PILLAR_AUDIT_MAX_ATTEMPTS`) use the defaults, as if unset.

### Security

- TON provider BoCs are read by a single parser. It first checks the header, root index, `has_idx` size and declared cell count (up to 65,536 for account storage and 8,192 for message and trace bodies, according to config param 43), checks the TON node cell-depth limit of 1,024 before creating cell objects, and calculates root hash and depth without panicking. The graph check expands child refs once per cell node. Event/packet decoding from storage and controller rejects exotic cells and nonzero level masks; the trace fingerprint accepts exotic bodies. A default receive config extracted from Uln storage is serialized as a `committableView` argument only when it has at most 2,048 unique cells; above that, it votes as unresolvable storage. A provider returning a malformed BoC loses only its own vote.
- TON message bits follow only the first ref chain, as in upstream `cellsToHex`.
- TON readiness counts confirmations from the masterchain seqno of the `PacketSent` transaction agreed on by the resolution quorum.
- Sui GraphQL and IotaL1 transaction reads do not let a response with a digest different from the requested digest vote.
- ULNv2 MPT proofs and EVM readiness are refused before sending an RPC when source evidence is absent. The MPT block lookup is `eth_getBlockByHash(hash, false)`.
- READ readiness takes a quorum on whether each provider's latest block meets the required height. A Timestamp marker must also match `blockConfirmation`; if no marker matches, return 400 `Missing resolved timestamp time marker for chainName <c> timestamp <t> and blockConfirmation <n>`. READ refusal messages include the observed block number, and a READ height quorum failure returns 500 `No READ block confirmation threshold for chain <c> quorum: …`.
- `ReadV1002` validation reads ReadLib1002's `getReadLibConfig(address,uint32)`, as upstream does, and does not sign if it reverts.
- A warning is logged on every load when a strategy chain/endpoint key does not match a configured provider, and chain names outside the roster are shown as `<unlisted chain>`. If a refresh changes the single-entity chain set from one nonempty set to another, it logs a warning with the chain names, and `pillar_provider_single_entity_chains` is updated at startup and on each accepted refresh.
- On Mainnet, provider URIs that are neither `https` nor literal loopback `http` produce a warning for each chain at startup. The startup report displays entity labels containing characters outside `[A-Za-z0-9._-]` as `<unlisted entity>`.
- The Mnemonic signer creates the BIP-39 parse and seed once per adapter, as needed for each seed type, and stores them in a `Zeroizing` buffer. An invalid BIP-39 mnemonic is rejected for both seed types. HMAC intermediates and the chain code are also `Zeroizing`, and the `zeroize` feature of `bip39` is enabled.
- Bearer tokens are compared by one constant-time function, without copying the token list for each request.
- S3/GCS provider config reads have a 30-second limit at both startup and refresh. After a TCP accept error, the server waits 100 ms and accepts again.

### Fixes

- `ReadV1002` validation does not call `getUlnConfig`, which ReadLib1002 does not have.
- TON destination packet messages are split into 1016-bit byte-aligned cells, as in upstream 1.2.66 `hexToCells`. This determines the packet hash and signing target for messages longer than 127 bytes.
- Sui event reads fetch every page in forward order using `first: 50` and a cursor (up to 1,024 events per transaction); IotaL1 `iotax_queryEvents` also follows pages in ascending order. Both paths have a cumulative response limit of 16 MiB.
- Stellar `getTransaction` quorum compares `status`, `ledger`, `envelopeXdr` and contract event XDR. The ScVal parser follows the lengths of every Stellar XDR variant and limits depth. The Stellar builder accepts a `G…` account and a `C…` contract `dvnAddress`.
- Solana source `PacketSent` `options` are decoded for every request without a READ field, like the upstream Solana decoder; if they cannot be decoded, return 500 `Solana options decode error: …`. For Extra-context requests, `options` is this relayer options object, and EVM source `onChainEvent.blockHash`/`blockNumber` are resolution evidence values.
- When finalized is behind the receipt on `polygon`/`tron`, the confirmation message is `-1`, as upstream does. EVM readiness reports negative confirmations as 0.
- When the connection lifetime reaches 300 seconds, the in-progress response is sent to completion with `Connection: close`. The absolute IO limit is 300 seconds + 10 seconds for headers + 58 seconds for the request.
- The `MNEMONIC` signer's AWS Secrets Manager region is selected in this order: `LAYERZERO_CDK_DEPLOY_REGION`, then the AWS SDK default region chain, then `us-east-1`.
- Durable audit readiness probe results are reused for 250 ms; probes waiting for a probe lane use this result too.
- The HELP for `pillar_background_task_heartbeat_age_seconds` means seconds since the loop last recorded a heartbeat.
- Overflow in the ULNv2 refresh log search range calculation is treated as an error.

### Build

- The CI container job runs after the `build`, `supply-chain` and `generated-config` jobs pass; on push (main, `v*` tag), it attaches a GitHub build provenance attestation to the saved image tar. `PILLAR_IMAGE_VERSION` for a tag build is the tag name. Node 22 is installed with SHA-pinned `actions/setup-node`.
- Generated table headers record `// Body sha256: <hex>`, and `scripts/check-generated-config-integrity.mjs` recalculates the row count and body digest. The generator and checker share `scripts/generated-body-digest.mjs`.
- Added the `pillar healthcheck` subcommand.

### Operator action

- Replace probes or operational commands that used the image's `curl` with a `GET /ready` httpGet probe or `pillar healthcheck`.
- Before deployment, check strategy categories with `cargo run -p pillar-config --example provider_config -- validate …`, and check the strategy-key and Mainnet non-HTTPS warnings in the startup log.
- Alert on `pillar_provider_single_entity_chains > 0`.
- READ clients must accept `payload` without `0x`. Extra-context policies receive EVM `onChainEvent.blockHash`/`blockNumber` values and a Solana `options` object.
- Alerts or parsers that depend on Readiness and READ 500 bodies must also handle `No block confirmation for chain … quorum` and `No READ block confirmation threshold for chain … quorum`.
- Each time a provider fails in a quorum call, it logs ERROR `provider quorum vote error: …` (excluding the URL). Set log-based alert thresholds accordingly.
- If durable audit is enabled, resending the same packet also uses attempt quota, so put authentication or an edge rate limit on the signing route.

### Audit

- Round-by-round items, actions and verification results from the full review on 2026-10-09 are in §16 of AUDIT.md (private archive).
- `vec-c` in `ton_dvn_verify.json` follows the 1016-bit splitting of 1.2.66 `hexToCells`; the value is calculated by this repository's builder.
- Durable audit quota retains the documented per-attempt approach.
- The executable code in this release is the same as `b7ecb00`. The release commit changes only the workspace version and the workspace entries in `Cargo.lock` from 2.6.0 to 2.6.1. When upgrading from 2.6.0, first apply the `Upgrade / Breaking` and `Operator action` sections above. Verification records are in §16 of AUDIT.md (private archive).

## 2.6.0 - 2026-10-09

### Upgrade / Breaking

- The `chains.sui.rpc` provider URI for Sui must be a GraphQL endpoint. Any JSON-RPC URL left in the pool is treated as a failed provider. It does not vote in event and object reads, and is recorded as Missing, like other unavailable providers, in readiness and timestamp checks. The Sui `response` value in `/provider-health` changes from string to number.

### Security

- Unknown v1 chain ids in `POST /` are rejected with HTTP 400 before provider RPC. The message remains upstream's `Invariant failed: Invalid endpointId: <n>`. Previously, the same message was returned with 500. This difference from upstream is intentional.
- If this deployment cannot resolve the destination EID of a trusted PacketSent during a source-event scan, it skips the event as a non-match. A later event in the same tx can resolve if it matches the request. Move, Sui, IotaL1, Starknet and Stellar consult the legacy table after the chain-name map; upstream returns 500 with `Invariant failed: Invalid endpointId` in this case. EVM, Solana and TON continue to use only the map, as before. Signing remains possible only for an event that exactly matches the requested identity.
- If the Source EID is absent from the map or a Move/Sui event has a different source chain, the existing `Internal` error is retained, but returned only when no event matches. For EVM, this case previously produced a 400 miss and now produces 500. EVM `ReadV1002` applies the same rule to the emitting chain after an endpoint flip.
- Move, Sui, IotaL1, Starknet and Stellar retain the upstream order of converting every event before matching. A conversion error in a later event also fails the entire read. Legacy cross-stage destination resolution is also retained for Starknet, Stellar and Move.
- MESSAGE readiness for `polygon` and `tron` checks both the requested confirmation count and the finalized head. The canonical header number and hash at the receipt height must also match the receipt. This binding is stricter than the reference. The policy for other EVM chains and `amoy` is unchanged.
- EVM receipt quorum normalizes only the receipt and log fields used for signing. Additional metadata such as `l1Fee` does not split the vote. A mismatch between receipt and log transaction/block identity, or a duplicate log index, is rejected. An omitted `removed` is normalized to false. True, null and invalid types are rejected. Transaction hashes compare as the same value with optional `0x` prefixes and regardless of case. Readiness and ULNv2 MPT rereads are re-bound to the packet log contents and block from resolution.
- READ validates DATA, and an empty call reads code at the same URL, headers and EIP-1898 pin. Only exact 0x code is NoCode; 0x00/0x6000 are normal empty returns. Semantic fingerprints for Data/NoCode/ExecutionRevert go through the existing category/entity quorum. Only a unique quorum for NoCode or execution revert adds code=UNRESOLVABLE_COMMAND, retryable=false to the existing HTTP 400 statusCode/body, and does not enter the sign stage. A single negative, timeout, transport error, malformed DATA or ordinary RPC error is not a global domain refusal, and two compatible quorums fail closed. Only the combination of numeric revert code 3 or numeric -32000 and a case-insensitive matching execution reverted message is classified; provided DATA is validated and normalized. Absent/empty revert DATA is compared with the same meaning: no returned bytes.
- Extra-context HTTP and Lambda pass through the existing typed `signingContext`. Strict-schema policy consumers must allow the new field. Behavior is unchanged for an unset policy and a strict boolean-true gate.
- Ethereum-style signature conversion rejects recovery ID 2/3 for every ECDSA signer. The existing low-S normalization order and non-EVM raw recovery ID format are retained. Since rejection occurs after the KMS call, this change does not prevent the cloud signing call itself.
- Sui reads use GraphQL because fullnode JSON-RPC is deprecated. This is an intentional difference because upstream gasolina still uses `sui_*`/`suix_*` JSON-RPC. Payload validation directly calls GraphQL `simulateTransaction`. The server did not validate shared object `version` values in the Mainnet capture. `iotal1` retains `iota_*` JSON-RPC.
- The TON-only HTTP JSON decoder applies the existing 4 MiB response limit and 512-level JSON container nesting limit. Trace conversion rejects duplicate transaction hashes, invalid topology, more than 512 nodes and post-conversion depth over 512 containers before assembly. It projects only the scalar fields needed for signing and confirmation. It assembles Objects and Arrays directly, removing subtree reserialization. Omitted leaf children are treated as empty arrays. This normalization intentionally differs from the upstream quorum function, which rejects missing children. The original JSON is traversed and released iteratively. JSON nesting and trace node count are different units.
- If the ABI offset or length of an EVM PacketSent log is `2^64-1`, the decoder previously panicked on integer overflow. It now returns an `Internal` error like other malformed logs, and the resolver skips that log. Previously, if any source-chain contract emitted such a log in the same tx as a valid send, resolution of that tx always stopped. The error text is unchanged.
- If RPC fails while EVM readiness rereads a receipt, that provider is recorded as `Missing`, and the response is the same upstream 500 `Transaction receipt or block not found for <tx>` (previous response: 400 `source receipt binding changed: <error>`). Binding changes such as a `null` receipt, a different block or a missing log remain 400 `source receipt binding changed`. No signature is produced in either case.

### Build

- Pin every GitHub Action in CI to a commit SHA. Versions of `cargo-audit`, `cargo-deny` and `cargo-cyclonedx` are also pinned. The supply-chain job also uses Rust 1.98.1.
- Pin the container builder to the `rust:1.98.1-bookworm` digest. The shipped binary is built with the compiler tested by CI. The previous builder was Rust 1.97.1.

### Operator action

- KMS key rotation takes effect by restarting replicas. AWS ECDSA, Azure and GCP signers use the key identity first observed for the lifetime of the process. The procedure and identity comparison conditions are in [SECURITY](SECURITY.md#operator-responsibilities).

### Audit

- In the read-only lookup on 2026-10-08, the public key of an immutable Azure key version matched the 64-byte `X||Y` public key in the production Pillar/Solana DVN config, and config slot `454395711` was confirmed. This entry records a public-key observation; deployed program/source correspondence and live Azure KMS and on-chain signature acceptance conditions are separately stated in [SECURITY](SECURITY.md#where-responses-still-differ-from-upstream).
- TON HTTP validation handled synthetic JSON depths 266 and 512 and rejected 513. Release lifecycle validation confirmed topology, early quorum return and release on cancellation. The scope of the synthetic fixture results and replay of the original 266-depth response is distinguished in §13 of AUDIT.md (private archive).
- READ HTTP E2E reads the Prometheus `_count` number for the exact stage/source/destination/status tuple. It calculates duplicate observations of the same series exactly. Test artifact schema 3 records stage observation counts using `sign_stage_observation_count` and tuple-specific `stage_observations`.
- The reproduction procedure in the Gasolina parity README copies to absolute `$PILLAR` and `$UPSTREAM` paths and runs `cargo test` from `$PILLAR`. The previous procedure failed because it copied a relative Pillar path inside the upstream checkout. The unsupported explanation in the Canton emitter section was changed to match the current README/SECURITY references and fixture evidence scope. AUDIT §13 states that revert code 3 has no message condition.
- Added tests for items found in the 2026-10-09 client review: quorum acceptance of receipts with different provider `l1Fee` values, rejection of PacketSent data mismatches, acceptance of omitted `removed` and rejection of `null`/non-boolean values, 400 for mapped srcEid and 500 for unmapped srcEid, `signingContext` in the Lambda policy payload, omission of only `hashLookup` for an empty `dvnAddress`, and whether two URIs for one entity count as one vote in READ and Sui. Records are in §15 of AUDIT.md (private archive) and retest-2.6.0.md (private archive).
- The executable code in this release is the same as `b7fc3ab` (`ghcr.io/fp-validated/pillar-dvn-client:ci-b7fc3ab41fec-r37903096415-a1`). The release commit changes only the workspace version and the workspace entries in `Cargo.lock` from 2.5.0 to 2.6.0. It is a minor rather than patch release because it includes `Upgrade / Breaking` changes and HTTP status changes. Verification and deployment records are in §15 of AUDIT.md (private archive).

## 2.5.0 - 2026-10-06

### Scope

- Parity target is `gasolina-audit` 1.2.66, identified by its manifest (sha256 `8ad87eb6…`, 2754 files), every supported chain included. Stellar and Canton are in scope; the 2026-10-04 Stellar exclusion is withdrawn.

### Audit

- Add `AUDIT.md`: threat model, trust boundaries, reproduction steps, evidence classes, opt-in PostgreSQL, TLS and Canton E2E instructions, and the inputs this repository cannot supply.
- `AUDIT.md` section 10 records this release's checks: locally 954 passed, 0 failed and 15 ignored before the CI fixes; the 11 opt-in PostgreSQL and 2 opt-in TLS E2Es passed against disposable local servers; the Canton live test did not run, for lack of a ledger and its inputs. The first CI run of the commits that fix the public audit findings below failed on a Rust 1.98.1 clippy lint in `pillar-client`; that fix replaces `chunks_exact(2)` with `as_chunks::<2>()` and leaves behavior unchanged. The second CI run failed because a queued audit readiness probe could dial after its budget had run out; that fix is in the readiness bullet below.
- Add `scripts/build-acceptance-matrix.mjs` and its output under `audit/acceptance/` (1696 rows over the ACTIVE capability table), regenerated from committed inputs only and checked in CI.
- Example provider configurations use reserved `.example` hosts.

### Security

- Return HTTP 400 for a trusted `PacketSent` identity mismatch with the existing `cannot find packet event for srcTxHash ... on pathway ...` envelope, using typed `BadRequest` classification so unrelated provider/internal failures stay 500.
- Bind each EVM source `PacketSent` to the one contract that emits its event interface, with the ULN version taken from that pairing alone: EndpointV2 `PacketSent(bytes,bytes,address)` from EndpointV2 only, versioned by its `sendLibrary` (SendUln302 → V302, ReadLib1002 → ReadV1002); SendUln301 `PacketSent` from SendUln301 only (V301); UltraLightNodeV2 `Packet` from UltraLightNodeV2 only (V2). Previously any of EndpointV2, SendUln302, SendUln301 and UltraLightNodeV2 could emit any of the three topics, and an EndpointV2 event naming a V1-side library took that library's version. Upstream selects the emitter by requested version (`lz-v2-sdk/src/endpoint/evm/index.ts:172-179,668-677`; `lz-v1-sdk/src/evm/index.ts:930-945`). A refused event is skipped like any other non-matching log, so the request ends in the existing 400 `cannot find packet event ...` without signing; correctly emitted events resolve as before. Pillar still does not accept a receive library as an EndpointV2 `sendLibrary`, which upstream's `getUlnVersionFromAddress` would.
- Resolve Aptos ULN301 (`V301`) source sends. Their `0x844bec…::sending::PacketSent` event was rejected by the endpoint-only event matcher, and the V1 endpoint ids they carry (Aptos 108 mainnet, 10108 testnet) mapped to no chain; verified on a recorded mainnet send (version 7469155248) against upstream's own extractor. Each Aptos event type is now bound to its emitter: `channels::PacketSent` from EndpointV2 (V302), `sending::PacketSent` from the Aptos V1 ULN301 module (V301). The same id table names destinations, so an EVM `V301` send to Aptos (destination id 108/10108), refused before for the same unmapped id, now reaches the builder; its call data equals upstream's own builder output on mainnet and testnet (hashCallData, Aptos V1 ULN301 target, vId 108/10108), checked synthetically, not on recorded traffic.
- Validate an EVM `V301` send to Aptos through the production validator instead of refusing it whenever `dvnAddress` was supplied. The already-signed check follows upstream's `getUlnReceiveDetails` → `getDstUlnConfig` → `hasPayloadSigned` (`uln/move/index.ts:137-194`, `uln/aptos/index.ts:270-465`): the receiver's EndpointV1 receive library must be ULN301 `(2, 0)`; the receive config, this DVN's confirmations and the ULN301 view's `verifiable` state are read. `verifiable` returns a `u8`, not a boolean: the deployed `layerzero_view_uln301::uln_301` source emits `0` (VERIFYING), `1` (VERIFIABLE) and `2` (VERIFIED), while upstream's adapter passes `Number(result)` to `mapVerificationState` (`common-model/src/v2/lzMessage.ts:129-148`), which also names `3` and `4` and throws on anything else. Here `2` is signed; `0` is upgraded to signed when the receiver's inbound nonce already covers the packet or the V1 channel stores a payload hash for it, an HTTP 404 meaning none is stored; `1`, `3` and `4` are not signed; any other number, a negative or non-numeric value, a boolean, `null` or a missing element costs that provider its vote. The V1 accounts come from the lockfile-pinned `@layerzerolabs/lz-aptos-sdk-v1@3.0.168` constants. Upstream's own chain, run offline over eleven scenarios on each of mainnet and testnet with EndpointV1 source ids 101/10161 and node-shaped answers (`tests/gasolina_parity/aptos_v301_payload_signed.json`), issues the same reads with the same argument values and reaches the same verdict as `/v2/resolve-and-sign` here; a receive library other than ULN301 is a 400 here, where upstream throws `Unsupported ULN version`. Responses recorded from the public Aptos fullnodes for real V1 receivers (`tests/gasolina_parity/aptos_public_node/`) replay through the same path to the expected verdicts; their `verifiable` and confirmation answers are for a synthetic packet header, so verification-state parity on a delivered network packet is not established.
- Aptos `V301` `verifiable` values that are a boolean, `null`, an empty string or a non-decimal string cost that provider its vote. This is an intentional stricter divergence: upstream's `Number(result)` (`uln/aptos/index.ts:343`) would coerce `true` to `1` and `false`, `null` and `""` to `0` (VERIFYING).
- Read the receiver's EndpointV2 receive library before the receive config on Aptos, Initia and Movement `V302` payload-signed validation, as upstream's `App.validatePayloadSigned` does through `getUlnReceiveVersion` (`app.ts:409-411`, `uln/move/index.ts:137-181`): `endpoint::get_effective_receive_library(receiver padded to 32 bytes, srcEid)` with types `address, u32`. The read was missing. A failed or aborted lookup, for example the Move abort `EUNREGISTERED_OAPP` recorded from the public Aptos fullnode for an unregistered receiver, costs that provider its vote, so a single-provider request is refused before any signature; the returned library address is part of the quorum vote. Refusing an empty or non-address result is stricter than upstream, which throws only on a falsy result and otherwise ignores the address.
- Send Aptos and Movement Move view arguments with the JSON type the fullnode requires: `u8`/`u16`/`u32` as numbers, `u64`/`u128` as decimal strings. Every Aptos and Movement payload-signed read sent its integers as strings, which the public fullnodes reject with HTTP 400 (`expect integer<u8>` / `integer<u32>`, recorded on `api.mainnet.aptoslabs.com`, `api.testnet.aptoslabs.com`, `mainnet.movementnetwork.xyz` and `testnet.movementnetwork.xyz`), so a request with a `dvnAddress` to those destinations could not be validated on either the `V302` `endpoint::get_config` or the `V301` `endpoint_view::get_config` path. Upstream's `AptosMultiProvider` sends the same values BCS-encoded (`multiprovider/src/aptos.ts:337-352`); its requests, captured from the real SDK over a loopback replay at the `getDstUlnConfig`/`hasPayloadSigned` level, carry the same argument values and types as this service's, which is semantic and not byte equality. That capture has no `V302` receive-library read, so the new lookup is checked for order, module and arguments but not against upstream bytes. The `V302` `uln_302::verifiable` state is held to upstream's `0`-`4` range and an empty confirmations result is not a confirmation, as in upstream's `length > 0` check. Aptos and Movement are not in the deployed mainnet roster.
- Resolve Aptos ULN `V2` (LayerZero V1) source sends as upstream does: the transaction at the ledger version `srcTxHash` names, each `packet_event::OutboundEvent` of the V1 LayerZero account decoded (Aptos V1 packet layout, source chain id held to Aptos's EndpointV1 id, `potential attack` otherwise), its block read for the event's block hash and height, and readiness counted from that block by version. The V2 builder hashes a feather proof over the Aptos packet encoding (`bytes32(emitter) ‖ packet`, keccak) and answers any other inbound proof type with upstream's `Unknown proof type`. Upstream's own `getLZSentEventFromSrcTxHash`, `getDerivedHash` and `buildULNV2VerifyPayload` over the packet from its own tests replay here: same reads, event, feather hash and signed hash call data, and the same refusals (`tests/gasolina_parity/aptos_v1_source.json`, 8 scenarios; the transaction wrapper is synthetic). Refuse, with HTTP 400 and before any provider call, an Initia/Movement `V301` source (neither chain has an EndpointV1 id, so no V301 packet can name it).
- Re-read a ULNv2-sent event before rebuilding it for a migrated (V301/V302) receive library, as upstream's `hashCallDataBuilder/ulnV3.ts:54-61` does through `lzSdk.getLZSentEvent`. EVM sources re-read the receipt and take the `RelayerParams` nearest below the matching `Packet` (`defaultAdapterParams(dstEid, proofType)` when the params are `0x`); if those cannot be decoded, the ULNv2 `Packet` logs within half the source's `maxEthGetLogsBlockRange` of the send's block are searched, a reorg having moved it, and the event found there is the one signed for. Aptos sources re-read the transaction and take the adapter params of `executor_v2::ExecutorRequested` or `executor_v1::RequestEvent` for the send's guid, the executor's table default when `0x`. Upstream's outcomes are kept: a send that cannot be refreshed is its 400 `Could not refresh V1 sent event for srcTxHash … on pathway … (possible reorg)`; receipt, log, transaction and resource read failures and Aptos's `invalid adapter params` propagate. The rebuilt event now carries upstream's relayer `options` (`lzReceive.gas` from the adapter params, default `200000`, value `0`, ordered) and `payload` in the extra-context body; neither reaches the DVN hash. The block ranges are generated from upstream's chain metadata (`scripts/generate-chain-metadata-config.mjs`, 335 rows). Upstream's own `LZEvmSdk.getLZSentEvent`, `LZAptosSdk.getLZSentEvent` and `hydrateV1SentEventToV2` over scripted providers replay here, 14 EVM and 10 Aptos scenarios: same reads, order, outcome, gas and hydrated fields (`tests/gasolina_parity/v1_refresh.json`). Reads upstream sends to one provider (log search, default adapter params, Aptos resource and table) use this service's configured quorum.
- Decode EndpointV2-era `PacketSent` options as upstream does (`extractOptionsFromLZSentEvent`, lz-v2-utilities 3.0.168 `Options`): the resolved event, and so the extra-context body, carries upstream's relayer options (`lzReceive` gas/value and read `dataSize`, `ordered`, `nativeDrop` grouped by receiver, `compose` grouped by index) instead of the raw bytes, and an options field upstream cannot decode makes the packet unresolvable, as its swallowed extractor throw does (400 `cannot find packet event`). A ULNv2 `Packet` no longer reports an `options` key, which upstream's V1 event lacks. Upstream's own extractor over 32 vectors replays here (`tests/gasolina_parity/evm_options.json`).
- Resolve Aptos and Movement EndpointV2-era sends as upstream's `EndpointV2AptosSdk.getLZSentEvent` does (`lz-v2-sdk/src/endpoint/aptos/index.ts:182-256`, `decoders/index.ts:56-148`): the requested version picks the event token, every event of it is extracted before any is matched, and a malformed one fails the read with upstream's 500 text (`Both encoded_packet and packet are undefined in the event`, ethers' `invalid BigNumber string` for empty V302 options); the version is `V302` only when `send_library` is present, and the match is upstream's `lzMessageIdMatches` plus the destination chain name, which this service keeps because the signer, expiration check and duplicate query follow the requested name. Options are decoded into relayer options (a V301 `0x` is `{}`), the send library is rendered padded and lowercase, a V301 send names the Aptos V1 ULN301 as its library, and its options gain the executor's adapter params (`executor_v2::ExecutorRequested` first, then `executor_v1::RequestEvent`): gas added, and a type-2 native drop of the destination's address size and non-zero amount put before the event's own drops. An unknown destination eid is upstream's `Invariant failed: Invalid endpointId: <n>`. Replayed against upstream on 36 scenarios (`tests/gasolina_parity/move_source_events.json`); the 8 Movement V301 ones stay refused before any read, deliberately stricter, since Movement has no V301 capability.
- Resolve Sui and IotaL1 sends, which could not resolve before: the endpoint emits `<package>::messaging_channel::PacketSentEvent` (`sui-contracts/src/accountResources.ts:38,55`) and only `…::PacketSent` was accepted. Events now go through upstream's `EndpointV2SuiSdk.getLZSentEvent` path (`lz-v2-sdk/src/endpoint/sui/index.ts:197-257`): exact event type and truthy `parsedJson`, `Packet sent event not found or not valid` when none remains, the Aptos-family extractor with byte fields read as `Uint8Array.from` does, decoded relayer options, and the version from `send_library`. Replayed against upstream on 42 scenarios (`tests/gasolina_parity/sui_source_events.json`), 34 equal; 8 stay stricter: the resolved version must equal the requested one, as the call data is built for the requested version (upstream matches the identity alone), and a packet must be version 1.
- Resolve Starknet sends as upstream's `EndpointV2StarknetSdk.getLZSentEvent` does (`lz-v2-sdk/src/endpoint/starknet/index.ts:180-212`, `starknet/decoders/index.ts:52-120`): events are selected by exact `from_address` and `keys[0]` strings, every one is parsed before any is matched and a malformed one fails the read with starknet.js's `Unexpected end of response`, options are decoded into relayer options (drops to one receiver summed), `sendLibrary` is the felt in decimal as upstream renders it, and an unknown eid is `Invariant failed: Invalid endpointId: <n>`. Replayed against upstream on 21 scenarios (`tests/gasolina_parity/starknet_source_events.json`), 20 equal; a `V301` request for the always-`V302` packet stays refused, since the call data is built for the requested version.
- Resolve Stellar sends, which could not resolve before. The `ContractEvent` reader accepted only event type 0, which is `SYSTEM` (`CONTRACT` is 1), and read the presence flag of an `SCV_MAP`/`SCV_VEC` optional pointer as the item count, so no event the endpoint emits could be decoded; an account `ScAddress` now also reads its `PublicKey` tag. Found by replaying events encoded by `@stellar/stellar-sdk` itself. Resolution then follows upstream's `EndpointV2StellarSdk.getLZSentEvent` (`lz-v2-sdk/src/endpoint/stellar/index.ts:239-275`, `stellar/decoders/index.ts:173-197`): every `packet_sent` event of the endpoint is extracted before any is matched, a missing field fails the read with upstream's `Cannot read properties of undefined (reading 'toString')`, options are decoded into relayer options, a missing `send_library` leaves `sendLibrary` out, and an unknown eid is `Invariant failed: Invalid endpointId: <n>`. Replayed against upstream on 20 scenarios (`tests/gasolina_parity/stellar_source_events.json`), 18 equal; stricter on purpose: a `V301` request for the always-`V302` packet, and a host `SYSTEM` event, which upstream accepts.
- Match Aptos-family `PacketSent` event types as upstream's `getSafeEventToken` does (`common-aptos/src/layerzero-v2/events.ts:46-78`, `common-initia/src/events.ts:40-92`): the first three `::` parts, the account padded, all lowercased, and Aptos `data` truthy. Initia now expects upstream's token `<endpoint>::channels::PacketSent`; it expected `<endpoint>::endpoint_v2::channels::PacketSent`, a form upstream never matches, which Aptos also accepted until now. An Initia `data` attribute that is not JSON fails the read (upstream's text is V8's `JSON.parse` message, not reproduced), and a V301-labelled Initia event takes upstream's update path, failing on `BigInt(txhash)` as it does. Replayed against upstream on 17 Initia scenarios (`tests/gasolina_parity/initia_source_events.json`), 15 equal; a `V301` request stays refused before any read (no Initia V301 capability).
- Sign an EVM-sent ULN V2 packet to an Aptos receiver still on ULN V2 as upstream does (A3, bounded). The EVM ULN V2 `Packet` decoder read every destination address as 20 bytes, so an EVM→Aptos V2 send could not be resolved at all; it now sizes it as upstream's `decodeRawPayloadV2` does (`getAddressSizeInBytes(getChainName(dstChainId))`, 20 when unknown). A V2 send to `aptos` is routed by `endpoint_view::get_receive_msglib` as upstream's `getUlnReceiveDetails` routes it (`(2, 0)` is ULN301, otherwise ULN V2), and with `skipVId` the Aptos builder signs `hashPropose(sha3_256(packet), confirmations, expiration)` for the V1 oracle. Served only on the v2 route, for the two pinned oracles with the packet naming that oracle's EndpointV1 id, a 32-byte receiver and a 20-byte EVM sender; every other `skipVId` request keeps the 400, now also enforced in the builders. Upstream's own routing, feather proof (utils version 2 is the bare packet), vId, builder and signer adapter are replayed through the production HTTP path (`tests/gasolina_parity/aptos_ulnv2_destination.json`): 5 routing rows and 6 payload rows equal, signatures byte for byte. The digest layout agrees with a static decoding of the deployed oracle module; on-chain acceptance is not observed.
- Answer the Solana signer address as upstream 1.2.66 does for a mnemonic, AWS or GCP key: `base58` of the first 32 bytes of the 65-byte SEC1 `04 || X || Y` key (`gasolina-signer-adapter/src/solana/index.ts:9-11`), a bare `X || Y` being given its prefix first; `/signer-info.publicKey` is `X || Y` for every signer kind. This is a response representation only: the DVN verifies the 64-byte `X || Y`, signature bytes are unchanged, and a key of any other shape is refused. An Azure key keeps `base58(X)`, the key registered for the mainnet DVN at offset 17 of `EqkXVEeapm7JqrS1W3AGeN5ZwCRLDUHtr1XY9TuVr4rD` (`EboBSUoo…`), as fixed in `ded0f97`; upstream 1.2.66 has no Azure adapter, so no parity rule applies to it. Both `/signer-info.address` and the signing response's `address` follow this.
- Resolve TON source sends, which could not resolve before. Three defects, all found by replaying a recorded mainnet send (tx `0xec1bd845…`) against upstream's own event: the trace was requested as `{v3}/traces/{hash}`, which toncenter answers with HTTP 500 (now `/events?tx_hash=`, then `/traces?tx_hash=`, then `/transactionTrace?hash=`, as upstream `TonClient3.getTransactionTrace`, for source resolution, block confirmations and extra-context sender alike); class data cells were read one reference too early; and the event topic was compared against the opcode. Acceptance now follows upstream `getLzSentEventFilter`/`isEventValid`: event opcode on the message, `Channel::event::PACKET_SENT` subtopic, sender equal to the Channel address derived from the event's initial storage and owned by the controller, and that Channel's path equal to the packet's.
- Count TON trace quorum votes on upstream's message projection (`tonTransactionTraceMessagesQuorumFn`, `multiprovider/src/ton.ts:40-54`) instead of the whole serialized trace. Each node's inbound message, in pre-order, is reduced to destination, masterchain block seqno, body, bounced, source, hash, event subtopic and opcode topic and folded through `hashFields`. Providers that differ only in fees, state hashes, finality labels or number-vs-string seqno rendering now agree; one that differs in any projected field casts a different vote. A provider whose trace cannot be projected - a body whose BOC checksum fails, a node without `transaction` or `children`, an inbound message without `message_content.body`, or a transaction with no `in_msg` key - casts no vote, as upstream's projection throws there (`common-ton/src/events.ts:111-165`, `common-ton/src/utils.ts:81-93`) and its quorum drops that provider (`common-utils/src/multiFallbackQuorum.ts:243-263`); an explicit `in_msg: null` is skipped, as upstream's `message !== null` does. Every fingerprint or refusal is checked against upstream's own output over the recorded mainnet trace and 20 variants of it (`tests/gasolina_parity/source_replay/ton-trace-quorum.json`). The extra-context TON sender read uses the same projection, as upstream `RpcSdk.getFromAddress` does.
- Add KMS per-lane/resource-string headroom through `PILLAR_KMS_CHAIN_KEY_CONCURRENCY`; the default reduces a single saturated source's maximum occupancy of one resource string from four permits to three with default caps. The limit is process-local and keyed by supplied resource strings, not a physical-key, remote-quota or fleet-wide guarantee; throughput impact is unmeasured. It only acts when a source already holds three concurrent signatures on one key; below that, request results are unchanged.
- Bound shutdown by one grace deadline with an initial endpoint-withdrawal interval, `PILLAR_SHUTDOWN_WITHDRAWAL_SECONDS` (default `min(5s, grace/5)`, carved out of `PILLAR_SHUTDOWN_GRACE_SECONDS`): new signing is rejected and readiness goes 503 from the signal, the listener keeps accepting until the interval ends, draining responses carry `Connection: close`, and remaining connections are cancelled at grace expiry. Nothing changes before the shutdown signal.
- Refuse (500) a resolved `PacketSent` whose destination differs from the requested one before any validation, digest or signature, because the builder follows the resolved destination and the wallets the requested one. The production resolver already requires the two to match, so responses are unchanged.
- Route a `V2`-sent message by its destination receiver's current receive library, as `gasolina-audit` 1.2.66 does (`app.ts:222-342`). The library is read over the requested pathway by exact provider quorum (library address included) before resolution. ReceiveUln301/ULN302 selects the V3 builder over the packet rebuilt with its computed `GUID.generate` guid; every other recognised library (UltraLightNodeV2, V300, ReadLib1002, SimpleMessageLib on sandbox/localnet) keeps the V2 builder. An unknown library is upstream's 500 `Unsupported ULN version: undefined`, a library the endpoint rejects its 500 `Invalid ULN version for lib: <EIP-55 address>`, a provider disagreement a 500, and nothing is resolved, validated, built or signed in those cases. The message-hash check runs first, then readiness, expiration and the already-signed check concurrently, so the first to fail in time answers, as upstream's `Promise.all` does. Previously a migrated receiver got ULNv2 `updateHash` call data targeting UltraLightNodeV2, which ReceiveUln301 cannot accept.
- Stellar destinations sign against upstream 1.2.66's generation-two contracts (ULN302 `CCV4HEII…`/`CCMLPCAW…`, EndpointV2 `CCQLLRE5…`/`CALTBA5S…`), and the already-signed check is upstream's `hasPayloadSigned` over Soroban `simulateTransaction` (receive library, its validity, effective ULN config, confirmations, `verifiable`), quorum-checked. Encodings follow stellar-sdk 16.0.1 (`tests/gasolina_parity/stellar_payload_signed.json`), because upstream's own Stellar bindings are not generated in the snapshot. The rollout gate is removed; a disagreement between the pinned and published ULN302 still refuses per request.
- Canton destinations build and sign ULN302 verifies with upstream's `STATIC_VE3_CONTRACT_ADDRESSES.uln302` and raw-key signer identity (`tests/gasolina_parity/canton_sign.json`); V2 and Read are upstream's `Canton only supports ULN V302`. Canton sources resolve, and Canton readiness and already-signed are checked, through the LayerZero sequencer named by the chain's new `sequencer` provider entry, as upstream does: signed `/scan` and `/vapp` reads verified against the entry's secp256k1 committee (`sequencer-validators`, `sequencer-quorum`), or unverified when it names none. Upstream's own run of that path — provider construction, committee verification, `getLZSentEvent`, `getBlockConfirmations`, `getDstUlnConfig` + `hasPayloadSigned` — replays here exchange for exchange over 55 scenarios (`tests/gasolina_parity/canton_sequencer.json`). The extra-context sender of a Canton source is read as the published `@layerzerolabs/common-canton` 1.2.66 reads it: the JSON Ledger API base is the `rpc` URI without its Canton parameters, each `act-as` party in turn gets a quorum `POST {base}/v2/updates/update-by-id` (wildcard filter, `TRANSACTION_SHAPE_LEDGER_EFFECTS`) with `Authorization: Bearer <token>`, and the first truthy exercise `choiceArgument.sender` or create `createArgument.sender` is the sender, else `''`. The token is upstream's OAuth2 client-credentials grant (`token-url`, `client-id`, `client-secret` or `CANTON_CLIENT_SECRET`, optional `scope`/`audience`; form-encoded; cached in memory until `expires_in - 60` s; one provider per `rpc` entry, built on first use). Without that configuration the read refuses (500) before any request, and it always refuses on `sandbox`/`localnet`, where upstream self-signs an admin JWT. Only a synthetic ledger, identity provider and token test it. A base that keeps a query or fragment, a non-string truthy sender, and a token response without `access_token` are refused where upstream would proceed.
- Canton addresses render as 32-byte hex, as upstream's `getAddressEncodedByChain` does; they were rendered as 20-byte EVM addresses, so no packet to a Canton receiver could match its request.
- A `V2` message to Aptos, Initia or Movement with a vId is upstream's 500 `VId is not supported on aptos yet` instead of a 400 of this service's own.
- The already-signed 400 names the message as upstream does, `JSON.stringify` of the resolved event's `lzMessageId` (`srcEid`, `srcChainName`, `dstEid`, `dstChainName`, then each address in its chain's rendering). It was serde's rendering of the internal pathway: chain names first and padded `bytes32` addresses. Found by the new production differential: for each of the 16 recorded pathways, upstream's own `startServer` in front of its real App and this service's router, both in production `debugMode: false`, answer the signing request and its three refusals (untrusted emitter, already signed, unavailable chain) with equal status and envelope (`tests/gasolina_parity/historical_smoke.json`, `http`).
- A ULNv2 `Packet` no longer carries a synthetic all-zero guid. That guid sent every `V2` request through the guid-keyed EVM already-signed check, which refused any receiver still on UltraLightNodeV2 with `receives on a library this service cannot validate`. Such requests now skip that check, as upstream does for V1 events, and are signed with the V2 builder. No already-signed refusal exists on that path, even with a `dvnAddress`.
- Refuse (400) a ULNv2 feather proof whose destination proof library reports a `getUtilsVersion()` other than 1, before anything is built or signed. Previously any value was signed with the version-1 layout; upstream signs the bare packet for 2 and throws otherwise. Every deployed `FPValidator` with published source reports 1, so responses for those are unchanged. The `inboundProofType` event-extra shortcut, which skipped the on-chain proof-library read and was set only by tests, is removed.
- Durable audit (default off) builds its TLS connector with the ring provider named explicitly. It called `rustls::ClientConfig::builder()`, which panics in this dependency graph (`audit_tls_connector_builds_where_the_process_default_provider_panics`), so a remote audit database could not be reached. Certificates are still verified against WebPKI roots and the DSN host name, and a server that refuses TLS is not retried in plaintext.
- Durable audit sends plaintext only when `host` and every `hostaddr`, which tokio-postgres dials in place of `host`, are literal loopback addresses or a Unix socket. A loopback `host` with a remote `hostaddr` was accepted for plaintext.
- Durable audit readiness uses its own connection. A probe no longer holds or waits for the signing session; the whole probe (waiting, connecting and querying) shares one `PILLAR_AUDIT_TIMEOUT_MS` budget, a probe whose budget runs out while it waits does not dial, and a cancelled or timed-out probe drops its connection. With audit on, each process uses at most two database connections.
- Parse and validation errors no longer echo input. Wallet definitions, the AWS mnemonic secret, `providers-v2.json` and `quorum-strategy.json` report the position and schema-defined field names; unknown keys, entities, categories and unlisted chain or endpoint names are replaced by fixed labels, in startup errors and in refresh logs alike. Which configurations are accepted is unchanged.
- Count TON confirmations from the masterchain block of the `PacketSent` transaction itself, found by exact hash in the provider's trace, and refuse readiness when that transaction is absent. The count started at the trace root, which can be an earlier block and so overstated the depth. Upstream reads the trace root (`packages/sdks/rpc-sdk/src/ton/index.ts:175-187`); this is a deliberate fail-closed divergence.
- `pillar-client` orders EVM signatures by address bytes. String order put checksummed (mixed-case) addresses out of the ascending order EVM verifiers expect. `ReqwestPillarTransport`'s `Debug` output redacts header values; the headers are still sent. The server binary does not depend on `pillar-client`.

### Breaking

- Provider configuration is `providers-v2.json` plus `quorum-strategy.json` only, as in `gasolina-audit` `213cd500`; the `{ uris, quorum }` map is no longer read and a deployment that still supplies it does not start (the error names the retired format). `LOCAL` needs `LAYERZERO_PROVIDER_CONFIG` with `LAYERZERO_QUORUM_STRATEGY_CONFIG`, or `LAYERZERO_PROVIDER_CONFIG_FILE_PATH` with `LAYERZERO_QUORUM_STRATEGY_CONFIG_FILE_PATH`; `S3`/`GCS` read `providers-v2.json` and `quorum-strategy.json` instead of `providers.json`, both on every refresh, and publish the pair as one generation or keep the previous one.
- Provider quorum now counts distinct `(category, entity)` voters against each chain's resolved `rpc` strategy, so two URIs of one entity are one vote. Agreement stays exact and fails closed on ambiguity. Every quorum read - packet resolution, readiness, timestamps, payload-signed checks, receive-library routing, READ block-pinned `eth_call`, extra context, ULN V2 and TON builders - counts votes this way. Reads planned through `plan_dispatch` (readiness, timestamps, payload-signed and receive-library checks, extra context, builders) also refuse up front when healthy providers cannot meet the strategy and fire the smallest entity-interleaved prefix first, then one more provider per 2 s; packet resolution, Move and TON traces and READ `eth_call` still ask every provider at once.
- The startup report prints each chain's strategy and `category/entity` per provider, and flags a chain one entity can satisfy as `single-provider-trust-root`.
- Static LayerZero tables are regenerated from `gasolina-audit` `213cd500` (`.changeset/version` 1.2.66): `lz-definitions` 3.1.2 → 3.1.15 and `lz-ton-sdk-v2` 3.0.167 → 3.0.168, both as pinned by that tree's lockfile. Endpoint ids 853 → 874 and legacy chain ids 915 → 941, all additions; deployment addresses 3911 → 4033 with no removal and 10 changed rows, all testnet `moninet` (still rollout-blocked); environment capability 1221 → 1259 rows with 235 status changes (mostly `ACTIVE` → `DEPRECATED`/`INACTIVE`), none on the mainnet roster this service runs. New EVM chains `alpen`, `anubis`, `hashkey`, `memecore` and `opn` are typed, as is `canton` (`CANTON`); EndpointV1 ids are optional for V2-only chains.
- `LAYERZERO_SUPPORTED_ULN_VERSIONS` is removed; 1.2.66 has no such variable, and a deployment that still sets it is unaffected.
- The signed `vId` stays the EndpointV1 id where one exists, which diverges from `213cd500`: that tree folds EndpointV2 id % 30000 for every chain "by convention", but the deployed LayerZero Labs DVNs on testnet `doma` (`vid()` 10423), `lineasep` (10286) and `zksyncsep` (10248) return the EndpointV1 id (`crates/pillar-runtime/tests/onchain_provenance/dvn_vid.json`; live `eth_call` at `latest`, DVN addresses from LayerZero's metadata API). The divergence covers testnet `doma`, `lineasep`, `scroll` and `zksyncsep` only; `scroll` keeps its EndpointV1 id 10214 as a corrected input, unconfirmed on chain because no public Scroll Sepolia RPC answered (HTTP 403/404/400/521). No mainnet vId differs. `crates/pillar-runtime/tests/gasolina_parity/v_id_by_chain_name.json` is re-emitted from upstream's own `getVId` over the regenerated union and records upstream's values.

Migration, before any deployment of this build:

1. Label every provider URI host with a `category` (`internal`, `dedicated_external`, `shared_external`) and an `entity`.
2. `cargo run -p pillar-config --example provider_config -- convert <current providers JSON> <labels.json> <out-dir>`; it keeps each chain's URIs and headers, turns `quorum: n` into `{ "allOf": [{ "any": n }] }`, and refuses to write a pair that would not start, e.g. a quorum that relied on several URIs of one entity.
3. `... -- validate <out-dir>/providers-v2.json <out-dir>/quorum-strategy.json <LAYERZERO_AVAILABLE_CHAIN_NAMES>` against the roster you deploy.
4. Replace the provider variables (or bucket objects) in the same change that rolls out this image.

### Changed

- Match the upstream TypeScript service's client results on rejected and edge-case requests (`gasolina-audit` 1.2.66):
  - v2 bodies are validated like upstream's Zod schema, in schema order, with Zod 3's messages joined by `, ` (golden: `crates/pillar-api/fixtures/zod_v2_golden.json`); undeclared `pathwayId` fields are dropped; v1 treats `""` and `false` as missing parameters and a `null` envelope body as upstream's TypeError 500.
  - Bodies are read as Express 5.1's `express.json()` (body-parser 2.2.2, iconv-lite 0.7.2) reads them, in its order (golden: `crates/pillar-api/fixtures/http_framework_golden.json`, re-captured on 1.2.66): a missing or non-JSON `Content-Type` leaves `req.body` undefined, so both signing routes are upstream's 500 `Cannot read properties of undefined (reading 'body')`; an empty JSON body is `{}`; a non-UTF charset or an unknown or repeated `Content-Encoding` is a 415, then a declared length over 100 KiB a 413, then an iconv-lite-unknown `utf-*` label a 415; gzip (back-to-back members, trailing zero bytes ignored) and deflate (complete zlib streams only) bodies are inflated under the 100 KiB limit on inflated bytes, and corrupt or truncated streams are a 400; `br` is accepted as a coding but always a 400 here, because no brotli decoder is available (exotic residuals in `SECURITY.md`); UTF-16LE/BE, UTF-32LE/BE, BOM-detected UTF-16/32, UTF-7 and UTF-7-IMAP bodies are decoded as iconv-lite decodes them and a BOM is dropped; a top level other than an object or array is a 400, an unparseable `{ "body": "..." }` envelope a 500; numbers are read and echoed as JavaScript reads and prints them, so `7.0` is accepted as 7. `PillarClient::sign_v1` now sends upstream's `srcUAAddress`/`dstUAAddress` keys.
  - A `V2` request from a source chain that is not EVM, TRON or APTOS is upstream's 500 `Unsupported chain type: <TYPE>` before any RPC.
  - The `srcTxHash` shape gate moved from the HTTP handlers into the core, just before the source read, so upstream's RPC-free errors come first on both routes.
  - An unavailable source or destination chain name, malformed names included, is the 500 `Unsupported dst chain <name>. Available chains : <list> `, source checked first.
  - v1 chain ids are resolved as upstream resolves them: `parseInt` (`0x65`, `101abc`, ` 101` are 101), then the pinned lz-definitions' (3.1.15 since the `213cd500` regeneration) `getNetworkForChainId` over every environment (`1`, a ULN v1 chain id, is `ethereum`), generated into `crates/pillar-config/src/generated_layerzero_legacy_chain_ids.rs`; an unknown id is `Invariant failed: Invalid endpointId: <n>`, a missing or null one Node's `toString` TypeError. v1 nonces take `parseInt(nonce.toString())` (golden: `crates/pillar-runtime/tests/gasolina_parity/legacy_message_id.json`).
  - Packet sender and receiver are matched with `===` against upstream's own `getAddressEncodedByChain` rendering (20-byte lowercase EVM/TRON, base58 Solana, padded lowercase hex for the 32-byte chains), so checksummed, padded, StrKey, TON and bech32 spellings that upstream answers 400 are no longer matched.
  - A version with no builder (`V1`, `V300`, anything the v1 route passes through) is upstream's 400 `Unsupported hash call data builder version: <v>`. `V301`, `V302` and `ReadV1002` are always served.
  - A missing or empty Solana/Stellar `dvnAddress` is a 500 at the build stage, after resolution and validation; TON reports upstream's `parseTonAddress` errors; an empty `dvnAddress` skips the already-signed query.
  - EVM receipts with no trusted PacketSent, reverted EVM transactions, and unmatched Starknet/Stellar packets are the 400 `cannot find packet event ...`; failed Starknet/Stellar transactions are the 500 `Transaction failed for tx <hash>`; a Starknet receipt without a block hash is `Block hash not yet populated for tx <hash>`; a missing, failed or endpoint-less Solana transaction is the 500 `Transaction not found`; Solana, Move, Sui and TON no-match errors use upstream's texts.
  - v1 error bodies stringify the pathway in upstream's legacy key order; v1 addresses are read from upstream's `srcUAAddress`/`dstUAAddress` keys only; `/signer-info` reads `chainName` as Express 5's simple `querystring` parser reads it, so a repeated key is `Chain a,b is not supported`, bracketed keys are other keys (the missing-parameter 400), and an undecodable `%` escape stays literal with U+FFFD for invalid UTF-8.
  The protective differences that remain, and the few framework residuals, are listed in `SECURITY.md`.

### Build

- Pin the CI validation toolchain to Rust 1.98.1 after Rust 1.99 reports
  `double_must_use` in `async_trait` expansion. Keep warnings as errors; runtime
  code and published image tags/digests are unchanged.

### Operator action

- `PILLAR_IMAGE_VERSION` set by a deployment overrides the image's build-time value in `GET /version` and `pillar_build_info`; set it to the deployed tag.
- Before enabling durable audit against a remote PostgreSQL: its certificate must chain to a WebPKI root, since no private CA can be configured, and `max_connections` must allow two connections per replica. Remote TLS was tested only against a local synthetic server.
- Known limitation, present before this release: provider JSON responses are decoded with `serde_json`'s default recursion limit. A toncenter response nested deeper fails to decode, so that provider's read fails; an independent review recorded one testnet `/events` response nested 266 levels deep. It is not known whether LayerZero TON traffic produces such responses.

## 2.4.1-mainnet-20261003.1-phase1 - 2026-10-03

### Security

- Bound source-lane admission and shared actual-target RPC/KMS work with one
  absolute request deadline. Local admission failures no longer count as bad
  provider votes, provider-health failures, or signer backend errors.
- Own finite background health refreshes, preserve quiet-lane queue reservations,
  close resource budgets at drain expiry, and preserve started external signing
  drops as unknown outcomes. The CLI deadline remains connection EOF, not a new
  HTTP timeout response.
- Disable hidden KMS SDK retries, pin mutable key references to resolved immutable
  identities, and make Azure speculative hedges non-waiting and separately counted.
- Add default-disabled PostgreSQL write-ahead signing evidence: validated intent
  and actual transformed input before each effect, signature fingerprints before
  200, retained uncertainty and late evidence, with no replay or permanent nonce
  lock. Real PostgreSQL/production-path crash, concurrency and failure E2Es are
  opt-in; normal workspace tests need no database.
- Keep caller-controlled message hashes out of terminal logs and reduce successful
  GET/HEAD terminal records to debug level.
- Isolate health timeout/admission entries, parallelize refreshes through the
  background lane, and preserve physical foreground headroom across overlapping rounds.
- Acquire KMS admission before reserving audit completion capacity, and reserve
  before arming an attempt. Capacity rejection is admission overload, not a backend
  fault. Workers retain audit identity context.
- Separate audit session-queue timeout from owned database-operation timeout;
  waiting callers cannot invalidate another operation's COMMIT or driver.
- Preserve completed HTTP outcomes across later shutdown; socket deadline rejection
  still records timeout before returning EOF.
- Tie CLI deadline metrics to socket outcomes and bound caller request IDs and
  unconfigured chain/version fields before logging.

### Operator action

- Production deployment keeps audit explicitly off; its database durability,
  capacity and fail-closed acceptance remain separately gated. New limits have
  controlled scenario coverage, not live peak-load calibration.
- OCI `source` names the public `FP-Validated/pillar-client` repository and
  `revision` is the commit the image was built from.

## 2.4.1 - 2026-09-23

### Security

- A `ReadV1002` read is pinned to the block readiness validated. Readiness
  agreed on each time marker's block through a provider quorum, but the payload
  was then fetched by `eth_call` against the block number alone, so a reorg
  between the two phases answered the read - and the signed attestation - from
  a different block at that height, with every honest provider agreeing on the
  new bytes. Readiness now returns the hash it agreed on for every marker,
  including the command's own block-number markers, which it previously checked
  only for depth; `pillar-core` attaches those hashes to the sent event before
  the builder runs, and every READ `eth_call` is issued as EIP-1898
  `{"blockHash": ..., "requireCanonical": true}`. There is no number-tagged
  fallback: a provider whose canonical chain no longer holds the block, or that
  rejects the object form, loses its vote. A marker without a validated hash is
  refused before any RPC, and two readiness reads of one height that disagree
  are refused. Upstream fetches by number
  (`packages/sdks/lz-v2-sdk/src/read/cmdResolver/chain/evm/base.ts:22-28`), so
  this is a deliberate divergence.

  **Operator action:** READ targets need providers, and any proxy in front of
  them, that accept EIP-1898 block parameters with `requireCanonical`;
  `SECURITY.md` gives the probe. MESSAGE pathways are unaffected.

- `AppValidator::validate_readiness` returns `Vec<ReadBlockPin>` (empty for MESSAGE),
  and `LzSentEvent::read_block_pins` carries the validated pins without serialization.

## 2.4.0 - 2026-09-23

### Breaking

- **An external extra-context policy's verdict must now be the JSON boolean
  `true`.** The two transports wrap it differently and the shapes are not
  interchangeable. Over `EXTRA_CONTEXT_REQUEST_URL` the response body itself is
  the verdict, so the body must be `true`. Over `EXTRA_CONTEXT_AWS_LAMBDA_NAME`
  the function must return a JSON object carrying it under `body` -
  `{"body":true}` or `{"statusCode":200,"body":true}` - and a bare `true` is
  refused; that envelope requirement is upstream's (`parsedResponse.body`,
  `apps/gasolina/src/app/app.ts:724`) and is not new. What is new is the type:
  the strings `"true"` and `"false"`, `{}`, `[]`, `{"allow":false}`, numbers and
  `null` are all refusals, on both paths. A Lambda that returns `body` as a
  JSON-encoded string - the common shape - is therefore refused, so confirm the
  returned type and not just the value before rolling this out. On the Lambda
  path an SDK function error, a non-success SDK status code, and a non-success
  `statusCode` inside the payload are refusals as well. The verdict was
  previously generic JSON truthiness, so `{"statusCode":403,"body":"false"}` -
  or any object at all - approved the request. Upstream decides both paths with
  JavaScript truthiness (`app.ts:707`, `:724`), so this is a deliberate
  fail-closed divergence rather than a parity fix. A deployment that sets
  neither variable is unaffected, and that path is still an immediate no-op.

### Security

- The EVM source event is bound to the receipt it was extracted from. The
  resolver now keeps that receipt's block hash, block number, execution status
  and the `PacketSent` log index on the resolved event, and readiness refuses
  when its own later read of the same transaction hash disagrees on any of them,
  or when the transaction is no longer mined. A provider quorum proves the
  providers agreed within one round; it says nothing about whether the two
  rounds observed the same chain state. A reorg that re-included the same
  transaction hash with different logs, or that reverted it, therefore used to
  leave the packet captured in round one being signed while readiness passed on
  the round-two receipt. A receipt whose execution status is not success is now
  refused at resolution, and `status`/`logIndex` are required fields - real
  providers always send both. Non-EVM families carry no such evidence and are
  unchanged. Upstream performs the same two-phase read without binding it.
- The receiver's receive-library check no longer depends on caller input. It ran
  only when the request supplied `dvnAddress`, which is caller-controlled JSON,
  so omitting that field skipped the refusal of an unsupported or invalid
  receive library along with the duplicate-signature query that genuinely needs
  the address. `AppValidator::validate_payload_signed` now takes
  `Option<&str>` and `pillar-core` calls it unconditionally, so on an EVM
  destination the library is resolved and refused whatever the caller sends,
  and only the `hashLookup` duplicate query is conditional on an address.

  The duplicate query itself stays caller-selected, deliberately. It asks "has
  *this* DVN already signed?", which has no subject without an address, and
  this service holds no per-chain DVN *contract* identity of its own to
  substitute - the signer's public-key address is a different thing. Making it
  unconditional would therefore need new configuration and its own review, so
  upstream's gate (`apps/gasolina/src/app/app.ts:494`) is kept: on a chain-native
  destination with no address the check is skipped rather than refused. Supply
  `dvnAddress` if you rely on the payload-already-signed refusal.
- A missing `dvnAddress` on a destination that cannot build without one is now
  a 400 rather than a 500. Solana, Stellar and TON hash the address into what
  they sign, so they fail closed either way, but the combination is chosen by
  the caller and a caller-chosen combination is not a server fault
  (`crates/pillar-layerzero/src/solana.rs`,
  `crates/pillar-layerzero/src/other_non_evm/stellar.rs`,
  `crates/pillar-runtime/src/layerzero_runtime/ton_v3_builder.rs`, and the
  Solana prerequisite in `pillar-core`). The message text is unchanged, so
  existing operator greps still match.
- The maximum connection lifetime is consulted before each read and write
  instead of only when the socket returns `Pending`. A client that kept the
  socket continuously readable renewed the sliding idle window indefinitely and
  never reached the 300s ceiling. `poll_flush` and `poll_shutdown` still
  delegate straight to the socket, so the guarantee is that no application-level
  read or write is serviced after the ceiling, not that every syscall stops.
- `srcChainName` and `dstChainName` are shape-checked at the HTTP boundary to
  1-128 characters of `[0-9a-zA-Z_-]` before anything logs them, and a
  caller-supplied `x-request-id` containing control characters is replaced with
  a generated id. `POST /v2/resolve-and-sign` logged both names with `Display`
  before any validation, and the installed `tracing-subscriber` formatter does
  not escape control characters in ordinary fields, so a name containing a
  newline could forge a log record. All 272 chain names in the generated roster
  satisfy the rule; roster membership is still decided by the core, which
  reports an unknown chain as a caller error.
- Caller-controlled text can no longer forge a log record through an error
  message. Shape-checking the two chain names closed the field that was logged
  directly, but `messageHash` reached the same formatter by a second route: the
  core interpolates it verbatim into the mismatch error (`Message hash
  mismatch, expected: ...`) and `sign_v2` logged that error with `Display`. The
  fix is at the sink - the failure is logged as `?obfuscated`, whose `Debug`
  escapes control characters - so every error path is covered rather than one
  more input. The two `%error` sinks in the CLI accept and connection loops got
  the same treatment. `messageHash` deliberately did **not** get a shape gate
  like `srcTxHash`: that field is spliced into an outbound URL path and so
  needs one, while `messageHash` is only ever compared, and adding a hex gate
  would have introduced a 400 the upstream HTTP surface does not produce.
- Bumped `rustls` to 0.23.45 for RUSTSEC-2026-0285. It arrives only through the
  outbound client stacks - the server speaks plain HTTP - so the practical
  exposure was a peer we dial sending handshake messages in plaintext that
  should have been encrypted, with the transcript still authenticated.
- Bearer credentials no longer reach a derived `Debug`. `RuntimeConfig` held
  both `PILLAR_API_AUTH_TOKENS` and `EXTRA_CONTEXT_REQUEST_AUTH_TOKEN` as plain
  strings behind `#[derive(Debug)]`, and `RuntimeExtraContextConfig` held a copy
  of the latter, so one `{:?}` on a startup or validation error path would have
  written them to the log. Both now write `Debug` by hand and print
  `<redacted>`, keeping presence, token count and the endpoint URL - the
  question an operator actually debugs. Nothing was found printing them today;
  this closes the route rather than a leak. Two tests assert the redaction and
  were proven to fail when only the hand-written `Debug` is reverted.
- The BIP-39 phrase is held in `Zeroizing<String>` in all three types that own
  one - `pillar_config::Mnemonic`, `pillar_signer::LocalMnemonic` and the AWS
  Secrets Manager payload - so it is wiped on drop instead of staying resident
  for the process lifetime behind a long-lived signer adapter. This is a partial
  mitigation and worth stating as one: `serde_json` allocates its own
  intermediate while parsing the wallet JSON, and the process environment block
  that carried it is outside these types' control. `Zeroizing`'s own `Debug` is
  derived and prints the inner value, so the hand-written `Debug` impls remain
  what redacts. A compile-time guard in the signer's redaction test fails to
  build if the field reverts to a plain `String`.

## 2.3.0 - 2026-09-12

### Changed
- Every Solana JSON-RPC read now asks for `maxSupportedTransactionVersion: 1`
  instead of `0`, so transaction v1 (SIMD-0385/0296) is readable. `getTransaction`
  answers `-32015` for any transaction newer than the requested ceiling rather
  than downgrading the response, so the previous `0` would have failed packet
  resolution, readiness and fee-payer observation on every v1 source transaction
  — devnet and testnet already have the feature gate active, and mainnet
  activates it at epoch 1035. The value is one `u8` constant shared by the three
  call sites; it must stay a JSON integer, since a string fails request
  validation with `-32602` on every call, v1 or not. Raising the ceiling is safe
  for providers that cannot serve v1 yet: nodes only compare `version <= max`,
  and a provider that refuses costs one quorum vote instead of corrupting a read.
  Nothing about signing, payload construction or the provider quorum fields
  changes, and v1's new `transactionConfig` deliberately stays out of the
  fee-payer quorum fingerprint so two honest providers cannot disagree over it.

### Added
- `PILLAR_API_AUTH_ENABLED=false` serves every route without a bearer token and
  makes `PILLAR_API_AUTH_TOKENS` optional. The mainnet deployment restricts
  callers with an ingress source-IP allowlist, so a second shared secret bought
  nothing there while still having to be distributed and rotated. Unlike
  `PILLAR_PUBLIC_SIGN_ROUTES` this also opens `/signer-info`,
  `/provider-health/report` and `/metrics`, so it belongs only where such an
  edge restriction exists — a deployment reachable from the internet must leave
  it unset. It takes the exact string `false`, defaults to enabled, and the
  startup report prints `api_auth:` on every boot next to `sign_routes:`.

## 2.2.0 - 2026-09-03

### Added
- `PILLAR_PUBLIC_SIGN_ROUTES=true` serves `POST /` and `POST /v2/resolve-and-sign`
  without a bearer token. LayerZero calls a registered DVN endpoint with no
  credential of ours, so a deployment meant to receive that traffic could not
  demand one and answered every call with 401. The switch is opt-in, takes the
  exact string `true`, and is scoped to those two routes: `/signer-info`,
  `/provider-health/report` and `/metrics` stay authenticated in every mode, and
  `PILLAR_API_AUTH_TOKENS` stays required, so forgetting to configure tokens
  still fails the boot rather than silently opening the service. The startup
  report prints `sign_routes:` on every boot so the posture cannot change
  unobserved.

### Fixed
- `pillar_sign_stage_duration_seconds` now records. The production composition
  injected `NoopSignStageObserver`, so the family rendered its `HELP` and `TYPE`
  lines with no samples beneath them — indistinguishable, to an operator, from a
  service that had signed nothing. `PillarMetricsStageObserver` existed but was
  never constructed anywhere outside unit tests, which is why no test caught it:
  they exercised the observer directly rather than the assembler. A test now
  drives the real assembler and reads the registry the HTTP surface serves.
- A malformed protocol field is a 400, not a 500. `ulnSendVersion` and the
  pathway extras deserialise as `serde_json::Value`, and the HTTP boundary
  checked presence only, so a non-string version reached the core, which could
  only classify it as an internal fault. The boundary now type-checks the
  protocol fields against the closed version set, matching where upstream puts
  its Zod schema, and the core reports caller input as `BadRequest` on both the
  v1 and v2 routes — v1 copies its `ulnVersion` straight through.
- `pillar_provider_request_errors_total` covers every quorum path. The Move and
  TON resolvers built their own accumulators and called `finish` directly, so
  those chain families could fail quorum on every provider while the counter an
  operator alerts on stayed at zero. All three paths now end in one
  `finish_quorum` helper. The metric's `HELP` text no longer claims to count
  provider failures generally; validation-stage provider failures surface as
  `pillar_sign_stage_duration_seconds{status="error"}` instead, which is now
  a real signal rather than an empty family.

### Changed
- `SECURITY.md` and the builder-selection comment in `pillar-core` now cite the
  upstream call chain rather than asserting parity, and identify the exact tree
  they were read from by the `chainNames/*.ts` content hashes already recorded in
  the generated environment table's provenance header. Two independent reviews
  reported that upstream runs an entity/category provider trust model and a
  V2-to-V3 receive-library builder override. Neither is on the runtime path in
  that tree, and the dormant scaffolding that prompted both readings is now named
  explicitly along with the reason it is dormant. One review's source was a
  differently-rooted archive that has not been obtained, so its claims are
  recorded as not reproducing against the identified tree rather than as
  refuted — a distinction worth keeping, since only one of those two statements
  is something this workspace can establish.

- The server no longer speaks HTTP/2. It was serving h2 prior-knowledge
  connections, which nothing here asked for: `hyper`'s `http2` feature is
  enabled process-wide by `aws-smithy-http-client` and `tonic` for the KMS and
  storage clients, and the `hyper-util` `auto` builder then negotiated it. The
  accept loop holds one semaphore permit per connection, so a single h2
  connection multiplexed up to 200 concurrent streams - the SETTINGS frame
  advertised `MAX_CONCURRENT_STREAMS=200` - behind one permit, and
  `PILLAR_MAX_CONNECTIONS` bounded sockets rather than work. Connections are now
  served by `hyper::server::conn::http1`, and a test writes the h2 preface and
  fails if it is answered. The `server-auto` feature is also dropped, but that
  alone would not prevent a regression: `hyper_util::server::conn::auto` is
  gated on `any(http1, http2)`, both of which the reqwest client stack enables,
  so the module stays compiled regardless of what this workspace declares.
  `auto::Builder::http1_only()` could not express this: hyper-util documents it
  as a no-op under `serve_connection_with_upgrades`.

### Changed
- The payload-already-signed check now asks the destination endpoint which
  receive library the receiver OApp actually uses, instead of deriving it from
  `dstEid`. Deriving it reads the wrong contract for an OApp on a non-default
  receive library, so a message already attested there looks unsigned. A receive
  library that is not one of `ReceiveUln302`, `ReceiveUln301` or `ReadLib1002`,
  or a non-default one the endpoint itself rejects, is now refused rather than
  guessed at. The resolution runs per provider and the quorum agrees on the
  library, not only on the verdict.

  On the exploitability of the old behaviour: a second signature was **not**
  reachable in practice, because the same code path was blocked earlier by the
  address-width defect below - the check never dialled at all and failed
  closed. Verified by running the pre-fix image against the same request: it
  answered `Payload-signed validation unavailable` with zero `eth_call`s. The
  derivation was still wrong, and fixing the width alone would have made the
  second signature reachable.
- The generated EVM deployment table now also carries the V1 `Endpoint`
  address, needed for pathways whose destination endpoint id is a V1 one.
  Pre-existing rows are unchanged.

### Fixed
- `pillar_provider_config_age_seconds` no longer reports a frozen configuration
  as fresh. The gauge was written from inside the refresh loop, and its accepting
  branch wrote `0`, so a loop that died right after a success left the metric
  pinned at zero for the life of the process - the one value meaning "nothing is
  stale". Both this age and the new heartbeats are now computed when `/metrics`
  is scraped, from a timestamp their owner stamps, so a loop that stopped for any
  reason reads as growing. It also means a scrape taken before the first refresh
  interval carries a sample at all; previously the metric was absent for the
  first sixty seconds of every process.
- The provider-rank and provider-health-cache loops are now aborted when the
  runtime app is dropped. Dropping a tokio `JoinHandle` detaches the task rather
  than stopping it, so the previous `_provider_rank_refresh` field controlled
  nothing and both loops kept issuing provider RPC after the server stopped
  serving. `RemoteProviderConfigOwner` already did this for the config loop;
  this is the same contract for the other two. They are also spawned after every
  fallible initialisation step, because `Drop` cannot run on a value that was
  never constructed: a failure in `StartupReport::from_parts` used to return past
  two live loops and leave them detached with no owner able to stop them.

### Added
- `pillar_background_task_heartbeat_age_seconds{task}` — one sample per
  background loop (`provider_config_refresh`, `provider_rank_refresh`,
  `provider_health_cache_refresh`). Nothing awaited these tasks' handles, so a
  loop that panicked or wedged left no trace on any surface; a panic reached
  stderr through the default panic hook only, bypassing the `tracing` pipeline,
  and no metric moved. Alert above roughly three times the interval. **Add this
  to dashboards and alerts in the same rollout**, alongside the age metric that
  can now actually fire.

  It reports *that* a loop stopped, never *why*: a panic, a hung RPC and a task
  that never started all read as a growing age, deliberately, because the
  operator's next step is the same for all three. A loop that runs and fails is a
  different fact with its own metrics - the heartbeat stays healthy while
  `pillar_provider_config_refresh_total{result}` carries the failure.

### Fixed
- The EVM payload-already-signed check now works on a real packet at all. A V3
  pathway names the receiver as `bytes32`, and every `address` argument the
  check encodes rejected anything but 20 bytes, so the first call failed with
  `invalid address length: 32`. That error was swallowed into "validation
  unavailable", which fails closed - no wrong signature was ever issued - but
  the check itself had never run. EVM `address` arguments are now narrowed from
  the pathway value at the lookup input, and refused when the padding is not
  zero. The packet header keeps the padded form, so what gets signed is
  unchanged.

- **The signing path now follows an accepted provider-configuration refresh.**
  Every request-time consumer - the packet resolver, the read payload resolver,
  the TON and ULN V2 builders, the validator - held a provider map cloned at
  startup, so a refresh moved `/provider-health` and left signing dispatching
  to the endpoints the process booted with, with nothing reporting that the two
  disagreed. All of them now read one shared generation. An operator who
  rotates an RPC endpoint no longer has to restart for signing to use it.
- `GET /available-chains` and the signing gate now read the same object - the
  generation now serving - instead of each holding a roster copied at startup.
  The advertised set is unchanged in practice, because the chain set is fixed
  for the process lifetime; what this removes is a second copy that could drift
  from the configuration actually in use.
- A refresh may not add a chain. Signing capability - wallets, signer backends,
  chain types, contract tables, builders - is assembled once at startup, so a
  chain appearing in a later remote write is dropped from the configuration
  rather than advertised as something this process could sign for. This is a
  deliberate divergence from upstream, which builds its chain SDKs per request
  and can therefore serve a chain that appears in a later write. Adding a chain
  here requires a restart.
- **Provider ranking now actually applies.** The health report publishes a
  redacted URL - it is a public payload and an RPC key lives in the path or
  query - and rank was being keyed off that redacted string, while dispatch
  looks providers up by the URL it dials. For every provider carrying its
  credential in the path or query, which is every realistic one, the two never
  matched: an unhealthy provider was never excluded and latency ordering never
  applied. Two URLs on one host also collapsed to the same redacted key. The
  entry now carries the dialled URL in a never-serialized field and ranking
  keys off that; the published payload is byte-for-byte unchanged.
  Tron needed a second half of the same fix. Its probe deliberately dials a
  different URL from the configured one - userinfo moves into an
  `Authorization` header and the `tron-api-key`/`tron-web-url` parameters are
  stripped - while Tron reaches the signing path as an EVM-shaped chain and
  dispatches on the configured URI verbatim, so ranking has to be keyed by the
  latter. It now is. Every other family's primary probe already dials what
  dispatch dials.
- Provider rank is not seeded from a health probe that straddled a refresh. Rank
  is keyed by `(chain, url)` with headers stripped, so an operator rotating
  credentials on an endpoint would otherwise have the failures observed under
  the old ones recorded against the fixed one, and dispatch would keep excluding
  it until the entry aged out - failing requests closed for a chain whose quorum
  could then not be met, minutes after the configuration was fixed. Such
  observations are discarded; the endpoints stay unranked, which dispatch reads
  as the normal pre-ranking default.
- The signing gate refuses a chain that is no longer served, naming what is
  served now. `PillarApp` held the roster it was constructed with, so a chain
  removed by a refresh was admitted and then failed deeper with an error about
  provider configuration instead of about the chain.
- `GET /ready` decides from one generation. It reads provider state twice - the
  health snapshot, then the chain roster - so a refresh landing between them
  could report on a combination of one generation's health and another's chain
  set that never served.
- One sign request now reads exactly one provider generation. Previously each
  consumer read the shared map when it happened to need it, so a refresh
  landing mid-request could have the event resolved against one provider set
  and the payload-already-signed check run against another.
- The provider-health cache is now keyed by configuration generation. It serves
  a value for up to two minutes, and `/provider-health` and `/ready` are
  computed from it, so a refresh inside that window could previously report on
  endpoints that were no longer configured. A refresh now expires it.

  The generation is read *before* each probe, not after. A refresh can be
  published while a probe is in flight, and that probe already read the
  endpoints of the generation it started under, so labelling it with whatever
  is serving when it returns would present an observation of the replaced
  provider set as describing the new one - and then serve it for the whole
  TTL. The same rule covers a probe that fails mid-refresh, which is retried
  against the configuration now serving rather than falling back to the value
  from before the replacement, and the startup seed, which is labelled with the
  generation the composition root probed rather than the one live when it hands
  the report over. If the configuration is replaced under every attempt, the
  cache reports failure rather than answering with an observation of a
  configuration that is not serving.

- The four provider-backed validations of a sign request - message hash,
  readiness, expiration and payload-already-signed - now run concurrently
  instead of one after another, matching upstream's `Promise.all`
  (`apps/gasolina/src/app/app.ts:495-510`). A valid request waited for the sum
  of those round trips and now waits for the longest. Extra-context validation
  still runs only after the others pass, and the errors are still reported in
  the previous order, so which error a caller sees is unchanged; an invalid
  request now issues the later checks before failing, which is the same trade
  upstream makes.

### Documented

- `SECURITY.md` now states what a provider quorum proves. A quorum of N is N
  URIs returning the same value; the configuration has no notion of who
  operates an endpoint, so two URIs from one provider satisfy a quorum of 2
  while sharing one failure domain. Upstream's consumed provider entry is the
  same shape, so this is a property of the trust model to arrange operationally,
  not a regression against upstream.
- Recorded that on EVM the destination receive ULN version is derived from the
  endpoint id rather than read from the receiver's actual receive library as
  upstream does, that the two agree for receivers on the default library, and
  that for a receiver with a non-default library the payload-already-signed
  check can miss an existing verification and permit a second signature.
- Recorded that the generated LayerZero tables are pinned snapshots with no
  automated upstream comparison, and why public CI cannot perform one.
- `provider_validation` now says in the module documentation that no runtime
  path calls it, and that the same split exists upstream, so its presence is not
  read as an entity-aware quorum the signing path enforces.

### Security

- A remote provider-configuration refresh is now admitted by the same gate as
  startup. `StaticProviderConfig::new` only restricts the map to the requested
  chains, so a snapshot with no URIs or a zero quorum loaded happily and
  replaced the active one every 60 seconds. That map is what
  `/provider-health` and `/ready` are computed from, so the readiness false
  positive closed at startup could come back from S3 or GCS. A rejected
  snapshot leaves the previous one serving and counts under
  `pillar_provider_config_refresh_total{result="rejected"}`, distinct from
  `error` for a failed fetch. Signing was not affected: request-time
  validation reads the configuration captured at startup, not this map.
- The refresh loop now records into the registry `/metrics` renders. It built
  its own `PillarMetrics`, so `pillar_provider_config_refresh_total` and
  `pillar_provider_config_age_seconds` were never served and a bucket that
  had been failing for hours was invisible to alerting. The counter claim in
  the entry above was true of the code and false of the endpoint until this
  change; an end-to-end test now drives the real loop and asserts all three
  outcomes appear on the app's rendered `/metrics`.
- `pillar_provider_config_age_seconds` is measured from the last accepted
  snapshot. It was measured from process start, so a run that refreshed
  cleanly for ten minutes and then failed once reported ten and a half
  minutes of staleness instead of thirty seconds. A rejected snapshot is not
  a success and does not reset it.

- Bumped `h2` to 0.4.19 for RUSTSEC-2026-0258 (unbounded empty DATA frames).
  This is reachable from ingress, not only from outbound clients: the server
  negotiates h2c, so the advisory applied to the signing endpoints themselves.
- Resolved RUSTSEC-2026-0253 instead of ignoring it. `aws-sdk-s3` 1.144.0 is
  the first release to accept `lru` 0.18.2, so the advisory is now fixable;
  `aws-config` 1.11.0 and the sibling AWS SDK crates moved with it to keep a
  single `aws-smithy-schema` generation in the graph. The `.cargo/audit.toml`
  ignore entry is gone and `cargo audit` passes with no suppressions. The
  manifest floors were raised to the resolved versions, so a fresh dependency
  resolution cannot select a version that requires the vulnerable `lru`.

  Operators should smoke-test against staging before rolling this out: the AWS
  SDK clients for KMS, S3, Lambda and Secrets Manager all moved, and the unit
  tests exercise them through fakes rather than live endpoints.
- Documented the Stellar deployment-address caveat in
  [SECURITY.md](SECURITY.md#known-caveats). Every pinned Stellar address —
  including the trusted endpoint address used for source-event filtering —
  disagrees with LayerZero's live deployment metadata on both `mainnet` and
  `testnet`. Starknet, pinned from the same generation, agrees on all
  equivalent values. Confirm on-chain before enabling Stellar. No addresses
  were changed; this is a disclosure, not a fix.
- **`HEAD` no longer bypasses authentication.** axum dispatches `HEAD` to the
  registered `GET` handler, and the credential check matched on the raw method
  string, so `HEAD /metrics` ran the handler and returned 200 while
  `GET /metrics` returned 401. The body was stripped but `Content-Length` was
  set from the real body first, so the size leaked, and the handler's side
  effects still ran — `HEAD /provider-health/report` probed every provider of
  every chain, bypassing the 15s cache. `HEAD` now inherits the `GET` route's
  requirement.
- Fixed a truncation in the constant-time token comparison: the length
  mismatch was folded in as `(a ^ b) as u8`, so a difference that is an exact
  multiple of 256 became zero and the byte loop then compared the absent bytes
  against an implicit zero. Header parsing rejects NUL bytes, so this was not
  reachable over HTTP; the comparator no longer depends on that.
- Added deny-path coverage for authentication. Every `(method, path)` in the
  authenticated set is now asserted to return 401 with no credential, a wrong
  token, a non-`Bearer` scheme and a token prefix — `HEAD` included. There was
  previously no test for a rejection at all, which is how the `HEAD` gap
  survived.

### Changed

- Startup now refuses a provider configuration that request time would reject
  anyway: a selected chain with no provider URI, `quorum` of 0, or `quorum`
  greater than the number of configured URIs. It also refuses to start when
  `LAYERZERO_AVAILABLE_CHAIN_NAMES` selects nothing present in the provider
  configuration. Previously such a chain reported `GET /ready` as `READY` and
  `GET /provider-health` as healthy while every sign request for it failed with
  `No provider URI for chain ...`. The readiness snapshot's treatment of an
  empty provider list as healthy is upstream behaviour and is unchanged; the
  configuration that makes it observable is now rejected. The gate reuses
  `required_provider_quorum`, so it cannot drift from the request-time check.
- Startup now names entries that were silently dropped. Upstream matches
  `LAYERZERO_AVAILABLE_CHAIN_NAMES` verbatim with no trimming, so
  `ethereum, bsc` loses ` bsc`; that parsing is unchanged for parity, but the
  dropped entries are logged. Likewise `LAYERZERO_SUPPORTED_ULN_VERSIONS`
  entries other than `V2` and `V301` have no effect — the variable gates only
  those two builders — and are now logged instead of being ignored in silence.

### Documentation

- Added `CONTRIBUTING.md`, covering the fail-closed rule, the upstream-citation
  requirement for protocol and address claims, the prohibition on hand-editing
  generated tables, and the fixture-naming rule that recorded values must not
  be presented as upstream-reproduced.
- Corrected four README claims. Not every response is enveloped: `GET /`
  returns a bare `HEALTHY` and `GET /metrics` returns Prometheus text. Stellar
  is described as rollout-blocked on both environments rather than "confirm
  before enabling", because listing it in `LAYERZERO_AVAILABLE_CHAIN_NAMES`
  does not enable it. The destination-family table is labelled a builder
  capability matrix, since a builder existing implies neither a deployment
  entry nor an operationally enabled chain. And `ULN V2` is distinguished from
  `Endpoint V2`, which both read as "V2" but are different axes.
- Documented that readiness is service-level — ready while at least one
  configured chain is healthy — and that both readiness and provider health are
  served from a cache that is fresh for 15s and can serve a stale value for up
  to 120s when a refresh fails. Also documented that a Kubernetes readiness
  probe belongs on `/ready`, not `/`, which is a constant liveness string.
- Recorded the remaining known gaps in `SECURITY.md`: the TON DVN verify
  fixtures are recorded rather than reproduced from the upstream
  implementation, `movement` currently resolves to the same Move addresses as
  `aptos` and will keep doing so until the tables are regenerated, and ULN
  `ReadV1002` is EVM-only.

### Internal

- The provider-config refresh decision and its write live in one function,
  `apply_refreshed_snapshot`, so the active map cannot be replaced on a path
  that skipped validation. Three tests drive it with a candidate carrying no
  URIs, a zero quorum and a quorum above the URI count, and assert through
  `RemoteProviderConfigOwner::snapshot()` that the previous configuration is
  still the one serving - the loop's own sixty-second sleep and live bucket
  read stay out of the test. Moving the write above the check fails them.
- Renamed the TON vector tests to describe what they assert
  (`*_matches_recorded_vector`, `boc_round_trip_is_byte_identical`,
  `repr_hash_matches_recorded_execute_params_cell`); the constants and
  assertions are unchanged.
- Restricted the CI workflow's `GITHUB_TOKEN` to `contents: read`.
- The runtime image now records the commit it was built from. `Dockerfile`
  accepts a `VCS_REVISION` build argument and writes the OCI
  `org.opencontainers.image.*` labels; CI passes the commit SHA and then asserts
  the label matches it. Previously a pulled image carried no link to its source:
  `PILLAR_IMAGE_VERSION` fell back to `unknown` whenever the builder omitted the
  argument, and a tag can be moved after the fact. Operators verifying a rollout
  can now read the revision off the image itself rather than trusting the tag.
- Vulnerability reports now go through GitHub private vulnerability reporting
  instead of an email address.
- Every crate declares `publish = false` and inherits `repository` from the
  workspace, so the workspace cannot be pushed to crates.io by accident and the
  generated SBOM carries the repository URL.

## 2.1.0

### Breaking

- **Environment variable renamed**: `GASOLINA_IMAGE_VERSION` is now
  `PILLAR_IMAGE_VERSION`. There is no fallback; the old name is ignored.
- **Prometheus families renamed**: `gasolina_http_requests_total`,
  `gasolina_http_request_duration_seconds`, `gasolina_build_info` and
  `gasolina_sign_stage_duration_seconds` are now the `pillar_*` equivalents.
  Label sets and bucket boundaries are unchanged. Dashboards, recording rules
  and alerts must be updated in the same rollout.
- **Authentication is now required.** `POST /`, `POST /v2/resolve-and-sign`,
  `GET /signer-info`, `GET /provider-health/report` and `GET /metrics` require
  `Authorization: Bearer <token>` matching one of `PILLAR_API_AUTH_TOKENS`.
  The service refuses to start if that variable is missing or holds a token
  shorter than 32 characters. Prometheus scrape jobs need the token configured.
- **Container health check target changed** from `GET /` to `GET /ready`.
  `GET /` remains a constant liveness string; `GET /ready` reflects signer and
  provider state and turns 503 as soon as shutdown is signalled.

### Added

- `GET /ready` readiness endpoint (200 `READY` / 503 `NOT_READY`).
- Graceful shutdown on SIGTERM/SIGINT: the listener stops accepting, readiness
  flips to 503, in-flight requests drain for up to
  `PILLAR_SHUTDOWN_GRACE_SECONDS` (default 25), then the process exits 0.
- Connection admission cap via `PILLAR_MAX_CONNECTIONS` (default 1024).
- Metrics for operator alerting: `pillar_provider_config_refresh_total{result}`,
  `pillar_provider_config_age_seconds`, `pillar_signer_errors_total{backend}`,
  `pillar_provider_request_errors_total{chain,kind}`.
- Starknet and Stellar destinations now work on `testnet` as well as `mainnet`;
  the destination ULN address is resolved per environment and the testnet
  Stellar endpoint id (40600) was added.
- `stellar_contract_id_from_strkey` derives Soroban contract ids from strkeys
  (base32 + CRC16-XModem), replacing a hardcoded byte constant.
- Root `LICENSE`, `README.md`, `SECURITY.md` and this changelog; per-crate
  package descriptions; declared MSRV; `overflow-checks` enabled in release.

### Changed

- The HTTP method metric label is normalised to a fixed allowlist, so unknown
  request methods can no longer create unbounded Prometheus series.
- Remote provider-configuration refresh failures are now logged at `error` and
  counted; the configuration age gauge keeps climbing while refreshes fail.
- Error responses redact cloud key identifiers (AWS ARNs, GCP key-ring resource
  names) in addition to URLs.
- `skipVId` is now rejected on the legacy `POST /` path as well as on
  `POST /v2/resolve-and-sign`.
- The startup report shows the effective quorum per chain and flags chains whose
  quorum is 1 as a single-provider trust root.
- Generated LayerZero and TON configuration headers carry only publishable
  provenance (upstream package, version, input hashes, entry counts).

### Removed

- Operator-specific deployment tooling (`scripts/deploy-pillar-testnet.sh`,
  `scripts/post-rollout-smoke.mjs`). Deployment is owned outside this
  repository.
- The CLI has no subcommands; the binary only serves HTTP.

### Migration from the previous naming

1. Set `PILLAR_IMAGE_VERSION` wherever `GASOLINA_IMAGE_VERSION` was set.
2. Generate a token (≥32 characters), set `PILLAR_API_AUTH_TOKENS`, and add the
   bearer header to every caller and to the Prometheus scrape job.
3. Point liveness at `GET /` and readiness at `GET /ready`.
4. Rename `gasolina_*` to `pillar_*` in dashboards, recording rules and alerts.
5. Set an explicit `quorum` ≥ 2 per chain in the provider configuration.
