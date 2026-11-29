# pillar-client action-required audit (H-06 to I-38): remediation response

| | |
|---|---|
| Report | External `pillar-client-action-required` audit, 131 findings, H-06 to I-38. Its numbers repeat those of earlier reports, so cite a finding with this audit's name |
| Fixes | [PR #16](https://github.com/FP-Validated/pillar-client/pull/16), merged 2026-11-11 as [`f95b88c`](https://github.com/FP-Validated/pillar-client/commit/f95b88c): [`47c3a68`](https://github.com/FP-Validated/pillar-client/commit/47c3a68), [`68c00e9`](https://github.com/FP-Validated/pillar-client/commit/68c00e9), [`4f30b09`](https://github.com/FP-Validated/pillar-client/commit/4f30b09), [`2ff0ee3`](https://github.com/FP-Validated/pillar-client/commit/2ff0ee3), [`2d8da2c`](https://github.com/FP-Validated/pillar-client/commit/2d8da2c), [`c3e1455`](https://github.com/FP-Validated/pillar-client/commit/c3e1455) |
| Review and residuals | [PR #17](https://github.com/FP-Validated/pillar-client/pull/17), merged 2026-11-11 as [`36e1408`](https://github.com/FP-Validated/pillar-client/commit/36e1408): [`3d70479`](https://github.com/FP-Validated/pillar-client/commit/3d70479) (and [`cf8017e`](https://github.com/FP-Validated/pillar-client/commit/cf8017e), a CI timeout only) |
| Status | Listed under "Unreleased" in [CHANGELOG.md](../CHANGELOG.md); there is no release tag after `v2.7.5` |
| Written | 2026-11-30, from the two pull-request descriptions, the changelog and [SECURITY.md](../SECURITY.md); the commits are unchanged |

The report's export is not part of this repository, so finding titles and severities are not reproduced. The six commits of [PR #16](https://github.com/FP-Validated/pillar-client/pull/16) group their fixes by area, not by finding; the change for each finding is the changelog entry quoted below. The changelog names 131 distinct findings, which is the report's count.

## Outcome

[PR #16](https://github.com/FP-Validated/pillar-client/pull/16) states the split of the 131: 119 fixed in code, 5 already present, and the rest documented where a protocol or a dependency bounds the fix. The nine it left documented were I-07, I-08, I-30, I-31, I-33, L-05, L-57, and the protocol- or dependency-bound parts of L-55 and L-98.

[PR #17](https://github.com/FP-Validated/pillar-client/pull/17) followed an independent review that traced all 122 findings [PR #16](https://github.com/FP-Validated/pillar-client/pull/16) marked fixed. Six were open or had regressed, and are fixed there: M-115 (an Aptos adapter-params resource without a table handle is refused instead of defaulting to type-1 and zero gas), M-107 and M-127 (TON storage BOC builds and Canton committee hashing run on the blocking pool, at most four at a time), M-121 (one TCP peer holds or queues for at most a quarter of the upload permits), I-19 (the terminal request log carries the request id on the cancellation path) and I-37 (a KMS 401 drops the paced GCP headers). It also moved six of the nine documented residuals into code: I-07, I-08, I-30, I-31, I-33 and L-05.

Still documented only: L-57 and the committee preimage of L-55 (both in the protocol), L-98 (hyper accepts unbounded zero padding and whitespace in a chunk-size line and reqwest offers no hook below its decoder), and the HTTP branch of L-95, which is unbounded on purpose because the operator's endpoint sets its own limit.

## Findings and what was done

| Findings | Outcome (changelog entry) |
|---|---|
| H-06 | a provider whose chain no longer holds the pinned READ block votes `source-changed`; an agreed answer is refused as "no longer canonical" instead of being dropped from the vote. |
| H-07, M-124 | a quorum candidate that cannot be retained (budget or size) is kept as a withheld competing vote, so a below-quorum candidate can no longer let a smaller one win. Stellar votes retain only the consumed fields. |
| H-08 | Starknet `TXN_HASH_NOT_FOUND` and `BLOCK_NOT_FOUND` are `source-changed`, not provider failures. |
| H-09 | Canton confirmation timestamps are read as seconds or milliseconds by magnitude, so a unit change cannot inflate the age past the finality delay. |
| M-108 | EVM receipt logs are re-indexed by position and the packet log is bound by sorted position. |
| M-109, M-110 | payload-signed checks without a `dvnAddress` use a null subject on Move, Starknet and Sui and a typed optional verifier on Canton; Canton's required confirmations are range-checked before use. |
| M-106, M-112 | chain-name lookups on the signing path use the environment's endpoint-id map; the legacy table is no longer a fallback there. |
| M-113, M-114, M-118, M-119, M-132, M-135 | a receive-library mismatch is a vote, READ marker matching no longer consumes slots, pins on one chain share one history, `SourceChanged` and `Missing` agree under one key, a nilified READ payload hash is not "signed", and a nilified or differing Solana `PayloadHash` makes the packet re-verifiable. |
| M-115, M-116, M-117, M-130, M-131 | Aptos default adapter params distinguish "not found" from errors, and an adapter-params resource without a table handle is refused instead of defaulting; TON trace dispatch uses the rank key; AWS mnemonic mode honours `LZ_WALLETS_FILE_PATH`; the Solana `from` vote binds the program sequence, not parser-dependent instruction data; both-probes-timed-out is a bare timeout. |
| M-120, M-122, M-128 | quorum strategy matching uses Hall's condition with incremental selection and a binary-searched prefix, not slot expansion with augmenting paths. |
| M-123 | projected JSON subtrees that are dropped are charged against their own 16 MiB / 4 M-node budget. |
| M-127 | a Canton response with fewer signatures than the committee quorum is refused before it is hashed, and committee hashing and recovery run on the blocking pool, four at a time process-wide. |
| M-129 | READ JSON parse admission is capped per target (3 of 4 slots) and waits at most 2 s, a local admission outcome rather than a lost vote. |
| M-105 | S3 and GCS configuration objects are read twice and used only when both reads agree (3 attempts), and a bucket pair whose strategy has no `_providersSha256` of its providers file is refused. Add the key before upgrading; earlier releases ignore it. `provider_config convert` writes it and `validate` reports its absence. |
| M-107, L-80, I-21, I-36 | a provider's TON storage BOC is parsed once and voted by its root hash; those pre-quorum builds run on the blocking pool, four at a time process-wide; BOCs with the `0x68ff65f3` and `0xacc3a728` magics and URL-safe or unpadded base64 are accepted. |
| M-126 | `localhost` bypasses the proxy like literal loopback addresses. |
| M-136 | already fixed in the current parser; no change. |
| L-09, L-69, I-29, L-75, L-82, L-93, L-96, L-106, I-11, I-13, I-14, I-18, I-20, I-24, I-27, I-35 | URL and key-id redaction handles IPv6 and short identifiers, indexer credentials stay on their origin, hop-by-hop headers are dropped, `NO_PROXY=*` is honoured, error classes survive, and status codes, content types and query values are handled as the wire carries them. |
| L-52, L-58, L-59, L-65, L-67, L-74, L-86, L-88, L-89, L-99, L-104, I-34, L-107, I-25, I-16 | assorted decoding and classification fixes (IOTA event cap, Besu revert text, canonical Starknet felts, static-family chain inference, Aptos trailing-slash probe, Stellar missing receiver, process rank tracker for TON, inactive-wallet scoping, case-insensitive Azure identity, sibling-packet disclosure, integral float spellings, null TON children, `0X` opcodes, bare Aptos hashes). |
| M-111 | Move V301 and V302 sends carry `blockHash` and `blockNumber` read through the provider quorum, as ULNv2 does: by ledger version on Aptos and Movement, by transaction height on Initia. |
| L-55 | Canton readiness binds the scanned event to the resolved packet (`PacketSent` name and commitment hash), not the nonce alone. |
| L-60, L-72, L-76 | an index-only DVN option entry is skipped; Sui/IOTA duplicate-state validation serves V301 sends; a Starknet `L1_HANDLER` is refused by name in extra-context validation. |
| L-61, L-101 to L-103, L-105, I-05 | audit database ALPN, idempotent index DDL, per-transaction timeouts, DSN `connect_timeout`, user fallback and Read Committed isolation. |
| L-64, L-71, L-79, L-97 | the CLI health check runs before a runtime exists, accept errors evict idle connections, the runtime shuts down within 1 s of the server, and stdout logging drops records instead of blocking a worker. |
| L-70, L-91, I-06, I-38 | GCP default credentials are bounded to 30 s; clients set a 10 s connect timeout; HTTP/2 is enabled. |
| L-73, L-83, L-87, L-94, L-100, I-01 | bounded schema-issue reports, metrics updated only under the lock, bounded sign-stage label cardinality, bounded TON address text (the TON sender already failed closed when missing or unparseable), and legacy pathway formatting only on the error path with a linear JSON writer. |
| L-77, I-19, I-22, I-23, L-63 | stage observations survive request cancellation, terminal request logs carry request id, method and route, `/metrics` families are grouped and HTTP histograms are consistent under concurrent scrapes, and late backend signing failures are counted in `pillar_signer_late_failures_total`. |
| L-84 | legacy-only EVM chains (testnet `harmony`, `kiwi`, `kiwi2`, `polygoncdk`, `alpen`; mainnet `sepolia`) are no longer advertised, as runtime assembly requires EndpointV2 and ULN302. |
| L-53, L-92, I-15, I-28 | S3 configuration loads are serialized and request no response checksum (the SDK's body wrapper panics on trailer frames), the GCS client is shared, and `startup_report_from_env_map_async` reports S3 and GCS configurations. |
| L-54, L-78, L-85, I-10, I-17, I-26 | the rank loop shares the cache's probe round, partial rounds persist observed failures, rank reports commit and dispatch plans read ranks under one lock, a past deadline is an admission refusal, reused health keeps its original observation time, and entry-time expiry is classified by the request deadline. |
| L-66, L-68, L-56, M-133 | READ calls use ranked, entity-interleaved dispatch; bounded READ command concurrency, digest fingerprints and `plan_dispatch` for Move reads were already in place. |
| L-81, I-32 | startup computes the single-entity metric under the metrics lock, and the inferred constructor forwards authentication settings and shares the handle's rank tracker. |
| L-95, I-04, I-12 | an over-limit Lambda policy body is refused with a clear error, the absolute shutdown deadline is checked before a response is released, and executable-sourced GCP credentials are refused at start. |
| M-125 | compressed request bodies are decoded in 1 KiB steps and refused once a stream has consumed input well beyond its output, which bounds the work empty DEFLATE blocks can cost; decompression slots also queue for up to 2 s before a 503. |
| M-121 | upload bodies queue for a permit in arrival order and a stalled upload gives its permit back after three seconds, instead of being refused at once. One TCP peer (IPv6 by /64) holds or queues for at most a quarter of the permits; its further uploads wait behind its own. |
| M-133, M-134 | RPC admission keys on the provider entity of the dialled endpoint, and one entity holds at most three quarters of a chain's lane. |
| I-03 | the 400 "block confirmations not met" body names the caller's `blockConfirmation` (`required block confirmation: N`); the observed depth is logged at debug level. This replaces upstream's `current block confirmation: N`. |
| I-09 | the audit intent's conflict domain is the effective key, not the wallet name. |
| L-62 | the audit database connection computes its own RFC 5929 channel binding, so SCRAM-SHA-256-PLUS is offered where the certificate's signature algorithm has a hash. |
| I-37 | GCP credential headers are fetched at most once a second, and a KMS 401 drops the paced headers so the next request fetches fresh ones. |
| I-07 | an AWS profile that sets `duration_seconds` on a role is assumed with that `DurationSeconds` (900 to 43200), from its `source_profile` or `credential_source`; one with `web_identity_token_file` or `mfa_serial` is refused at start rather than silently given STS's default. |
| I-08 | S3 configuration loads keep one client per region, so a refresh reuses its cached credentials instead of renewing the SSO session the SDK rewrites in place. |
| I-30 | provider-config and heartbeat ages add the time the host spent suspended (`CLOCK_BOOTTIME` minus `CLOCK_MONOTONIC`, Linux). |
| I-31 | Aptos, Sui and IOTA V3 debug output gives `targetContract` and the DVN argument as `0x` hex, as upstream does; digests are unchanged. |
| I-33 | provider TLS refuses a peer that presents more than six intermediate certificates before webpki searches its paths. |
| L-05 | the `address` of Aptos, Movement, Sui and IotaMove mnemonic wallets is derived from the key that signs, the one `publicKey` reports. |
| L-90 | the constructor that takes dependencies built outside the provider handle is test-only. |
| L-57, L-98 | Not changed: the protocol or a dependency bounds them. [SECURITY.md](../SECURITY.md) records the part each one leaves open. |

Dependency updates in [PR #16](https://github.com/FP-Validated/pillar-client/pull/16): `azure_security_keyvault_keys` 1.0.1 (RUSTSEC-2026-0439, which also failed `main`'s scheduled audit job), `hyper` 1.12.0 and `h2` 0.4.20.

## Changes an operator can see

- **M-105.** S3 and GCS provider configuration must carry `_providersSha256` in the strategy object. Add it to the bucket strategy before rolling this image to a deployment that reads remote configuration; earlier releases ignore the key. Local, environment and ConfigMap configuration are unaffected.
- **M-121.** Uploads queue first-in first-out for a permit and a stalled upload gives its permit back after three seconds. Behind an ingress every client is the same TCP peer, so the ingress still has to rate-limit per client.
- **L-05.** The `address` of an Aptos, Movement, Sui or IotaMove mnemonic wallet now comes from the signing key and differs from upstream's BIP-32 address. KMS wallets are unaffected.
- **I-03.** The 400 body for unmet block confirmations names the caller's `blockConfirmation` (`required block confirmation: N`), not upstream's `current block confirmation: N`.

## Verification recorded

These are the checks the pull-request descriptions record. This document re-ran none of them and adds no live evidence.

- [PR #16](https://github.com/FP-Validated/pillar-client/pull/16): `cargo fmt --check`, `cargo clippy --workspace --all-targets` and `cargo test --workspace` pass; `cargo audit` reports no vulnerabilities; `cargo deny check` is ok. No separate end-to-end run (the workspace tests include the end-to-end files).
- [PR #17](https://github.com/FP-Validated/pillar-client/pull/17): the same three commands pass with no clippy warnings; `cargo deny check` is clean; `cargo audit` reports only the existing allowed pin-utils warning. Two tests were flaky under full-suite load and also fail intermittently on `main` in that checkout: `config_loader::tests::provider_config_refresh_failure_logs_the_position_but_not_the_value` and `read_data_http_e2e::reqwest_http_full_consumer...`. New tests cover the STS request carrying `DurationSeconds=900`, ages that include suspended time, the intermediate-certificate bound, per-peer upload admission and a mnemonic address that matches the signing key. End-to-end was skipped.
- Rollback is a revert of the pull request; the image tag in the deployment values is the rollback handle ([PR #16](https://github.com/FP-Validated/pillar-client/pull/16)).
