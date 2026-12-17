# Configuration

All configuration is environment based. Required:

| Variable | Meaning |
| --- | --- |
| `SERVER_PORT` | TCP port to bind. |
| `LAYERZERO_ENVIRONMENT` | `mainnet` or `testnet`. The configuration tooling also recognizes `sandbox`/`localnet`, but the mandatory DVN policy gate accepts only `mainnet` and `testnet`: with `sandbox` or `localnet` the process refuses to start, so those environments cannot sign. |
| `PROVIDER_CONFIG_TYPE` | `LOCAL`, `S3`, or `GCS`. |
| `SIGNER_TYPE` | `KMS`, `MNEMONIC`, or `LOCAL_MNEMONIC`. |
| `PILLAR_API_AUTH_TOKENS` | Comma-separated bearer tokens accepted on authenticated routes. Each must be at least 32 characters. |
| `PILLAR_PUBLIC_SIGN_ROUTES` | `true` serves `POST /` and `POST /v2/resolve-and-sign` without a bearer. Anything else, including unset, keeps them authenticated. Required for deployments that receive LayerZero DVN traffic, since LayerZero calls a registered endpoint with no credential of yours. Scoped to those two routes; the tokens above stay required either way. |
| `PILLAR_API_AUTH_ENABLED` | `false` serves **every** route without a bearer, including `/signer-info`, `/provider-health/report` and `/metrics`, and makes `PILLAR_API_AUTH_TOKENS` optional. Anything else, including unset, keeps authentication on. Only for deployments already restricted at the network edge — e.g. an ingress source-IP allowlist — because it exposes signer identity and internal state to any caller that reaches the port. |
| `PILLAR_DVN_GATE_URL` | HTTPS origin of the Control Gate. Plain HTTP is allowed only for a literal loopback address, for development. Requests to a literal loopback address or `localhost` never go through an environment proxy; any other origin follows `HTTPS_PROXY`/`NO_PROXY`. |
| `PILLAR_DVN_GATE_CA_FILE` | Optional path to a PEM CA bundle for an HTTPS Gate. Replaces the public roots only for Gate traffic; hostname and signed registry/permit verification still apply. |
| `PILLAR_DVN_GATE_TOKEN` | Dedicated `dvn-client` workload credential; keep it in the Client Secret, never policy YAML. |
| `PILLAR_DVN_GATE_KEY_ID` | Expected Ed25519 registry/permit signing key ID. |
| `PILLAR_DVN_GATE_PUBLIC_KEY` | Base64-encoded 32-byte Ed25519 public key, not the private signing seed. |
| `PILLAR_DVN_WORKLOAD_ID` | Authenticated workload ID registered with Control. |
| `PILLAR_DVN_INSTANCE_ID` | Unique Pod/process instance name matching that workload's configured prefix; two replicas must not share one value (on Kubernetes, for example, the Pod name from the downward API `metadata.name`). |

Provider configuration is upstream's `providers-v2.json` plus `quorum-strategy.json`
(`gasolina-audit` `213cd500`), both required; the retired `{ uris, quorum }` map is
refused at startup with a message naming it. By `PROVIDER_CONFIG_TYPE`:

| Variable | Applies to | Meaning |
| --- | --- | --- |
| `LAYERZERO_PROVIDER_CONFIG` | `LOCAL` | Inline `providers-v2.json`: `{ "entities": [...], "chains": { "<chain>": { "rpc": [{ "uri", "category", "entity", "headers"? }] } } }`. Canton also needs a `sequencer` entry, `https://<sequencer>[?sequencer-validators=<0x keys>&sequencer-quorum=<n>]` with an `authorization` header, and its first `rpc` URI must carry `admin-api` and `wallet-url`, as upstream requires. |
| `LAYERZERO_QUORUM_STRATEGY_CONFIG` | `LOCAL` | Inline `quorum-strategy.json`, required with the inline providers: `{ "default": { "allOf"?, "oneOf"? }, "chains"?: { "<chain>": { "rpc": {...} } }, "restrictions"?: { "minimumMaxEntities" } }`. |
| `LAYERZERO_PROVIDER_CONFIG_FILE_PATH` | `LOCAL` | `providers-v2.json` from a file; wins over the inline form. |
| `LAYERZERO_QUORUM_STRATEGY_CONFIG_FILE_PATH` | `LOCAL` | `quorum-strategy.json` from a file, required with the providers file. |
| `CONFIG_BUCKET_NAME` | `S3`, `GCS` | Bucket holding `providers-v2.json` and `quorum-strategy.json`; both are read on every load. |
| `LAYERZERO_CDK_DEPLOY_REGION` | `S3`, Lambda extra-context, `MNEMONIC`, `KMS` + `AWS` | AWS region. `S3` defaults to `us-east-1`; Lambda extra-context requires it; the `MNEMONIC` signer's Secrets Manager uses it, else the AWS SDK default region chain (`AWS_REGION`, profile, instance metadata), else `us-east-1`; AWS KMS uses it, else the SDK default region chain. |
| `GCP_PROJECT_ID` | `GCS` | Required by configuration validation; the bucket is addressed by name, so the value does not select it. |

`category` is `internal`, `dedicated_external` or `shared_external`; every `entity`
must be listed in `entities`. A strategy counts **distinct entities** among the
providers that returned the same answer: `{ "any": n }` needs `n` entities from any
category, `{ "internal": n }` needs `n` internal ones, `allOf` requirements must all
hold and one `oneOf` alternative must, one entity fills at most one *category* slot
(`any: n` is a separate threshold on distinct agreeing entities that overlaps them, so
`{ "allOf": [{ "internal": 1 }, { "any": 2 }] }` is met by two entities), and `"max"`
resolves to the pool's entity count. Two URIs of one entity are one vote. Only each
chain's `rpc` pool is dispatched; other endpoint types are validated and ignored, and a
roster chain without an `rpc` pool does not start. A pair is refused at load when an
entry or category is invalid, an entity is unregistered, a field is unknown, a
strategy is unsatisfiable by its pool or needs no agreement at all (including a `oneOf`
alternative that asks for no entity), or a `"max"` falls
below `minimumMaxEntities`. Agreement is still exact: if two different answers could
each meet the strategy, the call fails rather than picking one.

`cargo run -p pillar-config --example provider_config -- convert <legacy.json>
<labels.json> <out-dir>` rewrites a retired file, given a `{ "<host>": { "category",
"entity" } }` label per URI host, and refuses to write a pair that would not start;
`... -- validate <providers-v2.json> <quorum-strategy.json> [chains]` runs the startup
loader offline and prints a redacted summary; warnings such as unmatched strategy
keys appear in the service log whenever the configuration loads. Examples are in
`crates/pillar-config/examples/provider-config/`.

On `S3` and `GCS` the bucket is re-read every 60 seconds and a usable
configuration replaces the one serving, atomically: providers, entities and strategy
are one generation. Every reader of provider configuration - the signing path,
`/provider-health`, `/available-chains` - moves to the new one together, and anything
that has to combine two reads of it pins one generation for the whole operation: a
sign request from start to finish, and `/ready`, which asks whether any advertised
chain is healthy. Each load of the two objects is bounded at 30 seconds. A read of
either object that fails or times out, or a pair that fails the load checks above,
leaves the previous configuration serving and is counted under
`pillar_provider_config_refresh_total{result="error"}`; at startup the same failure
stops the process. `result="rejected"` counts a loaded pair the publish gate still
refuses.

What a refresh can change is the URIs, entities and strategies behind the chains this
instance was started for. The chain set itself is fixed for the process
lifetime. It cannot **add** a chain: wallets, signer
backends and contract tables are assembled once at startup, so a chain that
appears in a later write is dropped rather than advertised as signable. It
cannot **remove** one either: a file that no longer carries a chain named by
`LAYERZERO_AVAILABLE_CHAIN_NAMES` fails the read, so the previous configuration
keeps serving and the failure is counted under
`pillar_provider_config_refresh_total{result="error"}`. Note the cost of that:
until the file carries the chain again, or an operator changes the roster and
restarts, no URI change in the same file is applied either.

Signer configuration:

| Variable | Applies to | Meaning |
| --- | --- | --- |
| `KMS_CLOUD_TYPE` | `KMS` | `AWS`, `GCP`, or `AZURE`. |
| `LAYERZERO_KMS_IDS` | `KMS` | Comma-separated key identifiers. |
| `AZURE_KEY_VAULT_URL` | `KMS` + `AZURE` | Key Vault base URL. |
| `GCP_PROJECT_ID`, `GCP_KEY_RING_ID` | `KMS` + `GCP` | Key ring location. |
| `LAYERZERO_WALLETS` / `LAYERZERO_WALLETS_FILE_PATH` | `LOCAL_MNEMONIC`, `MNEMONIC` | Wallet definitions per chain type. A wallet serves a chain only when its `byChainType` defines that chain's type and, if set, its `supportedChainNames` names the chain; startup refuses a configured chain that no wallet serves, and an unknown wallet field. With `SIGNER_TYPE=KMS` startup refuses either variable: each `LAYERZERO_KMS_IDS` key signs every configured chain, so a per-chain scope could not be enforced. |
| `LAYERZERO_WALLET_MNEMONIC_MAPPING` / `..._FILE_PATH` | `LOCAL_MNEMONIC` | Mnemonic and derivation path per wallet. |

Optional:

| Variable | Meaning |
| --- | --- |
| `LAYERZERO_AVAILABLE_CHAIN_NAMES` | Restrict the environment's non-deprecated V2/V302 chain union (comma-separated). Unknown names are excluded; selected chains require provider config. |
| `LAYERZERO_DEBUG_MODE` | Include `debugInfo` in sign responses. |
| `EXTRA_CONTEXT_REQUEST_URL` / `EXTRA_CONTEXT_REQUEST_AUTH_TOKEN` | External extra-context check over HTTPS. |
| `EXTRA_CONTEXT_AWS_LAMBDA_NAME` | External extra-context check over Lambda (mutually exclusive with the URL form); needs `LAYERZERO_CDK_DEPLOY_REGION`. |
| `PILLAR_IMAGE_VERSION` | Version string reported by `GET /version` and `pillar_build_info`. |
| `PILLAR_MAX_CONNECTIONS` | Concurrent connection cap (default 1024). The server speaks HTTP/1.1 only, so a connection carries one request at a time and this is also the in-flight request bound. |
| `PILLAR_SHUTDOWN_GRACE_SECONDS` | Total shutdown grace G (default 25 seconds); connection draining and in-flight work are bounded by absolute deadline D = T0 + G. The orchestrator termination grace period must exceed this value. |
| `PILLAR_SHUTDOWN_WITHDRAWAL_SECONDS` | Withdrawal interval W (integer seconds when explicitly set; default `min(5 seconds, G/5)` with `Duration` precision; `0` is allowed; must be less than G). At shutdown T0, `POST /` and `POST /v2/resolve-and-sign` are rejected after authentication with HTTP 500 `{"statusCode":500,"body":"resource_draining"}`, and `/ready` returns 503; `GET /` remains 200 `HEALTHY`. The listener keeps accepting until E = T0 + W to allow endpoint withdrawal. W is carved out of G, not added: in-flight work admitted before T0 can finish until D = T0 + G, then budgets close and remaining connections are cancelled; idle keep-alive connections close at E. Draining responses carry `Connection: close`. Kubernetes SIGTERM/preStop has not been exercised, and load-balancer/client races are narrowed, not removed. |
| `PILLAR_ADMISSION_WAIT_MS` | Bounded resource wait (default 2000); capped by the original absolute request deadline. |
| `PILLAR_{SIGN,RPC,KMS}_CONCURRENCY` | Global active caps: 64 / 64 / 16. |
| `PILLAR_{SIGN,RPC,KMS}_CHAIN_CONCURRENCY` | Source-lane active caps: 8 / 8 / 4. RPC also shares a target-chain cap; KMS shares the per-key-reference cap below. |
| `PILLAR_{SIGN,RPC,KMS}_QUEUE_CAPACITY` | Shared waiting allowances: 128 / 512 / 128, plus at most one reserved first waiter per fixed lane when waiting is enabled. |
| `PILLAR_{SIGN,RPC,KMS}_CHAIN_QUEUE_CAPACITY` | Per-lane waiting caps: 16 / 64 / 16. |
| `PILLAR_KMS_KEY_CONCURRENCY` | Shared active cap per supplied KMS key reference string (default 4); see the note below the table for which string each provider supplies. |
| `PILLAR_KMS_CHAIN_KEY_CONCURRENCY` | Per-lane cap on active KMS permits for each supplied resource string in this process. Default is `min(PILLAR_KMS_KEY_CONCURRENCY - 1, PILLAR_KMS_CHAIN_CONCURRENCY)` when key cap is above 1 (defaults 4/4 → 3); with key cap 1 the limit is 1 and startup warns that headroom is impossible. Explicit 0 or a value above the key cap is rejected; a value equal to the key cap is also rejected when that cap exceeds 1. Values above `PILLAR_KMS_CHAIN_CONCURRENCY` but no greater than the key cap are accepted; the source-lane cap remains an independent bound. With default key cap 4, a single saturated source's maximum occupancy of one resource string falls from 4 permits to 3; this is an occupancy limit, not measured throughput. It counts supplied resource strings, not physical keys, remote KMS quota or fleet-wide usage; multiple saturated sources can still fill the shared resource cap. The supported production guarantee is the resolved-key Azure signing path; the configured resource string is not normalized into provider or physical-key identity. |
| `PILLAR_AUDIT_ENABLED` | Optional synchronous durable signing audit; default `false`. No database connection or completion-worker pool when disabled. |
| `PILLAR_AUDIT_DATABASE_URL` | Required when audit is enabled; remote PostgreSQL uses `sslmode=require` with rustls/WebPKI certificate and hostname checks (not `verify-full`/`verify-ca`); plaintext is limited to literal loopback/Unix sockets. |
| `PILLAR_AUDIT_NAMESPACE` | Required audit scope, 1–128 characters of `[A-Za-z0-9._-]`; replicas must share it and the same quota. |
| `PILLAR_AUDIT_TIMEOUT_MS` | Database operation deadline, including connection/lock/COMMIT (default 2000, maximum 5000), bounded by the caller deadline. |
| `PILLAR_AUDIT_MAX_ATTEMPTS` | Retained-attempt quota per namespace (default 100000, maximum 1000000); every attempt counts, including repeated deliveries of one packet; no TTL or automatic deletion. |

KMS resource strings are not normalized across key spellings. Azure charges the one-time public-key fetch to the configured key id and every signature (including hedges) to the resolved key reference the fetch returns; GCP charges both to the configured version name; AWS charges a public-key lookup to the configured key id (or to an id already resolved for the other key type) and ECDSA signing to the immutable key id that lookup returns, resolved on first use, while Ed25519 signing without audit is charged to the configured key id until a public-key lookup for that key type has populated the cache and to the resolved key id afterwards (`crates/pillar-signer/src/{azure/adapter.rs,gcp.rs,aws.rs}`). Resolutions are cached for the process lifetime without invalidation, so a key rotation takes effect only after a restart ([SECURITY.md](../SECURITY.md#operator-responsibilities)). The budget is therefore not a physical-key or remote-quota guarantee.
For Solana, the `/signer-info` response uses a signer address label. Mnemonic, AWS
and GCP keys use `base58` of the first 32 bytes of SEC1 `04||X||Y`; Azure uses
`base58(X)`. The `publicKey` field contains `X||Y` for every signer kind.

Resource waits and SDK calls inherit one absolute deadline. Local admission failures
remain legacy 500 envelopes; the CLI's 58s deadline closes the socket without a
timeout envelope, and a failed wallet batch never returns partial signatures.
Successful GET/HEAD terminal logs are debug-level; failures remain visible.

The caps are per process, not fleet-wide rate limits. Background RPC rounds have
their own 10s deadline and reduced lane capacity; speculative Azure hedges never
wait for a permit. Synthetic load scenarios cover these defaults; operators must
calibrate production limits against their workload.

For every `ReadV1002` target, select archive providers whose configured endpoint
honors the EIP-1898 block hash and `requireCanonical`. Restrict failover and entity
quorum to eligible providers. Reject READ requests when this quorum cannot be met.
See [Operator responsibilities](../SECURITY.md#operator-responsibilities) for the controls.

Audit-on commits validated intent and immutable effective signing identity before
each wallet effect, then signature fingerprints before 200. It is not a queue,
signature cache, recovery engine, or exactly-once guarantee. Unknown attempts are
retained; a retry revalidates and appends a new attempt. See the durable signing
section in [SECURITY.md](../SECURITY.md) before enabling it.

Production guidance: use `SIGNER_TYPE=KMS`. Mnemonic backends exist for local
development and tests; they keep key material in the process environment. They are
subject to the mandatory Control Gate below, so a local run needs a reachable Control.

## Mandatory selective signing policy

Deploy the compatible `pillar-rpc` Control API and configure its dedicated DVN
workload credential before upgrading a signing Client. Missing Gate configuration,
an unavailable Gate, or a missing/invalid signed registry fails closed; the
optional durable signing audit is not a policy bypass.

The Client enrolls its actual chain roster, verifies the minimal signed asset
registry, and acknowledges the applied revision. Revision-zero enrollment is
inventory only, not readiness or an applied policy. Each signing request then
uses the verified packet's chain/OApp identity and available token facts to request
a short-lived permit bound to its exact intent, wallet scope, instance and boot.
The HTTP V1/V2 envelope is unchanged; a policy refusal never reaches the signer.

Control's Backoffice provides chain-direction, asset-group, asset and address-role
pauses plus fleet-wide rolling message/asset-amount limits. Native chain display
addresses must be converted to canonical protocol addresses; an OApp sender is
not the token owner's wallet. Unknown required asset facts fail closed.
Count limits charge first-authorized unique messages, not KMS calls or delivery.
Message identity preserves native endpoint IDs, including independent READ
channels, separately from physical chain policy scopes. Receiver-library
migration and registry classification changes do not reset an admission or
turn an unchanged source packet into a different message.

Central pause takes effect for new authorizations at database commit. Previously
issued permits (at most two seconds) and already-dispatched KMS operations cannot
be recalled. A Control/Postgres outage stops new signing, unlike an RPC gateway's
last-known-good routing mode. Never roll back to an ungated binary as an automatic
availability fix. See [SECURITY.md](../SECURITY.md#mandatory-dvn-control-gate).

The Client and Control must agree on the DVN wire v1 contract.
`crates/pillar-core/tests/fixtures/dvn-wire-v1.json` (6,484 bytes, SHA-256
`a35d1d1eab1d23d02d794d705e730b1f692e3b181ae0853f0f8b6a32c60bcd6d`) is the copy
both repositories test against; the 2026-11-17 change review found the two copies
identical. Compare the hashes before pairing a Client with a Control build.

The Gate is part of startup: a Client that cannot enroll and apply a registry does
not start. While running, the registry is re-read and re-acknowledged every 10
seconds, and at once after an accepted provider-config change (which would otherwise
end readiness until the next period). A failed refresh ends readiness immediately;
without a successful acknowledgement readiness also lapses after 25 seconds. While
not ready, signing is refused and `/ready` answers 503. Key, token and CA rotation
has an order that matters: see
[SECURITY.md](../SECURITY.md#rotating-the-gate-key-token-and-ca).
