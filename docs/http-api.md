# HTTP API

JSON responses use a `{ "statusCode": ..., "body": ... }` envelope. Two routes
are not JSON and carry no envelope: `GET /` returns the bare string `HEALTHY`,
and `GET /metrics` returns Prometheus text. Framework-level responses for
unmatched routes are not enveloped either.

If the pinned `NoCode` or execution revert in READ obtains the unique entity quorum, the API uses the following domain refusal format.

```json
{
  "statusCode": 400,
  "body": "ReadV1002 command is unresolvable: target has no code at the pinned block",
  "code": "UNRESOLVABLE_COMMAND",
  "retryable": false
}
```

The `body` for an execution revert is `ReadV1002 command is unresolvable: execution reverted at the pinned block`.
The API returns both refusals before calling the signer. A single negative observation does not replace a quorum.
Timeouts, transport failures, malformed DATA, and ordinary RPC errors are existing internal/quorum errors and are not classified as this domain refusal.
Strict-schema error consumers must allow the `code` and `retryable` fields. The envelopes for other errors and successful responses remain unchanged.

As upstream does, an EVM, Starknet or Stellar source transaction with no trusted
`PacketSent` matching the request (another nonce or sender, an untrusted
emitter, or a reverted EVM transaction) returns HTTP 400 with `statusCode: 400`
and a `body` of `cannot find packet event for srcTxHash <srcTxHash> on pathway
<pathway JSON>`. This is a typed `BadRequest` classification; unrelated
provider/internal failures remain HTTP 500 even if their diagnostic text
contains the same suffix.
Implementation and response tests: `crates/pillar-runtime/src/layerzero_runtime/packet_resolver.rs`,
`crates/pillar-core/src/lib.rs`, and
`crates/pillar-runtime/src/tests/packet_identity_http_tests.rs`.

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/` | public | Liveness; always `HEALTHY` while the process runs. |
| `GET` | `/ready` | public | Readiness: 200 `READY`, or 503 `NOT_READY` while draining or when no configured chain is healthy. |
| `POST` | `/v2/resolve-and-sign` | **bearer**, or public with `PILLAR_PUBLIC_SIGN_ROUTES=true` | Resolve the source event and return DVN signatures. |
| `POST` | `/` | **bearer**, or public with `PILLAR_PUBLIC_SIGN_ROUTES=true` | Legacy V1 sign entrypoint. |
| `GET` | `/signer-info?chainName=<chain>` | **bearer**, or public with `PILLAR_API_AUTH_ENABLED=false` | Signer addresses and public keys for a chain. |
| `GET` | `/available-chains` | public | Chain names this instance serves. Fixed for the process lifetime; a refresh changes only the URIs and quorums behind them. |
| `GET` | `/environment` | public | Configured LayerZero environment. |
| `GET` | `/provider-health` | public | Per-chain boolean health. |
| `GET` | `/provider-health/report` | **bearer**, or public with `PILLAR_API_AUTH_ENABLED=false` | Per-provider detail with a check timestamp. It is the full result of the health round behind `/provider-health` and shares its cache and refresh, so a report request starts no probe round of its own. Indexer and TronWeb entries carry `"diagnostic": true` and do not affect chain health. |
| `GET` | `/metrics` | **bearer**, or public with `PILLAR_API_AUTH_ENABLED=false` | Prometheus text format. |
| `GET` | `/version` | public | Configured image version. |

Authenticated routes require `Authorization: Bearer <token>` where the token is
one of `PILLAR_API_AUTH_TOKENS`; tokens are compared in constant time and every
rejection returns the same `401 Unauthorized` envelope regardless of cause.
Configure the token in your Prometheus scrape job as well.

`PILLAR_PUBLIC_SIGN_ROUTES=true` drops that requirement from the two signing
routes and nothing else: `/signer-info`, `/provider-health/report` and
`/metrics` stay authenticated, so the tokens remain required to boot. The
startup report prints `sign_routes:` on every boot, so an instance cannot end up
serving signatures without a credential unobserved.

A DVN policy refusal on the signing routes is HTTP 500. With
`PILLAR_PUBLIC_SIGN_ROUTES=true` its body is `DVN signing denied by policy` when the
Control Gate said no and `DVN authorization unavailable` for every other policy
refusal, so an anonymous caller does not learn which internal stage failed; operators
keep the stage in `pillar_dvn_authorizations_total{outcome}` and the log. With the
switch off, callers hold a token and read the stage (SECURITY.md, "Gate transport,
timing and outcomes").

`PILLAR_API_AUTH_ENABLED=false` drops it from every route and makes the tokens
optional. Use it only where callers are already restricted before the port —
the mainnet deployment gates them with an ingress source-IP allowlist, which a
shared bearer token does not improve on. Without such an edge restriction this
publishes signer identity and internal provider state, so it must stay unset.
Both switches take one exact string and default to the closed state, and the
startup report prints `api_auth:` next to `sign_routes:` on every boot.

Readiness is service-level, not per-chain: the instance is ready while **at
least one** configured chain is healthy, so read `/provider-health` for per-chain
availability rather than inferring it from `/ready`. Both are served from one
cache that treats a value as fresh for 15s and, if the refresh fails, keeps
serving the previous value for up to 120s in total — so neither flips the moment
an RPC endpoint dies. Point a Kubernetes readiness probe at `/ready`, not `/`:
`/` is a constant liveness string and cannot express draining or unhealthy
providers.

Clients may send `x-request-id`; it is recorded in server logs and attached to
error extensions, otherwise the server generates one. It is **not** returned as a
response header, so a caller cannot correlate a failure response with a server
log line on its own.
