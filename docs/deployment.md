# Deployment

## Startup

Startup prints a redacted configuration report (provider URLs are reduced to their
scheme, since a vendor can put a key in the host name; headers and key identifiers
are masked, tokens are shown only as a count, and an entity label
with characters outside `[A-Za-z0-9._-]` is shown as `<unlisted entity>`) and,
on mainnet, warns per chain about any provider URI that is neither `https` nor
literal-loopback `http`. It then binds
`0.0.0.0:$SERVER_PORT`. Authentication is on by default, and startup refuses if
`PILLAR_API_AUTH_TOKENS` is missing or holds a token shorter than 32 characters.
With `PILLAR_API_AUTH_ENABLED=false` every route is public and tokens are
optional; keep that mode behind network-edge controls.

## Sui and IOTA providers

Sui provider entries under `chains.sui.rpc` must use a Sui GraphQL RPC URL (for
example `https://graphql.mainnet.sui.io/graphql` or the corresponding testnet
endpoint), not a fullnode JSON-RPC URL. The service sends read-only GraphQL
queries for Sui events, transaction/checkpoint data, shared-object owners, Move
function signatures and transaction simulation. Configure distinct GraphQL
providers as usual so the configured provider quorum remains effective. IOTA
(`iotal1`) continues to use `iota_*` JSON-RPC and must retain IOTA JSON-RPC URLs.
This change deliberately diverges from upstream gasolina, which still uses Sui
JSON-RPC; it is required by Sui's JSON-RPC decommission.
A JSON-RPC URL left in the Sui pool is treated as a failing provider, so it
reduces the number of providers that can meet the quorum.

## Graceful shutdown

On `SIGTERM` or `SIGINT`, shutdown starts at T0. `GET /ready` returns 503 and
the two signing routes reject new work immediately; the listener continues
accepting connections until E = T0 + the withdrawal interval, then graceful
connection draining continues only until D = T0 +
`PILLAR_SHUTDOWN_GRACE_SECONDS`. The withdrawal interval is part of, not added
to, the grace period. Requests admitted before T0 may finish until D; at D the
budgets close and remaining connections are cancelled. Idle keep-alive connections
are closed at E. Configure the orchestrator's termination grace period longer
than `PILLAR_SHUTDOWN_GRACE_SECONDS` so the process can complete its own drain.
This behavior has not been exercised with Kubernetes SIGTERM/preStop; endpoint
withdrawal and client/load-balancer races are narrowed, not eliminated.

## Docker

```bash
docker build -t pillar-client:local .
docker run --rm -p 8080:8080 --env-file ./pillar.env pillar-client:local
```

The image runs as a non-root user, pins its base images by digest, defaults to
`SERVER_PORT=8080`, and health-checks `GET /ready` with `pillar healthcheck`,
which exits 0 only on a 200. The runtime stage installs no packages: the CA bundle
is copied from the digest-pinned builder, and the image has no `curl`. Use `GET /`
for liveness. `/ready` includes the Control Gate (see
[the policy gate](configuration.md#mandatory-selective-signing-policy)): while Control is
unreachable the container turns unhealthy, and a restart cannot clear that, because
startup needs the Gate too. Do not attach a restart-on-unhealthy policy to it.

## Source and release images

This repository is the public source. The maintainers' own release images are
published to a private container package and are not distributed; build your own
image from this tree with the `Dockerfile` above. An image built from this tree
carries `org.opencontainers.image.source=https://github.com/FP-Validated/pillar-client`
and `org.opencontainers.image.revision=<commit>` (pass `--build-arg VCS_REVISION=...`),
so the commit an image was built from can be read from the image itself.
