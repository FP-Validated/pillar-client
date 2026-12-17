<div align="center">

# Pillar Client

**A LayerZero DVN client in Rust: provider quorum, policy gate, KMS signing.**

[![CI](https://github.com/FP-Validated/pillar-client/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/FP-Validated/pillar-client/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.94.1+](https://img.shields.io/badge/rust-1.94.1%2B-orange.svg)](Cargo.toml)
[![Audit: Guardian 5/5](https://img.shields.io/badge/audit-Guardian%205%2F5-brightgreen.svg)](audits/README.md)

[Security audit](#security-audit) ·
[Features](#features) ·
[Quick start](#quick-start) ·
[Documentation](#documentation) ·
[Workspace layout](#workspace-layout) ·
[Contributing](#contributing)

</div>

Pillar Client is the off-chain verifier of a LayerZero DVN (Decentralized Verifier Network). For
every sign request it:

1. resolves the `PacketSent` event on the source chain through a quorum of independent RPC
   providers;
2. checks readiness (confirmations), expiration, already-signed state and optional extra context;
3. obtains a short-lived permit from the DVN Control Gate (a policy refusal never reaches the
   signer);
4. builds the destination ULN verify call data for the destination chain family;
5. signs it with a cloud KMS key or a local mnemonic.

It serves a small HTTP API and Prometheus metrics, and runs the same binary against LayerZero
`mainnet` and `testnet`. A signature is an on-chain attestation, so unsupported
`(chain, environment, ULN version)` combinations are refused instead of approximated.

## Security audit

Pillar Client was audited by [Guardian](https://guardian.security) between October 16 and
December 4, 2026, in two rounds (Main Review and Remediation Review).

| | |
| --- | --- |
| **Confidence ranking** | **5 / 5, Very High Confidence** |
| Report | [`audits/Four-Pillars-Pillar-Client-LayerZero-DVN-December-2026.pdf`](audits/Four-Pillars-Pillar-Client-LayerZero-DVN-December-2026.pdf) (602 pages, December 4, 2026) |
| Scope | 145,649 source lines across 485 files |
| Commits | Main Review `7812e5f`, Remediation Review `36e1408`, latest reviewed `f1d727d` |

| Severity | Total | Resolved | Partially resolved | Acknowledged | Pending |
| --- | ---: | ---: | ---: | ---: | ---: |
| Critical | 1 | 1 | 0 | 0 | 0 |
| High | 10 | 10 | 0 | 0 | 0 |
| Medium | 148 | 144 | 4 | 0 | 0 |
| Low | 119 | 113 | 3 | 3 | 0 |
| Informational | 41 | 38 | 3 | 0 | 0 |
| **All** | **319** | **306** | **10** | **3** | **0** |

The ranking combines finding severity, remediation outcome and the reviewer's assessment of latent
risk. It covers the code at the commits above and is not a guarantee. Details, checksum and the
scale: [audits/README.md](audits/README.md).

## Features

- **Chain families:** EVM (including Tron), Move (`aptos`, `initia`, `movement`), Sui (`sui`,
  `iotal1`), Solana, TON, Starknet, Stellar and Canton. What each family builds is in
  [docs/chain-support.md](docs/chain-support.md).
- **Provider quorum:** every read is decided by a strategy over distinct provider entities.
  Differing answers never merge, and a read fails closed when the strategy is not met.
- **Signers:** AWS KMS, GCP KMS, Azure Key Vault, or a local mnemonic for development.
- **Mandatory policy gate:** signing requires a DVN Control Gate holding a signed registry.
  Chain-direction, asset-group, asset and address-role pauses and fleet-wide rolling limits are
  enforced before the signer is reached.
- **Durable signing audit:** optional synchronous record of every signing attempt in PostgreSQL.
- **Operations:** bearer authentication on by default, redacted startup report, bounded concurrency
  and admission, graceful drain, `/ready` and `/provider-health`, Prometheus metrics.
- **Container image:** non-root, base images pinned by digest.

## Quick start

You need Rust 1.94.1 or newer (or Docker), RPC providers for the chains you serve, a signing key,
and a reachable DVN Control Gate. The Gate is mandatory: without its settings the process refuses to
start, so a working configuration needs the `PILLAR_DVN_*` variables below as well as the provider
and signer settings.

```bash
cargo build --release -p pillar-cli

SERVER_PORT=8080 \
LAYERZERO_ENVIRONMENT=testnet \
LAYERZERO_AVAILABLE_CHAIN_NAMES=bsc \
PROVIDER_CONFIG_TYPE=LOCAL \
LAYERZERO_PROVIDER_CONFIG='{"entities":["operator","provider-a"],"chains":{"bsc":{"rpc":[{"uri":"https://bsc-a.example","category":"internal","entity":"operator"},{"uri":"https://bsc-b.example","category":"dedicated_external","entity":"provider-a"}]}}}' \
LAYERZERO_QUORUM_STRATEGY_CONFIG='{"default":{"allOf":[{"any":2}]}}' \
SIGNER_TYPE=KMS KMS_CLOUD_TYPE=AWS LAYERZERO_KMS_IDS=arn:aws:kms:...:key/... \
PILLAR_API_AUTH_TOKENS="$(openssl rand -hex 24)" \
PILLAR_DVN_GATE_URL=https://control.example \
PILLAR_DVN_GATE_TOKEN=... \
PILLAR_DVN_GATE_KEY_ID=... \
PILLAR_DVN_GATE_PUBLIC_KEY=... \
PILLAR_DVN_WORKLOAD_ID=... \
PILLAR_DVN_INSTANCE_ID=pillar-client-0 \
./target/release/pillar
```

The `...` values are yours to supply; `PILLAR_DVN_GATE_PUBLIC_KEY` is the base64 32-byte Ed25519
public key of the Control Gate. With Docker:

```bash
docker build -t pillar-client:local .
docker run --rm -p 8080:8080 --env-file ./pillar.env pillar-client:local
```

The maintainers' release images are not distributed; build your own from this tree. Production
guidance is `SIGNER_TYPE=KMS`: the mnemonic backends keep key material in the process environment.
See [docs/configuration.md](docs/configuration.md) for every variable and
[docs/deployment.md](docs/deployment.md) for startup, shutdown and image details.

## Documentation

| Document | Contents |
| --- | --- |
| [docs/configuration.md](docs/configuration.md) | Environment variables, provider and quorum configuration, signers, the mandatory policy gate |
| [docs/http-api.md](docs/http-api.md) | Routes, authentication, response envelopes, readiness |
| [docs/metrics.md](docs/metrics.md) | Prometheus metrics |
| [docs/chain-support.md](docs/chain-support.md) | ULN versions, builder capability per chain family, Stellar and Canton |
| [docs/deployment.md](docs/deployment.md) | Startup report, graceful shutdown, Docker, release images |
| [docs/development.md](docs/development.md) | CI, local checks, generated tables, benchmarks, opt-in tests |
| [SECURITY.md](SECURITY.md) | Reporting, operator responsibilities, cost limits, the Control Gate, known divergences from upstream |
| [audits/](audits/README.md) | Published audit report |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |

## Workspace layout

| Crate | Role |
| --- | --- |
| `pillar-cli` | Binary entrypoint; loads configuration and serves the HTTP API. |
| `pillar-api` | Axum router, request middleware, error mapping, metrics endpoint. |
| `pillar-core` | Request/response models and the `PillarApp` sign workflow. |
| `pillar-runtime` | Composition root: config loading, provider health, LayerZero wiring, validation, signer. |
| `pillar-config` | Environment parsing, provider/wallet config, generated LayerZero static tables. |
| `pillar-layerzero` | Packet, proof and ULN call-data builders per destination family. |
| `pillar-signer` | Local mnemonic and AWS/GCP/Azure KMS signer backends, chain address derivation. |
| `pillar-metrics` | Prometheus text rendering. |
| `pillar-client` | Client library for talking to a running instance. |
| `pillar-bench` | Opt-in Criterion benchmarks (excluded from the default build). |

## Development

```bash
cargo +1.98.1 fmt --all --check
cargo +1.98.1 clippy --workspace --all-targets
cargo +1.98.1 test --workspace --locked
cargo audit && cargo deny check
```

CI pins Rust 1.98.1; the minimum supported version is 1.94.1. The generated LayerZero tables under
`crates/pillar-config/src/generated_*.rs` are never edited by hand. See
[docs/development.md](docs/development.md).

## Security

Report a suspected vulnerability privately through
[GitHub private vulnerability reporting](https://github.com/FP-Validated/pillar-client/security/advisories/new),
not in a public issue. The policy, scope and response targets are in [SECURITY.md](SECURITY.md).

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## License

MIT, see [LICENSE](LICENSE).
