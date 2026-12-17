# Development

## Continuous integration and local checks

CI (`.github/workflows/ci.yml`) runs on pushes to `main`, `v*` tags, pull requests
and a weekly schedule, in six jobs: fmt, Clippy, tests and the release build with
Rust 1.98.1; `cargo check` at the declared MSRV 1.94.1; the generated-config
integrity check; `cargo audit`, `cargo deny` and a CycloneDX
SBOM; the macOS TON release lifecycle; and a container build that checks the
revision label and that the binary refuses to start without configuration. The
container job runs only after the test, supply-chain and generated-config jobs
pass. The image is not pushed; on pushes the saved image tar gets a GitHub build
provenance attestation. Warnings are errors. Rust 1.99 reports `double_must_use`
on `async_trait`-generated futures, so stay on the pinned toolchain:
`rustup toolchain install 1.98.1 --component rustfmt --component clippy`.

```bash
cargo +1.98.1 fmt --all --check
cargo +1.98.1 clippy --workspace --all-targets
cargo +1.98.1 test --workspace --locked   # 15 tests are #[ignore], opt-in; see Opt-in tests below
cargo audit && cargo deny check     # dependency and license policy
```

## Generated tables

`crates/pillar-config/src/generated_layerzero_evm.rs`,
`generated_layerzero_environment.rs`, `generated_ton_layerzero.rs`,
`generated_layerzero_legacy_chain_ids.rs` and `generated_chain_metadata.rs` are
generated tables — never edit them by hand. There is one generator per file. Each
header records its input digests, its row counts and a sha256 of the table body,
and CI recomputes the counts and the body digest, so an in-place value edit fails
the build. The environment, EVM and TON generators read the upstream LayerZero
deployment configuration from `PILLAR_AUDIT_ROOT`, the legacy chain ids only the
lz-definitions package, and the chain metadata the upstream
`chain-metadata-config/values/src` directory in `CHAIN_METADATA_ROOT`:

```bash
# gasolina-audit 213cd500 (1.2.66): the app root, not the repository root
export PILLAR_AUDIT_ROOT=/path/to/gasolina-audit/migrated/offchain-monorepo

# per-environment chain capability (1259 entries)
node scripts/generate-layerzero-environment-capability.mjs

# LayerZero endpoint ids and EVM deployments (874 endpoints, 4033 deployments)
LZ_DEFINITIONS_ROOT=/path/to/@layerzerolabs/lz-definitions \
  node scripts/generate-layerzero-static-config.mjs

# TON code cells and deployments (23 cells, 29 deployments)
LZ_TON_SDK_ROOT=/path/to/@layerzerolabs/lz-ton-sdk-v2 \
  node scripts/generate-ton-static-config.mjs

# v1 chain ids as lz-definitions' getNetworkForChainId resolves them (941 ids)
LZ_DEFINITIONS_ROOT=/path/to/@layerzerolabs/lz-definitions \
  node scripts/generate-layerzero-legacy-chain-ids.mjs

# maxEthGetLogsBlockRange per environment (335 entries)
CHAIN_METADATA_ROOT=$PILLAR_AUDIT_ROOT/packages/configs/chain-metadata-config/values/src \
  node scripts/generate-chain-metadata-config.mjs
```

`LZ_DEFINITIONS_ROOT` and `LZ_TON_SDK_ROOT` accept any extracted copy of the
published npm packages at the versions that tree's lockfile pins, for example
`npm pack @layerzerolabs/lz-definitions@3.1.15` and `@layerzerolabs/lz-ton-sdk-v2@3.0.168`,
followed by `tar xzf`. No other install is needed. The TON generator needs a
*complete* package, artifacts directory included, so use the packed tarball rather
than a partial local copy.

The generated files record the package version and input hashes, so a regeneration
is checked by `git diff --stat crates/pillar-config/src/generated_*.rs` being empty.
Only that regeneration proves the values match upstream.
`scripts/check-generated-config-integrity.mjs`, which runs in CI, needs no upstream
source: it reconciles each file against the row counts and the body sha256 in its
own provenance header. That catches an accidental hand edit; an edit that also
rewrites the header digest is caught only by review and by regeneration.

## Benchmarks

Benchmarks are opt-in: `cargo bench -p pillar-bench`.

## Opt-in tests

`cargo test --workspace --locked` skips 15 tests that need external inputs.

### Durable audit against PostgreSQL (11 tests)

`crates/pillar-runtime/src/tests/postgres_audit_e2e.rs` (9) and
`audit_reconnect_e2e.rs` (2). They need a disposable PostgreSQL that holds no other
data:

- reachable at `127.0.0.1` (the reconnect test asserts the host and proxies to it);
  plaintext is accepted only on loopback;
- a role that may `CREATE SCHEMA`, create tables, `CREATE FUNCTION ... LANGUAGE plpgsql`
  and `CREATE TRIGGER` / `CREATE CONSTRAINT TRIGGER` in its own database;
- each case creates a new schema `<case>_<pid>_<n>` and does not drop it.

```bash
export PILLAR_AUDIT_E2E_DATABASE_URL='postgres://<role>:<password>@127.0.0.1:5432/<database>'
cargo test -p pillar-runtime --lib --locked -- --ignored postgres_audit --test-threads=1
```

The crash test re-runs the test binary as a child with
`--ignored --exact tests::read_vertical_tests::durable_process_worker`, passing
`PILLAR_AUDIT_E2E_WORKER_MODE` and `PILLAR_AUDIT_E2E_WORKER_NAMESPACE`; that worker is
the 12th ignored test and is not meant to be run by hand.

### Canton ledger (1 test)

`canton_ledger_tests.rs::canton_sender_is_read_from_a_live_ledger_through_the_production_path`
reads sender parties from a real, unauthenticated Canton JSON API through the
production code path, with a synthetic OAuth2 token. It needs a ledger you control
with contracts whose `sender` you know:

```bash
export PILLAR_CANTON_LIVE_JSON_API='http://127.0.0.1:<port>'
export PILLAR_CANTON_LIVE_PARTY='<party id>'
export PILLAR_CANTON_LIVE_CASES='[{"updateId":"<id>","sender":"<party>"}]'
export PILLAR_CANTON_LIVE_ARTIFACT=/tmp/canton-live.json   # must not exist
cargo test -p pillar-runtime --lib --locked -- --ignored --exact \
  tests::canton_ledger_tests::canton_sender_is_read_from_a_live_ledger_through_the_production_path
```

The maintainers' ledger is not available to auditors.

### Durable audit over TLS (2 tests)

`crates/pillar-runtime/src/audit.rs`:
`audit_tls_e2e_trusted_certificate_serves_writes_and_readiness_over_tls` and
`audit_tls_e2e_refuses_untrusted_issuers_and_other_hosts`. They need a disposable
PostgreSQL that accepts only TLS:

- listening on `127.0.0.1`; the tests connect with
  `host=<name> hostaddr=127.0.0.1 port=<port> user=pillar dbname=pillar_audit_tls_e2e`
  and send no password, so `pg_hba.conf` needs only
  `hostssl all pillar 127.0.0.1/32 trust`;
- a server certificate with `DNS:localhost` in its subject alternative names, issued
  by a CA you created for the test;
- a second, unrelated CA that issued nothing for this server;
- the role rights listed for the PostgreSQL tests above.

```bash
export PILLAR_AUDIT_TLS_E2E_PORT='<port>'
export PILLAR_AUDIT_TLS_E2E_CA_DER=/path/to/test-ca.der         # issued the server cert
export PILLAR_AUDIT_TLS_E2E_OTHER_CA_DER=/path/to/other-ca.der  # unrelated CA
cargo test -p pillar-runtime --lib --locked -- --ignored audit_tls_e2e
```

The first test writes an attempt and its evidence and answers readiness, and asserts
that `pg_stat_ssl.ssl` is true for both the write and the readiness sessions. The
second test expects `durable audit: store unavailable` for the unrelated CA, for the
WebPKI roots that production uses, and for host name `pillar-audit-other-host.invalid`.
The default suite covers the refusal to fall back to plaintext
(`audit_tls_target_that_refuses_tls_is_not_retried_in_plaintext`).
