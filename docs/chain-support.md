# Chain support and ULN versions

- Supported LayerZero environments: `mainnet`, `testnet`. `sandbox`/`localnet` are
  recognised by the configuration tooling but cannot sign: the mandatory DVN
  Control Gate accepts only `mainnet` and `testnet`, and the process refuses to
  start otherwise.
- ULN version handling has two levels, and they are easy to confuse:
  - `ulnSendVersion` on the request picks the **builder**: `V2` selects the
    legacy packet builder, `V301` and `V302` both select the V3 builder, and
    `ReadV1002` selects the read builder. The one exception is a `V2` send
    whose destination receiver has migrated off ULNv2: as upstream 1.2.66 does,
    the destination's receive library is read by provider quorum over the
    requested pathway before resolution, a ReceiveUln301/ULN302 answer selects
    the V3 builder over the packet rebuilt with its computed guid, and any other
    recognised library keeps the V2 builder. An unknown library is upstream's
    500 `Unsupported ULN version: undefined`, an endpoint-rejected override its
    500 `Invalid ULN version for lib: <address>`, and a provider disagreement
    refuses the request.
  - The **destination receive version** is then derived from the destination
    endpoint id, not from the request: endpoint ids below 30000 resolve to
    ULN301, everything else to ULN302 (`ReadV1002` passes through). So a
    request declaring `V301` against an endpoint id of 30000 or above still
    resolves to ULN302, and one declaring `V302` against an endpoint id below
    30000 resolves to ULN301 — that is upstream behaviour, not a fallback.
  - `ULN V2` and `Endpoint V2` are different axes that both read as "V2".
    `ulnSendVersion=V2` selects the legacy ULN builder; an Endpoint V2 endpoint
    id (30xxx on mainnet, 40xxx on testnet) identifies the destination endpoint
    namespace and is what the rule above compares against 30000.
- What actually differs per destination family is which of those builders
  exists. The table below is a **builder capability matrix** and nothing more:
  a builder existing is not the same as a deployment entry existing for a given
  environment, and neither implies the chain is operationally enabled — a
  rollout gate (testnet `ton`, testnet `moninet`) removes a chain even when
  both exist. "no" returns an explicit error rather than signing a guess, and
  so does any `(chain, environment)` pair with no deployment entry:

  | Destination family | Chain names | Legacy `V2` builder | V3 builder (`V301`/`V302`) | `ReadV1002` builder |
  | --- | --- | --- | --- | --- |
  | EVM, incl. Tron | EVM chain names, `tron` | yes | yes | yes |
  | Move | `aptos`, `initia`, `movement` | no (with a vId, upstream's 500 `VId is not supported on aptos yet`; with `skipVId`, 400: upstream would sign a utils-version-2 feather proof) | yes | no |
  | Sui | `sui`, `iotal1` | no | yes | no |
  | Solana | `solana` | no | yes | no |
  | TON | `ton` | no | yes | no |
  | Starknet | `starknet` | no | yes | no |
  | Stellar | `stellar` | no | yes | no |
  | Canton | `canton` | no | yes | no |

  The resolved receive version only changes an outcome where the family's
  builder consults it: EVM and Move select a different receive contract for
  ULN301 than for ULN302, and Solana rejects anything but ULN302. The Sui,
  TON, Starknet, Stellar and Canton builders never reference a ULN version. Every
  registered non-EVM endpoint id is an Endpoint V2 id (30000 or above), so
  those resolve to ULN302 in practice — but `dstEid` arrives in the request,
  so that is a property of the deployment tables, not a guarantee in the code.
  `ReadV1002` is EVM-only.

  The IOTA Move chain is named `iotal1`. `LAYERZERO_AVAILABLE_CHAIN_NAMES`
  drops names it does not recognise and logs a warning naming them, so a
  misspelling removes that chain from service; check the startup log.
- **Stellar and Canton are in scope**, measured against upstream 1.2.66:
  - Stellar pins upstream 1.2.66's own contract getters (generation two:
    EndpointV2 `CCQLLRE5…`/`CALTBA5S…`, ULN302 `CCV4HEII…`/`CCMLPCAW…` on
    mainnet/testnet), which LayerZero's published deployment also names; a
    future disagreement between the two refuses per request rather than
    signing. Already-signed is upstream's `hasPayloadSigned` over Soroban
    `simulateTransaction`.
  - Canton builds and signs ULN302 verifies against
    `STATIC_VE3_CONTRACT_ADDRESSES.uln302` with upstream's raw-key signer
    identity. Canton as a source and its already-signed check go through the
    LayerZero sequencer the chain's `sequencer` provider entry names, as
    upstream does: signed `/scan` and `/vapp` reads, each verified against
    the entry's `sequencer-validators`/`sequencer-quorum` committee when one
    is configured and accepted unverified when not. The extra-context sender
    of a Canton source comes from a Canton ledger read, authenticated as
    upstream does with an OAuth2 client-credentials token: the `rpc` URI's
    `token-url`, `client-id`, optional `scope`/`audience`, and `client-secret`
    or, when the URI has none, `CANTON_CLIENT_SECRET`. Without those it
    refuses before any request. On `sandbox`/`localnet` upstream self-signs
    an admin JWT; that development auth is not enabled, so it refuses there.
    See [Known caveats](../SECURITY.md#known-caveats).

Ask a running instance what it actually has enabled: `GET /available-chains`
and `GET /environment`.
