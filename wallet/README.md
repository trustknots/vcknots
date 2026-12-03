# Wallet

## Architecture

See the [Wallet domain model (Japanese)](docs/domain-model.ja.md).

The Wallet applies the same admission and consent rules regardless of the
credential format, protocol, or persistence implementation. Start with the
[HAIP preset](profile/haip) for the standard composition. Applications can
supply individual adapters through `wallet.Options`.

| Responsibility | Code |
| --- | --- |
| Credential identity, key binding, and status decisions | [credential](credential) |
| Status resolution | [status](status), implemented by [Bitstring Status List](status/bitstring) and [Token Status List](status/tokenlist) |
| Issuance lifecycle and terminal decision rules | [issuance](issuance) |
| Credential selection, approval, and delivery outcome | [presentation](presentation) |
| Atomic credential and issuance persistence | [storage](storage), implemented by [mem](storage/mem) and [bolt](storage/bolt) |
| Held-key operations and external public-key trust | [key](key), [keystore](keystore), [trust](trust) |
| Protocol and host translation | [protocol](protocol), [abi](abi) |

- **Composition** — [`wallet.go`](wallet.go) assembles the ports used by each workflow. Protocol and storage implementations depend on the domain contracts.
  - Start with [receipt and import](internal/usecase/receive), [issuance](internal/usecase/issuanceflow), [presentation](internal/usecase/present), or [status checks](internal/usecase/credentialstatus).
  - The Repository commits the issuance batch, refresh association, and terminal decision. The Wallet coordinates external key cleanup after the decision.
- **Tests** — [`wallet_test.go`](wallet_test.go) covers the root package. [Integration tests](internal/integration) exercise public workflows. [Architecture tests](internal/architecture) enforce import and public API boundaries.

## Run the Wallet from a host

Run these commands from `wallet/`. Both examples call the Wallet to receive,
import, list, and present credentials. The Wallet calls back into the host for
repository operations and holder-key signatures. The sample verifier checks the
presentation, and the runner prints the disclosed claims and host callback counts.

| Boundary | Command | Host prerequisites |
| --- | --- | --- |
| WASM/WASI | `mise run example:wasm` | Node 26.13.0 |
| C shared library | `mise run example:capi` | Linux, a C11 compiler, Python 3.12, and the [pinned Python dependencies](examples/host-python/requirements.txt). Set `PYTHON` to the Python executable in your virtual environment. |

See the [Node host](examples/host-node) and [Python host](examples/host-python)
for setup, callback contracts, and the complete scenarios.

## Status refresh

- **List freshness** — Resolvers report explicit TTL and validity independently.
  - Token Status List TTL uses seconds (`1 s–24 h`); Bitstring Status List TTL uses milliseconds (`1 ms–24 h`). Both cap recheck time at the list's expiry.
  - Without TTL, the resolver leaves `RecheckAfter` at zero. An expiry still bounds usability, and an explicit refresh may fetch the list again.
- **Wallet scheduling** — `Credentials.RefreshStatus` uses `Options.StatusRecheck` for non-final checks without a future recheck time.
  - Zero uses five minutes; negative values fail construction with `ErrConfig`.
  - Final checks and unavailable references contribute no next time. A stale recheck candidate moves to `now + StatusRecheck`; a future fallback is capped by `ValidUntil` when present.
  - Increase the interval to reduce scheduled requests for lists without TTL.

## Development checks

From `wallet/`, run `mise install` to install the pinned Go version.

- `mise run format` checks formatting and imports. `mise run format-fix` rewrites them.
- `mise run lint` checks package boundaries, unchecked errors, and error wrapping.
- `mise run test` runs the race-enabled suite and writes `cover.out`. Run
  `mise run build:test-server` first.
- `mise run pbt` runs the Wallet property suites under the race detector.
- `mise run examples` checks the standalone Go example modules.

CI splits the full race suite between `test:core` and the WASM transport jobs.
The native host matrix runs `test:capi` and `test:host-python`. The WASM matrix runs
`test:wasm-binding`, `test:wasm-operations`, and `test:wasm-node`. Run
`test:wasm-plugin` with rustup to verify the committed Format plugin.
