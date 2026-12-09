# Wallet

## Architecture

See the [Wallet guide](../docs/en/wallet.md).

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
| Offline bbolt inspection and repair | [maintenance](storage/bolt/maintenance) |
| Held-key operations and external public-key trust | [key](key), [keystore](keystore), [trust](trust) |
| Protocol and host translation | [protocol](protocol), [abi](abi) |

- **Composition** — [`wallet.go`](wallet.go) assembles the ports used by each workflow. Protocol and storage implementations depend on the domain contracts.
  - The [credential workflows](internal/usecase/credential) cover receipt, inventory, deletion, and status checks. [Issuance](internal/usecase/issuance) and [presentation](internal/usecase/presentation) have their own packages.
  - The Repository commits the issuance batch, refresh association, and terminal decision. The Wallet coordinates external key cleanup after the decision.
- **Tests** — [`wallet_test.go`](wallet_test.go) covers the root package. [Integration tests](internal/integration) exercise public workflows, with dedicated suites for [presentation](internal/integration/presentation) and [credential status](internal/integration/status). [Architecture tests](internal/architecture) enforce import and public API boundaries.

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

- `go test -short ./...` runs the Go checks, including the in-process ABI,
  prebuilt Format WASM fixture, property suites, and architecture tests. It
  skips building and running the Go WASM ABI guests and skips tests that call
  the Node/TypeScript server. Repeated repository contention scenarios run two
  rounds each.
- `mise run format` checks formatting and imports. `mise run format-fix` rewrites them.
- `mise run lint` checks package boundaries, unchecked errors, and error wrapping.
- `mise run test` runs the race-enabled suite and writes `cover.out`. Run
  `mise run build:test-server` first.
- `mise run pbt` runs the Wallet property suites under the race detector.
- `mise run examples` checks the standalone Go example modules.

Use the full checks for WASM guest execution, host integration, and repository
stress at 16 or 32 rounds per repeated scenario. CI runs `test:core`, the
deterministic bbolt groups (`test:bolt`), the WASM transport jobs, and the Go
property groups separately.

The native matrix also runs `test:capi`. The WASM transport checks run
`test:wasm-binding`, `test:wasm-operations`, `test:wasm-op-binding`, and
`test:wasm-guest-refresh`.

Run `mise run test:wasm-node` or `mise run test:host-python` for host integration
with the guest build, regression tests, and example. Run the host repository
properties with 500 Rapid cases per check using either `host-node` or
`host-python` below. For Python, set `PYTHON` as for `example:capi`.

```sh
host=host-node
WALLET_PBT_GROUP="$host-allocation" mise run pbt:group
WALLET_PBT_GROUP="$host-members" mise run pbt:group
```

`WALLET_EXAMPLES_MODE=ci mise run examples` builds and lints every standalone
example. The Node and Python jobs run their own Go tests in CI. This mode runs
the race tests for the other standalone example modules.

Run `test:wasm-plugin` with rustup to verify the committed Format plugin.
