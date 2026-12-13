# JavaScript wallet host

This sample receives a bearer SD-JWT VC and imports a separate credential bound
to a non-extractable WebCrypto ES256 key. It lists both credentials, receives a
localhost verifier's DC API request, selects and approves the names, and returns
the encrypted response from `exchange.send`. The verifier decrypts it and checks
the issuer signatures, disclosure hashes, and the holder KB-JWT's signature,
nonce, audience and `sd_hash`.

From `wallet/`, using Go 1.27.4 and Node 26.13.0:

```sh
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o /tmp/wallet.wasm ./abi/wasmapi/cmd/wallet
WALLET_WASM=/tmp/wallet.wasm node --test examples/host-node/*.test.mjs
node examples/host-node/node.mjs /tmp/wallet.wasm
mise run examples
```

## What the checks exercise

- **Port calls** — The host counts Repository, HTTP, and key calls. The test server counts metadata requests and verified responses independently.
  - The Go module runs `repotest` and `keytest`, including `keytest.TestAllocator`, through the actual JavaScript ports over LF-delimited UTF-8 JSON on stdio.
  - The Repository implements wire revision 1.0.0, including key allocations. The key store answers key store revision 1.0.0 and records an allocation only once its keys are published.
  - Use `BigInt` for 64-bit version comparisons and `JSON.rawJSON` for large integer tokens. Pass returned handles through unchanged.
- **Call ordering** — The Wallet adapter queues application calls FIFO, including calls made with `Promise.all`.
  - Use `abi/wasmapi/jspi/transport.mjs` for allocation and callback-scoped reentry. Direct overlap is refused before guest entry.
  - Releasing the in-flight Wallet from its callback exercises `busy`.
- **Cancellation** — The host enforces `deadline_ms` and the caller's AbortSignal while the guest waits. Queued cancellations return before guest entry.
  - Repository List yields and polls the signal for each record. The stdio side channel exercises the same path, then checks that the next Wallet call succeeds.
- **WASI** — Node uses `node:wasi` without preopened files. The browser shim supplies clocks, randomness, stdout, and clock polling. A response above 128 KB exercises the byte and GC paths.

## Scenario inputs

- **Credentials** — Use `credentials.import` with `bound_keys` for a holder-bound credential. The separate bearer credential exercises `credentials.receive`.
- **Trust** — [`fixture.json`](fixture.json) contains public test material. The browser receives only its root certificate. The host maps `https://wallet-sample.invalid/type` to the localhost fixture server and refuses other destinations.
- **Issuance** — The scenario covers presentation. Hosts adding issuance provide the `key_attester` and `wallet_attester` ports their policy requires.

## Browsers

The runner reuses Playwright 1.62.0 from the mechanism probe. Install the pinned
browser archives using the checksums in `.github/workflows/ci-wallet-wasm.yml`.

```sh
npm ci --prefix abi/wasmapi/jspi --ignore-scripts --no-audit --no-fund
CHROME_EXECUTABLE=/path/to/chrome-headless-shell node examples/host-node/browser-test.mjs chrome /tmp/wallet.wasm
node examples/host-node/browser-test.mjs firefox /tmp/wallet.wasm
```

The runner records and requires Chrome 137.0.7151.119 or Firefox 153.0. On macOS
with Safari 27, enable automation and run:

```sh
sudo /usr/bin/safaridriver --enable
node examples/host-node/browser-test.mjs safari /tmp/wallet.wasm
```

For a manual run, use `node examples/host-node/verifier.mjs /tmp/wallet.wasm` and
open the printed localhost URL. Safari automation uses native Safari;
Playwright WebKit does not establish a Safari result. Safari 27, the `xcode-27`
runner and hosted CI remain unverified until actual runs are recorded.

## Reference Repository fixture

From `wallet/`, build the tagged reactor and the native reference process.
The tests select Repository revision `2.0.0-admission.1` when exercising admissions.
[`candidate.mjs`](candidate.mjs) forwards every Repository call unchanged to
the open reference in that process. A refusal does not fall back to the sample
Repository.

```sh
build_dir=$(mktemp -d)
GOOS=wasip1 GOARCH=wasm go build -tags vcknots_admission_candidate -buildmode=c-shared -o "$build_dir/wallet.wasm" ./abi/wasmapi/cmd/wallet
(cd examples/host-node && go build -tags vcknots_admission_candidate -o "$build_dir/reference" ./reference)
WALLET_CANDIDATE_WASM="$build_dir/wallet.wasm" REFERENCE_BIN="$build_dir/reference" \
  node --test examples/host-node/reference.test.mjs examples/host-node/checkpoint.test.mjs \
    examples/host-node/precall_admitted_restart.test.mjs
(cd examples/host-node && go test -tags vcknots_admission_candidate -run TestReferenceProcessStops .)
```

The tests cover revision refusal, admission replay after a lost reply, refresh,
cancellation and process restart. The checkpoint test verifies exact replay of
protected creation and refusal of altered checkpoints. The restart tests use a
local synthetic issuer, a temporary bbolt database and a separate synthetic key
journal. The protected restart test saves the admitted Flow checkpoint before
requesting credentials. After losing
the holder allocation reply it restores the same Flow and reuses that key.
The test supplies the same synthetic checkpoint protection key to both processes.
For writer authority and offline cutover, see the
[bbolt operator guide](../../storage/bolt/README.md#protected-indexed-images-in-candidate-builds).

## Host contract

- Follow the [ABI integration guide](../../../docs/en/wallet-abi.md) for Repository wire revision 1.0.0, key store revision 1.0.0, terminal decisions, and checkpoint recovery.
- The example keeps records and keys in memory. Use the [bbolt operator guide](../../storage/bolt/README.md) for maintenance of a separate durable deployment.
