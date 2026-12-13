# wasip1 transport

Build the reactor from `wallet/` with Go 1.27.4 as pinned in `wallet/mise.toml`:

```sh
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o /tmp/wallet.wasm ./abi/wasmapi/cmd/wallet
GOOS=wasip1 GOARCH=wasm go list -deps ./abi/wasmapi/cmd/wallet
go test -race ./abi/wasmapi -timeout 360s
```

## Reactor contract

- **Exports** — `alloc`, `free`, `wallet_register_port`, and `wallet_call`.
  - Operation names are UTF-8. Registration names are nonempty UTF-8 without `/`.
  - Both wallet exports return packed `address<<32|size`. Copy the response and free its address; free input allocations after return.
- **Host import** — `wallet_host.call` receives UTF-8 `<registration>/<port-method>` and borrowed JSON.
  - Copy borrowed bytes before retaining them or calling back. Allocate the response with guest `alloc`, then return `BigInt(address) << 32n | BigInt(size)`. The guest copies and frees it.
  - Buffers belong to a module instance. The binding holds no buffer or object-table lock across a callback.
- **Ports** — `open` on handle zero requires `repository_version: "1.0.0"` plus `repository`, `keys`, and `http`. WASI supplies time and entropy. See the [ABI guide](../../../docs/en/wallet-abi.md) for negotiation and operation schemas.
- **Cancellation** — The host handles already-cancelled calls before guest entry and enforces the deadline while the guest waits.
  - `deadline_ms` sets the optional absolute guest deadline. Host context and AbortSignal stay on the host side.
  - A guest check after return can discard a late result. Host work may already have had effects.

## Check the candidate fixture

The `vcknots_admission_candidate` tag adds fixture revision `2.0.0-admission.1` and the
[`reference_call` export](cmd/wallet/reference_wasip1.go). A guest reference
uses memory storage and runs in a separate module instance from the Wallet.
Use the [Node fixture](../../examples/host-node/README.md#reference-repository-fixture)
for a Wallet reactor backed by bbolt in a separate native process.

## JSPI mechanism probe

The `cmd/jspiprobe` guest exercises binary HTTP, Repository callbacks, reentry,
deadlines, and host refusals through the same transport as the full Wallet.

- Enter through [`jspi/transport.mjs`](jspi/transport.mjs).
  - It pairs `WebAssembly.Suspending` with `WebAssembly.promising`, rejects overlapping exports and out-of-order resumes, and invalidates the adapter on a trap.
  - Inside a callback, await the supplied reentry function for recursive calls.

```sh
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o /tmp/probe.wasm ./abi/wasmapi/cmd/jspiprobe
npm ci --prefix abi/wasmapi/jspi --ignore-scripts
abi/wasmapi/jspi/node_modules/.bin/playwright install firefox
node abi/wasmapi/jspi/browser-test.mjs firefox /tmp/probe.wasm
CHROME_EXECUTABLE=/path/to/chrome node abi/wasmapi/jspi/browser-test.mjs chrome /tmp/probe.wasm
```

The runner requires Chrome Headless Shell 137.0.7151.119 or Playwright 1.62.0's Firefox 153.0
(build 1538). Both archive checksums are pinned in the workflow. On macOS,
enable Safari automation with `sudo safaridriver --enable`, then use
`node abi/wasmapi/jspi/browser-test.mjs safari /tmp/probe.wasm`; it requires
Safari 27 and records the actual version. WebKit in Playwright is not a Safari
run. CI configures native Safari on the `xcode-27` macOS image; this runner
configuration remains unverified until CI executes it.

The probe's WASI shim provides clocks, entropy and standard output, exposes no
files, and refuses unexpected polling. It is scoped to the mechanism probe.
