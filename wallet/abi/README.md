# Wallet ABI

C and WASI hosts call Wallet operations with JSON and supply storage, keys, and
other host ports through callbacks.

## Run an example

From `wallet/`:

- **C** — `mise run example:capi`. Follow the [Python host setup](../examples/host-python/README.md) for compiler and Python dependencies.
- **WASI** — `mise run example:wasm`. See the [Node host](../examples/host-node/README.md) for Node and browser runs.

## Implement a binding

- Start with the [integration guide](../../docs/en/wallet-abi.md), then use the exact [operations](ops.md), [schemas](schema), and [test fixtures](testdata).
  - Register `repository` and `keys`. WASI also requires `http`.
  - Set `repository_version: "1.0.0"` on `open` and Repository requests. The capability probe must return `{"contract":"vcknots.wallet.repository","repository_version":"1.0.0"}`.
  - Answer `key_store.capabilities` with `{"key_store_version":"1.0.0"}` and implement `key_store.allocate`, `key_store.release` and `key_store.retire`. See the [key store contract](../../docs/en/wallet-abi.md#key-store-revision-1).
  - Read operation output even when an error is present and persist any returned checkpoint.
- Keep synchronous callbacks reentrant. Release host and binding locks before entering a callback.
  - **Go** — Forward the original `HostFunc` context, including calls without deadlines. Exercise in-flight cancellation with [`abitest.TestBinding`](abitest/binding.go).
  - **C** — Register the callback table using the [C header](capi/wallet.h). Its layout version is 1.
    - Copy any borrowed bytes you retain. The method, request bytes, and token expire when the callback returns.
    - The binding calls the host's `release` exactly once per returned buffer. Free Wallet-owned buffers with `wallet_free`.
    - Poll `wallet_is_cancelled` during the callback. Keep userdata and callbacks alive until in-flight work finishes, including after unregistration.
  - **WASI** — Enforce deadlines and cancellation in the host while the guest waits on an import. See the [WASI transport](wasmapi/README.md) for buffer ownership and browser reentry.
- Check storage and key ports with [`repotest`](../storage/repotest) and [`keytest`](../key/keytest). A cancellation or transport error can leave host effects committed.

## Test the admission fixture

- Use Repository revision `1.0.0` with a standard Wallet build.
- Build with `vcknots_admission_candidate` and open revision `2.0.0-admission.1` to exercise
  issuance and refresh recovery in the [Python C API example](../examples/host-python/README.md#reference-repository-fixture)
  or the [Node WASM example](../examples/host-node/README.md#reference-repository-fixture).

## Check native builds

- **Linux C** — `mise run test:capi` builds shared and static libraries and runs native contract checks. Omit the `capi_test` tag from distribution builds.
- **Android** — Run `mise install` on Linux x86-64 for the NDK and Zig, then `mise run test:mobile` for the Android arm64 build and iOS dependency check.
- **iOS** — On macOS with Xcode, run `mise run test:ios-xcframework` for arm64 device and simulator builds. Use `capi/xcframework.sh OUTPUT_DIRECTORY` to keep the artifact.
