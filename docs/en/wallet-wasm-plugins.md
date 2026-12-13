---
sidebar_position: 15
---

# Wasm Format plugins

Use a Wasm Format plugin to add credential parsing, proof verification, and presentation to a Go Wallet.

## 1. Load the plugin

1. Load the plugin with `wasm.New(ctx, binary, formatID, wasm.Options{Timeout: wasm.DefaultTimeout})`.
   - Choose a positive timeout. `DefaultTimeout` is five seconds.
2. Use the returned `*wasm.Format` as a `wallet.Format`.
3. Call `Close(ctx)` when finished to close the format and its active instances.

Construction and each operation honor the timeout or an earlier caller deadline.
Cancellation closes the guest instance and preserves the cancellation cause.

Every operation starts a fresh instance. `CreatePresentation` keeps the instance
through `create_presentation_signing_input`, Go signing, and `finish_presentation`.
Concurrent calls have separate memories.

The runtime rejects imports before compilation. The guest has no access to the
network, filesystem, clock, random source, or private keys. Use a plugin you trust
to verify proofs, select disclosures, and choose the bytes to sign. The guest
receives public keys and completed signatures.

## 2. Export the Format ABI 1.0.0 functions

Export a linear memory named `memory` and these functions. Pointers and lengths
are unsigned. Pack results as `(uint64(pointer) << 32) | length`.

| Export | Wasm signature | Contract |
| --- | --- | --- |
| `abi_version` | `() -> i64` | Returns the packed pointer and length of the UTF-8 version string `1.0.0` in guest memory. The guest owns these static bytes. |
| `alloc` | `(i32 length) -> i32` | Allocates a writable request buffer. |
| `free` | `(i32 pointer, i32 length) -> ()` | Releases one allocation. |
| `parse` | `(i32 pointer, i32 length) -> i64` | Parses credential bytes. |
| `verify` | `(i32 pointer, i32 length) -> i64` | Verifies proofs against resolved issuer keys. |
| `create_presentation_signing_input` | `(i32 pointer, i32 length) -> i64` | Returns signing input and opaque state. |
| `finish_presentation` | `(i32 pointer, i32 length) -> i64` | Combines that state and the host signature into a presentation. |

For Format operations, the host owns both request and response buffers until it calls `free`. An output must be a separate
allocation from its request. The host copies output before freeing either buffer;
all remaining guest allocations are reclaimed when the instance closes. A zero
result from `parse` or `verify` refuses the credential with `credential.ErrRefused`.
A zero result from `create_presentation_signing_input` or `finish_presentation` is an operation
error. Traps and malformed output return errors to Go without unwinding the host process.

Each instance has at most 256 pages of 64 KiB (16 MiB) of linear memory and
one optional table with an explicit maximum of at most 4096 elements. Tables
allocate host memory outside the linear memory limit, so unbounded or oversized
tables are refused before compilation. Each encoded JSON request and response
may contain at most 4 MiB. Oversized documents and out-of-memory buffers return
errors.

The fixed execution budget interrupts guest loops even when the caller supplies
a background context. Wazero has no fuel budget, so a real timer enforces this
bound. `CreatePresentation` passes the same bounded context to the Go Store; host Store
implementations must honor cancellation. The host must also bound concurrent
calls to limit total memory consumption.

## 3. Encode requests and results

Inputs are UTF-8 JSON objects with `format` and `value`, matching the ABI's Format
request schemas. Outputs are the operation's JSON document directly, without an
ABI request/response envelope. Byte arrays are standard padded base64 strings;
JWKs are objects. Unknown, duplicate and case-variant members and trailing JSON
are refused. JSON shapes are shared by `abi` and `format/wasm` through one internal
codec. The ABI's existing schema files describe those shapes.

| Operation | Input `value` | Output |
| --- | --- | --- |
| `parse` | [credential bytes](https://github.com/trustknots/vcknots/blob/main/wallet/abi/schema/format-parse-request.json) | [parsed credential](https://github.com/trustknots/vcknots/blob/main/wallet/abi/schema/parsed-credential.json), including meta, key locators and disclosure |
| `verify` | [raw bytes, keys, verification instant and clock skew](https://github.com/trustknots/vcknots/blob/main/wallet/abi/schema/format-verify-request.json) | [proof verification](https://github.com/trustknots/vcknots/blob/main/wallet/abi/schema/proof-verification.json), bound to the SHA-256 digest of raw bytes |
| `create_presentation_signing_input` | [approved selection and Wallet presentation instant](https://github.com/trustknots/vcknots/blob/main/wallet/abi/schema/presentation-token-input.json) | [signing-input](https://github.com/trustknots/vcknots/blob/main/wallet/abi/schema/signing-input.json): state, message and algorithm |
| `finish_presentation` | [state and signature](https://github.com/trustknots/vcknots/blob/main/wallet/abi/schema/finish-presentation-request.json) | [presentation](https://github.com/trustknots/vcknots/blob/main/wallet/abi/schema/presentation.json) |

Parsing must be deterministic and preserve the supplied format ID. Issuer keys
arrive only in `verify`; parsing cannot resolve them. Signing takes place in Go
with the approved holder key. Go checks the requested algorithm and verifies the
signature against the holder's public key before calling `finish_presentation`.
Store errors retain their causes. The plugin is responsible for the proof in its final token.
Without a holder, `finish_presentation` receives a null signature and no signing call occurs.

## 4. Build and test the plugin

The committed Rust plugin is an example format for tests, not a credential
standard. Its raw document has `name` and `proof`, where `proof` is an Ed25519
signature of the UTF-8 name encoded in standard base64. It discloses the entire
name claim, checks issuer candidate keys in the guest, and binds presentation
signatures to the name, audience and nonce. It does not implement a production
credential profile or holder proof validation.

Run these commands from `wallet/` with rustup and the Go version pinned in `wallet/mise.toml`.

```sh
rustup toolchain install 1.85.0 --profile minimal --target wasm32-unknown-unknown
sh format/wasm/testdata/plugin/rebuild.sh /tmp/format-plugin-target
cmp /tmp/format-plugin-target/wasm32-unknown-unknown/release/format_fixture.wasm format/wasm/testdata/plugin.wasm
go test -race ./format/wasm -count=1 -timeout 30s
go test ./format/wasm -run '^$' -bench BenchmarkWasmParse -benchmem
```

CI repeats the pinned build, compares the artifact byte for byte, and runs the
Format contract kit and sandbox tests. Adding a production plugin requires
format-specific fixtures for `formattest.TestFormat`, including token inspection
and correct and incorrect issuer keys.
