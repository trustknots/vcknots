# Wasm Format plugins

`wasm.New(ctx, binary, formatID, wasm.Options{Timeout: wasm.DefaultTimeout})`
loads a Format plugin into wazero.
The returned `*wasm.Format` implements `wallet.Format`; call `Close(ctx)` when
finished. `Options.Timeout` must be positive; `DefaultTimeout` recommends five
seconds. Construction and every complete operation use this budget or an earlier
caller deadline. Cancellation closes the guest instance and preserves its cause.

Every operation starts a fresh instance. `Present` keeps that instance through
`present`, the Go signing call, and `finish`, then closes it. No instance state
survives an operation, and concurrent calls have separate memories. Closing the
Format also closes its active instances.

The runtime rejects every import before compilation and registers no host modules,
including WASI. Plugins have
no network, filesystem, clock, random source or access to private keys. The sandbox
limits access and resources. The host fully trusts the plugin for proof
verification, disclosure and the message it asks the Store to sign. The host
checks only the signing algorithm; it does not independently validate that message
or the plugin's verification and disclosure decisions. Private key material stays
in Go; the guest receives public keys and completed signatures.

## ABI v1

Export a linear memory named `memory` and these functions. All pointers, lengths
and versions are unsigned values. Pack results as `(uint64(pointer) << 32) | length`.

| Export | Wasm signature | Contract |
| --- | --- | --- |
| `abi_version` | `() -> i32` | Returns `1`. |
| `alloc` | `(i32 length) -> i32` | Allocates a writable request buffer. |
| `free` | `(i32 pointer, i32 length) -> ()` | Releases one allocation. |
| `parse` | `(i32 pointer, i32 length) -> i64` | Parses credential bytes. |
| `verify` | `(i32 pointer, i32 length) -> i64` | Verifies proofs against resolved issuer keys. |
| `present` | `(i32 pointer, i32 length) -> i64` | Returns signing input and opaque state. |
| `finish` | `(i32 pointer, i32 length) -> i64` | Combines that state and the host signature into a presentation. |

The host owns both buffers until it calls `free`. An output must be a separate
allocation from its request. The host copies output before freeing either buffer;
all remaining guest allocations are reclaimed when the instance closes. A zero
result from `parse` or `verify` refuses the credential with `credential.ErrRefused`.
A zero result from `present` or `finish` is an operation error. Traps and malformed
output return errors to Go without unwinding the host process.

Each instance has at most 256 pages of 64 KiB (16 MiB) of linear memory and
one optional table with an explicit maximum of at most 4096 elements. Tables
allocate host memory outside the linear memory limit, so unbounded or oversized
tables are refused before compilation. Each encoded JSON request and response
may contain at most 4 MiB. Oversized documents and out-of-memory buffers return
errors.

The fixed execution budget interrupts guest loops even when the caller supplies
a background context. Wazero has no fuel budget, so a real timer enforces this
bound. `Present` passes the same bounded context to the Go Store; host Store
implementations must honor cancellation. The host must also bound concurrent
calls to limit total memory consumption.

## Format documents

Inputs are UTF-8 JSON objects with `format` and `value`, matching the ABI's Format
request schemas. Outputs are the operation's JSON document directly, without an
ABI request/response envelope. Byte arrays are standard padded base64 strings;
JWKs are objects. Unknown, duplicate and case-variant members and trailing JSON
are refused. JSON shapes are shared by `abi` and `format/wasm` through one internal
codec. The ABI's existing schema files describe those shapes.

| Operation | Input `value` | Output |
| --- | --- | --- |
| `parse` | [credential bytes](../abi/schema/format-parse-request.json) | [received](../abi/schema/received.json), including meta, key locators and disclosure |
| `verify` | [raw bytes and keys](../abi/schema/format-verify-request.json) | [verification](../abi/schema/verification.json), bound to the SHA-256 digest of raw bytes |
| `present` | [present-input](../abi/schema/present-input.json) | [signing-input](../abi/schema/signing-input.json): state, message and algorithm |
| `finish` | [state and signature](../abi/schema/format-finish-request.json) | [presentation](../abi/schema/presentation.json) |

Parsing must be deterministic and preserve the supplied format ID. Issuer keys
arrive only in `verify`; parsing cannot resolve them. Signing takes place in Go
through the supplied `key.Store`. With a holder, the signing algorithm must match
the holder's algorithm and Store errors retain their causes. Without a holder,
`finish` receives a null signature and no signing call occurs.

## Building the test plugin

The committed Rust plugin is an example format for tests, not a credential
standard. Its raw document has `name` and `proof`, where `proof` is an Ed25519
signature of the UTF-8 name encoded in standard base64. It discloses the entire
name claim, checks issuer candidate keys in the guest, and binds presentation
signatures to the name, audience and nonce. It does not implement a production
credential profile or holder proof validation.

From `wallet/`, with rustup and Go 1.27.3 installed:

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
