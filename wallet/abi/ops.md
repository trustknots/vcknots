# Wallet operations

Use this reference for operation names, handles, and JSON envelopes. The [operation
schemas](schema/op) and [frozen examples](testdata/op) define the individual wire shapes.

## Open, call, and release

- **Open** — Call `open` with handle zero. Each binding owns one `OpTable` and at most one open Wallet.
  - Set `repository_version: "1.0.0"`. Open probes the Repository with the caller's context before allocating a handle. See the [Repository contract](../../docs/en/wallet-abi.md#repository-wire-revision-1).
  - Register `ports.repository` and `ports.keys`, plus `ports.http` on WASI. Optional ports are `http`, `roots`, `type_metadata`, `key_attester`, `wallet_attester`, and `log`. Omitted optional ports keep the preset defaults.
  - Set `enable_mdoc: true` to enable ISO mdoc. Supply its issuer trust anchors through `ports.roots`.
  - Set `check_issuer_crls: true` to require current certificate revocation lists when resolving issuer keys. The resolver fetches them through the configured HTTP transport.
  - A `formats` entry supplies `id`, `port`, and `transaction_data_hash_algorithms`. A matching ID replaces a preset format. Additional IDs and `issuer_keys` return `config`.
  - Set OAuth identity with `client_id`, `redirect_uri`, and `client_instance_key`. The preset fixes response modes and holder binding. `oid4vp.receive_dcapi_request` requires the platform-asserted Origin.
- **Call** — Use the Wallet handle for `wallet.reconcile_key_cleanup`, `credentials.*`, `issuances.*`, `presentations.*`, `oid4vci.*`, and `oid4vp.*`. Flow, Exchange, Session, and Issuance results have their own unsigned 64-bit handles.
  - Names combine the receiver namespace and method in snake_case, such as `flow.receive_authorization_response`. [`TestOpCoverage`](op_test.go) checks the Go methods against the registry.
  - `wallet.reconcile_key_cleanup` takes empty input and returns an empty tuple. After a restart it finishes the cleanup the Repository already queued: retired keys awaiting deletion and aborted allocations awaiting release. It is safe to repeat. Keys a terminal issuance decision still lists are outside it; retrying that decision removes them. An obligation whose completion was not committed stays recorded, and the error lists every cause. An error can also follow a completion that committed while its reply was lost; repeating the call then finds nothing left.
  - Concurrent Wallet calls may overlap. Concurrent or reentrant calls on the same busy aggregate, including aliases, return `busy`. A callback can reenter another live object.
- **Release** — Call `release` when done. Releasing an in-flight object returns `busy`. A successful Wallet release invalidates its children and any child result still in flight. Stale, foreign, and wrong-type handles return `invalid_handle`.

## JSON envelopes

- **Request** — `{"deadline_ms":1234,"input":{...}}`.
  - `deadline_ms` is optional absolute Unix time in milliseconds. Omit the Go context, encode object references as handles, and use integer nanoseconds for `interval_ns`.
  - Argument names use snake_case. Channel, State, Outcome, and DeclineReason use schema-defined strings with `none` as the zero value.
- **Response** — `{"output":[...],"error":{"codes":[...],"message":"..."}}`.
  - Output follows Go return order without the error. An empty tuple means no results. Null means dispatch failed before calling the method.
  - Read output even on failure. Retry times, status events, and a decline-only Exchange can accompany an error. Success omits `error`.
  - Codes follow the [error registry](errors.go). Call cancellation is `call_cancelled`, deadline expiry is `deadline_exceeded`, and user cancellation of a key operation is `cancelled`. The Go transport error reports a binding failure.

## Transport

- **C** — Call `wallet_call` and release every returned buffer with `wallet_free`. See the [C header](capi/wallet.h).
- **WASI** — Register named ports before `open`. Both registration and `wallet_call` return packed `address<<32|size` responses; release the response address with `free`.
  - Route `wallet_host.call` using `<registration>/<port-method>`, such as `storage/repository.list`. Callbacks are synchronous and use the same port envelopes as C. See the [WASI transport](wasmapi/README.md) for signatures and allocation rules.

## Issuance and consent

- **Refresh grants**
  - `issuances.begin_refresh` returns an Issuance handle and the original complete grant capture. `issuances.put_refresh_grant` applies a grant update; `issuances.lookup_refresh_grant` reports the current grant and whether it exists.
  - `issuances.receive_issued_batch` returns events, nullable failure, the known admitted grant version, and nullable terminal facts. Later cleanup failure of its own terminal decision preserves the acknowledged version. Keys other operations recorded, including a grant key the batch replaced, wait for `wallet.reconcile_key_cleanup`. Initial sibling joins keep their original admitted version.
- **Consent and delivery**
  - After approval, `session.approved_selections` returns the chosen credentials and disclosures in order.
  - `presentations.create_tokens` builds the tokens and records `last_presentation_prepared_at`. After delivery, use `session.complete` to record its outcome.
  - For `presentations.restore_session`, save the approved snapshot's version and `consent_digest` together with its session ID, choices, and approval.
  - A missing digest or a changed rebuilt consent view returns `stale`. Start a new review for fresh consent.
