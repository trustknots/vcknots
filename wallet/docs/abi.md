# Integrate a host through the wallet ABI

[日本語](abi.ja.md)

The ABI exposes the public wallet operations through JSON over C or WASI byte transport. The [operation reference](../abi/ops.md), [request/response schemas](../abi/schema/op), [port schemas](../abi/schema), and [frozen examples](../abi/testdata) describe the exact contracts. Use the published registry rather than guessing operation names or converting a Go struct by field position.

## Operations and results

Each binding owns one OpTable and at most one open wallet. Call `open` on handle0 with `repository_version:2`, then use the returned wallet handle for `credentials.*`, `issuances.*`, `presentations.*`, `oid4vci.*`, and `oid4vp.*`. Returned Issuance, Session, Flow, and Exchange objects have their own handles. Their operations use `issuance.*`, `session.*`, `flow.*`, and `exchange.*`. `release` ends ownership; releasing the wallet invalidates its children. Stale, foreign, and wrong-type handles return `invalid_handle`.

Requests are `{"deadline_ms":1234,"input":{...}}`. `deadline_ms` is optional absolute Unix milliseconds. Go `context.Context` stays local and is omitted from JSON. Argument names use snake_case, object pointers become handles, and intervals use integer `interval_ns`. JSON byte slices use their schema representation. Responses are `{"output":[...],"error":{"codes":[...],"message":"..."}}`. Output order follows Go results without the error. Empty output means no results; null means dispatch failed before invoking the method. Success omits error.

Read output even when error is present. Status events, retry times, a decline-only Exchange, known Add versions, and terminal facts can accompany failure. `issuances.receive_issued_batch` returns a BatchResult with required events, nullable failed, grant_version, and nullable terminal. Unknown storage outcomes do not create trusted terminal facts. Re-observing a stored clean terminal decision returns transition refusal without replaying events or notifications.

The [error registry](../abi/errors.go) preserves ordered public causes in `codes`. Configuration errors use `config`; unknown failures use `internal`. Wallet call cancellation uses `call_cancelled`, deadline expiry uses `deadline_exceeded`, and user cancellation of key use remains `cancelled`. Repository cancellation also retains `unavailable` and its context cause. A port refusal is an error envelope; a HostFunc transport error is a binding failure. Neither cancellation nor an error proves rollback of host writes or external key effects.

## Register the actual host ports

| Port | Responsibility |
| --- | --- |
| `repository` | Complete Repository, shared grants, terminal decisions, cleanup acknowledgement, atomic CAS and nonreused versions. Required on every platform. |
| `keys` | Registered key Store transport; methods use `key_store.*`. Required on every platform. Host owns key custody and signature format. |
| `http` | Bounded request/response transport and destination/TLS policy. Required on WASI; optional native override. |
| `roots` | Independently configured trust roots for the requested purpose. |
| `type_metadata` | SD-JWT VC type metadata. |
| `key_attester` | Issuer-challenge-bound key attestation. |
| `wallet_attester` | AS/client-instance-bound wallet attestation. |
| `log` | Host logging without token or private-key disclosure. |
| format registration named in `formats` | Format parse, proof verification, restore and approved presentation. Declared transaction-data hash algorithms enable that binding. |

`open.input.ports` maps these option names to registered transport names. For example, the option `keys` can name a registration whose methods are `key_store.sign`. Optional ports retain HAIP preset adapters when omitted. A matching format ID replaces a preset format; arbitrary additional IDs are refused. `issuer_keys` is refused. Open fixes HAIP proof/response constraints, accepts OAuth `client_id`, `redirect_uri`, and `client_instance_key`, and requires platform Origin for DC API requests. It is not a general transport for arbitrary Go options.

## Repository version2 is separate from C layout1

Every Repository callback uses `{"repository_version":2,"deadline_ms":1234,"input":...}`. Other port envelopes do not add this member. Every proxy probes `repository.capabilities` with the actual context and requires `{"repository_version":2,"retire_holder_key":true}`. Open probes before acquiring a wallet handle or invoking effectful ports. There is no version1 fallback. Go hosts decode `RepositoryRequest` and call `ValidateRepositoryRequest(method, request)` before dispatch.

`repository.delete` with `retire_holder_key: true` removes the specified credential generation and queues its holder key in the same transaction when no references remain. While that key is pending, refuse reuse through `repository.add`. The existing `repository.list_grant_keys` and `repository.delete_grant_key` callbacks list and acknowledge both kinds of retired keys. Use one active binding for writes to a given repository and key store. The binding owns the cleanup reservations for that pair.

Add requires explicit records, grant, and issuance_id. Only an explicit empty issuance_id means independent import. GrantWrite requires all members, including false reference_only, zero join_version, and nullable value. PutGrant compares the captured version and complete original expect_datasets atomically, retaining immutable key identity. Numeric output next to a storage error does not acknowledge a grant write. PutIssuanceEnd uses `{end,transition}` for a trusted terminal decision/transition refusal; unrelated errors remain error-only.

Record schema3 requires explicit nullable holder_public. DID-bound records retain the admitted public JWK, including normalized unknown members and exact JSON numbers; Put cannot replace it. DID resolution needs position-aligned candidate_ids. Format.VerifyProof returns ProofVerification candidate indexes, not issuer evidence. The wallet derives issuer/root/authority facts from the resolver results. Native and custom formats must verify the actual holder signature before returning a bound presentation.

Repository negotiation establishes a wire contract, not backend continuity. The host must retain the same storage authority and key backend across reconnects. See the [migration and recovery limits](migration.md).

## Serialize application calls and allow callback reentry

The host queues top-level application calls FIFO. OpTable returns `busy` for concurrent or reentrant calls on the same aggregate, including reads and release. Aliases share the guard. Callback-scoped reentry to another live object is allowed. No host or binding lock may span a synchronous callback. Release during an in-flight call can return busy; the caller coordinates handle lifetime.

`HostFunc(ctx context.Context, method string, request []byte) ([]byte, error)` receives the original call context. Forward it throughout an in-process Go port, including calls without deadlines. Checking only before entry loses in-flight cancellation. Foreign callbacks own their own cancellation mechanism while Go is suspended.

## C ownership and cancellation

The [C header](../abi/capi/wallet.h) defines layout version `WALLET_ABI_VERSION=1`. Register with `wallet_register_port`; the table must have a sufficient struct_size, matching version, and both invoke/release callbacks. Registration copies the table. Keep userdata and callback code alive through all in-flight calls, even after `wallet_release_port`, which does not wait for callbacks.

Callbacks borrow the method, request bytes, and cancellation token only until return. Copy bytes you retain. Never retain Go pointers. The host returns its own response buffer; the binding copies it and calls the host release callback exactly once, including empty, malformed, and cancelled responses. Free wallet-owned registration errors, release errors, and wallet_call output only with `wallet_free`. Do not mix allocators. Null pointers require zero length.

`wallet_is_cancelled(token)` can be polled during a callback. An already cancelled context never enters C. For in-flight cancellation, the binding waits for the callback to return and releases the response before reporting the context cause. Ignoring the token delays cancellation. Unregistration invalidates captured transports; borrowed token lifetime is independent of object handles.

## WASI and browser execution

The reactor exports alloc/free, wallet_register_port, and wallet_call. The packed response is `address<<32|size`; copy the bytes and free the response address. Input allocations remain caller-owned. Imported `wallet_host.call` receives `<registration>/<port-method>` and the same JSON port envelope. The response uses guest allocation; the guest copies and frees it. Buffers belong to their module instance.

Host ports are synchronous. A browser host that needs asynchronous HTTP must suspend imports through JSPI (`WebAssembly.Suspending` and `WebAssembly.promising`) or isolate blocking work in a Worker with an appropriate transport. Ordinary promises returned from a synchronous import do not satisfy the contract. Use the supported JSPI transport entry; it refuses unsafe overlap and out-of-order resumption. Only its callback-scoped reentry function may enter recursively. A trap invalidates the adapter.

While a callback is suspended, the host owns deadline enforcement and AbortSignal handling. A post-return guest context check cannot interrupt a suspended foreign callback or undo its effects. Source exports, cross-build recipes, and workflow declarations do not establish native Apple/mobile, Safari, foreign-OS, or power-loss qualification.

## Examples and port checks

[Node/WASM](../examples/host-node/README.md) and [Python/C](../examples/host-python/README.md) implement full host Repository/key contracts. Both hosts run public repotest through the ABI; Node also runs key/keytest. Their scenarios verify actual bound KB-JWT nonce, audience, digest, and signature. This is bounded sample evidence, not arbitrary protocol or native-platform certification. Node, Python, and custom-composition stores and keys are volatile; restarting with empty maps does not resume durable state.

Run [abitest](../abi/abitest) for the binding contract and [repotest](../repotest)/[keytest](../key/keytest) for host implementations. A local successful test does not establish a public conformance-suite result. VCI checkpoints write5 and read current5 plus valid historical1–4. Offline bbolt maintenance stays outside the Repository wire API and requires stopped capture, targeted exact repair, global verification, and controlled restart. No cancellation, persistent resume, installation, or key restoration guarantee follows from ABI compatibility alone.

## Operation schema index

| Operation | Request | Response |
| --- | --- | --- |
| `credentials.delete` | [JSON](../abi/schema/op/credentials.delete-request.json) | [JSON](../abi/schema/op/credentials.delete-response.json) |
| `credentials.get` | [JSON](../abi/schema/op/credentials.get-request.json) | [JSON](../abi/schema/op/credentials.get-response.json) |
| `credentials.import` | [JSON](../abi/schema/op/credentials.import-request.json) | [JSON](../abi/schema/op/credentials.import-response.json) |
| `credentials.list` | [JSON](../abi/schema/op/credentials.list-request.json) | [JSON](../abi/schema/op/credentials.list-response.json) |
| `credentials.receive` | [JSON](../abi/schema/op/credentials.receive-request.json) | [JSON](../abi/schema/op/credentials.receive-response.json) |
| `credentials.refresh_status` | [JSON](../abi/schema/op/credentials.refresh_status-request.json) | [JSON](../abi/schema/op/credentials.refresh_status-response.json) |
| `credentials.registry_entries` | [JSON](../abi/schema/op/credentials.registry_entries-request.json) | [JSON](../abi/schema/op/credentials.registry_entries-response.json) |
| `exchange.authenticate` | [JSON](../abi/schema/op/exchange.authenticate-request.json) | [JSON](../abi/schema/op/exchange.authenticate-response.json) |
| `exchange.checkpoint` | [JSON](../abi/schema/op/exchange.checkpoint-request.json) | [JSON](../abi/schema/op/exchange.checkpoint-response.json) |
| `exchange.send` | [JSON](../abi/schema/op/exchange.send-request.json) | [JSON](../abi/schema/op/exchange.send-response.json) |
| `exchange.session` | [JSON](../abi/schema/op/exchange.session-request.json) | [JSON](../abi/schema/op/exchange.session-response.json) |
| `flow.begin_authorization` | [JSON](../abi/schema/op/flow.begin_authorization-request.json) | [JSON](../abi/schema/op/flow.begin_authorization-response.json) |
| `flow.checkpoint` | [JSON](../abi/schema/op/flow.checkpoint-request.json) | [JSON](../abi/schema/op/flow.checkpoint-response.json) |
| `flow.next_attempt_at` | [JSON](../abi/schema/op/flow.next_attempt_at-request.json) | [JSON](../abi/schema/op/flow.next_attempt_at-response.json) |
| `flow.offer` | [JSON](../abi/schema/op/flow.offer-request.json) | [JSON](../abi/schema/op/flow.offer-response.json) |
| `flow.receive_authorization_response` | [JSON](../abi/schema/op/flow.receive_authorization_response-request.json) | [JSON](../abi/schema/op/flow.receive_authorization_response-response.json) |
| `flow.request_credentials` | [JSON](../abi/schema/op/flow.request_credentials-request.json) | [JSON](../abi/schema/op/flow.request_credentials-response.json) |
| `flow.request_deferred_credential` | [JSON](../abi/schema/op/flow.request_deferred_credential-request.json) | [JSON](../abi/schema/op/flow.request_deferred_credential-response.json) |
| `flow.request_token` | [JSON](../abi/schema/op/flow.request_token-request.json) | [JSON](../abi/schema/op/flow.request_token-response.json) |
| `issuances.begin` | [JSON](../abi/schema/op/issuances.begin-request.json) | [JSON](../abi/schema/op/issuances.begin-response.json) |
| `issuances.begin_refresh` | [JSON](../abi/schema/op/issuances.begin_refresh-request.json) | [JSON](../abi/schema/op/issuances.begin_refresh-response.json) |
| `issuances.bind_keys` | [JSON](../abi/schema/op/issuances.bind_keys-request.json) | [JSON](../abi/schema/op/issuances.bind_keys-response.json) |
| `issuances.complete` | [JSON](../abi/schema/op/issuances.complete-request.json) | [JSON](../abi/schema/op/issuances.complete-response.json) |
| `issuances.defer` | [JSON](../abi/schema/op/issuances.defer-request.json) | [JSON](../abi/schema/op/issuances.defer-response.json) |
| `issuances.delete_refresh_grant` | [JSON](../abi/schema/op/issuances.delete_refresh_grant-request.json) | [JSON](../abi/schema/op/issuances.delete_refresh_grant-response.json) |
| `issuances.fail` | [JSON](../abi/schema/op/issuances.fail-request.json) | [JSON](../abi/schema/op/issuances.fail-response.json) |
| `issuances.fail_by_user` | [JSON](../abi/schema/op/issuances.fail_by_user-request.json) | [JSON](../abi/schema/op/issuances.fail_by_user-response.json) |
| `issuances.lookup_refresh_grant` | [JSON](../abi/schema/op/issuances.lookup_refresh_grant-request.json) | [JSON](../abi/schema/op/issuances.lookup_refresh_grant-response.json) |
| `issuances.next_attempt_at` | [JSON](../abi/schema/op/issuances.next_attempt_at-request.json) | [JSON](../abi/schema/op/issuances.next_attempt_at-response.json) |
| `issuances.put_refresh_grant` | [JSON](../abi/schema/op/issuances.put_refresh_grant-request.json) | [JSON](../abi/schema/op/issuances.put_refresh_grant-response.json) |
| `issuances.receive_issued_batch` | [JSON](../abi/schema/op/issuances.receive_issued_batch-request.json) | [JSON](../abi/schema/op/issuances.receive_issued_batch-response.json) |
| `issuances.resume` | [JSON](../abi/schema/op/issuances.resume-request.json) | [JSON](../abi/schema/op/issuances.resume-response.json) |
| `oid4vci.begin_issuance` | [JSON](../abi/schema/op/oid4vci.begin_issuance-request.json) | [JSON](../abi/schema/op/oid4vci.begin_issuance-response.json) |
| `oid4vci.receive_offer` | [JSON](../abi/schema/op/oid4vci.receive_offer-request.json) | [JSON](../abi/schema/op/oid4vci.receive_offer-response.json) |
| `oid4vci.refresh` | [JSON](../abi/schema/op/oid4vci.refresh-request.json) | [JSON](../abi/schema/op/oid4vci.refresh-response.json) |
| `oid4vci.restore` | [JSON](../abi/schema/op/oid4vci.restore-request.json) | [JSON](../abi/schema/op/oid4vci.restore-response.json) |
| `oid4vp.receive_dcapi_request` | [JSON](../abi/schema/op/oid4vp.receive_dcapi_request-request.json) | [JSON](../abi/schema/op/oid4vp.receive_dcapi_request-response.json) |
| `oid4vp.receive_request` | [JSON](../abi/schema/op/oid4vp.receive_request-request.json) | [JSON](../abi/schema/op/oid4vp.receive_request-response.json) |
| `oid4vp.restore` | [JSON](../abi/schema/op/oid4vp.restore-request.json) | [JSON](../abi/schema/op/oid4vp.restore-response.json) |
| `open` | [JSON](../abi/schema/op/open-request.json) | [JSON](../abi/schema/op/open-response.json) |
| `presentations.start_session` | [JSON](../abi/schema/op/presentations.start_session-request.json) | [JSON](../abi/schema/op/presentations.start_session-response.json) |
| `presentations.restore_session` | [JSON](../abi/schema/op/presentations.restore_session-request.json) | [JSON](../abi/schema/op/presentations.restore_session-response.json) |
| `presentations.build_presentations` | [JSON](../abi/schema/op/presentations.build_presentations-request.json) | [JSON](../abi/schema/op/presentations.build_presentations-response.json) |
| `presentations.validate_verifier` | [JSON](../abi/schema/op/presentations.validate_verifier-request.json) | [JSON](../abi/schema/op/presentations.validate_verifier-response.json) |
| `release` | [JSON](../abi/schema/op/release-request.json) | [JSON](../abi/schema/op/release-response.json) |
| `session.approve` | [JSON](../abi/schema/op/session.approve-request.json) | [JSON](../abi/schema/op/session.approve-response.json) |
| `session.complete` | [JSON](../abi/schema/op/session.complete-request.json) | [JSON](../abi/schema/op/session.complete-response.json) |
| `session.decline` | [JSON](../abi/schema/op/session.decline-request.json) | [JSON](../abi/schema/op/session.decline-response.json) |
| `session.declined` | [JSON](../abi/schema/op/session.declined-request.json) | [JSON](../abi/schema/op/session.declined-response.json) |
| `session.id` | [JSON](../abi/schema/op/session.id-request.json) | [JSON](../abi/schema/op/session.id-response.json) |
| `session.matches` | [JSON](../abi/schema/op/session.matches-request.json) | [JSON](../abi/schema/op/session.matches-response.json) |
| `session.outcome` | [JSON](../abi/schema/op/session.outcome-request.json) | [JSON](../abi/schema/op/session.outcome-response.json) |
| `session.presentations` | [JSON](../abi/schema/op/session.presentations-request.json) | [JSON](../abi/schema/op/session.presentations-response.json) |
| `session.request` | [JSON](../abi/schema/op/session.request-request.json) | [JSON](../abi/schema/op/session.request-response.json) |
| `session.restore` | [JSON](../abi/schema/op/session.restore-request.json) | [JSON](../abi/schema/op/session.restore-response.json) |
| `session.select` | [JSON](../abi/schema/op/session.select-request.json) | [JSON](../abi/schema/op/session.select-response.json) |
| `session.snapshot` | [JSON](../abi/schema/op/session.snapshot-request.json) | [JSON](../abi/schema/op/session.snapshot-response.json) |
| `session.state` | [JSON](../abi/schema/op/session.state-request.json) | [JSON](../abi/schema/op/session.state-response.json) |
| `session.view` | [JSON](../abi/schema/op/session.view-request.json) | [JSON](../abi/schema/op/session.view-response.json) |
