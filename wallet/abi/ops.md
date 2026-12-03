# Wallet operations

Each binding owns one `OpTable` and at most one open wallet. Call `open` with handle
zero and use its returned handle for `credentials.*`, `presentations.*`,
`issuances.*`, `oid4vci.*` and `oid4vp.*`. Flow, Exchange, Session and Issuance
results are separate unsigned 64-bit handles. Call `release` on each handle when
finished. Releasing the wallet also invalidates all its aggregate handles.
Handles are local to their binding instance; stale, foreign and
wrong-type handles return `invalid_handle`. Wallet operations may overlap; releasing the wallet while one is in flight
returns `busy`. Concurrent or reentrant calls on a busy Session, Flow, Exchange
or Issuance return `busy` immediately, including reads and release operations.
Aliases of the same aggregate share this restriction. A callback may resolve a
different live aggregate. Releasing the wallet invalidates outstanding child
calls and their results, including handles that would otherwise be opened late.

An op name is its receiver namespace followed by the Go method in snake_case,
for example `credentials.refresh_status`, `flow.receive_authorization_response`
and `oid4vp.receive_dcapi_request`. The current exported methods and op entries
are compared by reflection in `TestOpCoverage`.

Requests use `{"deadline_ms":1234,"input":{...}}`. The optional deadline is an
absolute Unix time in milliseconds. Input members are the method's argument
names in snake_case; context is omitted, object pointers are handles and
`interval_ns` is an integer nanosecond duration. Channel, State, Outcome and
DeclineReason use the string names listed in their schemas; `none` is their zero value. See each request and response
schema under `schema/op/` and its frozen example under `testdata/op/`.

Responses use `{"output":[...],"error":{"codes":[...],"message":"..."}}`.
The output tuple follows the Go return order, omitting its error. An empty tuple
means no result; null means dispatch failed before calling the method. Error is
omitted on success. Partial results accompany errors, including retry scheduling
and status events, and a decline-only Exchange. Codes retain the frozen error
registry's order. A binding failure is the Go transport error, separate from an
encoded operation failure. Call context cancellation uses `call_cancelled`; an
expired deadline uses `deadline_exceeded`. The `cancelled` code remains a key
operation cancelled by its user.

`open` requires `ports.repository` and `ports.keys` on every platform and
`ports.http` on WASI. Each value names a registered host port. Optional port names
are `http`, `roots`, `type_metadata`, `key_attester`, `wallet_attester` and `log`.
Unregistered optional ports retain the HAIP preset's adapters. There is no
implicit Repository or key Store and no built-in storage selector.

`formats` declares host formats as `{id,port,transaction_data_hash_algorithms}`.
A matching ID replaces the preset format; an additional ID is refused with `config`. Only formats declaring hash algorithms implement transaction data binding.
The preset fixes issuer key resolution to x5c; `issuer_keys` is refused with
`config`.
`client_id`, `redirect_uri` and `client_instance_key` supply OAuth client identity.
The preset's response modes and always-key-binding policy cannot be weakened by
open inputs. `oid4vp.receive_dcapi_request` requires the platform-asserted Origin.

The C export is `wallet_buffer wallet_call(uint64_t handle, wallet_slice op,
wallet_slice request)`. Release every returned buffer with `wallet_free`.
The WASI export is `wallet_call(handle:i64,op_ptr:i32,op_size:i32,
request_ptr:i32,request_size:i32)->i64`. Its result is `address<<32|size`; release
the response address with `free`. Input buffers use `alloc` and `free`.
A WASI host registers each port name with `wallet_register_port(ptr:i32,size:i32)->i64`
before open. Registration returns an owned operation response in the same packed
form as `wallet_call`. Open refuses names that were not registered. The host routes the imported
`wallet_host.call` method string as `<registration>/<port-method>`, for example
`storage/repository.list`. The callback request and response bytes are the same
port envelopes used by C. All callbacks are synchronous and may resolve a live
guest object by reentering `wallet_call`; no object-table lock spans a callback.

`issuances.begin_refresh` returns an issuance handle and the complete
`refresh-grant` capture. `issuances.put_refresh_grant` applies `grant-update`, and
`issuances.lookup_refresh_grant` returns the current grant and its presence.
`issuances.receive_issued_batch` returns one BatchResult with events, nullable failure, the known
admitted grant version and nullable terminal facts. A later cleanup error preserves
that version in the operation output. Initial sibling joins retain their original
admitted version rather than reading a newer version.

Repository semantics require `repository_version:2` in the `open` input. Opening probes
the selected repository with the caller's context before acquiring any handle.
Its output remains present on operation errors. See the required fields and recovery
limits in [README.md](README.md#repository-json-version).


Repository records require schema 3 and an explicit nullable `holder_public` member.
Version 1 repository hosts are refused at open and callback negotiation. Holder
DID resolution requires position-aligned `candidate_ids`; generated schemas describe
the current wire shapes.


When saving an approval for `presentations.restore_session`, copy
`consent_digest` and the version from the snapshot the holder approved. Protect
the digest, session ID, choices and approval together. An approved checkpoint
without its digest or with a different rebuilt consent view returns `stale`.
Start a new review to obtain fresh consent.
