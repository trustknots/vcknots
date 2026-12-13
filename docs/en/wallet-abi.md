---
sidebar_position: 14
---

# Integrate a host through the Wallet ABI

A C or Wasm host supplies storage, keys and transport, then calls Wallet operations with JSON.

- [Run the Python example](https://github.com/trustknots/vcknots/blob/main/wallet/examples/host-python/README.md) with the C shared library.
- [Run the Node example](https://github.com/trustknots/vcknots/blob/main/wallet/examples/host-node/README.md) with the Wasm module.

## 1. Open the Wallet

1. Register the `repository` and `keys` ports.
   - For WASI, also register `http`. The C binding uses its default HTTP transport when `http` is omitted.
2. Set each entry in `open.input.ports` to its registration name. Omitted optional ports use the preset adapters.
3. Call `open` on handle zero with `repository_version: "1.0.0"`. Each binding opens one Wallet at a time.

The ABI applies the HAIP preset's proof and response rules.

- To replace a preset format, register a custom format with the same ID. Open rejects additional IDs and `issuer_keys`.
- A format can declare the hash algorithms it supports for transaction-data binding.
- To use the DC API, supply the platform-asserted Origin.

See the [operation reference](https://github.com/trustknots/vcknots/blob/main/wallet/abi/ops.md#open-call-and-release) for configuration and the [port schemas](https://github.com/trustknots/vcknots/tree/main/wallet/abi/schema) for callback payloads.

## 2. Call operations and read results

Use the Wallet handle for Wallet operations. Use the returned Flow, Exchange, Session and Issuance handles for their respective operations. Release each handle when finished. Releasing the Wallet also invalidates its children. The [operation reference](https://github.com/trustknots/vcknots/blob/main/wallet/abi/ops.md) links the maintained request and response schemas and examples.

Read output even when the response contains an error. It can contain status events, retry times, a decline-only Exchange, a known admitted grant version, or trusted terminal facts. An unknown storage outcome yields no trusted terminal fact. Re-observing a clean terminal decision returns a transition refusal without replaying events or notifications.

Queue top-level application calls in order. Concurrent or reentrant calls on the same busy aggregate return `busy`, including reads, aliases and release. A synchronous callback may reenter another live object. Release host and binding locks before invoking a callback.

The [error registry](https://github.com/trustknots/vcknots/blob/main/wallet/abi/errors.go) preserves the order of public causes. A port refusal uses an error envelope. A `HostFunc` transport error indicates failure at the binding boundary. Repository cancellation retains both `unavailable` and its context cause. Cancellation and errors can leave host writes or external key operations committed.

## 3. Persist and recover

Keep one active binding for writes to a given Repository and key store. The binding owns cleanup reservations for that pair. Keep the same storage authority and key backend on reconnect. Wire negotiation checks capabilities only.

Save the exact checkpoint bytes in trusted host storage. Treat them as sensitive because they can contain tokens or unsaved credentials. Protect their integrity and prevent replay. See the [checkpoint implementation](https://github.com/trustknots/vcknots/blob/main/wallet/protocol/oid4vci/checkpoint.go) for version compatibility.

When saving presentation approval, persist the selected values, snapshot version and `consent_digest` together. Restoring an approval without its digest, or with changed consent details, returns `stale` and requires fresh consent.

Run `wallet.reconcile_key_cleanup` to retry recorded key retirement and allocation release. It is safe to repeat after restart. A terminal decision's pending keys are retried through that decision. An error can follow a committed acknowledgement. There is no background cleanup worker. See the [bbolt maintenance guide](https://github.com/trustknots/vcknots/blob/main/wallet/storage/bolt/README.md#inspect-repair-and-restart-a-stopped-store) for offline inspection, repair, and verification.

## 4. Bind the transport and check your host

- **Go callbacks.** Forward the original `HostFunc` context throughout the port call, even when no deadline is set. Exercise cancellation during a callback with [the binding contract tests](https://github.com/trustknots/vcknots/tree/main/wallet/abi/abitest).
- **C callbacks.** Use the [C header](https://github.com/trustknots/vcknots/blob/main/wallet/abi/capi/wallet.h) and [binding guide](https://github.com/trustknots/vcknots/blob/main/wallet/abi/README.md#implement-a-binding) for layout, buffer ownership and lifetimes. Poll `wallet_is_cancelled` while working. The binding waits for the callback to return and releases the response before reporting cancellation.
- **WASI callbacks.** Follow the [WASI transport reference](https://github.com/trustknots/vcknots/blob/main/wallet/abi/wasmapi/README.md) for buffer ownership, reentry and JSPI. A synchronous import cannot return an ordinary promise. A browser host can suspend through JSPI or isolate blocking work in a Worker. Enforce deadlines and cancellation in the host while a callback is suspended.

Use [repotest](https://github.com/trustknots/vcknots/tree/main/wallet/storage/repotest) and [keytest](https://github.com/trustknots/vcknots/tree/main/wallet/key/keytest) to check your host ports. The [Node/Wasm](https://github.com/trustknots/vcknots/blob/main/wallet/examples/host-node/README.md) and [Python/C](https://github.com/trustknots/vcknots/blob/main/wallet/examples/host-python/README.md) examples each exercise the Repository contract over the ABI and verify a bound presentation. They use volatile storage and keys.

## 5. Check the callback contracts

### Repository wire revision 1.0.0 {#repository-wire-revision-1}

Each Repository request includes `repository_version: "1.0.0"`. Open probes `repository.capabilities` with the caller's context before creating a handle or invoking effectful ports. The reply must be `{"contract":"vcknots.wallet.repository","repository_version":"1.0.0"}`. This revision is independent of record schemas, storage formats and transport layouts. Go hosts can use `abi.RepositoryWireContract`, `abi.RepositoryWireVersion`, `RepositoryRequest` and `ValidateRepositoryRequest`.

- **Begin and record**
  - `begin_key_allocation` stores `{id, owner, spec}` once. An identical retry returns the stored allocation. A different owner or spec returns `conflict`.
  - `record_allocated_keys` records the batch on a pending allocation and refuses a different batch.
  - Keep the allocation while any of its keys can exist.
- **Adopt**
  - `repository.add` adopts keys and attaches their references in one transaction, including an empty batch or a stale grant join.
  - Holder keys require `credential_binding` and owner `issuance/<issuance_id>`. Grant keys require `dpop` or `client_instance` and owner `issuance-flow/<key_flow>`.
  - An independent import adopts no allocation. An adopted key can gain a same-use reference from another owner.
  - Judge every reference against the pre-write state. An incompatible reference conflicts and rolls back the whole write.
- **Abort and release**
  - Only pending allocations can be adopted or aborted. The terminal write aborts its own pending allocations and those of candidate grant keys belonging to its named flow. Without that flow, candidate allocations remain untouched.
  - Queue unallocated candidate keys only if unreferenced. List aborted IDs in order, even if an allocation reply was lost before the batch was recorded.
  - After key-store release, acknowledge the ID. A released ID can be acknowledged again.
  - Pending or adopted IDs return `transition`.
- **Retire**
  - Delete the specific Credential generation and queue retirement atomically when its holder key loses its last reference. Pending retirement prevents reuse.
  - `repository.list_pending_key_deletions` returns pending holder and grant keys. After the key store deletes the key, the Wallet calls `repository.acknowledge_key_deletion`, or `repository.acknowledge_issuance_key_deletions` for an issuance's terminal keys.
  - For a key with no recorded allocation, `repository.retire_unallocated_key` atomically queues retirement only when no record, grant or terminal decision holds it.

`credentials.delete` reads the record and calls `repository.retire_credential` at most once. This callback can queue retirement of the holder key as well as remove the record. `repository.delete` skips the holder-key retirement check. Both callbacks detach the grant when the last record in the Dataset is removed.

`credentials.delete` does not call the key store. A missing initial record returns the requested ID without a Dataset. If another call removed the same generation after the read, the result includes the Dataset read earlier. A changed generation returns `conflict`. A key may still sign until the queued retirement succeeds.

Add requires explicit `records`, `grant` and `issuance_id`. An empty issuance ID identifies an independent import. Grant writes require all members, including zero or null values. A batch carries its flow in `grant_key_flow`. A terminal write can carry the candidate flow in `candidate_key_flow`. Grant updates compare the captured version and full `expect_datasets` membership atomically and preserve key identity. A number next to a storage error does not acknowledge a grant write. `PutIssuanceEnd` returns `{end, transition}` for a trusted decision or transition refusal. Other errors carry no decision.

A Credential record carries `schema_version: "1.0.0"` and an explicit nullable `holder_public`. Its numeric `version` tracks updates. DID-bound records retain the admitted public JWK, including normalized unknown members and exact JSON numbers. Put cannot replace it. Align DID `candidate_ids` with resolver keys. Verification callbacks receive `now` and `clock_skew_ns`; presentation callbacks receive `now`. Return proof candidate indexes so the Wallet can derive issuer evidence from the resolver results. Formats verify the holder's actual signature before returning a bound presentation.

For writes that return an empty object, return [`{}`](https://github.com/trustknots/vcknots/blob/main/wallet/abi/schema/empty.json). A `null` result returns `schema` and does not confirm the write.

### Key store revision 1.0.0 {#key-store-revision-1}

Answer `key_store.capabilities` with `{"key_store_version":"1.0.0"}` at open and before allocation. A different reply returns `config` without allocating.

- **Allocate.** Create the full batch once per ID. Return the original batch when the spec matches. Refuse a different spec and leave the original batch intact. A refused initial allocation creates no keys. A partial batch or repeated key returns `schema`. After a lost reply the Wallet retries the same ID and spec before using or deleting its keys.
- **Release.** `key_store.release` deletes only the keys created for the aborted allocation. Reject later allocation attempts for that ID. The Wallet retries releases with the same ID after losing a reply or acknowledgement.
- **Retire.** `key_store.retire` deletes one adopted key that has lost its last reference. After the first retirement, refuse release or allocation for that ID without deleting anything. Reject direct `key_store.delete` on allocated keys.
- **Remember allocations.** Keep an independent allocation record while any of its keys can exist. Retain released and retired IDs as long as their requests can be retried.

For a standalone key-bound import, supply usable `bound_keys` and keep them usable until the Repository commits. Coordinate imports with removal of the last reference, queued cleanup and direct host deletion. Use a fresh key reference after retirement. Later presentation can return `invalidated` if a key is no longer usable.
