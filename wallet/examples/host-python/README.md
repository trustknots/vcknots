# Python host over the C binding

This Linux example receives a bearer SD-JWT VC, imports another credential bound
to a host-held key, lists both from a Python Repository, and presents only `name`
to a sample-local OpenID4VP verifier. It calls the public `wallet_call` ABI with
schema-validated JSON and uses the default HAIP profile. The verifier decrypts the
ECDH-ES/A256GCM DC API response, verifies the issuer's ES256 signature and disclosure
digests, and verifies the KB-JWT signature, nonce, audience and `sd_hash`.
No network connection is made.

Use mise, Python 3.12 and a C11 compiler:

```sh
cd wallet
python3 -m venv /tmp/python-wallet
/tmp/python-wallet/bin/python -m pip install --require-hashes -r examples/host-python/requirements.txt
PYTHON=/tmp/python-wallet/bin/python mise run test:host-python
```

`requirements.txt` pins pip and all Python dependencies with distribution hashes.
The task builds `libwallet.so` and the sample's C bridge in a temporary
directory, tests the repository, verifier, and key store, validates all ABI
golden documents with jsonschema, and executes the scenario. Its final JSON
reports counts from inside the Python host, including `repository.add`, `list`,
`get`, `put` and `key_store.sign`. Use `mise run example:capi` for the scenario
alone.

## Callback behavior

- [The C bridge](native/bridge.c) adapts Python callbacks to the `wallet_port` table.
  - Pass response bytes through the C-owned buffer and free it via the port's release callback. Free Wallet-owned results with `wallet_free`.
  - Keep callback objects alive through unregistration and the end of in-flight calls.
- Wallet calls run on a Python worker thread. Callbacks can arrive on Go-owned threads.
  - Repository List polls `wallet_is_cancelled` for each record. The C binding test expires a deadline in that loop and expects `deadline_exceeded`.

## Repository checks

The Python Repository implements the combined record and GrantStore port,
including CAS, atomic batch admission and shared grants. Its capability probe
advertises `retire_holder_key:true`. A delete with this flag atomically queues
a holder key after its last record and grant references disappear. Pending keys
cannot be rebound until the host acknowledges deletion.
It keeps data only in memory. Verify it with the wallet's public contract kit:

```sh
(cd examples/host-python && go test -race -timeout=120s -v .)
```

That test forwards `abi.NewRepository` requests to `repository.py` over JSON lines
and runs `repotest.TestRepository`. The subprocess transport polls its Go context
through a cancellation side channel, exercising the same Python record loop.
`mise run examples` in `wallet/` includes this Go test module; it requires Python 3
and the pinned `cryptography` dependency from `requirements.txt` to validate public
keys in saved issuance records.

## Scenario inputs

- **Credentials** — Provision the holder key and pass its Ref in `credentials.import` as `bound_keys`. The bearer credential uses `credentials.receive`.
  - The ES256 key store returns DER. The ABI converts it to P1363 for the KB-JWT that the verifier checks.
- **Trust** — The fixtures use fixed test keys and expire in 2100. The sample supplies a fixed DC API Origin; production hosts obtain it from their trusted platform.
- **Issuance** — The scenario covers presentation. Hosts adding issuance supply `key_attester` and `wallet_attester` for their attestation policy. Unsupported optional operations return `unavailable`.

## Host contract

- Follow the [ABI integration guide](../../docs/abi.md) for Repository version 2, terminal decisions, and checkpoint recovery.
- The example keeps records and keys in memory. Use the [bbolt operator guide](../../storage/bolt/README.md) for maintenance of a separate durable deployment.
