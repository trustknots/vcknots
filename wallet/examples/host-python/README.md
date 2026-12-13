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
including CAS, atomic batch admission and shared grants. It implements wire
revision 1. `repository.retire_credential` atomically queues
a holder key after its last record and grant references disappear. Pending keys
cannot be rebound until the host acknowledges deletion. Key allocations are
adopted in the `add` that attaches their keys and aborted in `put_issuance_end`.
The key store answers key store revision 1.0.0: it allocates each batch once per ID,
releases a whole batch, retires one adopted key, and refuses to delete an
allocated key directly.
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

## Reference Repository fixture

After the Python setup above, run these commands from `wallet/` with Go 1.27.4
as pinned in `wallet/mise.toml`. The tagged
library exports `wallet_reference_call`. [`reference.py`](reference.py) opens
the native bbolt reference before opening the Wallet and forwards all Repository
callbacks to it. The host continues to validate revision `1.0.0` requests against
the schemas. Use fixture revision `2.0.0-admission.1` for admissions. The host returns
reference failures to the caller without switching stores. Release the
Wallet, then the port, then the reference.

```sh
candidate=$(mktemp -d)
ordinary=$(mktemp -d)
go build -tags vcknots_admission_candidate -buildmode=c-shared -o "$candidate/libwallet.so" ./abi/capi
cc -std=c11 -Wall -Wextra -Werror -shared -fPIC -Iabi/capi examples/host-python/native/bridge.c \
    -L"$candidate" -lwallet -Wl,-rpath,"$candidate" -o "$candidate/libpythonhost.so"
BUILD_DIR="$ordinary" mise run build:host-python
(cd examples/host-python && WALLET_REFERENCE_LIBRARY_DIR="$candidate" WALLET_ORDINARY_LIBRARY_DIR="$ordinary" \
    /tmp/python-wallet/bin/python -m unittest -v test_reference)
```

[`test_reference.py`](test_reference.py) checks the ordinary library's missing
reference entry, revision refusal and recovery across three processes. It
reopens one temporary bbolt file and one synthetic key file, finishes a failed
issuance's key cleanup, and presents with a surviving sibling key. It starts a
fresh Flow under a previously unused admission. The
[Node fixture](../host-node/README.md#reference-repository-fixture) checks
resuming an in-progress admitted Flow.

## Host contract

- Follow the [ABI integration guide](../../../docs/en/wallet-abi.md) for Repository wire revision 1.0.0, key store revision 1.0.0, terminal decisions, and checkpoint recovery.
- The example keeps records and keys in memory. Use the [bbolt operator guide](../../storage/bolt/README.md) for maintenance of a separate durable deployment.
