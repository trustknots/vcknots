# Wallet examples

[日本語](README.ja.md)

The examples use `wallet.New`, explicit policies and ports, and separate OID4VC clients. Use Go 1.27.4 as pinned in `../mise.toml`, `GOEXPERIMENT=jsonv2`, and the repository's pinned Node/pnpm versions for server builds. These examples contain public test material. Use disposable test identities.

## Choose an example

| Directory | Scope and storage |
| --- | --- |
| `server_integration_jwtvc` | Local sample server, JWT VC, process-local memory store and keys. |
| `server_integration_sdjwt` | Local sample server, SD-JWT VC. Memory store and keys. |
| `server_integration_sdjwt+kbjwt` | Local server and actual holder-bound SD-JWT presentation. Memory store and keys. |
| [conformance_sdjwt](conformance_sdjwt/README.md) | Standalone current API CLI with private persistent bbolt and software-key databases. Explicit independent trust configuration. |
| `custom_composition` | Injects the memory Repository and a custom issuer directory. Verifies an import and lists the stored credential. |
| `custom_plugin` | WASM Format adapter through the public wallet. |
| [host-node](host-node/README.md) | Node/browser WASM host, public repotest and key/keytest, actual encrypted bound presentation. Volatile storage and keys. |
| [host-python](host-python/README.md) | Python C host, public repotest, actual encrypted bound presentation and C cancellation polling. Volatile storage and keys. |

Memory-based examples do not support durable restart. The standalone CLI is the example that keeps generated keys across receive/presentation invocations. Native platform and public OIDF results are separate from local checks.

## Local server examples

The server examples run against the Wallet test router in [`serverexample/testdata/server.mjs`](serverexample/testdata/server.mjs). It composes the actual issuer, authorization server and verifier routers from this checkout and serves them over local HTTPS. It uses the Wallet test chain in `serverexample/testdata/pki/`: a `localhost` leaf for the shared sample private key and the [Wallet test CA](serverexample/testdata/pki/root_ca.pem) that issues it. The shared sample certificate is self-signed, and the Wallet refuses a request whose leaf is itself a trust anchor. The router also lists `urn:ietf:params:oauth:grant-type:pre-authorized_code` in its authorization server metadata. The shared `server/samples/authorization_metadata.json` omits `grant_types_supported`, and its RFC 8414 default excludes that grant. The router is test-only and has extra endpoints for the tests.

From the repository root, install the pinned dependencies and build the server core:

```sh
pnpm install --frozen-lockfile
pnpm --filter @trustknots/server-core... build
```

Start the router from `wallet/examples/serverexample` and pass the Wallet test CA to Node:

```sh
cd wallet/examples/serverexample
NODE_EXTRA_CA_CERTS=testdata/pki/root_ca.pem node testdata/server.mjs
```

The router prints one JSON line with `baseURL`, such as `{"baseURL":"https://localhost:38123",...}`. It listens on a random port and runs until its stdin closes, so keep this terminal open and press Ctrl-D to stop it.

In another terminal, run one module at a time from its directory. Use the `baseURL` value for `VCKNOTS_SERVER_URL`:

```sh
cd wallet/examples/server_integration_jwtvc
VCKNOTS_SERVER_URL=https://localhost:38123 \
VCKNOTS_TLS_CA_PATH=../serverexample/testdata/pki/root_ca.pem \
VCKNOTS_CERT_PATH=../serverexample/testdata/pki/root_ca.pem \
go run .
```

- Run `server_integration_sdjwt` and `server_integration_sdjwt+kbjwt` the same way from their own module directories.
  - `VCKNOTS_TLS_CA_PATH` names the CA of the TLS endpoint. `VCKNOTS_CERT_PATH` names the independent verifier trust. Both are the Wallet test CA here, but they are separate settings. The default verifier root, also used for issuer trust, is `wallet/examples/serverexample/testdata/pki/root_ca.pem`.
  - The server examples use the [shared client registration](serverexample/client_auth.go). Credentials and keys live for one run.
- The authorization server accepts only the pre-authorized grant. Although its metadata advertises an authorize endpoint and code response, it does not support the authorization_code exchange. Do not use these runs as proof of the Wallet library's separate code-flow implementation.
- `go test ./examples/serverexample/` from `wallet/` starts the same router and runs these examples automatically.

## Keep keys between commands

Use the [SD-JWT VC conformance CLI](conformance_sdjwt/README.md) for persistent storage. Its guide covers trust bundles, client registration, and the receive and present commands. The CLI approves disclosures automatically, so use disposable test identities.

## Local checks

- Run `mise run examples` from `wallet/` to build, race-test, and lint the standalone Go modules.
- See the Node and Python guides above for host prerequisites and scenario commands.
- See [bbolt conversion](../storage/bolt/README.md) and [historical snapshot recovery](../storage/recovery/README.md) for offline maintenance.
