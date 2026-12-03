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

Configure an actual HTTPS endpoint for the sample server, including its public base URL, transport certificate, and independent verifier trust bundle. `BASE_URL` configures advertised URLs; it does not itself terminate TLS. From the repository root, build and start the server behind your configured TLS endpoint:

```sh
pnpm --filter @trustknots/vcknots build
pnpm --filter @trustknots/server-core build
pnpm --filter @trustknots/server build
BASE_URL=https://localhost:8443 pnpm --filter @trustknots/server start
```

The sample AS accepts the pre-authorized grant. Although metadata advertises an authorize endpoint/code response, authorization_code exchange is unsupported. Do not use these server runs as proof of the Wallet library's separate code-flow implementation.

Run one module at a time from its directory:

```sh
cd wallet/examples/server_integration_jwtvc
VCKNOTS_SERVER_URL=https://localhost:8443 go run .
```

- Run the SD-JWT variants from their own module directories.
  - Set `VCKNOTS_TLS_CA_PATH` for the TLS CA and `VCKNOTS_CERT_PATH` for independent verifier trust. The default verifier root is the public fixture at `server/samples/certificate-openid-test/root_ca.pem`.
  - The server examples use the [shared client registration](common/client_auth.go). Credentials and keys live for one run.

## Keep keys between commands

Use the [SD-JWT VC conformance CLI](conformance_sdjwt/README.md) for persistent storage. Its guide covers trust bundles, client registration, and the receive and present commands. The CLI approves disclosures automatically, so use disposable test identities.

## Local checks

- Run `mise run examples` from `wallet/` to build, race-test, and lint the standalone Go modules.
- See the Node and Python guides above for host prerequisites and scenario commands.
- See the [migration guide](../docs/migration.md) for storage conversion and recovery.
