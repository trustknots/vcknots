# SD-JWT VC wallet example

This CLI receives, imports, and presents SD-JWT VCs. It saves credentials and
software keys between commands and automatically approves matching disclosures.
Use disposable test identities.

## Configure trust and storage

Run from `wallet/examples/conformance_sdjwt`.

```sh
export OID4VC_TLS_ROOTS=/absolute/path/to/tls-ca-bundle.pem
export OID4VC_ISSUER_ROOTS=/absolute/path/to/issuer-ca-bundle.pem
export OID4VC_VERIFIER_ROOTS=/absolute/path/to/verifier-ca-bundle.pem
export OID4VC_STORE=/absolute/path/to/private-wallet-directory
```

- **Trust** — Obtain the three bundles independently before opening an offer or request. Issuer roots also anchor Token Status Lists.
  - The client requires HTTPS, public destinations, and bounded requests. It refuses redirects and never trusts an incoming `x5c` as a root.
- **Storage** — The default directory is `.wallet`. Keep the same directory across commands and out of source control.
  - The Linux checks require current-user ownership, directories at `0700`, and files at `0600`. Symlinks, hard-linked files, and unsafe modes are refused.
  - `credentials.db` uses bbolt. `keys.db` contains unencrypted private JWKs and the key allocations, so both survive a restart. Use a fresh store for this example. For supported offline conversion of existing bbolt records, see the [bbolt conversion guide](../../storage/bolt/README.md).

## Receive a credential

Use an issuer-initiated pre-authorized offer by value or reference:

```sh
go run . '<openid-credential-offer-uri>' [tx_code]
```

- A positional code overrides `OID4VCI_TX_CODE`. The CLI also recognizes the old suite's `<code>` convention in the offer description.
- For registered `private_key_jwt`, configure these settings before running:

  ```sh
  export OID4VCI_CLIENT_CONFIG=/absolute/path/to/clients.json
  export OID4VCI_CLIENT_ID=registered-client-id
  export OID4VCI_CLIENT_PRIVATE_JWK=/absolute/path/to/private.jwks.json
  export OID4VCI_AUTHORIZATION_SERVER=https://registered-authorization-server.example
  export OID4VCI_CLIENT_ASSERTION_AUDIENCE=https://registered-audience.example
  ```

  - A `clients` or `client` array supplies `client_id`, `token_endpoint_auth_method`, `token_endpoint_auth_signing_alg`, `client_assertion_audience`, and public `jwks`. Select a client explicitly when the file has several entries.
  - Keep a single private JWK or a JWK Set in a separate `0600` file under a `0700` directory. Exactly one key must match the registered `kid`, public key, and algorithm. Remote `jwks_uri` is refused.
  - Authorization server and assertion audience are independent policy. The configured server must match discovery. Omit the audience override to use the registration's audience; an explicit empty override is refused.

## Import and present

The presentation plan does not issue credentials. Import one first:

```sh
export OID4VC_HOLDER_PRIVATE_JWK=/absolute/path/to/holder-private.jwk.json
go run . /absolute/path/to/credential.txt
go run . '<openid4vp-request-uri>'
```

- Omit the holder variable for a bearer credential. A bound credential requires its matching private key.
  - The [public sample credential](../server_integration_sdjwt/example_sd_jwt.txt) uses [this sample key set](../config/client-private.sample.jwks.json). Copy it to a private file before use. Normal issuer trust and validity checks still apply.
- Import verifies issuer trust, signature, validity, status, and binding. Presentation signs a fresh KB-JWT for the authenticated request and prints any verified redirect.
- When nothing matches, the CLI logs credential types and disclosable claim names, then declines. It omits claim values and tokens.

## Choose a profile

- **`OID4VC_PROFILE=haip` (default)** — Requires a registered client, DPoP, issuer x5c, holder binding, and encrypted presentation. Uses `x509_hash` and `direct_post.jwt`. PAR and scope/issuer checks apply where relevant. `OID4VCI_DPOP=0` is refused.
- **`OID4VC_PROFILE=standard`** — Also supports `x509_san_dns` and `direct_post`. Permits named `none` authentication and anonymous requests where advertised. DPoP is required at `OID4VCI_DPOP=1` and disabled at unset/0.
- **CLI limits** — Authorization-code browser callbacks, deferred issuance, mTLS, and attestation services are outside this example. Holder, DPoP, and registered OAuth keys are independent.

## Verify locally

```sh
go build ./...
go vet ./...
go test -race -cover ./...
```

The local HTTPS tests cover registered authentication, DPoP, offer and code
variants, receive and present in separate processes, and rejection at untrusted
boundaries. The external OIDF targets are **OpenID4VCI 1.0 Final/HAIP: Test a
Wallet** (SD-JWT VC, issuer-initiated pre-authorized grant) and **OpenID4VP 1.0
Final: Test a wallet** (SD-JWT VC). These commands run the local tests.
