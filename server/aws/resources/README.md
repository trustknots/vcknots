# AWS Resources

CDK stack for vcknots on AWS.

Related packages:

- [`@trustknots/server-aws`](../src) — Lambda handlers, vcknots context, and utilities (`src/handlers/`, `src/context/`, `src/utils/`)
- [`@trustknots/aws`](../../../aws) — AWS providers for DynamoDB, KMS (Issuer, Authz, and Verifier signature keys), and Secrets Manager (Verifier certificates)

## Architecture

```text
aws/                       @trustknots/aws

server/aws/
├── src/                   @trustknots/server-aws
│   ├── package.json
│   ├── handlers/
│   │   ├── issuer.ts      Lambda handler (Issuer)
│   │   ├── authz.ts       Lambda handler (Authz)
│   │   └── verifier.ts    Lambda handler (Verifier)
│   ├── apps/
│   │   ├── create-issuer-app.ts   Issuer app (DynamoDB issuer metadata, OAuth policy/client stores, allowed credential configuration store, DPoP proof jti store, KMS issuer + Authz public-key stores)
│   │   ├── create-authz-app.ts    Authorization Server app (DynamoDB authz metadata store, allowed credential configuration store, DPoP proof jti store, KMS signature key store)
│   │   └── create-verifier-app.ts Verifier app (DynamoDB verifier metadata store, KMS signature key store, Secrets Manager certificate store)
│   ├── context/
│   │   └── vcknots-context.ts context / baseUrl helpers
│   └── utils/
│       └── error-logger.ts  sanitized CloudWatch error logging
└── resources/             this package (CDK app)
    ├── bin/resources.ts
    ├── scripts/
    │   ├── deploy-resources.sh
    │   └── .env.example
    └── lib/
        ├── construct/
        │   ├── data/
        │   │   └── data-stores.ts
        │   ├── api/
        │   │   ├── lambda-api.ts
        │   │   ├── issuer-api.ts
        │   │   ├── authz-api.ts
        │   │   └── verifier-api.ts
        │   └── security/
        │       └── secret-management.ts   (placeholder, not in stack yet)
        ├── util/
        │   └── paths.ts
        └── resources-stack.ts

ResourcesStack
├── DataStores (construct/data)
├── IssuerApi  (construct/api) → Lambda + HTTP API (vcknots-issuer-{stage})
├── AuthzApi   (construct/api) → Lambda + HTTP API (vcknots-authz-{stage})
└── VerifierApi (construct/api) → Lambda + HTTP API (vcknots-verifier-{stage})
```

### Lambda handlers

Handler sources live in `@trustknots/server-aws` (`server/aws/src/handlers/` and `server/aws/src/context/`).

Each handler mounts a single route from `@trustknots/server-core` on a Hono app and exports `handle(app)` for API Gateway.

| Handler (`server/aws/src/handlers/`) | Route |
|---|---|
| `issuer.ts` | `@trustknots/server-core/routes/issue` |
| `authz.ts` | `@trustknots/server-core/routes/authz` |
| `verifier.ts` | `@trustknots/server-core/routes/verify` |

The Issuer uses `dynamodbIssuerMetadataStore`, `kmsIssuerSignatureKeyStore`, and `kmsAuthzSignatureKeyStore` (public-key fetch only) from `@trustknots/aws`, the Authorization Server uses `dynamodbAuthzServerMetadataStore` and `kmsAuthzSignatureKeyStore`, and the Verifier uses `dynamodbVerifierMetadataStore`, `kmsVerifierSignatureKeyStore`, and `secretsManagerVerifierCertificateStore`.

Unhandled errors are logged via `utils/error-logger.ts` (`sanitizeError`) so only safe fields reach CloudWatch.

### API Gateway + Lambda

Each role uses the shared `LambdaApi` construct (`lib/construct/api/lambda-api.ts`).

Physical names (log groups, API names) include the deployment stage from `DEPLOY_STAGE` (default: `test`) so multiple stages can coexist in the same account/region.

| Resource | Setting |
|---|---|
| API type | HTTP API (`HttpApi`); the `$default` route sends every path and method to the Lambda (`HttpLambdaIntegration`, payload format 2.0) |
| API Gateway stage | `$default` (auto-deploy, throttling: burst 100 / rate 50). It is served from the root of the URL, so the URL has no stage path: `https://{api-id}.execute-api.{region}.amazonaws.com` |
| Deployment stage | `DEPLOY_STAGE` env var (default: `test`; set via deploy `--stage` or `scripts/.env`). Used in physical names and the CORS rule below; it is not part of the URL |
| CORS | `corsPreflight`: non-`prod` stages allow all origins; `prod` requires `CORS_ALLOWED_ORIGINS` (comma-separated HTTPS origins). Methods: GET, POST, DELETE, OPTIONS |
| Lambda runtime | Node.js 24 (`NODEJS_24_X`, ARM64) |
| Timeout | 29s |
| Memory | 512 MB |
| Log retention | 1 week |
| `API_GATEWAY_ID` | Used to build the base URL (`https://{API_GATEWAY_ID}.execute-api.{AWS_REGION}.amazonaws.com`) at runtime. The base URL is also the issuer / authz / verifier identifier |

| Lambda | Log group (`{stage}` = `DEPLOY_STAGE`) | API name | Environment variables |
|---|---|---|---|
| Issuer | `/vcknots/{stage}/issuer` | `vcknots-issuer-{stage}` | `ISSUERS_TABLE_NAME`, `NONCES_TABLE_NAME`, `PRE_CODES_TABLE_NAME`, `AUTHZ_BASE_URL`, `AUTHZ_OAUTH_CLIENTS_TABLE_NAME`, `AUTHZ_OAUTH_POLICIES_TABLE_NAME`, `ALLOWED_CREDENTIAL_CONFIGURATIONS_TABLE_NAME`, `DPOP_PROOF_JTIS_TABLE_NAME`, `TX_CODE_PEPPER` |
| Authz | `/vcknots/{stage}/authz` | `vcknots-authz-{stage}` | `AUTH_SERVERS_TABLE_NAME`, `PRE_CODES_TABLE_NAME`, `NONCES_TABLE_NAME`, `AUTHZ_OAUTH_CLIENTS_TABLE_NAME`, `AUTHZ_OAUTH_POLICIES_TABLE_NAME`, `ALLOWED_CREDENTIAL_CONFIGURATIONS_TABLE_NAME`, `DPOP_PROOF_JTIS_TABLE_NAME`, `OAUTH_CLIENT_ASSERTION_JTIS_TABLE_NAME`, `TX_CODE_PEPPER` |
| Verifier | `/vcknots/{stage}/verifier` | `vcknots-verifier-{stage}` | `VERIFIERS_TABLE_NAME`, `REQUEST_OBJECTS_TABLE_NAME`, `NONCES_TABLE_NAME`, `VERIFIER_TRANSACTIONS_TABLE_NAME`, `VERIFIER_STATES_TABLE_NAME`, `VERIFIER_CERTIFICATE_SECRET_PREFIX` |

`TX_CODE_PEPPER` is read from the deploy-time environment (see [Deploy](#deploy)) and injected into the Issuer/Authz Lambda environment; CDK synth fails fast if it is unset.

Role-specific constructs in `lib/construct/api/` wire DynamoDB tables, IAM, and environment variables.

The base URL has no stage path because OID4VCI and RFC 8414 build metadata URLs by inserting `/.well-known/...` between the host and the path of the identifier. With a stage path (`.../test`), wallets request `/.well-known/oauth-authorization-server/test`, which API Gateway rejects as an unknown stage before it reaches the Lambda.

Custom domains (ACM / Route 53) are not configured yet.

### DynamoDB Table Design

There is one table per data type.  
Each table uses a single partition key, `id`, to identify one item (no sort key).  
Billing is on-demand (`PAY_PER_REQUEST`). Tables use `RETAIN` on stack deletion and **Point-in-Time Recovery (PITR)** is enabled.

| Table | Example `id` value | TTL | Stored data |
|---|---|---|---|
| IssuersTable | Hash of Issuer URL | no | Credential Issuer metadata |
| AuthServersTable | Hash of Authorization Server URL | no | Authorization Server metadata |
| PreCodesTable | Pre-Authorized Code string | yes (`ttl`) | Pre-authorized code used at issuance |
| NoncesTable | Nonce string | yes (`ttl`) | Nonce for replay protection |
| VerifiersTable | Hash of Verifier client ID | no | Verifier metadata |
| RequestObjectsTable | Request Object ID | yes (`ttl`) | VP request Request Object |
| AllowedCredentialConfigurationsTable | Access token hash (SHA-256, base64url) | yes (`ttl`) | `credential_configuration_ids` allowed for the access token |
| DpopProofJtisTable | SHA-256 (hex) of `jwkThumbprint:jti` | yes (`ttl`) | Used DPoP proof `jti` per proof key, for replay protection |
| OAuthClientAssertionJtisTable | Hash of `[client_id, jti]` (SHA-256, hex) | yes (`ttl`) | Used `private_key_jwt` `client_assertion` jti values (replay protection) |
| VerifierTransactionsTable | Transaction ID | yes (`ttl`) | VP request transaction (DCQL query, `client_id`, `nonce`, `state`) awaiting the wallet's response |
| VerifierStatesTable | `<verifier>#<state>`: base64url MD5 of the verifier base URL (as in the Firestore store's `verifiers/<md5>/` path) and SHA-256 (hex) of `state`; the raw `state` and `verifier_url` are stored as attributes | yes (`ttl`) | `direct_post` `state` → transaction id binding, reserved and registered on request, then atomically moved to `processing` (once only) on the wallet's response |

Attributes other than `id` (metadata body, `expires_at`, `ttl`, and so on) are written by the application. For the TTL-enabled tables (PreCodesTable / NoncesTable / RequestObjectsTable / AllowedCredentialConfigurationsTable / DpopProofJtisTable / OAuthClientAssertionJtisTable / VerifierTransactionsTable / VerifierStatesTable), `expires_at` is the application-level expiry in **epoch milliseconds** (used for expiry checks, matching the Firestore / in-memory providers) and `ttl` is a separate **epoch-seconds** attribute used only by DynamoDB TTL.

### IAM

| Lambda | DynamoDB access |
|---|---|
| Issuer | IssuersTable, NoncesTable (read/write); PreCodesTable (write only); AuthzOAuthClientsTable, AuthzOAuthPoliciesTable (read only); AllowedCredentialConfigurationsTable (read + `DeleteItem` for expired entries); DpopProofJtisTable (`PutItem` only) |
| Authz | AuthServersTable, PreCodesTable, NoncesTable, AuthzOAuthClientsTable, AuthzOAuthPoliciesTable, AllowedCredentialConfigurationsTable (read/write); DpopProofJtisTable, OAuthClientAssertionJtisTable (`PutItem` only) |
| Verifier | VerifiersTable, RequestObjectsTable, NoncesTable, VerifierTransactionsTable, VerifierStatesTable (read/write) |

The Issuer, Authz, and Verifier roles also have a scoped KMS policy for their signature key store, granted by `grantSignatureKeyStoreAccess()` (`lib/construct/security/signature-key-policy.ts`). Keys are created at runtime, so none of them can be referenced by ARN here; each statement is scoped by a condition instead:

| Actions | Scoped by |
|---|---|
| `CreateKey`, `TagResource` | `kms:KeyUsage=SIGN_VERIFY` plus the `kms:KeySpec`/`kms:KeyOrigin` values the provider creates |
| `CreateAlias`, `UpdateAlias` | the role's alias namespace (alias side) and `aws:ResourceTag` (key side — a new key has no alias yet) |
| `DescribeKey`, `GetPublicKey`, `Sign` | `kms:ResourceAliases` matching the role's alias namespace |
| `GetParametersForImport`, `ImportKeyMaterial`, `ScheduleKeyDeletion` | `aws:ResourceTag` |

The last row is separate on purpose: `kms:ResourceAliases` matches on the aliases a key already carries, so it can never authorize an action on a key that has none. The provider imports key material and discards orphan keys before (or instead of) the first `CreateAlias`, so those calls are scoped by the tag the provider sets at `CreateKey` time.

The three roles differ only in the alias namespace and the tag:

| Role | Alias namespace | Key tag |
|---|---|---|
| Issuer | `alias/vcknots/issuers/*` | `vcknots:issuer-signature-key=true` |
| Authz | `alias/vcknots/authz/*` | `vcknots:authz-signature-key=true` |
| Verifier | `alias/vcknots/verifiers/*` | `vcknots:verifier-signature-key=true` |

The Issuer role also gets `DescribeKey` and `GetPublicKey` on `alias/vcknots/authz/*` via `grantSignatureKeyPublicKeyAccess()`, so `/credentials` can verify Authz-issued access tokens. CreateKey and Sign on Authz keys stay on the Authz role.

The Verifier role also has a scoped Secrets Manager policy for `secretsManagerVerifierCertificateStore` (see `lib/construct/api/verifier-api.ts`). `CreateSecret` has no resource-level permissions in Secrets Manager — the secret's ARN does not exist yet when the request is made — so it is granted on `Resource: '*'` with a `secretsmanager:Name` condition scoped to `vcknots/verifier-certificates/*`. `PutSecretValue`/`GetSecretValue` are granted in a separate statement restricted to `secret:vcknots/verifier-certificates/*`; the trailing wildcard is required because Secrets Manager appends a random six-character suffix to every secret ARN. The prefix constant is duplicated in the construct and in `aws/src/providers/secrets-manager.ts`, and is passed to the Lambda as `VERIFIER_CERTIFICATE_SECRET_PREFIX` so the two cannot drift apart. Secrets use the `aws/secretsmanager` managed key, so no KMS grant is needed.

### Stack Outputs

- `IssuerApiUrl`, `AuthzApiUrl`, `VerifierApiUrl`
- `IssuersTableName`, `AuthServersTableName`, `PreCodesTableName`, `NoncesTableName`, `VerifiersTableName`, `RequestObjectsTableName`, `AuthzOAuthClientsTableName`, `AuthzOAuthPoliciesTableName`, `AllowedCredentialConfigurationsTableName`, `DpopProofJtisTableName`, `OAuthClientAssertionJtisTableName`, `VerifierTransactionsTableName`, `VerifierStatesTableName`

## Prerequisites

### Install on your machine

| Tool | Version | Notes |
|---|---|---|
| [Node.js](https://nodejs.org/) | 20+ | Required to run CDK and bundle Lambda handlers (Lambda runtime: Node.js 24) |
| [pnpm](https://pnpm.io/) | 10.11.0 | Monorepo package manager (`packageManager` in root `package.json`) |
| [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) | v2 recommended | Used by `deploy-resources.sh` for identity/region lookup |
| POSIX `sh` | — | Deploy script (`scripts/deploy-resources.sh`; `/bin/sh` on macOS/Linux) |

`aws-cdk`, `tsx`, and `esbuild` are installed as `server/aws/resources` devDependencies.  
You do **not** need a global `cdk` install; use `pnpm cdk` or `pnpm run deploy` from `server/aws/resources`.

### AWS account access

- Credentials for the target account/region (`~/.aws/credentials`, `~/.aws/config`, or environment variables).
- IAM permissions to run CDK bootstrap and deploy (CloudFormation, Lambda, API Gateway, DynamoDB, IAM, S3, ECR, SSM, and related resources).
- First deploy to an account/region runs `cdk bootstrap` automatically via the deploy script.

Verify access before deploying:

```bash
aws sts get-caller-identity
aws configure get region
```

### Project setup

From the monorepo root:

```bash
pnpm install
```

Optional local deploy defaults:

```bash
cp server/aws/resources/scripts/.env.example server/aws/resources/scripts/.env
# edit DEPLOY_STAGE, AWS_PROFILE, CORS_ALLOWED_ORIGINS (required for DEPLOY_STAGE=prod), etc.
```

## Build

TypeScript compiles to `dist/` (not alongside source files).

```bash
# from project root
pnpm -F @trustknots/aws-resources build

# or from server/aws/resources
pnpm build
```

## Deploy

Use the deploy script (runs `cdk bootstrap` then `cdk deploy`). The Lambda bundles import the workspace packages (`@trustknots/aws`, `@trustknots/server-core`, `@trustknots/vcknots`) from their built `lib/`, so the script builds them first; a stale `lib/` would otherwise be deployed. CDK runs via `tsx` (`cdk.json`), which does not type-check, so the script then runs `tsc --noEmit`. Building this package (`pnpm build`) is not required.

```bash
# from project root
pnpm -F @trustknots/aws-resources run deploy

# or from server/aws/resources
cd server/aws/resources

# default AWS profile, stage: test
pnpm run deploy

# specify profile and/or stage
pnpm run deploy -- --profile vc-knots
pnpm run deploy -- --stage prod --profile vc-knots
# prod requires CORS_ALLOWED_ORIGINS (env or scripts/.env)
CORS_ALLOWED_ORIGINS=https://app.example.com pnpm run deploy -- --stage prod
# TX_CODE_PEPPER is always required (env or scripts/.env) — CDK synth throws if it is unset
TX_CODE_PEPPER=<your-tx-code-pepper-here> pnpm run deploy -- --profile vc-knots
```

Options:

| Flag / env | Description |
|---|---|
| `--profile` | AWS profile (optional; uses CLI default when omitted) |
| `--stage` | Deployment stage name (default: `test`). Sets `DEPLOY_STAGE` for CDK synth (physical names and CORS); not part of the API URL |
| `CORS_ALLOWED_ORIGINS` | Comma-separated HTTPS origins for API Gateway CORS (**required when `DEPLOY_STAGE=prod`**) |
| `TX_CODE_PEPPER` | Secret pepper for `tx_code` HMAC hashing, injected into the Issuer/Authz Lambda environment (**always required**) |
| `STACK_NAME` | CloudFormation stack name (default: `ResourcesStack`) |

`scripts/.env` is loaded when present. CLI flags override `.env`.

## Synth only

```bash
cd server/aws/resources
pnpm cdk synth
```
