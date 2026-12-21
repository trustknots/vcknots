# AWS Resources

vcknots を AWS 上で動かすための CDK スタックです。

関連パッケージ:

- [`@trustknots/server-aws`](../src) — Lambda ハンドラ、vcknots context、ユーティリティ（`src/handlers/`、`src/context/`、`src/utils/`）
- [`@trustknots/aws`](../../../aws) — DynamoDB / KMS（Issuer / Authz / Verifier 署名鍵）/ Secrets Manager（Verifier 証明書）向け AWS provider

## アーキテクチャ

```text
aws/                       @trustknots/aws

server/aws/
├── src/                   @trustknots/server-aws
│   ├── package.json
│   ├── handlers/
│   │   ├── issuer.ts      Lambda ハンドラ（Issuer）
│   │   ├── authz.ts       Lambda ハンドラ（Authz）
│   │   └── verifier.ts    Lambda ハンドラ（Verifier）
│   ├── apps/
│   │   ├── create-issuer-app.ts   Issuer アプリ（DynamoDB issuer メタデータ / OAuth policy・client ストア、allowed credential configuration ストア、DPoP proof jti ストア、KMS issuer 署名鍵 + Authz 公開鍵ストア）
│   │   ├── create-authz-app.ts    Authorization Server アプリ（DynamoDB authz メタデータストア、allowed credential configuration ストア、DPoP proof jti ストア、KMS 署名鍵ストア）
│   │   └── create-verifier-app.ts Verifier アプリ（DynamoDB verifier メタデータストア、KMS 署名鍵ストア、Secrets Manager 証明書ストア）
│   ├── context/
│   │   └── vcknots-context.ts context / baseUrl ヘルパー
│   └── utils/
│       └── error-logger.ts  サニタイズ済み CloudWatch エラーログ
└── resources/             このパッケージ（CDK アプリ）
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
        │       └── secret-management.ts   （プレースホルダー、スタック未組み込み）
        ├── util/
        │   └── paths.ts
        └── resources-stack.ts

ResourcesStack
├── DataStores (construct/data)
├── IssuerApi  (construct/api) → Lambda + HTTP API (vcknots-issuer-{stage})
├── AuthzApi   (construct/api) → Lambda + HTTP API (vcknots-authz-{stage})
└── VerifierApi (construct/api) → Lambda + HTTP API (vcknots-verifier-{stage})
```

### Lambda ハンドラ

ハンドラのソースは `@trustknots/server-aws`（`server/aws/src/handlers/` と `server/aws/src/context/`）にあります。

各ハンドラは `@trustknots/server-core` の単一ルートを Hono アプリにマウントし、API Gateway 向けに `handle(app)` をエクスポートします。

| ハンドラ（`server/aws/src/handlers/`） | ルート |
|---|---|
| `issuer.ts` | `@trustknots/server-core/routes/issue` |
| `authz.ts` | `@trustknots/server-core/routes/authz` |
| `verifier.ts` | `@trustknots/server-core/routes/verify` |

Issuer は `@trustknots/aws` の `dynamodbIssuerMetadataStore`、`kmsIssuerSignatureKeyStore`、および公開鍵取得用の `kmsAuthzSignatureKeyStore` を、Authorization Server は `dynamodbAuthzServerMetadataStore` と `kmsAuthzSignatureKeyStore` を、Verifier は `dynamodbVerifierMetadataStore`、`kmsVerifierSignatureKeyStore`、`secretsManagerVerifierCertificateStore` を使用します。

未処理エラーは `utils/error-logger.ts`（`sanitizeError`）経由でログ出力され、CloudWatch には安全なフィールドのみが記録されます。

### API Gateway + Lambda

各ロールは共通の `LambdaApi` construct（`lib/construct/api/lambda-api.ts`）を使用します。

物理名（ロググループ、API 名）には `DEPLOY_STAGE` から取得したデプロイステージが含まれ、同一アカウント/リージョン内で複数ステージを共存させられます。

| リソース | 設定 |
|---|---|
| API 種別 | HTTP API（`HttpApi`）。`$default` ルートで、すべてのパスとメソッドを Lambda に渡す（`HttpLambdaIntegration`、ペイロード形式 2.0） |
| API Gateway のステージ | `$default`（自動デプロイ、スロットリング: バースト 100 / レート 50）。URL のルートで公開されるため、URL にステージ名のパスは付かない: `https://{api-id}.execute-api.{region}.amazonaws.com` |
| デプロイステージ | `DEPLOY_STAGE` 環境変数（既定: `test`；デプロイ時の `--stage` または `scripts/.env` で設定）。物理名と下記の CORS の判定に使う。URL には含まれない |
| CORS | `corsPreflight`: `prod` 以外のステージは全オリジン許可；`prod` は `CORS_ALLOWED_ORIGINS`（カンマ区切りの HTTPS オリジン）が必須。メソッド: GET, POST, DELETE, OPTIONS |
| Lambda ランタイム | Node.js 24（`NODEJS_24_X`、ARM64） |
| タイムアウト | 29 秒 |
| メモリ | 512 MB |
| ログ保持 | 1 週間 |
| `API_GATEWAY_ID` | ランタイムでベース URL（`https://{API_GATEWAY_ID}.execute-api.{AWS_REGION}.amazonaws.com`）を組み立てるために使用。ベース URL は issuer / authz / verifier の識別子にもなる |

| Lambda | ロググループ（`{stage}` = `DEPLOY_STAGE`） | API 名 | 環境変数 |
|---|---|---|---|
| Issuer | `/vcknots/{stage}/issuer` | `vcknots-issuer-{stage}` | `ISSUERS_TABLE_NAME`、`NONCES_TABLE_NAME`、`PRE_CODES_TABLE_NAME`、`AUTHZ_BASE_URL`、`AUTHZ_OAUTH_CLIENTS_TABLE_NAME`、`AUTHZ_OAUTH_POLICIES_TABLE_NAME`、`ALLOWED_CREDENTIAL_CONFIGURATIONS_TABLE_NAME`、`DPOP_PROOF_JTIS_TABLE_NAME`、`TX_CODE_PEPPER` |
| Authz | `/vcknots/{stage}/authz` | `vcknots-authz-{stage}` | `AUTH_SERVERS_TABLE_NAME`、`PRE_CODES_TABLE_NAME`、`NONCES_TABLE_NAME`、`AUTHZ_OAUTH_CLIENTS_TABLE_NAME`、`AUTHZ_OAUTH_POLICIES_TABLE_NAME`、`ALLOWED_CREDENTIAL_CONFIGURATIONS_TABLE_NAME`、`DPOP_PROOF_JTIS_TABLE_NAME`、`OAUTH_CLIENT_ASSERTION_JTIS_TABLE_NAME`、`TX_CODE_PEPPER` |
| Verifier | `/vcknots/{stage}/verifier` | `vcknots-verifier-{stage}` | `VERIFIERS_TABLE_NAME`、`REQUEST_OBJECTS_TABLE_NAME`、`NONCES_TABLE_NAME`、`VERIFIER_TRANSACTIONS_TABLE_NAME`、`VERIFIER_STATES_TABLE_NAME`、`VERIFIER_CERTIFICATE_SECRET_PREFIX` |

`TX_CODE_PEPPER` はデプロイ時の環境変数から読み込まれ（[デプロイ](#デプロイ)参照）、Issuer/Authz Lambda の環境変数に注入されます。未設定の場合、CDK synth はすぐに失敗します。

`lib/construct/api/` のロール別 construct が DynamoDB テーブル、IAM、環境変数を接続します。

ベース URL にステージ名のパスを付けないのは、OID4VCI と RFC 8414 が、識別子のホストとパスの間に `/.well-known/...` を入れてメタデータの URL を作るためです。ステージ名のパス（`.../test`）があると、ウォレットは `/.well-known/oauth-authorization-server/test` を取りに来ます。API Gateway はこれを存在しないステージ宛てとして扱い、Lambda に届く前に拒否します。

カスタムドメイン（ACM / Route 53）は未設定です。

### DynamoDB テーブル設計

データ種別ごとに 1 テーブルです。  
各テーブルはパーティションキー `id` のみで 1 アイテムを識別します（ソートキーなし）。  
課金はオンデマンド（`PAY_PER_REQUEST`）です。スタック削除時は `RETAIN` とし、**ポイントインタイムリカバリ（PITR）** を有効にしています。

| テーブル | `id` の例 | TTL | 保存データ |
|---|---|---|---|
| IssuersTable | Issuer URL のハッシュ | なし | Credential Issuer メタデータ |
| AuthServersTable | Authorization Server URL のハッシュ | なし | Authorization Server メタデータ |
| PreCodesTable | Pre-Authorized Code 文字列 | あり（`ttl`） | 発行時に使用する Pre-authorized code |
| NoncesTable | Nonce 文字列 | あり（`ttl`） | リプレイ防止用 Nonce |
| VerifiersTable | Verifier client ID のハッシュ | なし | Verifier メタデータ |
| RequestObjectsTable | Request Object ID | あり（`ttl`） | VP リクエスト用 Request Object |
| AllowedCredentialConfigurationsTable | access token のハッシュ（SHA-256、base64url） | あり（`ttl`） | access token ごとに発行を許可する `credential_configuration_ids` |
| DpopProofJtisTable | `jwkThumbprint:jti`のSHA-256（hex） | あり（`ttl`） | リプレイ防止用に、proof鍵ごとの使用済みDPoP proofの`jti` |
| OAuthClientAssertionJtisTable | `[client_id, jti]` のハッシュ（SHA-256、hex） | あり（`ttl`） | 使用済みの `private_key_jwt` `client_assertion` の jti（リプレイ防止） |
| VerifierTransactionsTable | Transaction ID | あり（`ttl`） | ウォレットの応答を待つVPリクエストのtransaction（DCQLクエリ、`client_id`、`nonce`、`state`） |
| VerifierStatesTable | `<verifier>#<state>`：VerifierのベースURLのMD5（base64url。Firestoreストアの`verifiers/<md5>/`パスと同じ）と`state`のSHA-256（hex）。生の`state`と`verifier_url`は属性として保存 | あり（`ttl`） | `direct_post`の`state`とtransaction IDの対応。リクエスト時に予約・登録し、ウォレットの応答時に`processing`へ原子的に遷移させる（1回のみ） |

`id` 以外の属性（メタデータ本体、`expires_at`、`ttl` など）はアプリケーションが書き込みます。TTL を使うテーブル（PreCodesTable / NoncesTable / RequestObjectsTable / AllowedCredentialConfigurationsTable / DpopProofJtisTable / OAuthClientAssertionJtisTable / VerifierTransactionsTable / VerifierStatesTable）では、`expires_at` はアプリケーションレベルの有効期限で **epoch ミリ秒**（Firestore / in-memory プロバイダと揃えた期限判定に使用）、`ttl` は DynamoDB TTL 専用の **epoch 秒**属性です。

### IAM

| Lambda | DynamoDB アクセス |
|---|---|
| Issuer | IssuersTable、NoncesTable（読み書き）；PreCodesTable（書き込みのみ）；AuthzOAuthClientsTable、AuthzOAuthPoliciesTable（読み取りのみ）；AllowedCredentialConfigurationsTable（読み取り＋期限切れ削除用の `DeleteItem`）；DpopProofJtisTable（`PutItem`のみ） |
| Authz | AuthServersTable、PreCodesTable、NoncesTable、AuthzOAuthClientsTable、AuthzOAuthPoliciesTable、AllowedCredentialConfigurationsTable（読み書き）；DpopProofJtisTable、OAuthClientAssertionJtisTable（`PutItem`のみ） |
| Verifier | VerifiersTable、RequestObjectsTable、NoncesTable、VerifierTransactionsTable、VerifierStatesTable（読み書き） |

Issuer ロール・Authz ロール・Verifier ロールには署名鍵ストア用にスコープを絞った KMS ポリシーも付与されています（`grantSignatureKeyStoreAccess()`、`lib/construct/security/signature-key-policy.ts` 参照）。鍵は実行時に作成されるため ARN で指定できず、各ステートメントは条件でスコープを絞っています:

| アクション | スコープの絞り方 |
|---|---|
| `CreateKey`・`TagResource` | `kms:KeyUsage=SIGN_VERIFY` と、provider が作成する `kms:KeySpec`/`kms:KeyOrigin` の値 |
| `CreateAlias`・`UpdateAlias` | 各ロールのエイリアス名前空間（エイリアス側）と `aws:ResourceTag`（キー側 — 新規キーにはまだエイリアスが無いため） |
| `DescribeKey`・`GetPublicKey`・`Sign` | `kms:ResourceAliases` 条件で各ロールのエイリアス名前空間 |
| `GetParametersForImport`・`ImportKeyMaterial`・`ScheduleKeyDeletion` | `aws:ResourceTag` |

最後の行を分けているのは意図的です。`kms:ResourceAliases` はキーに既に設定されているエイリアスと照合するため、**エイリアスが無いキーに対する操作は決して許可できません**。provider は最初の `CreateAlias` より前に（あるいは `CreateAlias` の代わりに）鍵材料のインポートと孤児キーの破棄を行うため、これらの呼び出しは `CreateKey` 時に付与するタグでスコープを絞っています。

3つのロールの違いはエイリアス名前空間とタグだけです:

| ロール | エイリアス名前空間 | キーのタグ |
|---|---|---|
| Issuer | `alias/vcknots/issuers/*` | `vcknots:issuer-signature-key=true` |
| Authz | `alias/vcknots/authz/*` | `vcknots:authz-signature-key=true` |
| Verifier | `alias/vcknots/verifiers/*` | `vcknots:verifier-signature-key=true` |

Issuer ロールには `grantSignatureKeyPublicKeyAccess()` により `alias/vcknots/authz/*` への `DescribeKey`・`GetPublicKey` も付与されます。`/credentials` が Authz 発行のアクセストークンを検証するためです。Authz 鍵への CreateKey / Sign は Authz ロールに残します。

Verifier ロールには `secretsManagerVerifierCertificateStore` 用にスコープを絞った Secrets Manager ポリシーも付与されています（`lib/construct/api/verifier-api.ts` 参照）。`CreateSecret` は Secrets Manager 側にリソースレベル権限がなく、リクエスト時点ではシークレットの ARN がまだ存在しないため、`Resource: '*'` に `secretsmanager:Name` 条件（`vcknots/verifier-certificates/*` に限定）を組み合わせて付与しています。`PutSecretValue`/`GetSecretValue` は別ステートメントとして `secret:vcknots/verifier-certificates/*` に限定して付与しています。末尾のワイルドカードは、Secrets Manager がすべてのシークレット ARN にランダムな6文字のサフィックスを付与するため必須です。プレフィックス定数は construct と `aws/src/providers/secrets-manager.ts` の2箇所に存在しますが、Lambda には `VERIFIER_CERTIFICATE_SECRET_PREFIX` として渡されるため両者がずれることはありません。シークレットは `aws/secretsmanager` マネージドキーで暗号化されるため、KMS 権限の付与は不要です。

### スタック出力

- `IssuerApiUrl`、`AuthzApiUrl`、`VerifierApiUrl`
- `IssuersTableName`、`AuthServersTableName`、`PreCodesTableName`、`NoncesTableName`、`VerifiersTableName`、`RequestObjectsTableName`、`AuthzOAuthClientsTableName`、`AuthzOAuthPoliciesTableName`、`AllowedCredentialConfigurationsTableName`、`DpopProofJtisTableName`、`OAuthClientAssertionJtisTableName`、`VerifierTransactionsTableName`、`VerifierStatesTableName`

## 前提条件

### ローカル環境

| ツール | バージョン | 備考 |
|---|---|---|
| [Node.js](https://nodejs.org/) | 20+ | CDK 実行および Lambda ハンドラのバンドルに必要（Lambda ランタイム: Node.js 24） |
| [pnpm](https://pnpm.io/) | 10.11.0 | モノレポのパッケージマネージャ（ルート `package.json` の `packageManager`） |
| [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) | v2 推奨 | `deploy-resources.sh` がアイデンティティ/リージョン取得に使用 |
| POSIX `sh` | — | デプロイスクリプト（`scripts/deploy-resources.sh`；macOS/Linux では `/bin/sh`） |

`aws-cdk`、`tsx`、`esbuild` は `server/aws/resources` の devDependencies としてインストールされます。  
グローバルな `cdk` インストールは不要です。`server/aws/resources` から `pnpm cdk` または `pnpm run deploy` を使用してください。

### AWS アカウントアクセス

- 対象アカウント/リージョン向けの認証情報（`~/.aws/credentials`、`~/.aws/config`、または環境変数）。
- CDK bootstrap およびデプロイを実行する IAM 権限（CloudFormation、Lambda、API Gateway、DynamoDB、IAM、S3、ECR、SSM など関連リソース）。
- アカウント/リージョンへの初回デプロイ時、デプロイスクリプトが自動的に `cdk bootstrap` を実行します。

デプロイ前にアクセスを確認してください:

```bash
aws sts get-caller-identity
aws configure get region
```

### プロジェクトのセットアップ

モノレポのルートから:

```bash
pnpm install
```

任意のローカルデプロイ既定値:

```bash
cp server/aws/resources/scripts/.env.example server/aws/resources/scripts/.env
# DEPLOY_STAGE、AWS_PROFILE、CORS_ALLOWED_ORIGINS（DEPLOY_STAGE=prod 時は必須）などを編集
```

## ビルド

TypeScript は `dist/` にコンパイルされます（ソースと同じ場所には出力しません）。

```bash
# プロジェクトルートから
pnpm -F @trustknots/aws-resources build

# または server/aws/resources から
pnpm build
```

## デプロイ

デプロイスクリプトを使用します（`cdk bootstrap` の後に `cdk deploy` を実行）。Lambda のバンドルはワークスペースのパッケージ（`@trustknots/aws`、`@trustknots/server-core`、`@trustknots/vcknots`）をビルド済みの `lib/` から取り込むため、スクリプトは最初にそれらをビルドします（ビルドしないと古い `lib/` がデプロイされます）。CDK は `tsx` 経由で実行されます（`cdk.json`）。`tsx` は型チェックを行わないため、スクリプトは続けて `tsc --noEmit` を実行します。このパッケージ自体のビルド（`pnpm build`）は不要です。

```bash
# プロジェクトルートから
pnpm -F @trustknots/aws-resources run deploy

# または server/aws/resources から
cd server/aws/resources

# 既定の AWS プロファイル、ステージ: test
pnpm run deploy

# プロファイルやステージを指定
pnpm run deploy -- --profile vc-knots
pnpm run deploy -- --stage prod --profile vc-knots
# prod では CORS_ALLOWED_ORIGINS が必須（環境変数または scripts/.env）
CORS_ALLOWED_ORIGINS=https://app.example.com pnpm run deploy -- --stage prod
# TX_CODE_PEPPER は常に必須（環境変数または scripts/.env）。未設定だと CDK synth がエラーになる
TX_CODE_PEPPER=<your-tx-code-pepper-here> pnpm run deploy -- --profile vc-knots
```

オプション:

| フラグ / 環境変数 | 説明 |
|---|---|
| `--profile` | AWS プロファイル（任意；省略時は CLI の既定値を使用） |
| `--stage` | デプロイステージ名（既定: `test`）。CDK synth 時の `DEPLOY_STAGE` に設定される（物理名と CORS に使用）。API の URL には含まれない |
| `CORS_ALLOWED_ORIGINS` | API Gateway CORS 用のカンマ区切り HTTPS オリジン（**`DEPLOY_STAGE=prod` 時は必須**） |
| `TX_CODE_PEPPER` | `tx_code` HMAC ハッシュ化用の秘密 pepper。Issuer/Authz Lambda の環境変数に注入される（**常に必須**） |
| `STACK_NAME` | CloudFormation スタック名（既定: `ResourcesStack`） |

`scripts/.env` は存在する場合に読み込まれます。CLI フラグは `.env` より優先されます。

## Synth のみ

```bash
cd server/aws/resources
pnpm cdk synth
```
