# vcknots-wallet ローカルサーバー統合テスト・コンフォーマンステストサンプル

このディレクトリには、vcknots-walletの2つの主要なテストシナリオを実演するサンプルコードが含まれています：

1. **ローカルサーバー統合テストモード**: ローカルのvcknotsサーバーとの統合をテスト
2. **コンフォーマンステストモード**: 外部のOpenID4VPコンフォーマンステストサービスとの統合をテスト

どちらのモードも、同じプログラム（`server_integration_sdjwt.go`）でコマンドライン引数の有無により切り替わります。
ローカルサーバー統合テストモードでは、OpenID4VCI でクレデンシャルを取得した後、OpenID4VP で提示します。
コンフォーマンステストモードでは、ローカルに用意したクレデンシャルを使い、OpenID4VP の提示フローだけをテストします。

## サンプルで確認できる機能

| サンプル | OpenID4VCI によるクレデンシャル発行 | OpenID4VP による提示 | キーバインディング |
| --- | --- | --- | --- |
| `server_integration_jwtvc` | JWT-VC | JWT-VC | 対象外 |
| `server_integration_sdjwt` | SD-JWT VC（`dc+sd-jwt`） | 選択的開示 | KB-JWT なし |
| `server_integration_sdjwt+kbjwt` | SD-JWT VC（`dc+sd-jwt`） | 選択的開示 | KB-JWT あり |

上表のクレデンシャル形式にかかわらず、ローカルサーバー統合テストモードのサンプルはいずれも `private_key_jwt` によるクライアント認証と DPoP を使用します。

## 前提条件

ローカルサーバー統合テストモードでは、Go に加えて Node.js と pnpm が必要です。
コンフォーマンステストモードでは、ローカルの Node.js サーバーは必要ありません。

### 1. mise のインストール

Walletのパッケージは開発環境管理に[mise](https://mise.jdx.dev/)を使用しています。
miseがインストールされていない場合はまずインストールしてください。

例えば:
```bash
# macOS
brew install mise

# curl経由でのインストール
curl https://mise.jdx.dev/install.sh | sh
```

### 2. 環境のセットアップ

プロジェクトディレクトリに移動して環境をセットアップします：

```bash
cd /path/to/vcknots/wallet
mise install
```

これにより、`wallet/mise.toml`に固定されたバージョンのGoが自動的にインストールされ、同ファイルに基づいて必要な環境変数が設定されます。
miseを利用しない場合は、`wallet/mise.toml`に固定されたバージョンのGoを手動でインストールし、`GOPRIVATE`環境変数を設定してください：

```bash
export GOPRIVATE="github.com/trustknots/vcknots/wallet"
```

### 3. 依存関係のインストール

Goモジュールの依存関係をインストールします：

```bash
go mod download
```

## サンプルの実行方法

2つのモードで動作するのは `server_integration_sdjwt` です。他の2つは、ローカルサーバー統合テストモード専用です。

| サンプル | 対応モード | コマンドライン引数 |
| --- | --- | --- |
| `server_integration_sdjwt` | 両モード | 位置引数の OpenID4VP URI、`--credential-offer-uri`、`--tx-code` |
| `server_integration_jwtvc` | ローカルサーバー統合テストモードのみ | `--credential-offer-uri`、`--tx-code` |
| `server_integration_sdjwt+kbjwt` | ローカルサーバー統合テストモードのみ | 受け取らない |

### モード1: ローカルサーバー統合テストモード（推奨：初回実行）

ローカルのvcknotsサーバーとの統合をテストします。

#### ステップ1: Issuer、Authorization Server、Verifier の起動

ローカルサーバーは**1つのプロセス**として起動し、`http://localhost:8080` で次の3つの役割をまとめて提供します。3つを個別に起動する必要はありません。

| 役割 | 担当する処理 | 主なエンドポイント |
| --- | --- | --- |
| Issuer | クレデンシャルの発行 | `/configurations/:configuration/offer`、`/credentials`、`/.well-known/openid-credential-issuer`、`/.well-known/jwt-vc-issuer` |
| Authorization Server | アクセストークンの発行 | `/token`、`/.well-known/oauth-authorization-server` |
| Verifier | 提示されたクレデンシャルの検証 | `/request`、`/request-object`、`/request.jwt/:request-object-Id`、`/callback` |

リポジトリのルートへ移動して起動します：

```bash
# walletディレクトリから、vcknotsルートディレクトリへ移動(/path/to/vcknots)
cd ../

# 依存関係をインストール（未実施の場合）
pnpm install

# issuer+verifierモジュールのbuild
pnpm -F @trustknots/vcknots build

# サーバーコアモジュールのbuild
pnpm -F @trustknots/server-core build

# サーバーモジュールのbuild
pnpm -F @trustknots/server build

# サーバーを起動
pnpm -F @trustknots/server start
```

#### サーバー起動確認

サーバーを起動すると以下のメッセージが出力されます：

```
> @trustknots/server@0.1.0 start /path/to/vcknots/server/single
> tsx src/example.ts

POST  /configurations/:configuration/offer
        [handler]
POST  /credentials
        [handler]
GET   /.well-known/openid-credential-issuer
        [handler]
GET   /.well-known/jwt-vc-issuer
        [handler]
POST  /token
        [handler]
GET   /.well-known/oauth-authorization-server
        [handler]
POST  /request
        [handler]
POST  /callback
        [handler]
POST  /request-object
        [handler]
GET   /request.jwt/:request-object-Id
        [handler]
Server is running on http://localhost:8080
Verifier metadata initialized for http://localhost:8080
Issuer metadata initialized
Authz metadata initialized
```

サーバーはデフォルトで`http://localhost:8080`で起動します。
テスト用スクリプトも上記のURLを使用します。

#### ローカルサーバー統合テストモードのクライアント認証

ローカルサーバー統合テストモードの各サンプルは、クライアント認証に `private_key_jwt` を使い、DPoP も有効にします。そのため、Token Request には次が含まれます。

| 位置 | 名前 | 値 |
| --- | --- | --- |
| フォームパラメータ | `client_id` | `test-client-id` |
| フォームパラメータ | `client_assertion_type` | `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` |
| フォームパラメータ | `client_assertion` | ES256 で署名した JWT |
| HTTP ヘッダー | `DPoP` | DPoP Proof JWT（RFC 9449） |

各サンプルはこの登録情報を `examples/config/` から読み込みます。読み込みには `wallet/clientconfig` パッケージを使います。

| ファイル | 内容 |
| --- | --- |
| `examples/config/wallet-clients.json` | クライアントメタデータ。`client_id`、`token_endpoint_auth_method`、`token_endpoint_auth_signing_alg`、`client_assertion_audience`、および公開鍵の `jwks` |
| `examples/config/client-private.sample.jwks.json` | `client_assertion` の署名に使う秘密鍵 JWK |

```go
clientAuth, err := clientconfig.Load(
	"../config/wallet-clients.json",
	clientconfig.WithClientID("test-client-id"),
	clientconfig.WithPrivateJWKFile("../config/client-private.sample.jwks.json"),
)
if err != nil {
	return err
}

w, err := wallet.NewWalletWithConfig(wallet.Config{ClientAuth: clientAuth})
```

2つのファイルを分けているのは意図的です。OpenID Connect Dynamic Client Registration 1.0 は `jwks` に秘密鍵を含めてはならない（MUST NOT）と規定しているため、`wallet-clients.json` は公開鍵だけを持ち、そのまま認可サーバーへ渡せます。`clientconfig.Load` は `jwks` に秘密鍵が含まれていればエラーにし、秘密鍵ファイルにはパーミッション `0600` を要求します。

`examples/config/wallet-clients.json` の公開鍵は、`server/samples/oauth-clients.json` の `test-client-id` に登録された公開 JWK と同一です。また、`server/samples/authorization_metadata.json` では `private_key_jwt` と ES256 の両方を明示的に広告しています。Wallet は両方が広告されている場合にだけ、この認証方式を利用します。

Go のコードで直接設定する方法も同様に使えます。`clientconfig.Load` の戻り値は `wallet.ClientAuthConfig` で、これをそのまま `wallet.Config.ClientAuth` に渡します。HSM やセキュアエンクレーブ内の鍵などファイルに書き出せない鍵は、`clientconfig.WithKeyEntry` で渡します。

> ⚠️ **警告**: サンプルの秘密鍵は、clone 直後にサンプルが動くようリポジトリにコミットしてあります（各サンプルが `clientconfig.AllowInsecureFilePermissions()` を渡しているのもこのためです）。この鍵はローカルサンプル専用です。実環境では別の鍵を生成し、パーミッション `0600` でリポジトリ外に保管したうえで、対応する公開 JWK を認可サーバーへ登録してください。

#### ステップ2: 統合テスト用のスクリプト実行（引数なし）

新しいターミナルで、各テストディレクトリに移動してローカルサーバー統合テストモード用のスクリプトを実行します：

```bash
# JWT-VC 統合テスト
cd /path/to/vcknots/wallet/examples/server_integration_jwtvc
go run server_integration_jwtvc.go

# SD-JWT 統合テスト（kb-jwt なし）
cd /path/to/vcknots/wallet/examples/server_integration_sdjwt
go run server_integration_sdjwt.go

# SD-JWT 統合テスト（kb-jwt あり）
cd /path/to/vcknots/wallet/examples/server_integration_sdjwt+kbjwt
go run server_integration_sdjwt_kbjwt.go
```

server が `http://localhost:8080` 以外で動いている場合は、`VCKNOTS_SERVER_URL` を指定します：

```bash
VCKNOTS_SERVER_URL=http://localhost:18080 go run server_integration_sdjwt.go
```

別途作成した offer URI を使う場合は、`--credential-offer-uri` で指定します。offer が transaction code を要求する場合は `--tx-code`（`--tx_code` も利用可能）を併せて指定します：

```bash
OFFER_URI='openid-credential-offer://?...'
go run server_integration_sdjwt.go --credential-offer-uri "$OFFER_URI" --tx-code 123456
```



### ステップ3: 結果の確認

うまくいけば、以下のような出力が表示されます：

```
time=2025-11-27T14:03:25.066+09:00 level=INFO msg="Starting server integration check..."
time=2025-11-27T14:03:25.066+09:00 level=INFO msg="Fetching credential offer from server..."
time=2025-11-27T14:03:25.077+09:00 level=INFO msg="Received offer URL" url="openid-credential-offer://?credential_offer=%7B%22credential_issuer%22%3A%22http%3A%2F%2Flocalhost%3A8080%22%2C%22credential_configuration_ids%22%3A%5B%22UniversityDegreeCredential%22%5D%2C%22grants%22%3A%7B%22urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code%22%3A%7B%22pre-authorized_code%22%3A%220d6386e621c740d1a02771312039efeb%22%7D%7D%7D"
time=2025-11-27T14:03:25.077+09:00 level=INFO msg="Decoded offer" offer="{\"credential_issuer\":\"http://localhost:8080\",\"credential_configuration_ids\":[\"UniversityDegreeCredential\"],\"grants\":{\"urn:ietf:params:oauth:grant-type:pre-authorized_code\":{\"pre-authorized_code\":\"0d6386e621c740d1a02771312039efeb\"}}}"
time=2025-11-27T14:03:25.077+09:00 level=INFO msg="Parsed credential offer" issuer=http://localhost:8080 configs=[UniversityDegreeCredential] grants=1
time=2025-11-27T14:03:25.152+09:00 level=INFO msg="Successfully imported demo credential via controller.ReceiveCredential" entry_id=0909df8b-cecb-4432-a047-a1a9c2dfc720 raw_length=808
time=2025-11-27T14:03:25.152+09:00 level=INFO msg="=== Received Credential Details ==="
time=2025-11-27T14:03:25.152+09:00 level=INFO msg="Credential Entry ID" id=0909df8b-cecb-4432-a047-a1a9c2dfc720
time=2025-11-27T14:03:25.152+09:00 level=INFO msg="Credential MimeType" mime_type=application/vc+jwt
time=2025-11-27T14:03:25.152+09:00 level=INFO msg="Credential Received At" received_at=2025-11-27T14:03:25.143+09:00
time=2025-11-27T14:03:25.152+09:00 level=INFO msg="Credential Raw Content" raw=eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJ2YyI6eyJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvMjAxOC9jcmVkZW50aWFscy92MSJdLCJpZCI6Imh0dHA6Ly9sb2NhbGhvc3Q6ODA4MC92Yy83ZWE5MjI1YmMxZDM0ZmUxOWJkYmYwOWU4NjhkYjRmMSIsInR5cGUiOlsiVmVyaWZpYWJsZUNyZWRlbnRpYWwiLCJVbml2ZXJzaXR5RGVncmVlQ3JlZGVudGlhbCJdLCJpc3N1ZXIiOiJodHRwOi8vbG9jYWxob3N0OjgwODAiLCJpc3N1YW5jZURhdGUiOiIyMDI1LTExLTI3VDA1OjAzOjI1LjE0MloiLCJjcmVkZW50aWFsU3ViamVjdCI6eyJpZCI6ImRpZDprZXk6ekRuYWVZaXdITmVNWWFqMjFXbzlqUENvd3RuQnJZOGhlOFVDSzhaWk4xbWhoeDhQTSIsImdpdmVuX25hbWUiOiJ0ZXN0IiwiZmFtaWx5X25hbWUiOiJ0YXJvIiwiZGVncmVlIjoiNSIsImdwYSI6InRlc3QifX0sImlzcyI6Imh0dHA6Ly9sb2NhbGhvc3Q6ODA4MCIsInN1YiI6ImRpZDprZXk6ekRuYWVZaXdITmVNWWFqMjFXbzlqUENvd3RuQnJZOGhlOFVDSzhaWk4xbWhoeDhQTSJ9.Qd1dNQbpoRvpfkWF8m2z-EVvo8dZ3IM4gtlN2JTvoqnh8TDoXegh0OBC6gO6FwpODxf7m_IO_PhR1WnhztHC2Q
time=2025-11-27T14:03:25.152+09:00 level=INFO msg="Stored credentials" count=2 total=2
time=2025-11-27T14:03:25.152+09:00 level=INFO msg="Verifier Details" URL=http://localhost:8080
time=2025-11-27T14:03:25.152+09:00 level=INFO msg="Using received credential for presentation" credential_id=0909df8b-cecb-4432-a047-a1a9c2dfc720
time=2025-11-27T14:03:25.152+09:00 level=INFO msg="Decoding received credential JWT"
time=2025-11-27T14:03:25.152+09:00 level=INFO msg="Decoded credential" credential="map[iss:http://localhost:8080 sub:did:key:zDnaeYiwHNeMYaj21Wo9jPCowtnBrY8he8UCK8ZZN1mhhx8PM vc:map[@context:[https://www.w3.org/2018/credentials/v1] credentialSubject:map[degree:5 family_name:taro given_name:test gpa:test id:did:key:zDnaeYiwHNeMYaj21Wo9jPCowtnBrY8he8UCK8ZZN1mhhx8PM] id:http://localhost:8080/vc/7ea9225bc1d34fe19bdbf09e868db4f1 issuanceDate:2025-11-27T05:03:25.142Z issuer:http://localhost:8080 type:[VerifiableCredential UniversityDegreeCredential]]]"
time=2025-11-27T14:03:25.152+09:00 level=INFO msg="Credential analysis" types="[VerifiableCredential UniversityDegreeCredential]" subject_fields="[gpa id given_name family_name degree]"
time=2025-11-27T14:03:25.152+09:00 level=INFO msg="Generated presentation definition" json="{\n\t\t\"query\": {\n\t\t\t\"presentation_definition\": {\n\t\t\t\"id\": \"dynamic-presentation-UniversityDegreeCredential\",\n\t\t\t\"input_descriptors\": [\n\t\t\t{\n\t\t\t\t\"id\": \"credential-request\",\n\t\t\t\t\"name\": \"UniversityDegreeCredential\",\n\t\t\t\t\"purpose\": \"Verify credential\",\n\t\t\t\t\"format\": {\n\t\t\t\t\"jwt_vc_json\": {\n\t\t\t\t\t\"alg\": [\"ES256\"]\n\t\t\t\t}\n\t\t\t\t},\n\t\t\t\t\"constraints\": {\n\t\t\t\t\"fields\": [\n\t\t{\n\t\t\t\"path\": [\"$.type\"],\n\t\t\t\"filter\": {\n\t\t\t\t\"type\": \"array\",\n\t\t\t\t\"contains\": {\"const\": \"UniversityDegreeCredential\"}\n\t\t\t}\n\t\t},\n\t\t{\n\t\t\t\"path\": [\"$.credentialSubject.gpa\"],\n\t\t\t\"intent_to_retain\": false\n\t\t},\n\t\t{\n\t\t\t\"path\": [\"$.credentialSubject.given_name\"],\n\t\t\t\"intent_to_retain\": false\n\t\t},\n\t\t{\n\t\t\t\"path\": [\"$.credentialSubject.family_name\"],\n\t\t\t\"intent_to_retain\": false\n\t\t},\n\t\t{\n\t\t\t\"path\": [\"$.credentialSubject.degree\"],\n\t\t\t\"intent_to_retain\": false\n\t\t}\n\t]\n\t\t\t\t}\n\t\t\t}\n\t\t\t]\n\t\t}\n\t\t},\n\t\t\"state\": \"example-state\",\n\t\t\"base_url\": \"http://localhost:8080\",\n\t\t\"is_request_uri\": true,\n\t\t\"response_uri\": \"http://localhost:8080/callback\",\n\t\t\"client_id\": \"x509_san_dns:localhost\"\n\t}"
time=2025-11-27T14:03:25.155+09:00 level=INFO msg="Authorization RequestURI" status="200 OK" body="openid4vp:?client_id=x509_san_dns%3Alocalhost&request_uri=http%3A%2F%2Flocalhost%3A8080%2Frequest.jwt%2F9855a937fda74c3f8de9d7f92537206e"
time=2025-11-27T14:03:25.155+09:00 level=INFO msg="Request URI is valid" scheme=openid4vp
time=2025-11-27T14:03:25.174+09:00 level=INFO msg="Credential presented successfully"
```

`Credential presented successfully`と表示されれば、成功です。
ここまで成功した場合、アクセストークン取得時の Client Assertion と DPoP Proof も認可サーバーで受理されています。

---

### モード2: コンフォーマンステストモード（外部URL使用）

外部のOpenID4VPコンフォーマンステストサービスに対してテストを実行します。
コンフォーマンステスト用のURLは、[OIDF Conformance Testing for OpenID for Verifiable Presentations](https://openid.net/certification/conformance-testing-for-openid-for-verifiable-presentations/) ページから取得できます。
`Testing a wallet` ボタンをクリックしてください。

#### 実行方法

```bash
cd /path/to/vcknots/wallet/examples/server_integration_sdjwt
go run server_integration_sdjwt.go "openid4vp:?client_id=...&request_uri=..."
```

**重要**: OpenID4VP URIを引数に指定すると、自動的にコンフォーマンステストモードで動作します。

#### 動作の違い

コンフォーマンステストモードでは、以下の設定が自動的に適用されます：

- **証明書検証**: システムルート証明書プールを使用
- **証明書チェーン検証スキップ**: `InsecureSkipX509Verify: true` が自動設定され、自己署名証明書や非標準証明書を使用するコンフォーマンステストサーバーとの通信を可能にします
- **開示クレーム**: Verifier の DCQL の `claims` が要求したクレームだけ（OID4VP 1.0 Section 6.4.1）
- **キーバインディング**: 必須（`RequireKeyBinding: true`）
- **Audience/Nonce**: リクエストURIから自動的に抽出
- **OID4VCI クライアント認証と DPoP**: 設定しない（このモードでは OpenID4VP の提示フローだけをテスト）

> ⚠️ **警告**: `InsecureSkipX509Verify: true` はコンフォーマンステストやローカル開発時のみ有効です。本番環境では**絶対に**使用しないでください。

### OpenID4VCI コンフォーマンステスト（`conformance_sdjwt`）

外部の OpenID4VCI コンフォーマンステストサービスに対して、SD-JWT VC を受け取るフローをテストします。上の2モードとは別のプログラムで、OIDF Conformance Suite のテストプラン `OpenID for Verifiable Credential Issuance 1.0 Final/HAIP: Test a Wallet` を対象にしています。

#### テストプランの設定

テストプランの variant は次のように選びます。

| variant | 値 |
| --- | --- |
| `credential_format` | `sd_jwt_vc` |
| `vci_grant_type` | `pre_authorization_code` |
| `vci_authorization_code_flow_variant` | `issuer_initiated` |
| `vci_credential_offer_variant` | `by_value` または `by_reference` |
| `client_auth_type` | `private_key_jwt` |
| `sender_constrain` | `dpop` または `none` |

Configuration の `client` には、`config/wallet-clients.json` と同じ `client_id` と公開鍵を登録します。

```json
"client": {
  "client_id": "test-client-id",
  "jwks": {
    "keys": [
      {
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "kid": "client-key-1",
        "x": "ezZgKwMueAyZLHUgSpzNkbOWDgjJXTAOJn8MftOnayQ",
        "y": "Fy_U4KyZQf-9jKpFJtH6OFFRXmwAcveyfuoDp1hSOFo"
      }
    ]
  }
}
```

#### 実行方法

テストモジュールを開始すると、Suite が `openid-credential-offer://` で始まる offer URI を表示します。それを引数に渡します。

```bash
cd /path/to/vcknots/wallet/examples/conformance_sdjwt
OID4VCI_CLIENT_CONFIG=../config/wallet-clients.json \
OID4VCI_CLIENT_PRIVATE_JWK=../config/client-private.sample.jwks.json \
OID4VCI_CLIENT_ASSERTION_AUDIENCE= \
OID4VCI_ALLOW_INSECURE_KEY_PERMS=1 \
OID4VCI_DPOP=1 \
go run conformance_sdjwt.go "openid-credential-offer://?credential_offer=..."
```

| 環境変数 | 要否 | 説明 |
| :---- | :---- | :---- |
| `OID4VCI_CLIENT_CONFIG` | 必須 | クライアント登録ファイル。未設定だと認証方式が既定の `none` になり、`private_key_jwt` しか受け付けない Suite に対しては、Token Request を送る前にエラーで停止します。 |
| `OID4VCI_CLIENT_PRIVATE_JWK` | 必須 | `client_assertion` の署名に使う秘密鍵ファイル。 |
| `OID4VCI_CLIENT_ASSERTION_AUDIENCE` | サンプル設定を使う場合は必須（空文字） | `config/wallet-clients.json` は `client_assertion_audience` をローカル検証用の `https://authz.example.com` に固定しています。空文字を設定するとこの固定が外れ、`aud` が Suite の issuer になります。外さないと Token Endpoint で `aud mismatch` になります。 |
| `OID4VCI_ALLOW_INSECURE_KEY_PERMS` | 鍵ファイルが 0600 でない場合は必須 | 秘密鍵ファイルは既定で 0600 が必須です。リポジトリから取り出したサンプル鍵は 0644 なので、`1` を設定するか `chmod 600` します。 |
| `OID4VCI_DPOP` | `sender_constrain=dpop` の場合 | `1` で DPoP を有効にします。`none` のテストプランでは設定しません。 |
| `OID4VCI_CLIENT_ID` | 任意 | 設定ファイルに複数のクライアントがある場合に選択します。サンプルは1件なので不要です。 |
| `OID4VCI_TX_CODE` | 任意 | `tx_code` を指定します（第2引数でも可）。Suite の offer は説明文に `<123456>` を含むため、通常は自動で抽出されます。 |

> ⚠️ **警告**: `config/client-private.sample.jwks.json` の秘密鍵はリポジトリで公開されています。コンフォーマンステストとローカル検証以外では使用しないでください。

#### 結果の確認

成功した実行は Suite 側で **FINISHED / PASSED** になります。個々の挙動は、Suite からエクスポートした JSON ログで確認します（`F` にそのファイルを指定してください）。

```bash
F=test-log-oid4vci-1_0-wallet-test-credential-issuance-<テスト ID>.json

# ① 到達したエンドポイントの順序
jq -r '.results[]|select(.incoming_path!=null)|.incoming_path|sub(".*/";"")' "$F" | nl

# ② Credential Endpoint の DPoP nonce 判定
jq -r '.results[]|select(.src=="ValidateResourceEndpointDpopProofNonce")|[(.result//"NO-RESULT"),.msg]|@tsv' "$F"

# ③ 各リクエストの DPoP proof が載せた nonce
jq -r '.results[]|select(.src=="ExtractDpopProofFromHeader")|.claims|[(.htu|sub(".*/";"")),(.nonce//"(none)")]|@tsv' "$F"

# ④ Credential Request の key proof のクレーム
jq -r '.results[]|select(.src=="VCIExtractCredentialRequestProof")|(.proof_jwts//empty)[].claims' "$F"

# ⑤ モジュールの最終状態
jq -r '.testInfo|[.status,(.result//"null")]|@tsv' "$F"
```

`sender_constrain=dpop` で成功した実行では、次のようになります。

| # | 期待される出力 |
| :---- | :---- |
| ① | 末尾 5 行が `token`、`token`、`nonce`、`credential`、`credential`（先頭はオファーとメタデータの取得）。Credential Endpoint は 401（`use_dpop_nonce`）のあと `/credential` へ再送します。`/nonce` へ戻る場合は DPoP nonce の取得元が誤っています |
| ② | 3 行目が `SUCCESS` / `Resource endpoint DPoP nonce matches expected value` |
| ③ | `credential` の行が 2 本あり、2 本目に 401 応答の `DPoP-Nonce` と同じ値が入ります |
| ④ | `aud`（末尾スラッシュを含む Credential Issuer 識別子）、`iss`（`client_id`）、`iat`、`nonce` |
| ⑤ | `FINISHED` / `PASSED` |

- 1 回目の `/credential` は DPoP 層で 401 になるため、Suite は key proof を検証しません。`c_nonce` も消費されないので、2 回目は同じ key proof をそのまま送れます。
- Suite は key proof の `aud` は検査しますが `iss` は検査しません。`iss` は ④ の出力で確認してください。
- Wallet が Token Request を送る前に停止した場合、その理由は Suite のログには残らず、Wallet の出力（`Failed to receive credential`）にだけ表示されます。

---

## OpenID4VP コンフォーマンステスト（OpenID4VCI 非依存・推奨）

`conformance_sdjwt/conformance_sdjwt.go` を使う方法である。
**OpenID4VCI のテストを先に流す必要がない**ため、OpenID4VP の検証を単独で回せる。

### 前提

`conformance_sdjwt.go` は第 1 引数のスキームで動作を切り替える。

| 引数 | 動作 |
|---|---|
| `openid-credential-offer://...` | OpenID4VCI。資格情報を受領して保存する |
| `openid4vp://...` | OpenID4VP。保存済みの資格情報を提示する |
| 上記以外 | SD-JWT VC のファイルパスとみなし、credstore に投入する |

credstore は `$(os.UserConfigDir())/vcknots/wallet/.local_credstore.db` に永続する。
一度投入すればテスト計画の全モジュールで使い回せる。

> **注意**: `server_integration_sdjwt` は起動時にこの credstore を削除する。
> そちらを実行したあとは、投入をやり直すこと。

### ステップ1: テスト計画を作成する

[OIDF Conformance Suite](https://www.certification.openid.net/) で
`OpenID for Verifiable Presentations 1.0 Final: Test a wallet` の計画を作る。
バリアントは次を選ぶ。

| 項目 | 値 | 理由 |
|---|---|---|
| Credential Format | `sd_jwt_vc` | |
| Credential Type | `custom` または `eudi_pid` | どちらでもよい。Suite が送る DCQL と、ステップ 3 で投入する資格情報が変わる（下の表）。組み合わせを間違えると Wallet が `access_denied` を返し、正常系のモジュールは `CheckIfAuthorizationEndpointError` で中断する。`access_denied` を期待する `negative-test-claim-not-in-credential` と `negative-test-required-non-matching-credential` は、誤って PASSED になる |
| Client Id Prefix | `x509_san_dns` | Wallet が実装しているのは `redirect_uri` と `x509_san_dns` の 2 つだけで、`request_uri_signed` には `x509_san_dns` が運ぶ証明書が要る。`pre_registered` はプレフィックスの無い client_id になり、`decentralized_identifier` と `x509_hash` は `unsupported client_id prefix` で拒否される |
| Request Method | `request_uri_signed` | `x509_san_dns` は署名済みリクエストオブジェクトの x5c で証明書を運ぶため、これ以外は成立しない |
| VP Profile | `plain_vp` | |
| Response Mode | `direct_post` | `dc_api` / `dc_api.jwt` は Digital Credentials API 経路で未対応。`direct_post.jwt` は未対応 |

Credential Type による違いは次のとおり。

| Credential Type | Suite が送る DCQL | ステップ 3 で投入する資格情報 | 計画に加わるモジュール |
|---|---|---|---|
| `custom` | ステップ 2 の `client.dcql` | `server_integration_sdjwt/example_sd_jwt.txt`（vct は `urn:eu.europa.ec.eudi:pid:1`） | なし |
| `eudi_pid` | Suite 組み込みの PID 用 DCQL（vct は `urn:eudi:pid:1`）。`client.dcql` は読まれない | `conformance_sdjwt/example_eudi_pid_sd_jwt.txt`（vct は `urn:eudi:pid:1`） | PID の必須項目をすべて要求するもの、`nationalities` の配列要素や `place_of_birth` のメンバーを要求するものの計 4 本 |

### ステップ2: テスト計画の JSON を設定する

```json
{
    "alias": "<任意の計画名>",
    "description": "vcknots Wallet OID4VP SD-JWT VC conformance test",
    "server": {
        "authorization_endpoint": "openid4vp://authorize"
    },
    "client": {
        "dcql": {
            "credentials": [
                {
                    "id": "pid_credential",
                    "format": "dc+sd-jwt",
                    "meta": { "vct_values": ["urn:eu.europa.ec.eudi:pid:1"] },
                    "claims": [
                        { "path": ["given_name"] },
                        { "path": ["family_name"] },
                        { "path": ["birthdate"] }
                    ]
                }
            ]
        },
        "jwks": { "keys": [ "<秘密鍵 d と x5c を含む JWK（下記で生成）>" ] }
    }
}
```

`vct_values` の `urn:eu.europa.ec.eudi:pid:1` は、`custom` の計画でステップ 3 に投入する `example_sd_jwt.txt` の
vct である。別の資格情報を提示するときは、その vct に替えること。`eudi_pid` の計画では `client.dcql` は
使われないので、省略してよい。

**`client.client_id` は設定しないこと。** 空にしておくと、Suite が response_uri のホスト名から
`x509_san_dns:<ホスト名>` を組み立てる。プレフィックスを含む値を書くと二重に付き、
Wallet が `invalid client_id: duplicate prefix detected` で拒否する。

**`client.jwks` は必須で、秘密鍵を含む必要がある。** Suite はこの鍵でリクエストオブジェクトに
署名するため、公開鍵だけだと `ValidateClientJWKsPrivatePart` で止まる。
`x509_san_dns` では x5c の leaf 証明書の dNSName SAN が client_id と一致する必要もある。

Suite のホスト名に対する証明書は自分で用意する。テスト専用の自己署名証明書でよい。

```bash
cat > vp_client.cnf <<'CNF'
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
[dn]
CN = <Suite のホスト名>
[v3]
subjectAltName = DNS:<Suite のホスト名>
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
CNF

openssl ecparam -name prime256v1 -genkey -noout -out vp_client_key.pem
openssl req -new -x509 -key vp_client_key.pem -out vp_client_cert.pem -days 3650 -config vp_client.cnf
```

これを JWK に変換して `client.jwks` に入れる。`x5c` だけは base64url ではなく通常の base64 である。

```bash
b64url() { xxd -r -p | base64 | tr '+/' '-_' | tr -d '=\n'; }
txt=$(openssl ec -in vp_client_key.pem -text -noout 2>/dev/null)
hexpriv=$(printf '%s\n' "$txt" | sed -n '/priv:/,/pub:/p' | grep -v 'priv:\|pub:' | tr -d ' :\n')
hexpub=$(printf '%s\n' "$txt" | sed -n '/pub:/,/ASN1 OID/p' | grep -v 'pub:\|ASN1' | tr -d ' :\n')
[ ${#hexpriv} -eq 66 ] && hexpriv=${hexpriv:2}

echo "x   = $(printf '%s' "${hexpub:2:64}" | b64url)"
echo "y   = $(printf '%s' "${hexpub:66:64}" | b64url)"
echo "d   = $(printf '%s' "$hexpriv" | b64url)"
echo "x5c = $(openssl x509 -in vp_client_cert.pem -outform DER | base64 | tr -d '\n')"
```

`kty: EC` / `crv: P-256` / `alg: ES256` / `use: sig` / `kid: <任意>` と併せて 1 つの JWK にする。

> ⚠️ **警告**: この鍵と証明書はコンフォーマンステスト専用である。
> `d`（秘密鍵）を含むため、リポジトリにコミットしないこと。

### ステップ3: 資格情報を credstore に投入する

```bash
cd /path/to/vcknots/wallet
# Credential Type が custom の計画
go run ./examples/conformance_sdjwt ./examples/server_integration_sdjwt/example_sd_jwt.txt
# Credential Type が eudi_pid の計画
go run ./examples/conformance_sdjwt ./examples/conformance_sdjwt/example_eudi_pid_sd_jwt.txt
```

2 つはファイル名も vct も違うので、両方を投入しておいてよい。どちらもそのまま使えるのは、
`cnf` が `common.NewMockKeyEntry()` の公開鍵と一致しているからである。**別の資格情報でも
同じモック鍵が `cnf` に必要で、無ければ Key Binding JWT が失敗する。**

`example_eudi_pid_sd_jwt.txt` は、この試験のために使い捨ての鍵で署名した架空の PID である。
Suite は `plain_vp` の計画では資格情報の発行者署名を検証しないので使えるが、発行者の
証明書チェーンを検証する HAIP の計画では使えない。

Wallet は `format`、`meta.vct_values`、`credential_sets` で保存済みの資格情報を照合し、
要求された `claims` を開示できるもののうち最も新しいものを提示する。そのため OID4VCI の実行などで
無関係な資格情報が入っていても dcql に一致しないものは提示されず、毎回の投入し直しも要らない。
`vct` が同じ資格情報が 2 件あるときは別で、新しい方が選ばれる。
モック鍵を `cnf` に持つものだけを残すこと。

`eudi_pid` の計画では、この点に注意が要る。OID4VCI の Suite で受け取った PID も vct が
`urn:eudi:pid:1` で、有効期限がある（HAIP でない計画で受け取ったものは 23 時間）。
Wallet は有効期限を見ずに新しいものを選ぶので、失効したものが提示されると Suite の検査で
FAILURE になる。`eudi_pid` の計画を回す直前に `example_eudi_pid_sd_jwt.txt` を投入し直すこと。
`server_integration_sdjwt+kbjwt/example_sd_jwt.txt` も vct が `urn:eudi:pid:1` だが、`typ` ヘッダを
持たないので提示されると FAILURE になる。投入しないこと。

### ステップ4: モジュールを実行する

テスト計画で `oid4vp-1final-wallet-happy-flow` を Start すると `WAITING` になり、
`openid4vp://authorize?...` が表示される。これをコピーして実行する。

```bash
cd /path/to/vcknots/wallet
go run ./examples/conformance_sdjwt "openid4vp://authorize?client_id=...&request_uri=..."
```

`?` と `&` を含むので、**必ずクォートで囲むこと。**

実行すると、保持している資格情報の `vct` と disclosure 名がログに出る。`custom` の計画では、
テスト計画の dcql にその `vct` を書く。`claims` の各要素は claims path pointer なので、最上位のクレームは
`["given_name"]`、入れ子のものは `["place_of_birth", "locality"]` と書く。

`claim_sets` を書かなければ、`claims` に書いたものがそのまま開示される。資格情報が出せないクレームが
1 つでもあれば、一部だけ提示するのではなく、Verifier に `access_denied` を返して実行が止まる。
`claim_sets` を書く場合は、各クレームに `id` が要る（無いと `invalid_request` で拒否される）。Wallet は
選択肢を先頭から順に見て、すべてのクレームを出せる最初の選択肢だけを開示する。出せないクレームを含む
選択肢は飛ばし、実行が止まるのは出せる選択肢が 1 つも無いときだけである。

```
level=INFO msg="Stored credential" id=... vct=urn:eu.europa.ec.eudi:pid:1 disclosures="[family_name given_name birthdate ...]"
level=INFO msg="=== Credential Presented ==="
```

提示に成功し、Verifier が応答で `redirect_uri` を返したときは、ランナーがそれを既定のブラウザで開く
（OID4VP 1.0 Section 8.2）。macOS は `open`、Linux は `xdg-open`、Windows は `rundll32 url.dll,FileProtocolHandler` を使う。
`https` 以外の URI は開かずに WARN を出す。これらのコマンドを起動できなかったときも WARN が出るので、その場合はログの
`redirect_uri` を手でブラウザに貼って開くこと。起動した後にブラウザが実際に開いたかどうかは確かめない。

### 既知の制約

- **`oid4vp-1final-wallet-alternate-happy-flow` は suite 5.3.4 で PASSED する。** 5.3.1 は Wallet に接続する前に
  `replacement requested for missing condition: AddVP1FinalEncryptionParametersToClientMetadata` で停止する。
  このモジュールは、Response Endpoint が返した `redirect_uri` が 30 秒以内にブラウザで開かれることを確かめるので、
  既定のブラウザを開けるデスクトップ環境（macOS / Linux / Windows）で実行すること。
- **一部の否定系モジュールは PASSED ではなく REVIEW で終わる。** Request Object の署名不正と `client_id` の
  不一致・不正は、リクエストを認証できないため、Verifier に応答せず拒否するのが正しく、REVIEW が最終結果になる。
  一方 `missing-nonce` と `redirect-uri-with-direct-post` は署名自体は正しいので、本来は `response_uri` に
  エラー応答を POST すべきである。現状は応答せずに中断しており、これは別途の課題である。いずれの場合もランナーは
  エラーで終了して何も送らないので、その端末出力のスクリーンショットを各モジュールのプレースホルダにアップロードする。

---

## ファイル構成と使用方法

### 統合テストプログラム

`server_integration_sdjwt/server_integration_sdjwt.go` は2つのモードで動作します：

**モード1: ローカルサーバー統合テストモード（引数なし）**
```bash
cd /path/to/vcknots/wallet/examples/server_integration_sdjwt
go run server_integration_sdjwt.go
VCKNOTS_SERVER_URL=http://localhost:18080 go run server_integration_sdjwt.go
go run server_integration_sdjwt.go --credential-offer-uri "$OFFER_URI" --tx-code 123456
```
- ローカルのvcknotsサーバーとの統合をテスト
- 厳格な証明書検証（特定の証明書ファイルを使用）
- サーバーは http://localhost:8080 で起動している必要があります
- `--tx-code` は任意で、OpenID4VCI の token request に `tx_code` として渡されます
- `--credential-offer-uri` を指定すると、新しい offer を取得せず、指定した OpenID4VCI offer URI を使います

**モード2: コンフォーマンステストモード（OpenID4VP URI引数あり）**
```bash
cd /path/to/vcknots/wallet/examples/server_integration_sdjwt
go run server_integration_sdjwt.go "openid4vp:?..."
```
- 外部のOpenID4VPコンフォーマンステストサービスに対してテスト
- システムルート証明書プールを使用
- `InsecureSkipX509Verify: true` を自動設定（非標準証明書に対応）

### ファイル構成

```
examples/
├── common/                            # サンプル共通のセットアップ（Wallet 構築、モック鍵）
├── config/
│   ├── wallet-clients.json            # クライアント認証メタデータ（公開鍵のみ）
│   └── client-private.sample.jwks.json # client_assertion 署名用サンプル鍵（ローカル専用）
├── server_integration_jwtvc/
│   └── server_integration_jwtvc.go   # JWT-VC 統合テスト
├── server_integration_sdjwt/
│   ├── server_integration_sdjwt.go   # SD-JWT 統合テスト（kb-jwt なし）
│   └── example_sd_jwt.txt            # サンプル SD-JWT クレデンシャル
├── server_integration_sdjwt+kbjwt/
│   ├── server_integration_sdjwt_kbjwt.go # kb-jwt 付き SD-JWT 統合テスト
│   └── example_sd_jwt.txt                 # サンプル SD-JWT クレデンシャル
├── conformance_sdjwt/
│   ├── conformance_sdjwt.go          # OpenID4VCI コンフォーマンステスト（SD-JWT VC の受領）
│   └── example_eudi_pid_sd_jwt.txt   # OpenID4VP の eudi_pid の計画で提示する架空の PID
├── custom_dispatcher/                 # カスタムディスパッチャー実装例
├── custom_plugin/                     # カスタムプラグイン実装例
├── README.md                          # 英語版
└── README.ja.md                       # このファイル
```

**注意**: 証明書ファイルと SD-JWT サンプルファイルは、各テストディレクトリからの相対パスで読み込まれます。デフォルトでは：
- 証明書: `../../../server/samples/certificate-openid-test/certificate_openid.pem`
- SD-JWT サンプル: `example_sd_jwt.txt` (server_integration_sdjwt/ 内)

kb-jwt 付き検証を行う場合は `server_integration_sdjwt+kbjwt` を利用してください。このサンプルは `dc+sd-jwt` を要求し、`http://localhost:8080/callback-kbjwt` に送信し、`x509_san_dns:localhost` に一致する audience と固定 nonce を使って KB-JWT を付与します。

別の証明書を使用する場合は、`VCKNOTS_CERT_PATH` 環境変数を設定してください：

```bash
cd /path/to/vcknots/wallet/examples/server_integration_jwtvc
VCKNOTS_CERT_PATH=/path/to/custom/cert.pem go run server_integration_jwtvc.go
```

### Wallet 実行時の環境変数

`VCKNOTS_CERT_PATH` に加えて、wallet の実行時挙動は `wallet/env/env.go` で定義された環境変数で制御されます。

| 環境変数 | 既定値 | 説明 |
| :---- | :---- | :---- |
| `VCKNOTS_WALLET_HTTP_ALLOWED` | `false`（未設定/空） | `true` を設定すると、Wallet の HTTP 通信で HTTP エンドポイントを許可します（ローカル開発/テスト用途）。ただし client assertion だけは例外で、平文 HTTP で送るのはループバックホスト宛てに限られます。リモートの `http://` エンドポイントへの `private_key_jwt` は、この設定を有効にしても拒否されます。 |
| `VCKNOTS_WALLET_DEBUG` | `false`（未設定/空） | デバッグモードを有効化します。デバッグモード時は HTTP 許可動作も有効になります。 |

挙動の要点:
- `VCKNOTS_WALLET_HTTP_ALLOWED=true` または `VCKNOTS_WALLET_DEBUG=true` のいずれかで、`IsHTTPAllowed()` は `true` になります。
- 両方とも未設定（または `true` 以外）の場合、`IsHTTPAllowed()` は `false` となり、HTTPS 必須の検証が有効のままになります。

設定例（ローカル開発のみ）:

```bash
export VCKNOTS_WALLET_HTTP_ALLOWED=true
# または
export VCKNOTS_WALLET_DEBUG=true
```

> ⚠️ **セキュリティ警告**: 本番環境では `VCKNOTS_WALLET_HTTP_ALLOWED` を有効化しないでください。HTTPS 必須検証を維持してください。

---

## トラブルシューティング

### `client_id` 検証エラー（コンフォーマンステストモード）

コンフォーマンステストは、意図的に不正な `client_id` を送信してウォレットの検証ロジックをテストします。

- **エラー例**:
  - `invalid client_id: duplicate prefix detected`（例: `x509_san_dns:x509_san_dns:...`）
  - `SAN of the certificate and client_id did not match`
- これらのエラーは**期待される動作**であり、ウォレットが正しくセキュリティチェックを実施していることを示します。

### `x509: certificate is not standards compliant` エラー

コンフォーマンステストサーバーは、テスト目的で自己署名証明書や非標準的な証明書構造を使用することがあります。

- **状況**: ローカルサーバー統合テストモード（引数なし）で発生する場合、証明書ファイルが正しく設定されていない可能性があります。
- **状況**: コンフォーマンステストモード（引数あり）では `InsecureSkipX509Verify: true` が自動設定されるため、通常は発生しません。
- **解決策（ローカルサーバー統合テストモード向け）**: 正しい証明書ファイルが `../../../server/samples/certificate-openid-test/certificate_openid.pem` に配置されていることを確認するか、`VCKNOTS_CERT_PATH` で指定してください。

### `Couldn't find DPoP Proof header`（コンフォーマンステストモード）

`sender_constrain=dpop` のテストプランに対して `OID4VCI_DPOP=1` を設定せずに実行すると、Token Endpoint で `ExtractDpopProofFromHeader: Couldn't find DPoP Proof header` となり、テストが INTERRUPTED で終了します。

- Wallet は DPoP なしで送ったことに気づかずエラーも出さないため、Suite 側のログでしか判別できません。
- `OID4VCI_DPOP=1` を付けて実行し直してください。テストプランが `sender_constrain=none` の場合は、逆に設定しません。
