---
sidebar_position: 21
---

# VC Knots のサポート範囲

下記の表は、[OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) および [OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html) を基準に、このリポジトリの現在の実装範囲を整理したものです。

`✅` は該当ロールで実装済み、`❌` は未実装またはエンドツーエンドでは利用できないことを示します。設定に依存する機能は、備考欄に条件を記載しています。`⏳` はテスト確認予定を示します。

## OpenID for Verifiable Credential Issuance 1.0

| 仕様セクション | 機能領域 | 仕様上の役割・機能 | Issuer | Wallet | 備考 |
| --- | --- | --- | --- | --- | --- |
| [3.5](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-3.5) | Issuance Flow | Pre-Authorized Code Flow | `v0.6.0` 以降<br />✅ | ✅ | 現在の標準フロー。 |
| [3.4](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-3.4) | Issuance Flow | Authorization Code Flow | ❌ | ✅ | PKCE S256 を使います。認可画面を開き、リダイレクトを Wallet に渡すのはホストの役割です。 |
| [4.1](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1) | Credential Offer | `credential_offer`（Pre-Authorized Code） | `v0.6.0` 以降<br />✅ 生成 | ✅ 解析・取得 | Wallet はインラインの Offer を読み取り、`credential_offer_uri` が指す Offer も取得します。 |
| [3.5](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-3.5) | Transaction Code | `tx_code` | `v0.6.0` 以降<br />✅ 発行・検証 | ✅ 送信 | Pre-Authorized Code Flow で使用。 |
| [A.1](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-A.1) | Credential Format | `jwt_vc_json` | `v0.6.0` 以降<br />✅ 発行 | ✅ 受領 |  |
| [A.3](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-A.3) | Credential Format | `dc+sd-jwt`（SD-JWT VC） | `v0.6.0` 以降<br />✅ 発行 | ✅ 受領 | ホストは Token Status List の resolver を設定できます。 |
| [A.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-mobile-documents-or-mdocs-i) | Credential Format | `mso_mdoc` | ❌ | ✅ Go アダプター | IssuerSigned の検証には mdoc アダプターと発行元を検証する resolver を登録します。 |
| [6](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6) | Token Endpoint | Access Token の発行 | `v0.6.0` 以降<br />✅ | ✅ | Pre-Authorized Code に対応。 |
| [13.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.2) | Client Authentication | `private_key_jwt` | `v0.6.0` 以降<br />✅ 検証 | ✅ 送信 | 登録済み OAuth client の Token Endpoint 認証方式。Wallet が対応するのは `private_key_jwt` と `none`（既定）だけで、`client_secret_basic` には対応していません。そのため `token_endpoint_auth_methods_supported` を省略する Authorization Server は利用できません（RFC 8414 §2）。関連節: [6.1](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1) |
| [6.1](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1) | Client Authentication | 匿名の Pre-Authorized Token Request | `v0.6.0` 以降<br />✅ 条件付き | ✅ 送信 | `client_id` を省略するのは、Authorization Server Metadata の `pre-authorized_grant_anonymous_access_supported` が `true` のときだけです（既定値は `false`）。それ以外は `client_id` を付けて送信し、`client_id` が未設定なら送信前にエラーを返します。関連節: [12.3](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.3) |
| [13.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-13.2) | Sender Constraint | DPoPによる送信者制約付き Access Token | `v0.6.0` 以降<br />✅ | ✅ | 関連節: [6.1](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1), [7.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-7.2), [8.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.2)。外部仕様: [RFC 9449](https://www.rfc-editor.org/info/rfc9449) |
| [8](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8) | Credential Endpoint | Credential Request / Response | `v0.6.0` 以降<br />✅ | ✅ |  |
| [8.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-8.2) | Credential Proof | JWT Proof | `v0.6.0` 以降<br />✅ 検証 | ✅ 生成 | Wallet はバッチ要求に複数の JWT Proof を付けられます。`iss` を省略するのは匿名の Pre-Authorized Token Request の場合だけです。 |
| [7.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-7.2) | Nonce | OpenID4VCI `c_nonce` | `v0.6.0` 以降<br />✅ 発行 | ✅ 取得・使用 | `POST /nonce` の JSON body で返す Credential Proof 用 nonce。 |
| [7.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-7.2) | Nonce | DPoP-Nonce | `v0.6.0` 以降<br />✅ 条件付き | ✅ 条件付き | 外部仕様: [RFC 9449](https://www.rfc-editor.org/info/rfc9449) |
| [12.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2) | Metadata | Credential Issuer Metadata | `v0.6.0` 以降<br />✅ 署名なし JSON | ✅ 取得 | 署名付き Metadata は未対応。`credential_issuer` が Credential Offer の識別子と一致しないメタデータは拒否します。 |
| [6.1.1](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.1.1) | Credential Selection | `authorization_details` | ❌ | ✅ Token Response を確認 | 受け取った認可の詳細が、要求したクレデンシャルの範囲内か確認します。 |
| [3.3.4](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-3.3.4) | Credential Selection | `credential_identifier` | ❌ | ✅ 使用 | Token Response で受け取った `credential_identifiers` を Credential Request に使います。 |
| [3.3.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-3.3.2) | Credential Issuance | Batch Credential Issuance | ❌ | ✅ 要求・受領 | `oid4vci.Options.BatchSize` で件数を指定します。既定値は 1 件です。発行元または Wallet の上限を超えた要求は拒否します。 |
| [9](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-9) | Credential Issuance | Deferred Credential Endpoint | ❌ | ✅ 照会・再開 | ホストは発行のチェックポイントを保存し、後から照会を再開できます。 |
| [10](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-10) | Encryption | Credential Request の暗号化 | ❌ | ✅ 暗号化 | 発行元のメタデータから、Wallet が対応する暗号化方式を選びます。 |
| [10](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-10) | Encryption | Credential Response の暗号化 | ❌ | ✅ 復号 | 要求を暗号化できる場合に利用できます。即時応答と後から取得した応答の両方を復号します。 |
| [11](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-11) | Notification | Notification Endpoint | ❌ | ✅ 送信 | 発行元から通知先と通知 ID を受け取った場合に送信します。 |

## OpenID for Verifiable Presentations 1.0

| 仕様セクション | 機能領域 | 仕様上の役割・機能 | Verifier | Wallet | 備考 |
| --- | --- | --- | --- | --- | --- |
| [5](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-5) | Authorization Request | Authorization Request | `v0.7.0` 以降<br />✅ `request_uri`、URL エンコードされたパラメータ | ⏳ `request`、`request_uri`、URL エンコードされたパラメータ |  |
| [5](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-5) | Authorization Request | 署名付き Authorization Request（JAR） | `v0.7.0` 以降<br />✅ | ⏳ | Request Objectを使用。外部仕様: [RFC 9101](https://www.rfc-editor.org/info/rfc9101) |
| [5](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-5) | Authorization Request | 暗号化された Authorization Request（JAR） | ❌ | ❌ | 外部仕様: [RFC 9101](https://www.rfc-editor.org/info/rfc9101) |
| [5.5](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-5.5) | Credential Query | スコープを使用した Authorization Request | ❌ | ❌ | |
| [5.9.3](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-5.9.3) | Client Identification | Client Identifier Prefix | `v0.7.0` 以降<br />✅ `redirect_uri`、`x509_san_dns` | ⏳ `redirect_uri`、`x509_san_dns` |  |
| [5.10](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-5.10) | Request URI | Request URI Method | `v0.7.0` 以降<br />✅ GET | ⏳ GET、POST |  |
| [6](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#name-digital-credentials-query-l) | Credential Query | DCQL | `v0.7.0` 以降<br />✅ | ✅ | `dcql_query` を保有するクレデンシャルと照合します。提示するクレデンシャルを選んだときに、件数とクレデンシャルセットの条件を確かめます。 |
| [8.1](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-8.1) | Authorization Response | Authorization Response | `v0.7.0` 以降<br />✅ | ✅ | 承認されたクレデンシャルと開示項目から、クエリ ID ごとに応答を組み立てます。 |
| [8.2](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-8.2) | Response Mode | Response Mode | `v0.7.0` 以降<br />✅ `direct_post` | ✅ `direct_post`、`direct_post.jwt` |  |
| [8.3](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-8.3) | Authorization Response | 暗号化された Authorization Response | ❌ | ✅ | `direct_post.jwt` と `dc_api.jwt` では、承認された提示応答を受信者の鍵で暗号化します。 |
| [8.4](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-8.4) | Transaction Data | Transaction Data | `v0.7.0` 以降<br />✅ | ✅ 設定が必要 | `oid4vp.Options.TransactionDataTypes` に受け付ける型と検証関数を登録します。提示形式もトランザクションデータの紐付けに対応している必要があります。 |
| [8.5](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-8.5) | Authorization Response | Authorization Error Response | ❌ | ✅ | 応答先を認証でき、応答方式がエラーを返せる場合に、プロトコルの拒否応答を返します。 |
| [10](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-10) | Metadata | Wallet Metadata | ❌ | ❌ | |
| [11](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-11) | Metadata | Verifier Metadata — `client_metadata` | `v0.7.0` 以降<br />✅ | ⏳ 解析 |  |
| [12](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-12) | Client Authentication | Verifier Attestation JWT | ❌ | ✅ 検証 | Verifier Attestation を検証する authenticator の設定が必要です。 |
| [Appendix A](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-A) | Digital Credentials API | Digital Credential API／DC API | ❌ | ✅ `dc_api`、`dc_api.jwt` | プラットフォームが確認した Origin をホストが渡し、応答もホストが届けます。 |
| [Appendix B.1](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-B.1) | Credential Format | `jwt_vc_json`形式 | `v0.7.0` 以降<br />✅ | ✅ Go アダプター | 選んだ JWT VC を全体のまま提示します。 |
| [Appendix B.2](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-B.2) | Credential Format | `mso_mdoc`（Mobile Documents／mdocs） | ❌ | ✅ Go アダプター | 選んだ開示項目に対し、セッションの transcript と Holder の証明を使って DeviceResponse を組み立てます。 |
| [Appendix B.3](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-B.3) | Credential Format | SD-JWT-VC形式（`dc+sd-jwt`） | `v0.7.0` 以降<br />✅ | ✅ Go アダプター | 選択的開示に対応します。ホストは Token Status List の resolver を設定できます。 |
| [Appendix B.3.6](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-B.3.6) | Holder Binding | SD-JWT VC Key Binding／KB-JWT | `v0.7.0` 以降<br />✅ | ✅ Go アダプター | 鍵との紐付けはリクエストと Wallet のポリシーに従います。トランザクションデータがある場合は、鍵との紐付けが必要です。 |
