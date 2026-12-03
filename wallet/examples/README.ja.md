# Wallet サンプル

[English](README.md)

各サンプルは `wallet.New`、明示的なポリシーとポート、独立した OID4VC クライアントを使います。`../mise.toml` 指定の Go 1.27.4 と `GOEXPERIMENT=jsonv2`、サーバービルドにはリポジトリ指定の Node/pnpm を使ってください。公開テスト用の鍵・Credential を含むため、使い捨てのテスト identity を使います。

## サンプルを選ぶ

| ディレクトリ | 対象と保存先 |
| --- | --- |
| `server_integration_jwtvc` | ローカルサーバーの JWT VC。ストアと鍵はプロセス内メモリ。 |
| `server_integration_sdjwt` | ローカルサーバーの SD-JWT VC。ストアと鍵はメモリ。 |
| `server_integration_sdjwt+kbjwt` | ローカルサーバーと実際のホルダー束縛 SD-JWT 提示。ストアと鍵はメモリ。 |
| [conformance_sdjwt](conformance_sdjwt/README.md) | 現行 API の独立 CLI。private な bbolt とソフトウェア鍵 DB を永続化し、信頼設定を独立して明示。 |
| `custom_composition` | メモリー Repository と独自の発行者ディレクトリを注入し、検証付きで取り込んだ資格情報を一覧表示します。 |
| `custom_plugin` | 公開 Wallet を使う WASM Format adapter。 |
| [host-node](host-node/README.md) | Node/browser WASM ホスト。公開 repotest と key/keytest、実際の暗号化束縛提示。ストアと鍵は揮発性。 |
| [host-python](host-python/README.md) | Python C ホスト。公開 repotest、実際の暗号化束縛提示、C のキャンセル検査。ストアと鍵は揮発性。 |

メモリのサンプルは再起動後の永続再開に対応しません。生成した鍵を受信・提示コマンド間で保持するのは独立 CLI です。native platform や公開 OIDF の結果は、ローカル検査とは別です。

## ローカルサーバーのサンプル

公開 base URL、TLS 証明書、独立した検証者の信頼バンドルを設定し、実際の HTTPS endpoint を用意してください。BASE_URL は広告 URL の設定であり、TLS 終端を作るものではありません。リポジトリ root で、設定済みの TLS endpoint の背後にサーバーを起動します。

```sh
pnpm --filter @trustknots/vcknots build
pnpm --filter @trustknots/server-core build
pnpm --filter @trustknots/server build
BASE_URL=https://localhost:8443 pnpm --filter @trustknots/server start
```

サンプル AS が受け付けるのは事前認可 grant です。metadata は authorize endpoint/code response を広告しますが、authorization_code exchange には対応しません。この実行を Wallet ライブラリ自身の認可コード実装の証拠にしないでください。

各 module のディレクトリで一つずつ実行します。

```sh
cd wallet/examples/server_integration_jwtvc
VCKNOTS_SERVER_URL=https://localhost:8443 go run .
```

- SD-JWT の例は対応するモジュールで同じように実行します。
  - `VCKNOTS_TLS_CA_PATH` で TLS の CA を、`VCKNOTS_CERT_PATH` で検証者の信頼ルートを指定します。検証者の既定値は公開テスト用の `server/samples/certificate-openid-test/root_ca.pem` です。
  - サーバー例のクライアント登録は [共通設定](common/client_auth.go)を使います。資格情報と鍵は実行が終わると失われます。

## コマンドをまたいで鍵を保持する

[SD-JWT VC の適合性試験用 CLI](conformance_sdjwt/README.md)を使います。信頼ルート、クライアント登録、保存先の設定と、受領・提示のコマンドは同ガイドにあります。開示を自動承認するため、使い捨てのテスト用データで実行してください。

## ローカル検査

- `wallet/` で `mise run examples` を実行すると、独立 Go モジュールのビルド、race test、lint が走ります。
- Node と Python の追加要件と実行コマンドは、上の各サンプルを参照してください。
- 保存データの移行や回復は[移行ガイド](../docs/migration.ja.md)を参照してください。
