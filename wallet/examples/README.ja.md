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

サーバーのサンプルは、[`serverexample/testdata/server.mjs`](serverexample/testdata/server.mjs) の Wallet 試験用ルーターに対して実行します。このルーターは、この checkout の発行者、認可サーバー、検証者の実ルーターを組み合わせ、ローカルの HTTPS で提供します。証明書には `serverexample/testdata/pki/` にある Wallet 試験用のチェーンを使います。共有サンプルの秘密鍵に対する `localhost` の leaf と、それを発行した [Wallet 試験用 CA](serverexample/testdata/pki/root_ca.pem) です。共有サンプルの証明書は自己署名です。Wallet は leaf 自体が trust anchor である要求を拒否します。ルーターは認可サーバーの metadata に `urn:ietf:params:oauth:grant-type:pre-authorized_code` も載せます。共有の `server/samples/authorization_metadata.json` には `grant_types_supported` がなく、RFC 8414 の既定値はこの grant を含みません。このルーターは試験専用で、試験用の追加 endpoint を持ちます。

リポジトリ root で、固定された依存をインストールし、server core をビルドします。

```sh
pnpm install --frozen-lockfile
pnpm --filter @trustknots/server-core... build
```

`wallet/examples/serverexample` でルーターを起動し、Wallet 試験用 CA を Node に渡します。

```sh
cd wallet/examples/serverexample
NODE_EXTRA_CA_CERTS=testdata/pki/root_ca.pem node testdata/server.mjs
```

ルーターは `baseURL` を含む JSON を 1 行出力します。例えば `{"baseURL":"https://localhost:38123",...}` です。ポートは毎回変わります。ルーターは stdin が閉じるまで動くので、この端末は開いたままにします。止めるときは Ctrl-D を押します。

別の端末で、各モジュールのディレクトリから一つずつ実行します。`VCKNOTS_SERVER_URL` には `baseURL` の値を指定します。

```sh
cd wallet/examples/server_integration_jwtvc
VCKNOTS_SERVER_URL=https://localhost:38123 \
VCKNOTS_TLS_CA_PATH=../serverexample/testdata/pki/root_ca.pem \
VCKNOTS_CERT_PATH=../serverexample/testdata/pki/root_ca.pem \
go run .
```

- `server_integration_sdjwt` と `server_integration_sdjwt+kbjwt` も、それぞれのモジュールのディレクトリで同じように実行します。
  - `VCKNOTS_TLS_CA_PATH` は TLS endpoint の CA を、`VCKNOTS_CERT_PATH` は独立した検証者の信頼ルートを指定します。ここではどちらも Wallet 試験用 CA ですが、別の設定です。検証者の既定値は `wallet/examples/serverexample/testdata/pki/root_ca.pem` で、発行者の信頼にも使います。
  - サーバー例のクライアント登録は [共通設定](serverexample/client_auth.go)を使います。資格情報と鍵は実行が終わると失われます。
- 認可サーバーが受け付けるのは事前認可 grant だけです。metadata は authorize endpoint と code response を広告しますが、authorization_code exchange には対応しません。この実行を Wallet ライブラリ自身の認可コード実装の証拠にしないでください。
- `wallet/` で `go test ./examples/serverexample/` を実行すると、同じルーターを起動してこれらのサンプルを自動で実行します。

## コマンドをまたいで鍵を保持する

[SD-JWT VC の適合性試験用 CLI](conformance_sdjwt/README.md)を使います。信頼ルート、クライアント登録、保存先の設定と、受領・提示のコマンドは同ガイドにあります。開示を自動承認するため、使い捨てのテスト用データで実行してください。

## ローカル検査

- `wallet/` で `mise run examples` を実行すると、独立 Go モジュールのビルド、race test、lint が走ります。
- Node と Python の追加要件と実行コマンドは、上の各サンプルを参照してください。
- オフラインの保守手順は [bbolt の変換](../storage/bolt/README.md)と[スナップショットからの回復](../storage/recovery/README.md)を参照してください。
