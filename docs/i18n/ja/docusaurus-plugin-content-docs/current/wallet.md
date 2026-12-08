---
sidebar_position: 13
---

# Go Wallet の構成と使い方

Wallet は、ホストが明示的に渡すポートを使って Credential を検証・保存します。発行と提示のクライアントは別に構成します。`wallet/mise.toml` が指定する Go 1.27.4 と `GOEXPERIMENT=jsonv2` を使ってください。

## ストア、鍵、信頼設定を渡す

`wallet.New(wallet.Options)` は Repository、フォーマット、発行者ルール、鍵リゾルバー、ステータスリゾルバー、検証者ポリシーを検証します。Repository が nil ならエラーです。必須ポートを省略しても、プラグインやファイルストアは自動生成されません。時計の既定値は `time.Now` で、Logger が nil ならログを破棄します。

次の例は HAIP のプリセットを使います。Repository、割り当てに対応した鍵ストア（`key.AllocatingStore`）、独立した信頼ルート、接続先とリダイレクトを制限する HTTP クライアントを渡してください。TLS、Credential の発行者、検証者の信頼設定は用途が異なります。受信した `x5c` をそのまま信頼アンカーにはしません。

```go
package example

import (
	"net/http"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/profile/haip"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/trust"
)

func Compose(repo wallet.Repository, keys key.AllocatingStore, roots trust.RootsOfTrust,
	httpClient *http.Client, clientID string,
) (*wallet.Wallet, *oid4vci.Client, *oid4vp.Client, error) {
	wo, vciOptions, vpOptions, err := haip.Preset(haip.Config{
		Repository: repo, Keys: keys, Roots: roots,
		HTTPClient: httpClient, ClientID: clientID,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	w, err := wallet.New(wo)
	if err != nil {
		return nil, nil, nil, err
	}
	vci, err := oid4vci.New(w, vciOptions)
	if err != nil {
		return nil, nil, nil, err
	}
	vp, err := oid4vp.New(w, vpOptions)
	if err != nil {
		return nil, nil, nil, err
	}
	return w, vci, vp, nil
}
```

`profile/haip.Preset` は I/O を行わずに設定を作ります。ストアと鍵を必須とし、SD-JWT VC、x5c による発行者検証、DPoP、クライアント認証、ホルダーの鍵束縛、暗号化された提示応答を使います。PAR、scope による認可、認可応答の issuer 検証は、それぞれのフローで要求します。呼び出し側は返された Go の設定を変更できるため、このプリセット自体が変更を禁止する仕組みではありません。HAIP プリセットは既定で SD-JWT VC を使い、`haip.Config.EnableMdoc` を `true` にすると ISO mdoc も受け入れます。Go で独自構成する場合は、[mdoc アダプター](https://github.com/trustknots/vcknots/tree/main/wallet/format/mdoc)を `wallet.Options.Formats` に登録し、Credential ポリシーでその形式を許可できます。

事前に発行された OAuth クライアントインスタンス鍵（`ClientInstanceKey`）や、登録済みの `private_key_jwt` の鍵をウォレットの鍵ストアの外で管理するときは、ホストの `key.SigningStore` を `ClientKeys` に設定します。`private_key_jwt` では、`Preset` が返す発行用オプションに `PrivateKeyJWT` を設定し、`WalletAttester` は設定しません。クライアントはこのストアで署名するだけです。ホルダー鍵、DPoP 鍵、ウォレットが生成するクライアントインスタンス鍵は、ウォレットの鍵ストアに残ります。`ClientKeys` が nil のときは、どちらにも `Keys` を使います。

独自フォーマットや発行者ディレクトリを使う場合は `wallet.Options` を直接構成します。`credential.IssuerRule` ごとに一つの `KeyResolution` と束縛ルールを指定します。対応するリゾルバーを使う方式で、成功するまで順番に別の方式を試すことはありません。[独自構成の実行例](https://github.com/trustknots/vcknots/tree/main/wallet/examples/custom_composition)を参照してください。

## Credential を受け取り、保存する

`vci.ReceiveOffer(ctx, offerURI)` が `Flow` を返します。Issuance は1回の取得を追跡し、発行待ちの状態や、完了・拒否・中止の結果を記録します。

- 事前認可コードでは `Flow.RequestToken(ctx, txCode)` を呼びます。オファーで要求された場合はトランザクションコードを渡します。
- 認可コードでは `Flow.BeginAuthorization(ctx)` が返す URL を開き、コールバック URL を `Flow.ReceiveAuthorizationResponse(ctx, responseURL)` に渡します。このメソッドがコールバックを検証し、コードをトークンに交換します。
- いずれもトークン交換の後に `Flow.RequestCredentials(ctx)` を呼びます。遅延発行の場合は `Flow.NextAttemptAt()` の時刻まで待ってから `Flow.RequestDeferredCredential(ctx)` を呼びます。発行待ちが続く場合は次の再試行時刻に繰り返します。遅延分のバッチが完了した後、取得対象が残っていれば `Flow.RequestCredentials(ctx)` に戻ります。

Wallet は発行されたバッチを検証し、受け入れた Credential を Repository に一括で保存します。保存された Credential は、受け入れた個々のインスタンスを表します。利用者が鍵操作をキャンセルした場合は再試行できます。

一つの Issuance やプロトコルフローを同時に更新する処理は一つにします。エラー時も含め、呼び出すたびにフローの `Checkpoint()` を保存してください。Issuance が作成された後は、その記録もチェックポイントに含まれます。Issuance を直接操作する場合は、その `Record` を保存してください。部分結果と確認済みの grant version を保持します。トークン要求が失敗しても、相手側の処理結果は不明な場合があります。使用済みの可能性があるコードや refresh token を再送してはいけません。Restore は状態の再構成であり、新たな認可の証拠にはなりません。提示の Exchange を復元したら再認証が必要です。

raw Credential には `w.Credentials().Import(ctx, raw, format, boundKeys...)` を使います。必ず検証してから保存します。`Receive` は `credential.Expectation` を明示的に受け取ります。`Get`、`List`、`Delete`、ステータス操作も `w.Credentials()` から使います。Repository は原子的な保存と共有 grant を管理します。チェックポイントの永続化と鍵の管理はホストの責任です。メモリストアはプロセス内の利用向けで、再起動後の回復には使えません。

## 発行クライアントの DPoP を設定する

`wallet.Options` とは別に、`protocol/oid4vci.Options.DPoP` を設定します。

| 値 | 動作 |
| --- | --- |
| `oid4vci.DPoPPolicyIfSupported` | ゼロ値・既定値。相手の広告または信頼済みのアルゴリズム指定が許可し、鍵が対応する場合に DPoP を使います。鍵がない場合に必須扱いにはしません。 |
| `oid4vci.DPoPPolicyRequired` | DPoP を使えなければ拒否します。HAIP はこの値を選びます。 |
| `oid4vci.DPoPPolicyDisabled` | 相手が対応を広告しても DPoP proof を送りません。保存済みの DPoP 束縛継続は、鍵操作・通信・Repository 書き込みの前に拒否します。 |

DPoP 鍵、Credential のホルダー鍵、登録済み OAuth クライアント認証鍵は用途が独立しています。相互に代用しないでください。`Issuances().BeginRefresh(ctx, dataset)` は、元の grant の全メンバーと発行時の識別情報を読み取り、保持するだけです。cleanup は既存の書き込み操作で行います。

## 要求を確認して保有者の同意を得る {#認証してから提示する}

リダイレクトでは、`vp.ReceiveRequest(ctx, invocation)` が検証者からの要求を認証します。DC API では、プラットフォームが確認した Origin を `ReceiveDCAPIRequest` に渡します。独自の検証者ポリシーでは、プラットフォームからの署名なしの DC API 要求を許可できます。リダイレクトには検証者の認証が必要です。

1. `Session` で候補を確認し、提示する Credential と開示項目を選びます。
2. 選択結果の `View` を保有者に表示し、同意が得られたら表示したバージョンを承認します。
3. `Exchange.Send(ctx)` を呼び、応答経路に応じて結果を扱います。

| 応答経路 | `Send` の動作 |
| --- | --- |
| HTTP | 応答を送信し、検証者からの返答を確認します。 |
| DC API | ホストがプラットフォームに渡す `Delivery.DCAPI` を返します。Wallet は送達結果を確認できないため、承認済みの Session を `OutcomeUnknown` で閉じます。 |

プロトコルの拒否応答は、検証者ポリシーが許可した場合に、Exchange の応答経路で返します。送信に失敗した場合も、Session に記録された結果を保存します。HTTP で送信を試みた後や、DC API の応答をホストが受け取った後は、その Exchange からチェックポイントを作れません。以前のチェックポイントを再利用しないよう、ホストで管理します。

ドメインの Session が選択と同意を管理します。プロトコルアダプターはエンドポイントと送信を、フォーマットは proof 検証と開示を担当します。未検証の要求に含まれる値を送信先や信頼ルートとして使ってはいけません。

## サンプルを実行する

[サンプルガイド](https://github.com/trustknots/vcknots/blob/main/wallet/examples/README.ja.md)には、[Go の独自構成](https://github.com/trustknots/vcknots/tree/main/wallet/examples/custom_composition)、[Wasm/Node](https://github.com/trustknots/vcknots/blob/main/wallet/examples/host-node/README.md)、[C/Python](https://github.com/trustknots/vcknots/blob/main/wallet/examples/host-python/README.md)の例があります。これらの例ではストアと鍵はプロセス内にのみ保持されます。[Go の conformance CLI](https://github.com/trustknots/vcknots/blob/main/wallet/examples/conformance_sdjwt/README.md)は bbolt とソフトウェア鍵のデータベースを永続化します。CLI は独立した TLS、発行者、検証者の証明書バンドルを必要とします。ローカルテストの成功は OIDF 認証の結果ではありません。

オフラインの保守手順は [bbolt の変換](https://github.com/trustknots/vcknots/blob/main/wallet/storage/bolt/README.md)と[スナップショットからの回復](https://github.com/trustknots/vcknots/blob/main/wallet/storage/recovery/README.md)を参照してください。Data Integrity は `@direction` を含む文書を `ErrBaseDirectionUnsupported` で拒否します。

## C または Wasm のホストから接続する

ホストはストアと鍵をコールバックで提供します。WASI では HTTP 通信もホストが担当します。Wallet を開く手順、操作の呼び出し方、状態の保存方法は [ABI ガイド](wallet-abi.md)を参照してください。Go Wallet に Credential 形式を追加する場合は、[Wasm Format プラグインガイド（英語）](wallet-wasm-plugins.md)を参照してください。
