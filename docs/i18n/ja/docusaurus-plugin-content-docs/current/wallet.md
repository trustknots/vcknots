---
sidebar_position: 13
---

# Go Wallet の構成と使い方

Wallet は、ホストが明示的に渡すポートを使って Credential を検証・保存します。発行と提示のクライアントは別に構成します。`wallet/mise.toml` が指定する Go 1.27.4 と `GOEXPERIMENT=jsonv2` を使ってください。新 API の導入時の最低要件は Go 1.27.3 です。

## ストア、鍵、信頼設定を渡す

`wallet.New(wallet.Options)` は Repository、フォーマット、発行者ルール、鍵リゾルバー、ステータスリゾルバー、検証者ポリシーを検証します。Repository が nil ならエラーです。必須ポートを省略しても、プラグインやファイルストアは自動生成されません。時計の既定値は `time.Now` で、Logger が nil ならログを破棄します。

次の例は HAIP のプリセットを使います。Repository、key Store、独立した信頼ルート、接続先とリダイレクトを制限する HTTP クライアントを渡してください。TLS、Credential の発行者、検証者の信頼設定は用途が異なります。受信した `x5c` をそのまま信頼アンカーにはしません。

```go
package example

import (
	"net/http"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/profile/haip"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
)

func Compose(repo wallet.Repository, keys key.Store, roots wallet.RootsOfTrust,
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
	vci, err := oid4vci.New(w, httpClient, vciOptions)
	if err != nil {
		return nil, nil, nil, err
	}
	vp, err := oid4vp.New(w, httpClient, vpOptions)
	if err != nil {
		return nil, nil, nil, err
	}
	return w, vci, vp, nil
}
```

`profile/haip.Preset` は I/O を行わずに設定を作ります。ストアと鍵を必須とし、SD-JWT VC、x5c による発行者検証、DPoP、クライアント認証、ホルダーの鍵束縛、暗号化された提示応答を使います。PAR、scope による認可、認可応答の issuer 検証は、それぞれのフローで要求します。呼び出し側は返された Go の設定を変更できるため、このプリセット自体が変更を禁止する仕組みではありません。ISO mdoc は実装対象外です。

独自フォーマットや発行者ディレクトリを使う場合は `wallet.Options` を直接構成します。`credential.IssuerRule` ごとに一つの `KeyResolution` と束縛ルールを指定します。対応するリゾルバーを使う方式で、成功するまで順番に別の方式を試すことはありません。[独自構成の実行例](https://github.com/trustknots/vcknots/tree/main/wallet/examples/custom_composition)を参照してください。

## Credential を受け取り、保存する

`vci.ReceiveOffer(ctx, offerURI)` が `Flow` を返します。事前認可コードの offer では `Flow.RequestToken(ctx, txCode)`、`Flow.RequestCredentials(ctx)` の順に呼び出します。認可コードと遅延発行には別の手順があります。返された状態と再試行時刻に従ってください。検証済みのバッチは Repository に自動保存します。受信と保存の間に、新しい確認画面や拒否画面はありません。利用者が鍵操作をキャンセルした場合は再試行できます。

一つの issuance やプロトコルフローを同時に更新する処理は一つにします。エラー時も含め、呼び出すたびに issuance の `Record` とフローの `Checkpoint()` を保存してください。部分結果と確認済みの grant version を保持します。トークン要求が失敗しても、相手側の処理結果は不明な場合があります。使用済みの可能性があるコードや refresh token を再送してはいけません。Restore は状態の再構成であり、新たな認可の証拠にはなりません。提示の Exchange を復元したら再認証が必要です。

raw Credential には `w.Credentials().Import(ctx, raw, format, boundKeys...)` を使います。必ず検証してから保存します。`Receive` は `credential.Expectation` を明示的に受け取ります。`Get`、`List`、`Delete`、ステータス操作も `w.Credentials()` から使います。Repository は原子的な保存と共有 grant を管理します。チェックポイントの永続化と鍵の管理はホストの責任です。メモリストアはプロセス内の利用向けで、再起動後の回復には使えません。

## 発行クライアントの DPoP を設定する

`wallet.Options` とは別に、`protocol/oid4vci.Options.DPoP` を設定します。

| 値 | 動作 |
| --- | --- |
| `oid4vci.DPoPPolicyIfSupported` | ゼロ値・既定値。相手の広告または信頼済みのアルゴリズム指定が許可し、鍵が対応する場合に DPoP を使います。鍵がない場合に必須扱いにはしません。 |
| `oid4vci.DPoPPolicyRequired` | DPoP を使えなければ拒否します。HAIP はこの値を選びます。 |
| `oid4vci.DPoPPolicyDisabled` | 相手が対応を広告しても DPoP proof を送りません。保存済みの DPoP 束縛継続は、鍵操作・通信・Repository 書き込みの前に拒否します。 |

DPoP 鍵、Credential のホルダー鍵、登録済み OAuth クライアント認証鍵は用途が独立しています。相互に代用しないでください。`Issuances().BeginRefresh(ctx, dataset)` は、元の grant の全メンバーと発行時の識別情報を読み取り、保持するだけです。cleanup は既存の書き込み操作で行います。

## 認証してから提示する

`vp.ReceiveRequest(ctx, invocation)` は検証者の要求を認証します。DC API ではプラットフォームが確認した Origin を `ReceiveDCAPIRequest` に渡します。`Session` から候補を調べ、Credential と開示項目を選び、`View` のバージョンを確認して承認します。承認後は `Exchange.Send(ctx)` で送信します。プロトコルの拒否応答を返せるのは認証済みの要求だけです。送信に失敗しても状態を保存してください。エラーだけでは、相手に応答が届いていないとは判断できません。

ドメインの Session が選択と同意を管理します。プロトコルアダプターはエンドポイントと送信を、フォーマットは proof 検証と開示を担当します。未検証の要求に含まれる値を送信先や信頼ルートとして使ってはいけません。

## サンプルを実行する

[サンプルガイド](https://github.com/trustknots/vcknots/blob/main/wallet/examples/README.ja.md)にローカルサーバー、永続ソフトウェア鍵を使う conformance CLI、揮発性の Node/Python ホストを説明しています。CLI は独立した TLS、発行者、検証者の証明書バンドルを必要とします。ローカルテストの成功は OIDF 認証の結果ではありません。

削除された API とストアの変換・回復の制限は[移行ガイド](https://github.com/trustknots/vcknots/blob/main/wallet/docs/migration.ja.md)、他言語ホストは [ABI ガイド](https://github.com/trustknots/vcknots/blob/main/wallet/docs/abi.ja.md)を参照してください。Data Integrity は `@direction` を含む文書を `ErrBaseDirectionUnsupported` で拒否します。
