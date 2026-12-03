# Wallet のドメインモデル

Wallet は Holder（保有者）が Credential（資格情報）を取得して保管し、承認した内容を Verifier（検証者）に提示するためのものだ。モデルの中心は、Wallet が受け入れた Credential 1件である。`issuance.Issuance` は発行元への取得要求を追跡し、`presentation.Session` は提示要求に対する Holder の判断を記録する。どちらも Credential とは別の ID と終了条件を持つ。

## 誰が何を決めるか

| 当事者 | 役割 |
| --- | --- |
| Holder | どの Credential を保管し、誰にどの項目を開示するかを決める。Credential の記載対象（Subject）は Holder と異なる場合もある。 |
| Wallet とホストアプリ | Wallet は取得時の検証と提示時の開示条件を守る。ホストは要求と開示内容を画面に表示し、Holder の判断を Wallet に渡す。 |
| Credential Issuer と Authorization Server | 前者は Credential を発行する。後者は取得を認可する。Wallet は取得を要求する側にいる。 |
| Verifier | 必要な情報を指定して提示を求め、応答を検証する。どの要求に誰が同意したかは Wallet が管理する。 |

用語の定義は [W3C Verifiable Credentials Data Model 2.0](https://www.w3.org/TR/vc-data-model-2.0/#ecosystem-overview)、[OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-2)、[OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-2) に従う。

## 相互運用プロファイル、プリセット、ポリシー

相互運用プロファイル（Profile）は、発行者・Wallet・検証者が互いに接続できるよう、使う仕様と機能、相互運用の条件を定める。たとえば HAIP 1.0 は OpenID4VCI、OpenID4VP、SD-JWT VC、ISO mdoc を対象に、高い保証水準を求める環境での要件を定めている。[HAIP 1.0 の適用範囲](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html#section-3)

プリセット（Preset）は、ホストが Wallet を組み立てるときに使う既定の設定である。`haip.Preset` はホストから Repository、鍵ストア、信頼の起点などを受け取り、Wallet 本体と、発行・提示の各クライアントの設定を返す。Credential の形式には SD-JWT VC を選ぶ。発行クライアントでは DPoP と PAR を必須とし、提示クライアントでは応答方式を `direct_post.jwt` と `dc_api.jwt` に絞る。ホストは返された設定を変更できる。最終構成が HAIP に適合するかは、ホストが使う設定による。[HAIP プリセットの実装](../profile/haip/options.go)

ポリシー（Policy）は、Wallet が個々の要求や Credential を受け付けるかどうかの判定に使う規則である。同じプロファイルを使っていても、どの発行元を信頼するか、状態をまだ確認できていない Credential をどう扱うかは、導入先によって異なる場合がある。

| 何を判定するか | 例 | 判定する場所 |
| --- | --- | --- |
| Credential を受け入れられるか、現在も使えるか | 発行元の署名アルゴリズム、発行者の鍵を確認する方法、保持鍵の要否を照合する。受け入れ後も、有効期限や状態確認結果の鮮度を評価する。 | `wallet.Options.CredentialPolicy` で指定する `credential.Policy`。Issuance は開始時の規則を固定し、同じ規則で受け入れたバッチかをダイジェストで照合する。 |
| どの提示要求にどう応じるか | 署名のない Digital Credentials API 要求を許すかを判定する。また、Verifier が保持鍵の証明を省略可としても、保持鍵付き Credential には証明を付ける設定を選べる。 | `wallet.Options.PresentationPolicy` で指定する `presentation.Policy`。要求と選択に適用し、個々の開示は Holder が承認する。 |
| 相手とどの通信条件でやり取りするか | OpenID4VCI クライアントはトークンを送信者の鍵に結び付ける DPoP を必須・対応時のみ・無効から選ぶ。OpenID4VP クライアントは指定した応答方式を許す。 | `oid4vci.Options`、`oid4vp.Options`。プロトコルごとの実装が適用する。 |

ホストは `wallet.Options` で、ポリシーと保存先や鍵ストアなどを Wallet に渡す。形式のアダプターを登録すると Wallet はその形式を処理できる。どの形式を受け入れるかは Credential のポリシーで指定する。旧 API の `IdentityProfile` はホストが管理する ID や DID の情報を指していた。利用者ごとの ID や鍵はホストが管理する。[Wallet の構成](../wallet.go)・[Credential のポリシー](../credential/policy.go)・[提示要求の規則](../presentation/request.go)・[旧 API からの移行](migration.ja.md)

## Holder から見たユースケース

| 目的 | Wallet の仕事 | 完了を判断する事実 |
| --- | --- | --- |
| 発行元から取得する | 1回の Credential Request に対応する発行応答を検証し、同じ Dataset の Credential を一括で保管する。発行元が処理中なら指定時刻まで待つ。 | 保存済みのバッチと Issuance の終了記録が一致し、確定した Credential ID を返せる。発行元からの HTTP 応答だけでは完了しない。 |
| 手元の Credential を取り込む | ホストから受け取ったバイト列を検証して1件保管する。`Credentials.Import` は内容から Dataset ID を決める。`Credentials.Receive` は呼び出し元が指定した Dataset、期待する型、鍵などを使う。 | 保存に成功し、Credential ID と Dataset ID を持つ `StorageEvent` を返す。 |
| 同じ Dataset の Credential を再取得する | 保存済みの認可情報を使って発行元に新しいインスタンスを求める。`oid4vci.Client.Refresh` が通信を担い、Wallet は対象 Dataset を維持する。 | 対象 Dataset の新しいバッチについて取得結果が確定する。認可情報の更新は途中の工程である。 |
| 求められた情報を提示する、または断る | Verifier の要求に合う候補を示す。Holder が開示項目を選んで内容を承認したら応答を作る。拒否も記録できる。 | 提示では送達結果、拒否では Holder の拒否理由が確定する。相手への拒否応答の送信は別の操作である。 |
| 保管中の Credential の状態を確かめる | `Credentials.RefreshStatus` は再確認の時期に来た参照先を照会し、失効や一時停止などの結果を保管する。ホストも定期実行できる。 | 各件の変更と次回確認時刻を返す。後続の照会が失敗した場合も、保存できた変更は残る。 |
| Credential を削除する | 指定した1件に保持鍵があれば削除し、その後、対応する世代のレコードを削除する。Dataset の最後の1件なら共有する認可との関連も外す。 | 対象が保管されていない。外部鍵の削除と Repository の更新は個別に失敗し得る。 |

ホストは `Credentials.Get` と `List` で保管内容を読み出す。OS などの資格情報選択画面に登録する情報は `Credentials.RegistryEntries` で取得する。この操作は Dataset ごとに形式、表示名、項目のパスやラベルを1件返す。クレームの値は含まない。登録はホストが行う。Wallet は照会時に保存形式と元のバイト列の整合を確認し、受け入れ時に記録した署名と発行者の検証結果を使って Credential を復元する。[Credential の復元](../credential/credential.go)・[登録用の表示情報](../presentation/registry.go)

## 集約と整合性

### Credential と Credential Dataset

たとえば同じ運転免許情報から、異なる保持鍵に結び付けた Credential を2件発行できる。Holder には同じ免許を表し、Wallet には異なる2件のインスタンスになる。**Credential Dataset** は同一対象について発行するクレームのまとまりで、Wallet 内では `DatasetID` で関連付ける。発行元が付けた `credential_identifier` があれば発行元との組み合わせから、なければ Issuance ID から Dataset ID を作る。独立した取り込みでは内容に由来する ID を既定値とする。[OpenID4VCI のバッチ発行](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-3.3.2)・[Dataset ID の算出](../issuance/issuance.go)

`credential.Credential` の ID は元のバイト列の SHA-256 ダイジェストで決まる。形式を解析した `ParsedCredential` に、署名・発行者の検証結果、保持鍵との対応、状態の確認結果をそろえ、取得時の期待とポリシーを満たしたときに `credential.Accept` が1件を生成する。この判断は単体の取り込みでも発行応答のバッチでも共通する。署名で確認した発行者と、取得時に接続した Credential Issuer の識別子は、それぞれ保存し、ポリシーに従って対応を確かめる。[Credential の受け入れ条件](../credential/credential.go)

保管後に変わるのは状態の確認結果や最終提示時刻などである。古い確認結果は新しい結果を上書きできず、確定済みの状態は維持する。提示時には有効期限と保存済みの状態から利用可否を再判定する。同じ Dataset から候補にするのは利用可能な1件で、未提示を優先し、それ以外では最終提示時刻が早いものを選ぶ。保存形式の `credential.Record` には更新を照合する `Version` と、削除後に再登録された同一 ID を見分ける `AddedVersion` がある。[Credential の状態と候補選択](../credential/credential.go)・[Repository の更新契約](../storage/repository.go)

### Issuance と共有する認可

`issuance.Issuance` は Wallet が行った1回の Credential Request を追跡する。開始時の Credential Issuer、期待する型、受け入れポリシーを固定する。保留中の要求は再試行可能時刻に達してから再開する。受け入れるバッチでは Dataset、形式、型の集合、検証済みの発行者が一致し、各 Credential ID は異なる。保持鍵を指定した場合は、各インスタンスに異なる指定済みの鍵が必要になる。[Issuance とバッチの規則](../issuance/issuance.go)

Repository はバッチの保存と認可との関連付けを一括で行い、Issuance ID ごとに最初の終了判断を保持する。保存結果が不明なときは同じ Issuance ID で Repository の記録を照合する。これにより、確定した完了や失敗をホストが再取得できる。Holder による中止も終了理由として残る。ホストは途中の Issuance の記録とプロトコルのチェックポイントを保存する。外部の保持鍵を削除できたかどうかも追跡する。[終了判断](../issuance/end.go)・[保存契約](../storage/repository.go)・[取得の再開](migration.ja.md)

複数の Dataset が再取得用の **Grant** を共有できる。Repository は Grant ID、バージョン、所属する Dataset、認可データ、鍵参照をまとめて保存する。`BeginRefresh` は現在のバージョンと、所属するすべての Dataset の発行情報を読み取る。認可データを差し替えるには、読み取った時点のバージョンと所属が両方とも一致していなければならない。OAuth トークンの内容と交換手順は OpenID4VCI クライアントが扱う。Repository は認可データをそのまま保存する。`PutRefreshGrant`、`LookupRefreshGrant`、`DeleteRefreshGrant` は再取得で使う操作である。[認可データと所属の契約](../storage/repository.go)・[OpenID4VCI の再取得](../protocol/oid4vci/refresh.go)

### Presentation Session と応答の送達

`presentation.Session` は1件の提示要求に対する Holder の判断を記録する。Holder は要求を満たす Credential と開示する項目を選ぶ。Wallet は実際に開示する項目を算出し、ホストがその内容を表示する。Holder は表示された選択内容のバージョン（Snapshot Version）を承認する。選び直した後に古い画面から承認しようとすると、Wallet は拒否する。承認を保存するとき、ホストは Snapshot のバージョンと `ConsentDigest` を選択とともに保護して保存する。復元時には、Wallet が再構築した要求、開示項目、保持鍵による証明の要否、同意画面の表示内容を照合する。内容が変わった場合や旧形式の承認にダイジェストがない場合は `ErrStale` を返し、改めて Holder の承認を求める。[選択・承認・拒否の規則](../presentation/session.go)

`Presentations.BuildPresentations` は承認された選択に従って Credential を読み直し、その時点でも条件を満たせば提示用トークンを作る。呼び出しが戻っても Session は承認済みのままだ。Wallet はトークンの生成時に各 Credential の `LastPresented` を更新する。後から処理する Credential の更新が失敗しても、先に保存した時刻は残り得る。送達結果は Session の記録で確認する。[Wallet の提示 API](../wallet.go)

`oid4vp.Exchange.Send` は承認済みの応答または拒否応答を配送する。HTTP では応答を検査し、提示の送達結果を成功・不達・不明のいずれかとして記録する。Digital Credentials API ではホストへ応答を引き渡した時点で Wallet 側の送達が完了する。Verifier が内容を受理したかどうかは、その時点では分からない。[OpenID4VP の配送処理](../protocol/oid4vp/send.go)

## ユースケースを担当するパッケージ

公開 Go API とホスト ABI の操作名は、呼び出し元から見て何が完了するかを表す。たとえば新規開始は `StartSession`（ABI は `presentations.start_session`）、復元は `RestoreSession`（`presentations.restore_session`）と呼ぶ。

| 公開 API | 内部の担当 | 名前が表す責務 |
| --- | --- | --- |
| `Credentials.Import` / `Receive` | `usecase/receive` | Wallet が単体の Credential を受け取り、検証して保管する。 |
| `Issuances.Begin` / `ReceiveIssuedBatch` | `usecase/issuanceflow` | Wallet 側から取得の経過を管理する。旧名 `issue` は発行者側の操作と読めた。`ReceiveIssuedBatch` は受け取る単位が発行応答のバッチだと示す。 |
| `Credentials.RefreshStatus` | `usecase/credentialstatus` | 既存 Credential の状態を再確認する。旧名 `resolvestatus` が指した照会に加え、結果の保存まで担う。受け入れ時の照会は `CheckIncoming` で行う。 |
| `Issuances.BeginRefresh`、Grant の取得・更新・削除 | `usecase/issuanceflow` | 同じ Dataset の再取得を始める。Grant の読み書きはその継続に必要な操作である。 |
| `Presentations.StartSession` / `RestoreSession` | `usecase/present` | 新規開始は新しい ID を採番する。復元は保存済みの ID と Holder の判断を引き継ぐ。 |
| `Presentations.BuildPresentations` / `Exchange.Send` | `usecase/present` の `BuildPresentations` / `protocol/oid4vp` の `Send` | 前者は承認内容から提示を生成し、後者はチャネルごとの方法で応答を届ける。 |
| `Credentials.Get` / `List` / `RegistryEntries` | `usecase/inventory` | 保管内容を読む。`RegistryEntries` は登録用の一覧を返すことを示す。 |
| `Credentials.Delete` | `usecase/deletecredential` | 旧名 `remove` に削除対象を明示した。Credential の削除に伴う鍵と Dataset の処理を担当する。 |

旧 `admit` に同居していた検証と保存は、バッチの途中で1件だけ保存してしまわないように分けた。`internal/credentialverification.Service.Verify` が証拠をそろえ、`credential.Accept` がポリシーに基づき判定する。`receive` と `issuanceflow` はその結果を受け取り、それぞれの単位で保存する。使われなくなった Grant の鍵は、取得時と Credential 削除時のどちらでも `internal/grantkeys.DeleteRetired` で削除する。[受け入れの検証](../internal/credentialverification/verify.go)・[発行応答の受領](../internal/usecase/issuanceflow/receive.go)・[Credential の削除](../internal/usecase/deletecredential/delete.go)

公開 Wallet パッケージだけで全処理を実装すると、どの操作が保存や配送まで保証するかを呼び出す側で読み解く必要がある。集約が守る規則は `credential`、`issuance`、`presentation` に置き、通信や永続化を伴う手順をユースケースに置く。形式ごとの処理は `format`、送達方法は `protocol`、同時更新や再試行時の保存結果は `storage` の責任とする。[Wallet の構成](../README.md)・[ABI の契約](abi.ja.md)

Verifier に届いた時刻を記録する要件が生じた場合は、生成時の `LastPresented` とは別に、各チャネルで何を送達の証拠にできるかを決める。
