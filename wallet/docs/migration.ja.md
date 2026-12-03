# 新しい Wallet API への移行

[English](migration.md)

従来の Wallet API とプラグインディスパッチャーは削除されました。`wallet.New(wallet.Options)` と `Credentials`、`Issuances`、`Presentations` の各アクセサーへ移行してください。Go 1.27.3 以上と `GOEXPERIMENT=jsonv2` が必要です。開発・検査用のリポジトリ指定は Go 1.27.4 です。

## DDD 見直し前の統合ブランチから移行する

既存の呼び出しを次のように変更し、ホストと Wallet ゲストを同時に更新してください。ABI の引数・戻り値の JSON、保存済み Record、チェックポイントの形式は同じです。

| 旧 Go API | 現行 Go API | 旧 ABI 操作 | 現行 ABI 操作 |
| --- | --- | --- | --- |
| `Presentations.Begin` | `Presentations.StartSession` | `presentations.begin` | `presentations.start_session` |
| `Presentations.BeginSession` | `Presentations.RestoreSession` | `presentations.begin_session` | `presentations.restore_session` |
| `Presentations.Present` | `Presentations.BuildPresentations` | `presentations.present` | `presentations.build_presentations` |
| `Issuances.Receive` | `Issuances.ReceiveIssuedBatch` | `issuances.receive` | `issuances.receive_issued_batch` |
| `Credentials.Registry` | `Credentials.RegistryEntries` | `credentials.registry` | `credentials.registry_entries` |

設定では `wallet.Options.Policy` を `CredentialPolicy`、`wallet.Options.Verifiers` を `PresentationPolicy` に変更します。提示方針の型は `presentation.Policy`、HAIP の構成関数は `haip.Preset` です。

## 構成を置き換える

1. `wallet.Repository` と、必要な `key.Store`、フォーマット、発行者鍵、ステータス、信頼設定のアダプターを渡します。HAIP では `profile/haip.Preset` を使い、独自構成ではポリシーを明示します。必須ポートが nil なら構築に失敗します。
2. `protocol/oid4vci.Client` と `protocol/oid4vp.Client` を、それぞれの設定と HTTP クライアントで構築します。接続先制限、TLS、発行者、検証者の信頼ルートは別々に設定します。
3. ストアへの直接挿入を、検証を行う `Credentials.Import` または `Credentials.Receive` に置き換えます。リゾルバーチェーンを廃止し、各 `credential.IssuerRule` が一つの解決方式を選ぶ構成にします。
4. エラー時の部分結果も含め、返された issuance Record とプロトコルのチェックポイントを毎回保存します。一つのフローを更新する処理は一つにし、再起動後も同じストアと鍵を使います。

[現行 API の構成と使い方](../../docs/i18n/ja/docusaurus-plugin-content-docs/current/wallet.md)と[独自構成の実行例](../examples/custom_composition/custom_composition.go)を参照してください。鍵はホストの `key.Store`、DID 解決は設定済みの `trust/resolve/did` アダプターが担当します。Identity Profile の作成・CRUD は Wallet の機能ではなくなりました。

新 API は `credential.Credential`、`issuance.Issuance`、`presentation.Session` を分けています。ルートの Wallet は受け入れ検証と保存を調整し、プロトコルクライアントは offer、認可、送信を担当します。プラグインの振り分けや既定ファイルストアの自動生成を維持する互換層はありません。過去のプロトコル draft は現行メッセージとして解釈せず、拒否します。Data Integrity では `@direction` を `ErrBaseDirectionUnsupported` で拒否します。

検証付き import の format には、旧 serialization 列挙や HTTP MIME type ではなくアダプターの ID を使います。`format/jwtvc` は `jwt_vc_json`、`format/sdjwtvc` は `dc+sd-jwt`、`format/ldpvc` は `ldp_vc` です。設定したアダプターの `ID()` を Import に渡してください。 旧資格情報が同じ保有者鍵を使っている場合は、それぞれに同じ鍵参照を渡せます。取り込み後は、最後の参照を削除するまで鍵を保持します。


Go の信頼アダプターは `trust/resolve` と `trust/roots` にあります。
先行版の `issuerkey/{did,federation,jwtvcissuer,x509}` は同じ末尾の
`trust/resolve` 配下へ、`rot/static` は `trust/roots/static` へ移ります。
Go のポートは `wallet.PublicKeyResolver` です。Issuer と Holder の両方の
公開鍵を解決します。鍵解決の ABI メソッド名と JSON フィールド名は従来どおりです。

## DPoP と継続状態

発行クライアントの `oid4vci.Options.DPoP` は `wallet.Options` とは別です。`DPoPPolicyIfSupported` はゼロ値・既定値で、対応時に DPoP を使います。`DPoPPolicyRequired` は DPoP を必須とし、HAIP が選ぶ値です。`DPoPPolicyDisabled` は相手が対応していても proof を送らず、保存済みの束縛継続を鍵操作・通信・Repository 書き込みの前に拒否します。信頼済みの `DPoPAlgorithm` 指定とポリシーは別です。ホルダー、DPoP、OAuth クライアント認証の鍵も独立しています。

`Issuances.BeginRefresh(ctx, dataset)` は、元の grant の全メンバーと発行時の識別情報を読み取って保持します。ストアの cleanup は行いません。cleanup の意図は既存の書き込み操作が保持します。受信した検証済みバッチは自動保存され、新しい確認・拒否 UI はありません。利用者による鍵操作のキャンセルは再試行できます。通信や永続化の失敗だけを理由に、使用済みの可能性があるコードや refresh token を再送してはいけません。チェックポイントは状態の再構成用であり、新たな認可の証拠ではありません。VCI は checkpoint5 を書き込み、現行5と有効な旧バージョン1〜4を読み取ります。過去の有効期限・認可情報が欠けている場合の制限は残ります。有限のチェックポイント期限とメタデータ圧縮は設計のみで、実行時の期限設定や自動回収はありません。

| 旧設定 | 現行の選択 |
| --- | --- |
| `RequireDPoP` | 必須なら `oid4vci.Options.DPoP = oid4vci.DPoPPolicyRequired`。それ以外は IfSupported または Disabled を明示。 |

## 元の CredentialStorage の export を保全する

元の CredentialStorage データベースは、現行 Repository の変換ツールでは扱えません。元の DB、raw export、フォーマット情報、鍵を別に保全してください。対応する raw と実際のホルダー鍵が残っていれば、新しい Repository に `Credentials.Import(ctx, raw, format, boundKeys...)` で一件ずつ受け入れ、結果を記録します。署名、信頼、有効期間、ステータス、束縛を現在の条件で検証するため、過去に保存できた Credential でも、期限切れや失効などで拒否される場合があります。

旧ストアの読み取り API でも、書き込み可能で DB を開いたり bucket を作ったりする場合があります。読み取り専用 exporter として使わないでください。過去のツールが必要なら、アプリケーションを停止して整合した原本を保護し、別の作業コピーだけを操作します。出力は private に保ち、全行と各エラーを記録してください。元のストアは、次のコマンドで読み取り専用で開けます。

新規受け入れの ID と Dataset は raw の digest から決まります。従来の entry ID、受信時刻、grant、履歴は保持しません。検証を回避するために Record を捏造しないでください。公開 Credential の import では、失われた秘密鍵や削除済みの秘密鍵を復元できません。

### 旧ストアから再取り込みする

旧アプリを停止して保全した DB のコピーを用意します。`wallet/` から実行し、移行先に未作成のパスを指定します。

```sh
umask 077
go run ./examples/legacy_reimport \
  -source original.db -target migrated.db -issuer-roots issuer-ca.pem \
  -holder-keys holder-key-files.json > migration.jsonl
```

このコマンドは JWT VC と SD-JWT VC を、指定した X.509 信頼アンカーで検証します。`-holder-keys` は省略可能で、旧 ID から秘密 JWK のファイルパスを引く JSON オブジェクトを指定します。鍵ファイルは読み取り専用で扱います。新しい Wallet を開く際も、同じ鍵を公開 JWK のサムプリント ID で利用できるようにしてください。別の信頼方式やホスト管理の鍵を使う場合は、移行先 Wallet を通常どおり構成し、ホストの鍵検索を `legacy.Reimport` に渡します。

行ごとに検証・保存します。拒否された行が1件でもあればコマンドは異常終了します。成功した行は移行先に残り、レポートには旧 ID、受領時刻、新 ID または拒否理由が出ます。移行先を使う前にレポートを確認してください。

## Repository の変換と修復を区別する

| 境界 | 現行形式 | 履歴形式の扱い |
| --- | --- | --- |
| Credential Record | nullable な `HolderPublic` を持つ schema3 | Record2 は独立した旧形式デコーダーで読み取ります。 |
| Payload | `record-payload-json-2` | codec1 は旧 Record2 用です。 |
| bbolt | schema6 | 限定的なオフライン変換 `3/4 → 5 → 6` で別の出力を作ります。通常の Open は移行しません。 |
| Repository JSON | version2 | version1 への fallback はありません。C layout1 とは別のバージョンです。 |

アダプターの[変換・保守ガイド](../storage/bolt/README.md)と[履歴形式の回復ガイド](../storage/recovery/README.md)に従ってください。最初の変換は Record2/codec1 を schema5 に保持します。その後、`storage/recovery` と監督プロセス付きの `cmd/recover` の inspect/write が、信頼できる保護済み schema5 snapshot から別の schema6 を作ります。任意の DB を更新・インストールするコマンドではありません。

出力を作る前に全行を確認します。可変 DID の過去のホルダー識別情報が欠ける行があれば、出力全体を停止します。現在の DID 鍵で代用しません。did:key/jwk には限定的なオフライン再構成の経路があります。grant、メンバー、終端判断、未完了 cleanup、high-water、sequence を保持します。過去の修復 receipt は原本に保護したまま残し、出力の修復権限として再有効化しません。出力は新しい namespace を使います。

現行 payload の破損では、受け入れとドライバーを停止し、実行中の呼び出しを完了させ、handle を閉じ、再オープンと旧 writer を排除します。保護 capture、正確な現行コピーからの修復、全体の Verify、管理下の再開まで排他を維持します。修復には正しく完全な authoritative metadata と、正常な現行 payload の完全一致コピーが必要です。壊れたコピーと receipt だけを変更し、修復時点のほかの事実を保持します。Parse/Restore の意味的な誤りは修復できません。一件の receipt はストア全体の正常性を示しません。別の対象を修復するたびに、新たな capture を保全します。

応答が失われた場合、結果は不明です。同じ incident と receipt の手順で再試行し、回復の出力が公開済みかもしれない場合は確認を先に行います。公開や最終出力の失敗後も、完成した出力が残る場合があります。published/absent/unknown を区別し、エラーを未作成と解釈して上書きしてはいけません。hash は整合性と同一性の検査用で、信頼できない DB の真正性を証明しません。

鍵削除の ack 後、HolderKeys は保存済み End から削除されます。必須の GrantKeys は保存したまま、ack が全体の pending work を解除し、Lookup が残る grant cleanup を返します。終端 fence、version、retired grant identity は残ります。修復は現在残る事実を保持するもので、ack 済みホルダー鍵の削除履歴を復元しません。ABI や Repository のエラーで、外部の鍵削除が rollback されることもありません。

原本 image、manifest、receipt、公開結果不明の証拠は、運用者が明示的に処分するまで保持します。incident の自動処分、インストール、rollback、鍵復元はありません。再開には全体検証と、ホストの鍵・チェックポイントの継続性確認が必要です。構造上は正常に見える過去行の欠損、古い完全 snapshot への rollback、外部鍵削除、任意のデバイス破損、異種 OS、実際の電源断に対する耐久性は保証しません。既知の不確実性があれば停止を維持します。

## 削除 API の全対応表

以下は削除された全33 package の宣言一覧です。alias、const、var、method、公開 field、interface member、internal test helper を含みます。package は旧 import path です。各行は移行先または意図的な廃止を示し、署名やデータの互換性を保証しません。個別の操作を示していない member は、親の型と同じ移行方針です。保全 source にある非公開 receiver の公開 method も補足しています。英日版の symbol inventory は同一です。

### `github.com/trustknots/vcknots/wallet`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `ClientAuthConfig` | oid4vci.Options.PrivateKeyJWT / PrivateKeyJWTConfig へ移行し、現行契約で再構成。 |
| `ClientAuthConfig.AssertionAudience` | oid4vci.Options.PrivateKeyJWT / PrivateKeyJWTConfig で再構成。旧 member の逐次変換・互換性はなし。 |
| `ClientAuthConfig.ClientID` | oid4vci.Options.PrivateKeyJWT / PrivateKeyJWTConfig で再構成。旧 member の逐次変換・互換性はなし。 |
| `ClientAuthConfig.Key` | oid4vci.Options.PrivateKeyJWT / PrivateKeyJWTConfig で再構成。旧 member の逐次変換・互換性はなし。 |
| `ClientAuthConfig.Method` | oid4vci.Options.PrivateKeyJWT / PrivateKeyJWTConfig で再構成。旧 member の逐次変換・互換性はなし。 |
| `ClientAuthConfig.SigningAlg` | oid4vci.Options.PrivateKeyJWT / PrivateKeyJWTConfig で再構成。旧 member の逐次変換・互換性はなし。 |
| `Config` | wallet.Options へ移行し、現行契約で再構成。 |
| `Config.ClientAuth` | wallet.Options で再構成。旧 member の逐次変換・互換性はなし。 |
| `Config.CredStore` | wallet.Options で再構成。旧 member の逐次変換・互換性はなし。 |
| `Config.DPoP` | wallet.Options で再構成。旧 member の逐次変換・互換性はなし。 |
| `Config.IDProfiler` | wallet.Options で再構成。旧 member の逐次変換・互換性はなし。 |
| `Config.Presenter` | wallet.Options で再構成。旧 member の逐次変換・互換性はなし。 |
| `Config.Receiver` | wallet.Options で再構成。旧 member の逐次変換・互換性はなし。 |
| `Config.Serializer` | wallet.Options で再構成。旧 member の逐次変換・互換性はなし。 |
| `Config.Verifier` | wallet.Options で再構成。旧 member の逐次変換・互換性はなし。 |
| `CredentialOffer` | oid4vci.Client.ReceiveOffer / Flow.Offer へ移行し、現行契約で再構成。 |
| `CredentialOffer.CredentialConfigurationIDs` | oid4vci.Client.ReceiveOffer / Flow.Offer で再構成。旧 member の逐次変換・互換性はなし。 |
| `CredentialOffer.CredentialIssuer` | oid4vci.Client.ReceiveOffer / Flow.Offer で再構成。旧 member の逐次変換・互換性はなし。 |
| `CredentialOffer.Grants` | oid4vci.Client.ReceiveOffer / Flow.Offer で再構成。旧 member の逐次変換・互換性はなし。 |
| `CredentialOfferGrant` | oid4vci.Client.ReceiveOffer / Flow.Offer へ移行し、現行契約で再構成。 |
| `CredentialOfferGrant.PreAuthorizedCode` | oid4vci.Client.ReceiveOffer / Flow.Offer で再構成。旧 member の逐次変換・互換性はなし。 |
| `CredentialOfferGrant.TxCode` | oid4vci.Client.ReceiveOffer / Flow.Offer で再構成。旧 member の逐次変換・互換性はなし。 |
| `DIDCreateOptions` | host-owned identity creation へ移行し、現行契約で再構成。 |
| `DIDCreateOptions.PublicKey` | host-owned identity creation で再構成。旧 member の逐次変換・互換性はなし。 |
| `DIDCreateOptions.TypeID` | host-owned identity creation で再構成。旧 member の逐次変換・互換性はなし。 |
| `DPoPConfig` | oid4vci.Options.DPoP and key.Store へ移行し、現行契約で再構成。 |
| `DPoPConfig.Enabled` | oid4vci.Options.DPoP and key.Store で再構成。旧 member の逐次変換・互換性はなし。 |
| `DPoPConfig.Key` | oid4vci.Options.DPoP and key.Store で再構成。旧 member の逐次変換・互換性はなし。 |
| `GetCredentialEntriesRequest` | Credentials.List and host-owned pagination/filtering へ移行し、現行契約で再構成。 |
| `GetCredentialEntriesRequest.Filter` | Credentials.List and host-owned pagination/filtering で再構成。旧 member の逐次変換・互換性はなし。 |
| `GetCredentialEntriesRequest.Limit` | Credentials.List and host-owned pagination/filtering で再構成。旧 member の逐次変換・互換性はなし。 |
| `GetCredentialEntriesRequest.Offset` | Credentials.List and host-owned pagination/filtering で再構成。旧 member の逐次変換・互換性はなし。 |
| `IKeyEntry` | key.Store and key.Ref へ移行し、現行契約で再構成。 |
| `IKeyEntry.ID` | key.Store and key.Ref で再構成。旧 member の逐次変換・互換性はなし。 |
| `IKeyEntry.PublicKey` | key.Store and key.Ref で再構成。旧 member の逐次変換・互換性はなし。 |
| `IKeyEntry.Sign` | key.Store and key.Ref で再構成。旧 member の逐次変換・互換性はなし。 |
| `NewWallet` | wallet.New(wallet.Options) |
| `NewWalletWithConfig` | wallet.New(wallet.Options) |
| `PresentCredentialOptions` | Session selection/approval and Exchange.Send へ移行し、現行契約で再構成。 |
| `PresentCredentialOptions.OnRedirect` | Session selection/approval and Exchange.Send で再構成。旧 member の逐次変換・互換性はなし。 |
| `PresentCredentialOptions.SerializeOptions` | Session selection/approval and Exchange.Send で再構成。旧 member の逐次変換・互換性はなし。 |
| `ReceiveCredentialRequest` | oid4vci.Client.ReceiveOffer and Flow へ移行し、現行契約で再構成。 |
| `ReceiveCredentialRequest.CachedIssuerMetadata` | oid4vci.Client.ReceiveOffer and Flow で再構成。旧 member の逐次変換・互換性はなし。 |
| `ReceiveCredentialRequest.CredentialOffer` | oid4vci.Client.ReceiveOffer and Flow で再構成。旧 member の逐次変換・互換性はなし。 |
| `ReceiveCredentialRequest.Key` | oid4vci.Client.ReceiveOffer and Flow で再構成。旧 member の逐次変換・互換性はなし。 |
| `ReceiveCredentialRequest.RequestedFormat` | oid4vci.Client.ReceiveOffer and Flow で再構成。旧 member の逐次変換・互換性はなし。 |
| `ReceiveCredentialRequest.TxCode` | oid4vci.Client.ReceiveOffer and Flow で再構成。旧 member の逐次変換・互換性はなし。 |
| `ReceiveCredentialRequest.Type` | oid4vci.Client.ReceiveOffer and Flow で再構成。旧 member の逐次変換・互換性はなし。 |
| `RedirectHandler` | oid4vp.Delivery from Exchange.Send へ移行し、現行契約で再構成。 |
| `SavedCredential` | credential.Credential / Record へ移行し、現行契約で再構成。 |
| `SavedCredential.Credential` | credential.Credential / Record で再構成。旧 member の逐次変換・互換性はなし。 |
| `SavedCredential.Entry` | credential.Credential / Record で再構成。旧 member の逐次変換・互換性はなし。 |
| `TxCode` | Flow.RequestToken(ctx, txCode) へ移行し、現行契約で再構成。 |
| `TxCode.Description` | Flow.RequestToken(ctx, txCode) で再構成。旧 member の逐次変換・互換性はなし。 |
| `TxCode.InputMode` | Flow.RequestToken(ctx, txCode) で再構成。旧 member の逐次変換・互換性はなし。 |
| `TxCode.Length` | Flow.RequestToken(ctx, txCode) で再構成。旧 member の逐次変換・互換性はなし。 |
| `Wallet` | wallet.Wallet と Credentials/Issuances/Presentations |
| `Wallet.FetchCredentialIssuerMetadata` | root 単独 helper は廃止。検証を伴う discovery は oid4vci.Client.ReceiveOffer が担当。 |
| `Wallet.GenerateDID` | 廃止。identity 作成はホスト、設定済み方式の解決は trust/resolve/did が担当。 |
| `Wallet.GetCredentialEntries` | Credentials.List。ページ分割・絞り込みはホスト。 |
| `Wallet.GetCredentialEntry` | Credentials.Get |
| `Wallet.PresentCredential` | oid4vp.Client.ReceiveRequest、Session の選択・承認、Exchange.Send。 |
| `Wallet.PresentCredentialWithOptions` | oid4vp.Client.ReceiveRequest、Session の選択・承認、Exchange.Send。 |
| `Wallet.ReceiveCredential` | oid4vci.Client.ReceiveOffer と Flow。検証後に自動保存。 |
| `Wallet.SetReceiver` | 実行中の差し替えは廃止。oid4vci.New の設定で構成。 |
| `Wallet.VerifyCredential` | bool の簡易検証は廃止。Credentials.Import/Receive がポリシーと proof を検証。 |
| `inMemoryECKeyEntry.ID` | key.Store で再構成。旧 member の逐次変換・互換性はなし。 |
| `inMemoryECKeyEntry.PublicKey` | key.Store で再構成。旧 member の逐次変換・互換性はなし。 |
| `inMemoryECKeyEntry.Sign` | key.Store で再構成。旧 member の逐次変換・互換性はなし。 |
| `keyEntryWithoutPublicKeyID.PublicKey` | key.Store で再構成。旧 member の逐次変換・互換性はなし。 |

### `github.com/trustknots/vcknots/wallet/clientconfig`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `AllowInsecureFilePermissions` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `Client` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `Client.ClientAssertionAudience` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `Client.ClientID` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `Client.JWKS` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `Client.JWKSURI` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `Client.TokenEndpointAuthMethod` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `Client.TokenEndpointAuthSigningAlg` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `Document` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `Document.Client` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `Document.Clients` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `Document.Entries` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `ErrAmbiguousClient` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `ErrAmbiguousSigningKey` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `ErrClientNotFound` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `ErrDuplicateClientID` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `ErrInsecureFilePermissions` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `ErrInvalidDocument` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `ErrJWKSConflict` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `ErrJWKSURIUnsupported` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `ErrKeyMismatch` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `ErrNoClientEntries` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `ErrPrivateKeyInJWKS` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `ErrSigningAlgMismatch` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `ErrSigningKeyNotFound` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `ErrUnsupportedAuthMethod` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `ErrUnsupportedSigningAlg` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `ErrUnusedSigningKey` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `Load` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `LoadDocument` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `Option` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `Parse` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `WithAssertionAudience` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `WithClientID` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `WithKeyEntry` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `WithKeyID` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |
| `WithPrivateJWKFile` | 登録読込 API は廃止。ホストが登録・鍵権限・AS/audience を検証し oid4vci.PrivateKeyJWTConfig を渡す。CLI の loader はサンプル内。 |

### `github.com/trustknots/vcknots/wallet/common`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `ComponentError` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `ComponentError.Component` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `ComponentError.Err` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `ComponentError.Error` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `ComponentError.Op` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `ComponentError.Unwrap` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `ErrCancelled` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `ErrInternalError` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `ErrInvalidInput` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `ErrNotImplemented` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `ErrTimeout` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `GetRootCause` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `IsErrorType` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `IsLoopbackHost` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `NewComponentError` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `ParseURIField` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `URIField` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `URIField.MarshalJSON` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `URIField.String` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `URIField.UnmarshalJSON` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |
| `WrapError` | 汎用 helper・error API は廃止。URI 処理はホスト。現行 wallet/domain/key sentinel と原因を errors.Is/As で検査。 |

### `github.com/trustknots/vcknots/wallet/common/jose`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `ConvertDERToRaw` | JOSE 便利 API は廃止。key.Store が署名と形式、format が proof 検証を担当。ホスト固有の JOSE 処理はホストで管理。 |
| `EqualPublicKey` | JOSE 便利 API は廃止。key.Store が署名と形式、format が proof 検証を担当。ホスト固有の JOSE 処理はホストで管理。 |
| `GetKeySizeForAlgorithm` | JOSE 便利 API は廃止。key.Store が署名と形式、format が proof 検証を担当。ホスト固有の JOSE 処理はホストで管理。 |
| `JWKSigner` | JOSE 便利 API は廃止。key.Store が署名と形式、format が proof 検証を担当。ホスト固有の JOSE 処理はホストで管理。 |
| `JWKSigner.Algs` | JOSE 便利 API は廃止。key.Store が署名と形式、format が proof 検証を担当。ホスト固有の JOSE 処理はホストで管理。 |
| `JWKSigner.Public` | JOSE 便利 API は廃止。key.Store が署名と形式、format が proof 検証を担当。ホスト固有の JOSE 処理はホストで管理。 |
| `JWKSigner.SignPayload` | JOSE 便利 API は廃止。key.Store が署名と形式、format が proof 検証を担当。ホスト固有の JOSE 処理はホストで管理。 |
| `NewHashFromAlgorithm` | JOSE 便利 API は廃止。key.Store が署名と形式、format が proof 検証を担当。ホスト固有の JOSE 処理はホストで管理。 |
| `NewJWKSigner` | JOSE 便利 API は廃止。key.Store が署名と形式、format が proof 検証を担当。ホスト固有の JOSE 処理はホストで管理。 |
| `ParseAlgorithm` | JOSE 便利 API は廃止。key.Store が署名と形式、format が proof 検証を担当。ホスト固有の JOSE 処理はホストで管理。 |
| `ReconstructJWT` | JOSE 便利 API は廃止。key.Store が署名と形式、format が proof 検証を担当。ホスト固有の JOSE 処理はホストで管理。 |

### `github.com/trustknots/vcknots/wallet/common/x509`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `CheckIfCertsRevoked` | 単独の失効検査 helper は廃止。trust/resolve/x509 と protocol/oid4vp/clientid を独立した RootsOfTrust で構成。万能な代替はなし。 |

### `github.com/trustknots/vcknots/wallet/credential`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `Credential` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `Credential.Claims` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `Credential.Description` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `Credential.ID` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `Credential.Issuer` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `Credential.Name` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `Credential.Proof` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `Credential.SDJwt` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `Credential.Subject` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `Credential.Types` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `Credential.ValidPeriod` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `CredentialClaim` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `CredentialPresentation` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `CredentialPresentation.Credentials` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `CredentialPresentation.Holder` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `CredentialPresentation.ID` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `CredentialPresentation.Nonce` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `CredentialPresentation.Proof` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `CredentialPresentation.Types` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `CredentialProof` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `CredentialProof.Algorithm` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `CredentialProof.Payload` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `CredentialProof.Signature` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `CredentialValidPeriod` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `CredentialValidPeriod.From` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `CredentialValidPeriod.To` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `JwtVc` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `MockFormat` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `SDJwtCredentialMetadata` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `SDJwtCredentialMetadata.Disclosures` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `SDJwtCredentialMetadata.SD` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `SDJwtCredentialMetadata.SDAlg` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `SDJwtDisclosure` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `SDJwtDisclosure.Digest` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `SDJwtDisclosure.EncodedValue` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `SDJwtDisclosure.IsArrayElement` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `SDJwtDisclosure.Name` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `SDJwtDisclosure.Value` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `SDJwtVC` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `SupportedSerializationFlavor` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |
| `SupportedSerializationFlavor.OID4VPFormatIdentifier` | 可変モデル・format 列挙は廃止。credential.ParsedCredential、Credential、Record と wallet.Format で再構成し、raw を検証して受け入れる。 |

### `github.com/trustknots/vcknots/wallet/credstore`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `CredStore` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredStoreDispatcher` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredStoreDispatcher.GetCredentialEntries` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredStoreDispatcher.GetCredentialEntry` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredStoreDispatcher.SaveCredentialEntry` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredentialEntry` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `NewCredStoreDispatcher` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `SupportedCredStoreTypes` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `WithDefaultConfig` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `WithPlugin` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |

### `github.com/trustknots/vcknots/wallet/credstore/plugins/local`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `Local` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `LocalCredentialStorage` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `LocalCredentialStorage.GetCredentialEntries` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `LocalCredentialStorage.GetCredentialEntry` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `LocalCredentialStorage.SaveCredentialEntry` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `NewLocalCredentialStorage` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |

### `github.com/trustknots/vcknots/wallet/credstore/types`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `CredStore` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredStore.GetCredentialEntries` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredStore.GetCredentialEntry` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredStore.SaveCredentialEntry` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredStoreError` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredStoreError.Err` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredStoreError.Error` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredStoreError.ID` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredStoreError.Location` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredStoreError.Op` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredStoreError.Unwrap` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredentialEntry` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredentialEntry.Id` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredentialEntry.MimeType` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredentialEntry.Raw` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredentialEntry.ReceivedAt` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredentialEntry.SerializationFlavor` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `CredentialEntry.Serialize` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `ErrCredentialExists` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `ErrCredentialNotFound` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `ErrDeserializationFailed` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `ErrInvalidCredentialEntry` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `ErrInvalidCredentialID` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `ErrInvalidLocation` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `ErrInvalidMimeType` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `ErrNilPlugin` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `ErrPluginNotFound` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `ErrRetrievalFailed` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `ErrSerializationFailed` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `ErrStorageCorrupted` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `ErrStorageFailed` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `GetCredentialEntriesResult` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `GetCredentialEntriesResult.Entries` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `GetCredentialEntriesResult.TotalCount` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `NewCredStoreError` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `ParseCredentialEntry` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |
| `SupportedCredStoreTypes` | dispatcher・旧保存形式は廃止。wallet.Repository と storage/mem または storage/bolt を使い Credentials.Import で受け入れる。旧 DB・entry ID の変換ではない。 |

### `github.com/trustknots/vcknots/wallet/env`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `DEBUG` | プロセス全体の switch は廃止。ローカル利用時の oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP と slog.Logger を明示。HAIP は HTTP を拒否。 |
| `EnvKey` | プロセス全体の switch は廃止。ローカル利用時の oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP と slog.Logger を明示。HAIP は HTTP を拒否。 |
| `EnvKey.String` | プロセス全体の switch は廃止。ローカル利用時の oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP と slog.Logger を明示。HAIP は HTTP を拒否。 |
| `GetEnv` | プロセス全体の switch は廃止。ローカル利用時の oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP と slog.Logger を明示。HAIP は HTTP を拒否。 |
| `HTTP_ALLOWED` | プロセス全体の switch は廃止。ローカル利用時の oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP と slog.Logger を明示。HAIP は HTTP を拒否。 |
| `IsDebugMode` | プロセス全体の switch は廃止。ローカル利用時の oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP と slog.Logger を明示。HAIP は HTTP を拒否。 |
| `IsHTTPAllowed` | プロセス全体の switch は廃止。ローカル利用時の oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP と slog.Logger を明示。HAIP は HTTP を拒否。 |
| `SetDebugMode` | プロセス全体の switch は廃止。ローカル利用時の oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP と slog.Logger を明示。HAIP は HTTP を拒否。 |
| `SetHTTPAllowed` | プロセス全体の switch は廃止。ローカル利用時の oid4vci.Options.AllowHTTP / oid4vp.Options.AllowHTTP と slog.Logger を明示。HAIP は HTTP を拒否。 |

### `github.com/trustknots/vcknots/wallet/idprof`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `IDProfileStore` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfile` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileDispatcher` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileDispatcher.Create` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileDispatcher.DeleteProfile` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileDispatcher.GetProfile` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileDispatcher.GetStoreType` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileDispatcher.GetSupportedTypes` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileDispatcher.ListProfiles` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileDispatcher.RegisterPlugin` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileDispatcher.Resolve` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileDispatcher.SaveProfile` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileDispatcher.Update` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileDispatcher.Validate` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfiler` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `NewIdentityProfileDispatcher` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `WithDefaultConfig` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `WithStore` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |

### `github.com/trustknots/vcknots/wallet/idprof/plugins/did`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `DIDKeyPlugin` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDKeyPlugin.Create` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDKeyPlugin.Resolve` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDKeyPlugin.Update` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDKeyPlugin.Validate` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDKeyProfile` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDKeyProfile.DIDProfile` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDKeyProfile.ToDIDProfile` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDKeyProfileCreateOptions` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDKeyProfileCreateOptions.DIDProfileCreateOptions` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDKeyProfileCreateOptions.PublicKey` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDMethod` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDMethodKey` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDMethodPlugin` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDMethodPlugin.Create` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDMethodPlugin.Resolve` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDMethodPlugin.Update` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDMethodPlugin.Validate` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDPlugin` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDPlugin.Create` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDPlugin.GetTypeID` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDPlugin.RegisterMethodPlugin` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDPlugin.Resolve` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDPlugin.Update` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDPlugin.Validate` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDProfile` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDProfile.IdentityProfile` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDProfile.Method` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDProfileCreateOptions` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DIDProfileCreateOptions.Method` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IDProfileTypeID` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `MaxLenUvarint63` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `MaxValueUvarint63` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `NewDIDKeyProfile` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `NewDIDPlugin` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `NewDIDProfile` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `P256Pub` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `WithMethod` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `WithPublicKey` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |

### `github.com/trustknots/vcknots/wallet/idprof/plugins/jwks`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `IDProfileTypeID` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `JWKSPlugin` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `JWKSPlugin.Create` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `JWKSPlugin.GetTypeID` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `JWKSPlugin.Resolve` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `JWKSPlugin.Update` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `JWKSPlugin.Validate` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `JWKSProfileCreateOptions` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `JWKSProfileCreateOptions.Keys` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `JWKSProfileCreateOptions.URL` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `JWKSProfileUpdateOptions` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `JWKSProfileUpdateOptions.Keys` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `JWKSProfileUpdateOptions.URL` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `NewJWKSPlugin` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `NewJWKSPluginWithClient` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |

### `github.com/trustknots/vcknots/wallet/idprof/store`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `IDProfileStore` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IDProfileStore.Delete` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IDProfileStore.Get` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IDProfileStore.List` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IDProfileStore.Save` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IDProfileStore.TypeID` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |

### `github.com/trustknots/vcknots/wallet/idprof/store/bbolt`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `BBoltStore` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `BBoltStore.Close` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `BBoltStore.Delete` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `BBoltStore.Get` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `BBoltStore.List` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `BBoltStore.Save` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `BBoltStore.TypeID` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DefaultBucketName` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `DefaultDBName` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `NewBBoltStore` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `NewBBoltStoreWithBucket` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |

### `github.com/trustknots/vcknots/wallet/idprof/store/local`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `IDProfileLocalStore` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IDProfileLocalStore.Delete` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IDProfileLocalStore.Get` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IDProfileLocalStore.List` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IDProfileLocalStore.Save` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IDProfileLocalStore.TypeID` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `NewIDProfileLocalStore` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |

### `github.com/trustknots/vcknots/wallet/idprof/types`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `CreateConfig` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `CreateConfig.Get` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `CreateConfig.Has` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `CreateConfig.Set` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `CreateOption` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `ErrInvalidConfig` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `ErrInvalidKeys` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `ErrInvalidProfileID` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `ErrNilPlugin` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `ErrPluginNotFound` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `ErrProfileExists` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `ErrProfileNotFound` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `ErrProfileValidation` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `ErrResolutionFailed` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `ErrUnsupportedTypeID` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `ErrUpdateFailed` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfile` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfile.ID` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfile.Keys` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfile.TypeID` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileError` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileError.Err` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileError.Error` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileError.ID` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileError.Op` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileError.TypeID` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfileError.Unwrap` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfiler` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfiler.Create` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfiler.GetTypeID` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfiler.Resolve` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfiler.Update` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `IdentityProfiler.Validate` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `NewCreateConfig` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `NewIdentityProfileError` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `NewUpdateConfig` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `UpdateConfig` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `UpdateConfig.Get` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `UpdateConfig.Has` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `UpdateConfig.Set` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |
| `UpdateOption` | identity-profile の CRUD・plugin・store は廃止。identity と鍵の管理はホスト。trust/resolve/did・設定済みホストリゾルバーは鍵解決であり CRUD の代替ではない。 |

### `github.com/trustknots/vcknots/wallet/internal/testutil/mockserver`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `BoolPtr` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `CORSHandler` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `DefaultJWKSConfig` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `DefaultOID4VCIIssuerConfig` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `DefaultOID4VPPresenterConfig` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `DefaultOID4VPVerifierConfig` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `ErrorResponse` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `GenerateKeyPair` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JSONResponse` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWKSConfig` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWKSConfig.CustomJWKS` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWKSConfig.ErrorResponses` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWKSConfig.KeyPairs` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWKSServer` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWKSServer.AddKeyPair` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWKSServer.ClearErrorResponse` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWKSServer.Close` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWKSServer.GetKeyPairs` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWKSServer.Host` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWKSServer.JWKSEndpoint` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWKSServer.SetCustomJWKS` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWKSServer.SetErrorResponse` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWKSServer.URL` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWTBuilder` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWTBuilder.CreateSignedJWT` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `JWTBuilder.CreateSignedJWTWithDuration` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `KeyPair` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `KeyPair.CreateJWK` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `KeyPair.CreateJWKS` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `KeyPair.CreatePublicJWK` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `KeyPair.KeyID` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `KeyPair.PrivateKey` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `KeyPair.PublicKey` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `LoggingHandler` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `MockServer` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `MockServer.ClearErrorResponse` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `MockServer.Close` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `MockServer.HandleFunc` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `MockServer.HandleFuncWithErrorCheck` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `MockServer.Host` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `MockServer.SetErrorResponse` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `MockServer.SetJSONResponse` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `MockServer.SetTextResponse` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `MockServer.URL` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `MustGenerateKeyPair` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `MustNewJWTBuilder` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `NewJWKSServer` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `NewJWTBuilder` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `NewMockServer` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `NewOID4VCIIssuerServer` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `NewOID4VPPresenterServer` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `NewOID4VPVerifierServer` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerConfig` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerConfig.ClientAssertionAudience` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerConfig.ClientAuthPublicKey` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerConfig.CredentialConfigurations` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerConfig.CredentialIssuerOverride` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerConfig.CustomCredentials` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerConfig.EmptyAuthorizationServers` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerConfig.ExpectedClientID` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerConfig.IssuerID` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerConfig.KeyPair` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerConfig.OmitAuthorizationServers` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerConfig.PreAuthorizedGrantAnonymous` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerConfig.RequireClientAssertion` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerConfig.TokenEndpointAuthMethodsSupported` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerConfig.TokenEndpointAuthSigningAlgs` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerConfig.TokenResponse` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerServer` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerServer.Close` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerServer.CreateCredentialJWT` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerServer.GetKeyPair` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerServer.Host` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerServer.SetCustomCredential` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerServer.TokenRequests` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VCIIssuerServer.URL` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VPPresenterConfig` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VPPresenterConfig.AcceptAllPresentations` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VPPresenterConfig.CustomResponses` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VPPresenterServer` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VPPresenterServer.Close` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VPPresenterServer.URL` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VPVerifierConfig` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VPVerifierConfig.CustomMetadata` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VPVerifierConfig.KeyPair` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VPVerifierConfig.VerifierID` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VPVerifierServer` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VPVerifierServer.Close` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VPVerifierServer.CreateSignedJWT` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VPVerifierServer.GetKeyPair` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VPVerifierServer.Host` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |
| `OID4VPVerifierServer.URL` | internal test helper は廃止し、本番 API の代替はなし。httptest fixture を使う。公開 repotest/keytest はホスト契約を検査する。 |

### `github.com/trustknots/vcknots/wallet/keystore`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `CreateKeyPairOptions` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `CreateKeyPairOptions.Algorithm` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `ErrInvalidKeyEntry` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `ErrInvalidKeyID` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `ErrInvalidOptions` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `ErrInvalidPrivateKey` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `ErrInvalidPublicKey` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `ErrInvalidSignature` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `ErrKeyDeletionFailed` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `ErrKeyExists` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `ErrKeyGenerationFailed` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `ErrKeyNotFound` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `ErrNilPlugin` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `ErrPluginNotFound` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `ErrSigningFailed` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `ErrStorageFailed` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `ErrUnsupportedAlgorithm` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `KeyEntry` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `KeyEntry.ID` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `KeyEntry.PublicKey` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `KeyEntry.Sign` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `KeyStorageComponent` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `KeyStorageComponent.DeleteKeyEntry` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `KeyStorageComponent.GenerateKeyPair` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `KeyStorageComponent.GetKeyEntries` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `KeyStorageComponent.GetKeyEntry` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `KeyStoreError` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `KeyStoreError.Algorithm` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `KeyStoreError.Err` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `KeyStoreError.Error` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `KeyStoreError.KeyID` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `KeyStoreError.Op` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `KeyStoreError.Unwrap` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `NewKeyEntryFromJWK` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `NewKeyEntryFromJWKBytes` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `NewKeyStoreError` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `jwkKeyEntry.ID` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `jwkKeyEntry.PublicKey` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |
| `jwkKeyEntry.Sign` | 旧 key-entry wrapper・error API は廃止。key.Store、key.Ref、key.Spec、key.PublicKey と key sentinel を使う。keystore/soft はソフトウェアアダプターで、永続化はホスト。 |

### `github.com/trustknots/vcknots/wallet/presenter`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `NewPresentationDispatcher` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `Oid4vp` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresentationDispatcher` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresentationDispatcher.ParseRequestURI` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresentationDispatcher.Present` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresentationDispatcher.SendAuthorizationErrorResponse` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresentationRequest` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `Presenter` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `SupportedPresentationProtocol` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `WithDefaultConfig` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `WithPlugin` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |

### `github.com/trustknots/vcknots/wallet/presenter/plugins/oid4vp`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `AccessDeniedError` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `AuthorizationCodeGrantType` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `AuthorizationRequestError` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `AuthorizationRequestError.Code` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `AuthorizationRequestError.Err` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `AuthorizationRequestError.Error` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `AuthorizationRequestError.Unwrap` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `ClaimQuery` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `ClaimQuery.ID` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `ClaimQuery.Path` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialPresentationRequest` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialPresentationRequest.CheckTransactionDataFor` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialPresentationRequest.ClientMetadata` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialPresentationRequest.DcqlQuery` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialPresentationRequest.OAuthAuthzRequest` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialPresentationRequest.ResponseURI` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialPresentationRequest.TransactionData` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialPresentationRequest.TransactionDataHashAlg` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialPresentationRequest.TransactionDataHashesAlg` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialPresentationRequest.VerifierInfo` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialPresentationRequestBuilder` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialPresentationRequestBuilder.Build` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialPresentationRequestBuilder.WithQueryParams` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialPresentationRequestBuilder.WithRequestObject` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialPresentationRequestBuilder.WithRequestObjectURI` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialQuery` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialQuery.ClaimSets` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialQuery.Claims` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialQuery.Format` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialQuery.ID` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialQuery.Matches` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialQuery.Meta` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialQuery.Multiple` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialQuery.RequireCryptographicHolderBinding` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialQuery.RequiresCryptographicHolderBinding` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialSetQuery` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialSetQuery.Options` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `CredentialSetQuery.Required` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `DcqlQuery` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `DcqlQuery.CredentialSets` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `DcqlQuery.Credentials` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `DcqlQuery.SelectCredentialQuery` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `GrantTypes` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `InvalidRequestError` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `InvalidScopeError` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `InvalidTransactionDataError` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `NewRequestBuilder` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthorizationResponse` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthorizationResponse.Code` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthorizationResponse.State` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzError` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzErrorResponse` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzErrorResponse.Error` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzErrorResponse.ErrorDescription` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzErrorResponse.ErrorURI` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzErrorResponse.State` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzReqResponseMode` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzReqResponseModeDirectPost` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzReqResponseModeFragment` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzReqResponseModeQuery` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzRequest` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzRequest.ClientID` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzRequest.Nonce` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzRequest.RedirectURI` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzRequest.ResponseMode` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzRequest.ResponseType` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OAuthAuthzRequest.State` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OID4VPClientID` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OID4VPClientIDPrefix` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OID4VPClientIDPrefixDID` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OID4VPClientIDPrefixOIDFederation` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OID4VPClientIDPrefixOriginal` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OID4VPClientIDPrefixRedirectURI` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OID4VPClientIDPrefixVerifierAttestation` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OID4VPClientIDPrefixX509Hash` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `OID4VPClientIDPrefixX509SanDNS` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `Oid4vpPresenter` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `Oid4vpPresenter.InsecureSkipX509Verify` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `Oid4vpPresenter.ParsePresentationRequest` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `Oid4vpPresenter.Present` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `Oid4vpPresenter.RegisterTransactionDataType` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `Oid4vpPresenter.SendAuthorizationErrorResponse` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `Oid4vpPresenter.SupportedTransactionDataTypes` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `Oid4vpPresenter.X509TrustChainRoots` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `RefreshTokenGrantType` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `RequestURIMethod` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `RequestURIMethodGET` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `RequestURIMethodPOST` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `ServerError` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `TemporarilyUnavailableError` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `TransactionDataValidator` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `UnauthorizedClientError` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `UnsupportedResponseTypeError` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VPFormatsNotSupportedError` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.AuthorizationEncryptedResponseAlg` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.AuthorizationEncryptedResponseEnc` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.ClientName` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.ClientURI` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.Contacts` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.GrantTypes` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.Jwks` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.JwksURI` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.LogoURI` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.PolicyURI` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.RedirectURIs` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.ResponseTypes` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.Scope` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.SoftwareID` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.SoftwareVersion` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.ToSURI` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `VerifierMetadata.TokenEndpointAuthMethod` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `requestBuilder.Build` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `requestBuilder.WithQueryParams` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `requestBuilder.WithRequestObject` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |
| `requestBuilder.WithRequestObjectURI` | 旧 wire・builder API は廃止。protocol/oid4vp が現行要求を解析・認証し、presentation.Query/Session が選択・同意を管理。非対応 draft・mode・grant alias は自動変換しない。 |

### `github.com/trustknots/vcknots/wallet/presenter/types`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `ErrAuthenticationFailed` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `ErrInvalidEndpoint` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `ErrInvalidPresentation` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `ErrInvalidResponse` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `ErrNetworkFailed` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `ErrNilPlugin` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `ErrPluginNotFound` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `ErrPresentationFailed` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `ErrTimeoutExpired` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `ErrUnsupportedProtocol` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `NewPresenterError` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `Oid4vp` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresentationRequest` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresentationRequest.AuthorizationEncryptedRespAlg` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresentationRequest.AuthorizationEncryptedRespEnc` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresentationRequest.ClientMetadata` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresentationRequest.CredentialQueryID` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresentationRequest.State` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `Presenter` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `Presenter.Present` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresenterError` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresenterError.Endpoint` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresenterError.Err` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresenterError.Error` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresenterError.Op` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresenterError.Protocol` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `PresenterError.Unwrap` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |
| `SupportedPresentationProtocol` | dispatcher・旧 protocol 抽象は廃止。protocol/oid4vp.Client に認証を設定し、Session と Exchange.Send を使う。error は現行 presentation/oid4vp を参照。 |

### `github.com/trustknots/vcknots/wallet/receiver`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `AuthorizationCode` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ClientCredentials` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ClientSecretBasic` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ClientSecretJwt` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ClientSecretPost` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Code` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfiguration` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfigurationDisplay` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfigurationDisplayBackgroundImage` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialDefinition` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialDefinitionCredentialSubject` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialDefinitionDisplay` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuanceAccessToken` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuerMetadata` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuerMetadataDisplay` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `DisplayLogo` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Fragment` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `JwtBearer` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `NewReceivingDispatcher` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `None` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `OAuthGrantType` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `OAuthResponseMode` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `OAuthResponseType` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Oid4vci` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Password` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `PkceCodeChallengeMethod` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Plain` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `PrivateKeyJwt` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ProofType` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Query` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ReceivingDispatcher` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ReceivingDispatcher.FetchAccessToken` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ReceivingDispatcher.FetchAuthorizationServerMetadata` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ReceivingDispatcher.FetchIssuerMetadata` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ReceivingDispatcher.FetchNonce` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ReceivingDispatcher.ReceiveCredential` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `RefreshToken` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `S256` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Saml2Bearer` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `SelfSignedTlsClientAuth` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `SupportedReceivingTypes` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `TlsClientAuth` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Token` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `TokenEndpointAuthMethod` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `WithDefaultConfig` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `WithPlugin` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |

### `github.com/trustknots/vcknots/wallet/receiver/plugins/mock`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `MockReceiver` | mock receiver は廃止。ローカルの protocol fixture を使う。本番用 mock adapter はなし。 |
| `MockReceiver.BasePath` | mock receiver は廃止。ローカルの protocol fixture を使う。本番用 mock adapter はなし。 |
| `MockReceiver.FetchAccessToken` | mock receiver は廃止。ローカルの protocol fixture を使う。本番用 mock adapter はなし。 |
| `MockReceiver.FetchAuthorizationServerMetadata` | mock receiver は廃止。ローカルの protocol fixture を使う。本番用 mock adapter はなし。 |
| `MockReceiver.FetchIssuerMetadata` | mock receiver は廃止。ローカルの protocol fixture を使う。本番用 mock adapter はなし。 |
| `MockReceiver.FetchNonce` | mock receiver は廃止。ローカルの protocol fixture を使う。本番用 mock adapter はなし。 |
| `MockReceiver.ReceiveCredential` | mock receiver は廃止。ローカルの protocol fixture を使う。本番用 mock adapter はなし。 |
| `NewMockReceiver` | mock receiver は廃止。ローカルの protocol fixture を使う。本番用 mock adapter はなし。 |

### `github.com/trustknots/vcknots/wallet/receiver/plugins/oid4vci`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `OID4VCICredentialFormatToSerializationFlavor` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Oid4vciReceiver` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Oid4vciReceiver.FetchAccessToken` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Oid4vciReceiver.FetchAuthorizationServerMetadata` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Oid4vciReceiver.FetchIssuerMetadata` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Oid4vciReceiver.FetchNonce` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Oid4vciReceiver.ReceiveCredential` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |

### `github.com/trustknots/vcknots/wallet/receiver/types`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `AuthorizationCode` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationDetailTypeOpenIDCredential` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.AuthorizationEndpoint` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.CodeChallengeMethodsSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.GrantTypesSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.IntrospectionEndpoint` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.IntrospectionEndpointAuthMethodsSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.IntrospectionEndpointAuthSigningAlgValuesSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.Issuer` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.JwksUri` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.OpPolicyUri` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.OpTosUri` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.PreAuthorizedGrantAnonymousAccessSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.RegistrationEndpoint` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.ResponseModesSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.ResponseTypesSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.RevocationEndpoint` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.RevocationEndpointAuthMethodsSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.RevocationEndpointAuthSigningAlgValuesSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.ScopesSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.ServiceDocumentation` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.TokenEndpoint` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.TokenEndpointAuthMethodsSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.TokenEndpointAuthSigningAlgValuesSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `AuthorizationServerMetadata.UiLocalesSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ClientAssertionTypeJWTBearer` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ClientCredentials` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ClientSecretBasic` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ClientSecretJwt` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ClientSecretPost` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Code` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfiguration` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfiguration.CredentialDefinition` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfiguration.CredentialSigningAlgValuesSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfiguration.CryptographicBindingMethodsSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfiguration.Display` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfiguration.Format` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfiguration.ProofTypesSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfigurationDisplay` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfigurationDisplay.BackgroundColor` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfigurationDisplay.BackgroundImage` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfigurationDisplay.Description` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfigurationDisplay.Locale` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfigurationDisplay.Logo` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfigurationDisplay.Name` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfigurationDisplay.TextColor` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfigurationDisplayBackgroundImage` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialConfigurationDisplayBackgroundImage.Uri` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialDefinition` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialDefinition.CredentialSubject` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialDefinition.Type` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialDefinitionCredentialSubject` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialDefinitionCredentialSubject.Display` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialDefinitionCredentialSubject.Mandatory` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialDefinitionCredentialSubject.ValueType` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialDefinitionCredentialSubject.Values` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialDefinitionDisplay` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialDefinitionDisplay.Locale` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialDefinitionDisplay.Name` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuanceAccessToken` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuanceAccessToken.AuthorizationDetails` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuanceAccessToken.CNonce` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuanceAccessToken.CNonceExpiresIn` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuanceAccessToken.ExpiresIn` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuanceAccessToken.RefreshToken` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuanceAccessToken.Token` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuanceAccessToken.TokenType` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuanceAuthorizationDetail` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuanceAuthorizationDetail.CredentialIdentifiers` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuanceAuthorizationDetail.Type` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuerMetadata` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuerMetadata.AuthorizationServers` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuerMetadata.CredentialConfigurationSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuerMetadata.CredentialEndpoint` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuerMetadata.CredentialIssuer` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuerMetadata.Display` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuerMetadata.NonceEndpoint` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuerMetadataDisplay` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuerMetadataDisplay.Locale` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuerMetadataDisplay.Logo` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuerMetadataDisplay.MdbBio` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialIssuerMetadataDisplay.Name` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialRequestOptions` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `CredentialRequestOptions.DPoPProofJWT` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `DPoPNonceError` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `DPoPNonceError.Err` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `DPoPNonceError.Error` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `DPoPNonceError.Is` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `DPoPNonceError.Nonce` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `DPoPNonceError.Unwrap` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `DPoPNonceFromError` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `DisplayLogo` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `DisplayLogo.AltText` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `DisplayLogo.Uri` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ErrAuthorizationFailed` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ErrCredentialRequestFailed` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ErrInvalidCredentialResponse` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ErrInvalidMetadata` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ErrInvalidProofType` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ErrInvalidTokenResponse` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ErrNetworkFailed` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ErrNilPlugin` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ErrPluginNotFound` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ErrProofGenerationFailed` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ErrTimeoutExpired` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ErrTokenRequestFailed` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ErrUnsupportedProtocol` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ErrUseDPoPNonce` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Fragment` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `JwtBearer` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Mock` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `NewDPoPNonceError` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `NewReceiverError` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `NewTokenRequestConfig` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `None` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `OAuthGrantType` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `OAuthResponseMode` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `OAuthResponseType` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Oid4vci` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Password` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `PkceCodeChallengeMethod` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Plain` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `PrivateKeyJwt` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ProofType` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ProofType.ProofSigningAlgValuesSupported` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Query` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Receiver` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Receiver.FetchAccessToken` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Receiver.FetchAuthorizationServerMetadata` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Receiver.FetchIssuerMetadata` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Receiver.FetchNonce` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Receiver.ReceiveCredential` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ReceiverError` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ReceiverError.Endpoint` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ReceiverError.Err` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ReceiverError.Error` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ReceiverError.Op` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ReceiverError.Protocol` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ReceiverError.Unwrap` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `RefreshToken` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `ResolveTokenEndpointURL` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `S256` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Saml2Bearer` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `SelfSignedTlsClientAuth` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `SignatureAlgorithm` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `SignatureAlgorithm.UnmarshalJSON` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `SupportedReceivingTypes` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `TlsClientAuth` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `Token` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `TokenEndpointAuthMethod` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `TokenRequestConfig` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `TokenRequestConfig.ClientAssertion` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `TokenRequestConfig.ClientID` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `TokenRequestConfig.DPoPProof` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `TokenRequestOption` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `WithClientAssertion` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `WithClientID` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |
| `WithDPoPProof` | 旧 receiver・wire alias は廃止。protocol/oid4vci.Client と Flow が discovery・grant・認証・nonce 再試行・要求を担当。検証済み offer/Flow.Offer から再構成し、draft metadata や汎用 grant/auth mode は互換変換しない。 |

### `github.com/trustknots/vcknots/wallet/serializer`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `NewSerializationDispatcher` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `SerializationDispatcher` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `SerializationDispatcher.DeserializeCredential` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `SerializationDispatcher.DeserializePresentation` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `SerializationDispatcher.GetDefaultOption` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `SerializationDispatcher.GetSupportedFormats` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `SerializationDispatcher.RegisterPlugin` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `SerializationDispatcher.SerializeCredential` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `SerializationDispatcher.SerializePresentation` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `WithDefaultConfig` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `WithPlugin` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |

### `github.com/trustknots/vcknots/wallet/serializer/plugins/jwtvc`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `JwtVcPresentationOptions` | 旧 serializer API は廃止。format/jwtvc.Format と検証済み受け入れ、presentation.Session の選択を使う。format が承認済み提示を作る。 |
| `JwtVcPresentationOptions.Audience` | 旧 serializer API は廃止。format/jwtvc.Format と検証済み受け入れ、presentation.Session の選択を使う。format が承認済み提示を作る。 |
| `JwtVcPresentationOptions.IsSerializePresentationOptions` | 旧 serializer API は廃止。format/jwtvc.Format と検証済み受け入れ、presentation.Session の選択を使う。format が承認済み提示を作る。 |
| `JwtVcPresentationOptions.Nonce` | 旧 serializer API は廃止。format/jwtvc.Format と検証済み受け入れ、presentation.Session の選択を使う。format が承認済み提示を作る。 |
| `JwtVcPresentationOptions.SetAudience` | 旧 serializer API は廃止。format/jwtvc.Format と検証済み受け入れ、presentation.Session の選択を使う。format が承認済み提示を作る。 |
| `JwtVcPresentationOptions.SetClaimsQuery` | 旧 serializer API は廃止。format/jwtvc.Format と検証済み受け入れ、presentation.Session の選択を使う。format が承認済み提示を作る。 |
| `JwtVcPresentationOptions.SetNonce` | 旧 serializer API は廃止。format/jwtvc.Format と検証済み受け入れ、presentation.Session の選択を使う。format が承認済み提示を作る。 |
| `JwtVcSerializer` | 旧 serializer API は廃止。format/jwtvc.Format と検証済み受け入れ、presentation.Session の選択を使う。format が承認済み提示を作る。 |
| `JwtVcSerializer.DeserializeCredential` | 旧 serializer API は廃止。format/jwtvc.Format と検証済み受け入れ、presentation.Session の選択を使う。format が承認済み提示を作る。 |
| `JwtVcSerializer.DeserializePresentation` | 旧 serializer API は廃止。format/jwtvc.Format と検証済み受け入れ、presentation.Session の選択を使う。format が承認済み提示を作る。 |
| `JwtVcSerializer.GetDefaultOption` | 旧 serializer API は廃止。format/jwtvc.Format と検証済み受け入れ、presentation.Session の選択を使う。format が承認済み提示を作る。 |
| `JwtVcSerializer.SerializeCredential` | 旧 serializer API は廃止。format/jwtvc.Format と検証済み受け入れ、presentation.Session の選択を使う。format が承認済み提示を作る。 |
| `JwtVcSerializer.SerializePresentation` | 旧 serializer API は廃止。format/jwtvc.Format と検証済み受け入れ、presentation.Session の選択を使う。format が承認済み提示を作る。 |
| `NewJwtVcSerializer` | 旧 serializer API は廃止。format/jwtvc.Format と検証済み受け入れ、presentation.Session の選択を使う。format が承認済み提示を作る。 |

### `github.com/trustknots/vcknots/wallet/serializer/plugins/sdjwtvc`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `CombinedFormatForPresentation` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `CombinedFormatForPresentation.Disclosures` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `CombinedFormatForPresentation.KeyBindingJWT` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `CombinedFormatForPresentation.SDJWT` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `CombinedFormatForPresentation.Serialize` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `KeyBindingJWT` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `KeyBindingJWT.Aud` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `KeyBindingJWT.Iat` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `KeyBindingJWT.Nonce` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `KeyBindingJWT.SdHash` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `KeyBindingJWT.TransactionDataHashes` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `KeyBindingJWT.TransactionDataHashesAlg` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `NewSdJwtVcSerializer` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `ParseCombinedFormatForPresentation` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcPresentationOptions` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcPresentationOptions.Audience` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcPresentationOptions.ClaimsQuery` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcPresentationOptions.IsSerializePresentationOptions` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcPresentationOptions.Nonce` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcPresentationOptions.RequireKeyBinding` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcPresentationOptions.SelectedClaims` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcPresentationOptions.SetAudience` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcPresentationOptions.SetClaimsQuery` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcPresentationOptions.SetNonce` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcPresentationOptions.TransactionData` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcPresentationOptions.TransactionDataHashesAlg` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcSerializer` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcSerializer.DeserializeCredential` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcSerializer.DeserializePresentation` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcSerializer.GetDefaultOption` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcSerializer.SerializeCredential` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SdJwtVcSerializer.SerializePresentation` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |
| `SupportsTransactionDataHashesAlg` | 旧 serializer・combined-format helper は廃止。format/sdjwtvc と Session の承認済み開示を使う。束縛提示は現在の nonce/audience で KB-JWT を署名・検証し、過去の KB-JWT を受け入れ証拠にしない。 |

### `github.com/trustknots/vcknots/wallet/serializer/types`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `ClaimQuery` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `ClaimQuery.ID` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `ClaimQuery.Path` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `ClaimsQuery` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `ClaimsQuery.ClaimSets` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `ClaimsQuery.Claims` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `ErrClaimsNotSatisfiable` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `ErrDecodingFailed` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `ErrInvalidCredential` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `ErrInvalidJWT` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `ErrInvalidPresentation` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `ErrMissingProof` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `ErrNilPlugin` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `ErrPluginNotFound` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `ErrSigningFailed` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `ErrUnsupportedAlgorithm` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `ErrUnsupportedFormat` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `NewDecodingError` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `NewFormatError` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `NewInvalidCredentialError` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `NewInvalidJWTError` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `SerializePresentationOptions` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `SerializePresentationOptions.IsSerializePresentationOptions` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `SerializePresentationOptions.SetAudience` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `SerializePresentationOptions.SetClaimsQuery` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `SerializePresentationOptions.SetNonce` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `Serializer` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `Serializer.DeserializeCredential` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `Serializer.DeserializePresentation` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `Serializer.GetDefaultOption` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `Serializer.SerializeCredential` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |
| `Serializer.SerializePresentation` | serializer の dispatcher・設定・error は廃止。wallet.Format が解析・proof、presentation.Query・Selection・Session が開示を担当。検証抜きの互換 serialize API はなし。 |

### `github.com/trustknots/vcknots/wallet/verifier`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `NewVerificationDispatcher` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `VerificationDispatcher` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `VerificationDispatcher.GetSupportedAlgorithms` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `VerificationDispatcher.RegisterPlugin` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `VerificationDispatcher.Verify` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `WithDefaultConfig` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `WithPlugin` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |

### `github.com/trustknots/vcknots/wallet/verifier/plugins/es256`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `ES256Verifier` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `ES256Verifier.Verify` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `NewES256Verifier` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |

### `github.com/trustknots/vcknots/wallet/verifier/types`

| 旧 symbol | 現行 API または意図的な廃止 |
| --- | --- |
| `ErrExpiredCredential` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `ErrInvalidCredential` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `ErrInvalidPayload` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `ErrInvalidProof` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `ErrInvalidPublicKey` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `ErrInvalidSignature` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `ErrNilPlugin` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `ErrPluginNotFound` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `ErrUnsupportedAlgorithm` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `ErrVerificationFailed` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `NewVerificationError` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `VerificationComponent` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `VerificationComponent.Verify` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `VerificationError` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `VerificationError.Algorithm` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `VerificationError.Cause` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `VerificationError.Error` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `VerificationError.Message` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `VerificationError.Unwrap` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `Verifier` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
| `Verifier.Verify` | 旧 verification dispatcher・component は廃止。Format.VerifyProof と発行者鍵の証拠を Policy 下の受け入れに使う。credential error を使う。 |
