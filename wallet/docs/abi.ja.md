# Wallet ABI を使ってホストを接続する

[English](abi.md)

ABI は、C または WASI の byte transport 上の JSON で公開 Wallet 操作を提供します。正確な契約は[操作一覧](../abi/ops.md)、[操作 schema](../abi/schema/op)、[ポート schema](../abi/schema)、[固定例](../abi/testdata)を参照してください。操作名を推測したり、Go struct のフィールド順で変換したりせず、公開 registry を使います。

## 操作と返り値

各 binding は一つの OpTable と、最大一つの Wallet を持ちます。handle0 に `repository_version:2` を指定して `open` を呼びます。返された Wallet handle で `credentials.*`、`issuances.*`、`presentations.*`、`oid4vci.*`、`oid4vp.*` を使います。Issuance、Session、Flow、Exchange の返り値は独立した handle で、各操作は `issuance.*`、`session.*`、`flow.*`、`exchange.*` です。使い終わったら `release` します。Wallet を解放すると子 handle も無効になります。古い handle、別 binding の handle、型違いは `invalid_handle` です。

要求は `{"deadline_ms":1234,"input":{...}}` です。deadline_ms は省略可能な絶対 Unix 時刻のミリ秒値です。Go の `context.Context` はローカルに保持し、JSON には送りません。引数名は snake_case、object pointer は handle、期間は整数の interval_ns です。byte slice は schema に定めた表現を使います。応答は `{"output":[...],"error":{"codes":[...],"message":"..."}}` です。output は Go の error 以外の返り値と同じ順です。空配列は返り値なし、null は呼び出す前の dispatch 失敗を表します。成功時は error を省略します。

error があっても output を読んでください。ステータスイベント、再試行時刻、拒否専用 Exchange、確認済み Add version、終端の事実を伴う場合があります。issuances.receive_issued_batch の BatchResult は events、nullable な failed、grant_version、nullable な terminal を必須とします。保存結果不明の場合は信頼できる終端情報を作りません。保存済みで cleanup 済みの終端判断を再取得すると、transition 拒否を返し、イベントや通知は再送しません。

[error registry](../abi/errors.go) の codes は公開原因の順序を保持します。設定は config、不明な失敗は internal です。呼び出しのキャンセルは call_cancelled、期限超過は deadline_exceeded、利用者による鍵操作キャンセルは cancelled のままです。Repository のキャンセルは unavailable と context の原因も保持します。ポートの拒否は error envelope、HostFunc の transport error は binding 障害です。どちらもホストの書き込みや外部の鍵操作が rollback された証拠ではありません。

## ホストポートを登録する

| ポート | 責任 |
| --- | --- |
| `repository` | Repository 全体、共有 grant、終端判断、cleanup の ack、原子的 CAS、再利用しない version。全プラットフォームで必須。 |
| `keys` | key Store の transport。method は key_store.*。全プラットフォームで必須。鍵管理と署名形式はホストが担当。 |
| `http` | 要求・応答の制限と接続先・TLS のポリシー。WASI では必須、native では上書き用。 |
| `roots` | 用途ごとに独立して設定した信頼ルート。 |
| `type_metadata` | SD-JWT VC の type metadata。 |
| `key_attester` | 発行者の challenge に束縛された鍵 attestation。 |
| `wallet_attester` | AS と client instance に束縛された Wallet attestation。 |
| `log` | token・秘密鍵を開示しないログ。 |
| formats が指定する登録名 | 解析、proof 検証、復元、承認済み提示。宣言した hash algorithm で transaction data の束縛に対応。 |

`open.input.ports` は上記の設定名を登録済み transport 名に対応付けます。たとえば keys が指す登録の method は key_store.sign です。省略した任意ポートは HAIP のアダプターを使います。同じ format ID はプリセットを置き換えますが、任意の追加 ID は拒否します。issuer_keys も拒否します。open は HAIP の proof・応答制約を固定し、OAuth の client_id、redirect_uri、client_instance_key を受け取ります。DC API 要求はプラットフォームが確認した Origin を必要とします。任意の Go 設定をそのまま渡す仕組みではありません。

## Repository version2 と C layout1

全 Repository callback は `{"repository_version":2,"deadline_ms":1234,"input":...}` を使います。他ポートには repository_version を追加しません。各 proxy は実際の context で repository.capabilities を呼び、`{"repository_version":2,"retire_holder_key":true}` を要求します。open は handle 取得や副作用を持つポート呼び出しの前に確認します。version1 への fallback はありません。Go ホストは RepositoryRequest を decode し、dispatch 前に ValidateRepositoryRequest(method, request) を呼びます。

`repository.delete` に `retire_holder_key: true` がある場合、指定された世代を削除し、最後の参照がなくなった保有者鍵を同じトランザクションで回収待ちにします。回収待ちの鍵の再登録は `repository.add` で拒否します。保有者鍵と grant 鍵は、既存の `repository.list_grant_keys` と `repository.delete_grant_key` で列挙と回収の確認を行います。同じ Repository と鍵ストアに書き込む binding は一つに限ります。その binding が鍵の回収予約を管理します。

Add は records、grant、issuance_id を明示的に必要とします。issuance_id を空文字で指定した場合だけ独立した import になります。GrantWrite は false の reference_only、ゼロの join_version、nullable な value も省略できません。PutGrant は保持した version と元の全 expect_datasets を同一 transaction で比較し、鍵の識別情報を変えません。保存 error に数値 output があっても ack ではありません。PutIssuanceEnd は信頼できる終端判断・transition 拒否に `{end,transition}` を使い、ほかの失敗は error だけです。

Record schema3 は明示的な nullable holder_public を要求します。DID 束縛 Record は、未知の member と正確な JSON 数値を含む正規化済みの受け入れ時公開 JWK を保持します。Put では置き換えられません。DID 解決は位置が対応する candidate_ids を必要とします。Format.VerifyProof は発行者の証拠ではなく ProofVerification の候補 index を返し、Wallet がリゾルバーから発行者・root・authority を導きます。native/custom format は束縛提示を返す前に実際のホルダー署名を検証する必要があります。

バージョンの一致は wire 契約の一致であり、backend 継続性の証明ではありません。再接続後も同じストアの権限と鍵 backend を維持してください。[移行・回復の制限](migration.ja.md)も参照してください。

## 呼び出しの直列化と callback 再入

ホストはアプリケーションからのトップレベル呼び出しを FIFO で待ち行列に入れます。OpTable は同じ aggregate への並行呼び出し・再入を busy で拒否します。読み取り・release・同じ aggregate の alias も対象です。callback 内から別の有効 object へ再入できます。同期 callback の間、ホストや binding の lock を保持してはいけません。実行中の release は busy になり得るため、呼び出し側が handle の寿命を管理します。

HostFunc(ctx context.Context, method string, request []byte) ([]byte, error) は元の context を受け取ります。期限のない Go 呼び出しでも、その context をホスト処理に渡してください。開始前だけの検査では実行中のキャンセルを伝えられません。Go が停止している間の他言語 callback は、ホスト側でキャンセルを実装します。

## C の所有権とキャンセル

[C header](../abi/capi/wallet.h) の layout は WALLET_ABI_VERSION=1 です。wallet_register_port に十分な struct_size、一致する version、invoke/release callback を渡します。登録は table をコピーします。userdata と callback code は、wallet_release_port 後も全実行中呼び出しが終わるまで保持してください。登録解除は callback の終了を待ちません。

method、request byte、キャンセルトークンは callback が返るまでの借用です。保持する byte はコピーし、Go pointer は保持しません。ホストが所有する応答 buffer を返すと binding がコピーし、空・不正・キャンセル済みの応答でもホストの release を一度だけ呼びます。Wallet 所有の登録 error、解放 error、wallet_call 出力は wallet_free だけで解放します。allocator を混用しないでください。null pointer は長さゼロの場合だけ有効です。

callback 中は wallet_is_cancelled(token) を検査できます。開始前にキャンセルされていれば C を呼びません。開始後は callback の終了を待ち、応答を解放してから context の原因を返します。トークンを無視するホストでは終了までキャンセルが遅れます。登録解除は取得済み transport を無効化します。借用トークンと object handle の寿命は別です。

## WASI とブラウザー

reactor は alloc/free、wallet_register_port、wallet_call を export します。応答は address<<32|size で、byte をコピーして応答 address を free します。入力 allocation は呼び出し側の所有です。import の wallet_host.call は `<registration>/<port-method>` と同じ JSON envelope を受け取ります。応答は guest allocation を使い、guest がコピーして解放します。buffer は各 module instance に属します。

ホストポートは同期です。非同期 HTTP が必要なブラウザーでは、JSPI の WebAssembly.Suspending / WebAssembly.promising で import を中断するか、適切な transport を持つ Worker に blocking 処理を分離します。同期 import から普通の Promise を返すだけでは契約を満たしません。対応する JSPI transport を経由してください。危険な重複実行と順序違いの再開を拒否します。再帰的な呼び出しには、実行中 callback に渡された再入関数だけを使います。trap 後の adapter は使用できません。

callback の中断中は、ホストが期限と AbortSignal を処理します。guest が戻り後に context を調べても、停止中の他言語 callback を中断したり副作用を取り消したりはできません。source の export、cross-build 手順、workflow 宣言だけでは、native Apple/mobile、Safari、異種 OS、実電源断の検証済みとは言えません。

## サンプルとポート検査

[Node/WASM](../examples/host-node/README.md) と [Python/C](../examples/host-python/README.md) はホストの Repository/key 契約全体を実装します。両ホストは ABI 経由で公開 repotest を実行し、Node は key/keytest も実行します。対応シナリオで実際の束縛 KB-JWT の nonce・audience・digest・署名を検証します。これはサンプルの限定的な証拠で、任意のプロトコルや native platform の認証ではありません。Node、Python、custom-composition のストアと鍵は揮発性で、空の map で再起動しても永続状態を再開できません。

binding 契約には [abitest](../abi/abitest)、ホスト実装には [repotest](../repotest)/[keytest](../key/keytest) を使います。ローカル検査は公開 conformance suite の結果ではありません。VCI は checkpoint5 を書き、現行5と有効な旧バージョン1〜4を読みます。bbolt のオフライン保守は Repository wire API の外で行い、停止後の capture、対象を限定した完全一致修復、全体検証、管理下の再開が必要です。ABI 互換だけではキャンセル、永続再開、インストール、鍵復元を保証できません。

## 操作 schema 一覧

| 操作 | 要求 | 応答 |
| --- | --- | --- |
| `credentials.delete` | [JSON](../abi/schema/op/credentials.delete-request.json) | [JSON](../abi/schema/op/credentials.delete-response.json) |
| `credentials.get` | [JSON](../abi/schema/op/credentials.get-request.json) | [JSON](../abi/schema/op/credentials.get-response.json) |
| `credentials.import` | [JSON](../abi/schema/op/credentials.import-request.json) | [JSON](../abi/schema/op/credentials.import-response.json) |
| `credentials.list` | [JSON](../abi/schema/op/credentials.list-request.json) | [JSON](../abi/schema/op/credentials.list-response.json) |
| `credentials.receive` | [JSON](../abi/schema/op/credentials.receive-request.json) | [JSON](../abi/schema/op/credentials.receive-response.json) |
| `credentials.refresh_status` | [JSON](../abi/schema/op/credentials.refresh_status-request.json) | [JSON](../abi/schema/op/credentials.refresh_status-response.json) |
| `credentials.registry_entries` | [JSON](../abi/schema/op/credentials.registry_entries-request.json) | [JSON](../abi/schema/op/credentials.registry_entries-response.json) |
| `exchange.authenticate` | [JSON](../abi/schema/op/exchange.authenticate-request.json) | [JSON](../abi/schema/op/exchange.authenticate-response.json) |
| `exchange.checkpoint` | [JSON](../abi/schema/op/exchange.checkpoint-request.json) | [JSON](../abi/schema/op/exchange.checkpoint-response.json) |
| `exchange.send` | [JSON](../abi/schema/op/exchange.send-request.json) | [JSON](../abi/schema/op/exchange.send-response.json) |
| `exchange.session` | [JSON](../abi/schema/op/exchange.session-request.json) | [JSON](../abi/schema/op/exchange.session-response.json) |
| `flow.begin_authorization` | [JSON](../abi/schema/op/flow.begin_authorization-request.json) | [JSON](../abi/schema/op/flow.begin_authorization-response.json) |
| `flow.checkpoint` | [JSON](../abi/schema/op/flow.checkpoint-request.json) | [JSON](../abi/schema/op/flow.checkpoint-response.json) |
| `flow.next_attempt_at` | [JSON](../abi/schema/op/flow.next_attempt_at-request.json) | [JSON](../abi/schema/op/flow.next_attempt_at-response.json) |
| `flow.offer` | [JSON](../abi/schema/op/flow.offer-request.json) | [JSON](../abi/schema/op/flow.offer-response.json) |
| `flow.receive_authorization_response` | [JSON](../abi/schema/op/flow.receive_authorization_response-request.json) | [JSON](../abi/schema/op/flow.receive_authorization_response-response.json) |
| `flow.request_credentials` | [JSON](../abi/schema/op/flow.request_credentials-request.json) | [JSON](../abi/schema/op/flow.request_credentials-response.json) |
| `flow.request_deferred_credential` | [JSON](../abi/schema/op/flow.request_deferred_credential-request.json) | [JSON](../abi/schema/op/flow.request_deferred_credential-response.json) |
| `flow.request_token` | [JSON](../abi/schema/op/flow.request_token-request.json) | [JSON](../abi/schema/op/flow.request_token-response.json) |
| `issuances.begin` | [JSON](../abi/schema/op/issuances.begin-request.json) | [JSON](../abi/schema/op/issuances.begin-response.json) |
| `issuances.begin_refresh` | [JSON](../abi/schema/op/issuances.begin_refresh-request.json) | [JSON](../abi/schema/op/issuances.begin_refresh-response.json) |
| `issuances.bind_keys` | [JSON](../abi/schema/op/issuances.bind_keys-request.json) | [JSON](../abi/schema/op/issuances.bind_keys-response.json) |
| `issuances.complete` | [JSON](../abi/schema/op/issuances.complete-request.json) | [JSON](../abi/schema/op/issuances.complete-response.json) |
| `issuances.defer` | [JSON](../abi/schema/op/issuances.defer-request.json) | [JSON](../abi/schema/op/issuances.defer-response.json) |
| `issuances.delete_refresh_grant` | [JSON](../abi/schema/op/issuances.delete_refresh_grant-request.json) | [JSON](../abi/schema/op/issuances.delete_refresh_grant-response.json) |
| `issuances.fail` | [JSON](../abi/schema/op/issuances.fail-request.json) | [JSON](../abi/schema/op/issuances.fail-response.json) |
| `issuances.fail_by_user` | [JSON](../abi/schema/op/issuances.fail_by_user-request.json) | [JSON](../abi/schema/op/issuances.fail_by_user-response.json) |
| `issuances.lookup_refresh_grant` | [JSON](../abi/schema/op/issuances.lookup_refresh_grant-request.json) | [JSON](../abi/schema/op/issuances.lookup_refresh_grant-response.json) |
| `issuances.next_attempt_at` | [JSON](../abi/schema/op/issuances.next_attempt_at-request.json) | [JSON](../abi/schema/op/issuances.next_attempt_at-response.json) |
| `issuances.put_refresh_grant` | [JSON](../abi/schema/op/issuances.put_refresh_grant-request.json) | [JSON](../abi/schema/op/issuances.put_refresh_grant-response.json) |
| `issuances.receive_issued_batch` | [JSON](../abi/schema/op/issuances.receive_issued_batch-request.json) | [JSON](../abi/schema/op/issuances.receive_issued_batch-response.json) |
| `issuances.resume` | [JSON](../abi/schema/op/issuances.resume-request.json) | [JSON](../abi/schema/op/issuances.resume-response.json) |
| `oid4vci.begin_issuance` | [JSON](../abi/schema/op/oid4vci.begin_issuance-request.json) | [JSON](../abi/schema/op/oid4vci.begin_issuance-response.json) |
| `oid4vci.receive_offer` | [JSON](../abi/schema/op/oid4vci.receive_offer-request.json) | [JSON](../abi/schema/op/oid4vci.receive_offer-response.json) |
| `oid4vci.refresh` | [JSON](../abi/schema/op/oid4vci.refresh-request.json) | [JSON](../abi/schema/op/oid4vci.refresh-response.json) |
| `oid4vci.restore` | [JSON](../abi/schema/op/oid4vci.restore-request.json) | [JSON](../abi/schema/op/oid4vci.restore-response.json) |
| `oid4vp.receive_dcapi_request` | [JSON](../abi/schema/op/oid4vp.receive_dcapi_request-request.json) | [JSON](../abi/schema/op/oid4vp.receive_dcapi_request-response.json) |
| `oid4vp.receive_request` | [JSON](../abi/schema/op/oid4vp.receive_request-request.json) | [JSON](../abi/schema/op/oid4vp.receive_request-response.json) |
| `oid4vp.restore` | [JSON](../abi/schema/op/oid4vp.restore-request.json) | [JSON](../abi/schema/op/oid4vp.restore-response.json) |
| `open` | [JSON](../abi/schema/op/open-request.json) | [JSON](../abi/schema/op/open-response.json) |
| `presentations.start_session` | [JSON](../abi/schema/op/presentations.start_session-request.json) | [JSON](../abi/schema/op/presentations.start_session-response.json) |
| `presentations.restore_session` | [JSON](../abi/schema/op/presentations.restore_session-request.json) | [JSON](../abi/schema/op/presentations.restore_session-response.json) |
| `presentations.build_presentations` | [JSON](../abi/schema/op/presentations.build_presentations-request.json) | [JSON](../abi/schema/op/presentations.build_presentations-response.json) |
| `presentations.validate_verifier` | [JSON](../abi/schema/op/presentations.validate_verifier-request.json) | [JSON](../abi/schema/op/presentations.validate_verifier-response.json) |
| `release` | [JSON](../abi/schema/op/release-request.json) | [JSON](../abi/schema/op/release-response.json) |
| `session.approve` | [JSON](../abi/schema/op/session.approve-request.json) | [JSON](../abi/schema/op/session.approve-response.json) |
| `session.complete` | [JSON](../abi/schema/op/session.complete-request.json) | [JSON](../abi/schema/op/session.complete-response.json) |
| `session.decline` | [JSON](../abi/schema/op/session.decline-request.json) | [JSON](../abi/schema/op/session.decline-response.json) |
| `session.declined` | [JSON](../abi/schema/op/session.declined-request.json) | [JSON](../abi/schema/op/session.declined-response.json) |
| `session.id` | [JSON](../abi/schema/op/session.id-request.json) | [JSON](../abi/schema/op/session.id-response.json) |
| `session.matches` | [JSON](../abi/schema/op/session.matches-request.json) | [JSON](../abi/schema/op/session.matches-response.json) |
| `session.outcome` | [JSON](../abi/schema/op/session.outcome-request.json) | [JSON](../abi/schema/op/session.outcome-response.json) |
| `session.presentations` | [JSON](../abi/schema/op/session.presentations-request.json) | [JSON](../abi/schema/op/session.presentations-response.json) |
| `session.request` | [JSON](../abi/schema/op/session.request-request.json) | [JSON](../abi/schema/op/session.request-response.json) |
| `session.restore` | [JSON](../abi/schema/op/session.restore-request.json) | [JSON](../abi/schema/op/session.restore-response.json) |
| `session.select` | [JSON](../abi/schema/op/session.select-request.json) | [JSON](../abi/schema/op/session.select-response.json) |
| `session.snapshot` | [JSON](../abi/schema/op/session.snapshot-request.json) | [JSON](../abi/schema/op/session.snapshot-response.json) |
| `session.state` | [JSON](../abi/schema/op/session.state-request.json) | [JSON](../abi/schema/op/session.state-response.json) |
| `session.view` | [JSON](../abi/schema/op/session.view-request.json) | [JSON](../abi/schema/op/session.view-response.json) |
