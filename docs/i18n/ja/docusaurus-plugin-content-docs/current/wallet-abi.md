---
sidebar_position: 14
---

# Wallet ABI を使ってホストを接続する

C または Wasm のホストは、ストア、鍵、通信手段を用意し、JSON で Wallet の操作を呼び出します。

- C の共有ライブラリを使う [Python の例を実行する](https://github.com/trustknots/vcknots/blob/main/wallet/examples/host-python/README.md)。
- Wasm モジュールを使う [Node の例を実行する](https://github.com/trustknots/vcknots/blob/main/wallet/examples/host-node/README.md)。

## 1. Wallet を開く

1. `repository` と `keys` を登録します。
   - WASI では `http` も登録します。C バインディングは `http` の省略時に既定の HTTP トランスポートを使います。
2. `open.input.ports` の各項目に登録名を指定します。任意のポートを省略すると、プリセットのアダプターを使います。
3. ハンドル 0 に対して `repository_version: "1.0.0"` を指定し、`open` を呼びます。各バインディングで同時に開ける Wallet は一つです。

証明と応答には、HAIP プリセットのルールが適用されます。

- 同じ ID を指定すると、プリセットのフォーマットを置き換えられます。新しい ID や `issuer_keys` は拒否します。
- フォーマットは、トランザクションデータの束縛に使うハッシュ方式を指定できます。
- DC API を使う場合は、プラットフォームが確認した Origin を渡します。

設定項目は[操作リファレンス](https://github.com/trustknots/vcknots/blob/main/wallet/abi/ops.md#open-call-and-release)、コールバックのデータ形式は[ポートスキーマ](https://github.com/trustknots/vcknots/tree/main/wallet/abi/schema)を参照してください。

## 2. 操作を呼び出して結果を読む

Wallet の操作には Wallet のハンドルを使います。Flow、Exchange、Session、Issuance の操作には、それぞれの戻り値のハンドルを使います。使い終えたハンドルは解放してください。Wallet を解放すると、子オブジェクトのハンドルも無効になります。[操作リファレンス](https://github.com/trustknots/vcknots/blob/main/wallet/abi/ops.md)から要求・応答スキーマと固定例を参照できます。

エラーがあっても出力を確認してください。状態イベント、再試行時刻、拒否専用の Exchange、保存が確認できた grant のバージョン、確定済みの終了結果が返ることがあります。保存結果が不明な場合、確定済みの終了結果は返りません。確定済みの終了結果を再び確認したときは状態遷移を拒否し、イベントや通知の送信は繰り返しません。

アプリケーションからの呼び出しは順に実行します。同じオブジェクトを処理中に呼び出すと、別のハンドルを経由した場合や、読み取り・解放でも `busy` が返ります。同期コールバックから別の有効なオブジェクトを呼ぶことはできます。コールバックの前に、ホストとバインディングのロックを解放します。

[エラーレジストリ](https://github.com/trustknots/vcknots/blob/main/wallet/abi/errors.go)は公開される原因の順序を保ちます。ポートの拒否はエラーエンベロープで返します。`HostFunc` の通信エラーはバインディングでの障害を表します。Repository のキャンセルでは `unavailable` と context の原因が残ります。キャンセルやエラーが返っても、ホストの書き込みや外部の鍵操作はすでに完了している場合があります。

## 3. 状態を保存して再開する

同じ Repository と鍵ストアに書き込むバインディングは一つにします。そのバインディングが鍵の後処理を調整します。再接続後も同じ Repository と鍵ストアを使います。ワイヤー契約の確認ではポートが対応する機能だけを調べます。

チェックポイントのバイト列はそのまま、信頼できるホスト側のストレージに保存します。トークンや未保存の Credential を含む場合があるため、機密データとして扱います。改変とリプレイを防いでください。対応バージョンは[チェックポイントの実装](https://github.com/trustknots/vcknots/blob/main/wallet/protocol/oid4vci/checkpoint.go)を参照してください。

提示の承認を保存する場合は、選択内容、スナップショットのバージョン、`consent_digest` を一緒に保存します。ダイジェストがない場合や同意内容が変わった場合は、復元時に `stale` が返ります。改めて保有者の同意を得てください。

`wallet.reconcile_key_cleanup` は、記録済みの鍵の退役と割り当ての解放を再試行します。再起動後も繰り返し呼べます。終了判断に残った処理は、その判断を再試行する際に進みます。完了の記録が保存された後にエラーが返ることもあります。後処理はバックグラウンドでは実行されません。オフラインでの点検・修復・検証は [bbolt の保守手順](https://github.com/trustknots/vcknots/blob/main/wallet/storage/bolt/README.md#inspect-repair-and-restart-a-stopped-store)を参照してください。

## 4. トランスポートを接続して検査する

- **Go のコールバック。** 期限の指定がない場合も、`HostFunc` が受け取った context をポート呼び出しの最後まで渡します。[バインディングの契約テスト](https://github.com/trustknots/vcknots/tree/main/wallet/abi/abitest)で、処理中のキャンセルを確認できます。
- **C のコールバック。** レイアウト、バッファの所有権と有効期間は [C ヘッダー](https://github.com/trustknots/vcknots/blob/main/wallet/abi/capi/wallet.h)と[接続手順](https://github.com/trustknots/vcknots/blob/main/wallet/abi/README.md#implement-a-binding)を参照してください。コールバック内で `wallet_is_cancelled` を確認します。バインディングはコールバックが戻るのを待ち、応答を解放してからキャンセルを報告します。
- **WASI のコールバック。** バッファの所有権、再入、JSPI は [WASI トランスポートのリファレンス](https://github.com/trustknots/vcknots/blob/main/wallet/abi/wasmapi/README.md)を参照してください。同期 import から通常の Promise は返せません。ブラウザーでは JSPI で処理を中断するか、ブロッキング処理を Worker に移します。コールバックが中断している間は、ホストが期限とキャンセルを管理します。

ホストポートの検査には [repotest](https://github.com/trustknots/vcknots/tree/main/wallet/storage/repotest) と [keytest](https://github.com/trustknots/vcknots/tree/main/wallet/key/keytest) を使います。[Node/Wasm](https://github.com/trustknots/vcknots/blob/main/wallet/examples/host-node/README.md) と [Python/C](https://github.com/trustknots/vcknots/blob/main/wallet/examples/host-python/README.md) の例は、ABI を通して Repository の契約を検査し、鍵に束縛された提示を確認します。いずれもストアと鍵は揮発性です。

## 5. コールバックの契約を確認する

### Repository ワイヤー契約のリビジョン 1.0.0 {#repository-wire-revision-1}

Repository の要求には `repository_version: "1.0.0"` を含めます。Open はハンドルを作成したり、副作用のあるポートを呼び出したりする前に、呼び出し元の context で `repository.capabilities` を確認します。応答は `{"contract":"vcknots.wallet.repository","repository_version":"1.0.0"}` です。このリビジョンは、レコードやストアの形式、トランスポートのレイアウトとは独立しています。Go ホストでは `abi.RepositoryWireContract`、`abi.RepositoryWireVersion`、`RepositoryRequest`、`ValidateRepositoryRequest` を使えます。

- **開始と記録**
  - `begin_key_allocation` は `{id, owner, spec}` を一度だけ保存します。同じ内容の再試行には保存済みの割り当てを返します。owner や spec が異なれば `conflict` を返します。
  - `record_allocated_keys` は保留中の割り当てにバッチを記録し、別のバッチを拒否します。
  - 作った鍵が存在しうる間は割り当てを保持します。
- **採用**
  - `repository.add` は鍵への参照を付けるのと同じトランザクションで割り当てを採用します。空のバッチや古い grant への参加も同様です。
  - 保有者鍵は用途が `credential_binding`、所有者が `issuance/<issuance_id>` の割り当てを使います。grant の鍵は用途が `dpop` または `client_instance`、所有者が `issuance-flow/<key_flow>` の割り当てを使います。
  - 単体の import は割り当てを採用しません。
  - 採用済みの鍵は、別の所有者からも同じ用途で参照できます。参照は書き込み前の状態と照合します。
  - 条件に合わない参照があれば、書き込み全体を `conflict` で拒否します。
- **中止と解放**
  - 採用・中止できるのは保留中の割り当てだけです。終了判断を保存する際は、その Issuance の保留分と、指定したフローに属する候補 grant 鍵の保留分を中止します。フローの指定がなければ候補鍵の割り当ては維持します。
  - 割り当てのない候補鍵は参照がない場合だけ後処理の対象にします。バッチ保存前に割り当ての応答を失った分も含め、中止済み ID を順に返します。
  - 鍵ストアで解放してから完了を記録します。解放済み ID の完了は再度記録できます。
  - 保留中や採用済みの場合は `transition` を返します。
- **退役**
  - 指定された世代の Credential を削除し、最後の参照を失った保有者鍵を同じトランザクションで退役待ちにします。退役待ちの鍵は再利用できません。
  - `repository.list_pending_key_deletions` は後処理を待つ保有者鍵と grant 鍵を返します。鍵ストアで削除できたら、Wallet が `repository.acknowledge_key_deletion` で完了を記録します。
  - Issuance の終了に伴う鍵の削除には `repository.acknowledge_issuance_key_deletions` を使います。割り当ての履歴を持たない鍵は、レコード、grant、終了判断のいずれも保持していない場合に限り、`repository.retire_unallocated_key` で退役待ちにします。確認と登録は同じトランザクションで行います。

`credentials.delete` はレコードを読み、`repository.retire_credential` を最大一度呼びます。このコールバックはレコードの削除と、必要に応じた保有者鍵の退役登録を同じ処理で行います。`repository.delete` は保有者鍵の退役判定を省きます。どちらのコールバックも、Dataset の最後のレコードを削除すると grant の関連付けを解除します。

`credentials.delete` では鍵ストアを呼びません。最初からレコードがなければ Dataset を含めずに指定の ID を返します。読み取り後に別の呼び出しが同じ世代を削除した場合は、読み取った Dataset も返します。世代が変わっていれば `conflict` です。後処理が完了するまでは、その鍵で署名できる場合があります。

Add には `records`、`grant`、`issuance_id` を明示します。単体の import では空の issuance ID を指定します。grant の書き込みにはゼロ値や null を含め、すべてのメンバーが必要です。バッチのフローは `grant_key_flow`、終了判断で候補鍵のフローを指定する場合は `candidate_key_flow` を使います。grant の更新は、読み取ったバージョンと `expect_datasets` の全メンバーを原子的に照合し、鍵の識別情報を保持します。ストレージエラーと一緒に数値が返っても、grant の保存が完了したとは限りません。`PutIssuanceEnd` は確定済みの終了判断または遷移拒否に `{end, transition}` を返します。それ以外のエラーには終了判断を含めません。

Credential のレコードには `schema_version: "1.0.0"` と、null を許す `holder_public` を指定します。整数の `version` は更新を管理します。DID に束縛されたレコードは、正規化済みの未知のメンバーや JSON 数値の精度も含め、受け入れ時の公開 JWK を保持します。Put でこの値は変更できません。DID の `candidate_ids` は、リゾルバーの鍵と同じ順序にします。検証のコールバックは `now` と `clock_skew_ns`、提示のコールバックは `now` を受け取ります。検証の結果には候補のインデックスを返します。Wallet はリゾルバーの結果から発行者の証拠を確定します。鍵に束縛した提示を返す前に、フォーマット側で保有者の署名を検証します。

書き込みの結果が空のオブジェクトの場合は [`{}`](https://github.com/trustknots/vcknots/blob/main/wallet/abi/schema/empty.json) を返します。`null` が返ると Wallet は `schema` エラーを返し、書き込みの成否を確定できません。

### 鍵ストアのリビジョン 1.0.0 {#key-store-revision-1}

Open と各割り当ての前に、`key_store.capabilities` に `{"key_store_version":"1.0.0"}` を返します。別の応答の場合は `config` が返り、割り当ては行われません。

- **割り当て。** ID ごとに、要求どおりの鍵のバッチを一度だけ作ります。同じ spec には元のバッチを返します。異なる spec は拒否し、元のバッチを保持します。最初の割り当てを拒否した場合、新しい鍵は作りません。不完全なバッチや鍵の重複がある場合は `schema` が返ります。応答が失われた場合、Wallet は鍵を使ったり削除したりする前に、同じ ID と spec で再試行します。
- **解放。** `key_store.release` は中止した割り当てで作成した鍵だけを削除します。以降、その ID での割り当てを拒否します。解放の応答や完了記録が失われると、Wallet は同じ ID で再試行します。
- **退役。** `key_store.retire` は最後の参照がなくなった採用済みの鍵を一つ削除します。最初の退役以降、その ID の解放や割り当ては、鍵を消さずに拒否します。割り当てで作った鍵への直接の `key_store.delete` も拒否します。
- **記録の保持。** 割り当てた鍵が存在しうる間は、Repository とは別に割り当ての記録を保持します。解放・退役した ID も、その要求が再試行されうる間は保持します。

鍵に束縛された Credential を単体で取り込む場合は、使用可能な `bound_keys` を渡し、Repository の保存が完了するまで鍵を使える状態に保ちます。取り込みと、最後の参照の削除や後処理、ホストによる直接削除が重ならないようにします。退役後は新しい鍵参照を使います。鍵が使えなくなった後の提示では `invalidated` が返ることがあります。
