# PDS の仕様

[文書一覧](README.md) | [neco-atproto の概要](../README-ja.md)

クレート `neco-atproto-pds` はアカウント認証、署名付きリポジトリ、ブロブ、永続イベントログと PLC ディレクトリ連携、および firehose 配信を備えた PDS 実装です。導入方法と API の概要は [services/pds/README-ja.md](../services/pds/README-ja.md) を参照してください。

## 提供するエンドポイント

サーバーは HTTP 経由で XRPC エンドポイント群と `/.well-known/atproto-did` を提供します。設定で firehose を有効にすると WebSocket 購読を受け付けます。

### サーバー・セッション・アカウント管理

| エンドポイント | メソッド | 認証 |
|---|---|---|
| `com.atproto.server.describeServer` | GET | なし |
| `com.atproto.server.createAccount` | POST | なし |
| `com.atproto.server.reserveSigningKey` | POST | なし |
| `com.atproto.server.createSession` | POST | なし |
| `com.atproto.server.getSession` | GET | Access |
| `com.atproto.server.refreshSession` | POST | Refresh |
| `com.atproto.server.deleteSession` | POST | Refresh |
| `com.atproto.server.activateAccount` | POST | Access |
| `com.atproto.server.deactivateAccount` | POST | Access |
| `com.atproto.server.checkAccountStatus` | GET | Access |
| `com.atproto.server.requestAccountDelete` | POST | Access |
| `com.atproto.server.deleteAccount` | POST | Access |

パスワードは Argon2id でハッシュ化し、セッションは HS256 の JWT ( アクセストークン 2 時間、リフレッシュトークン 90 日 ) を発行します。

### アイデンティティ・PLC 操作

| エンドポイント | メソッド | 認証 |
|---|---|---|
| `com.atproto.identity.resolveHandle` | GET | なし |
| `com.atproto.identity.getRecommendedDidCredentials` | GET | Access |
| `com.atproto.identity.requestPlcOperationSignature` | POST | Access |
| `com.atproto.identity.signPlcOperation` | POST | Access |
| `com.atproto.identity.submitPlcOperation` | POST | Access |

### リポジトリ・ブロブ・同期

| エンドポイント | メソッド | 認証 |
|---|---|---|
| `com.atproto.repo.createRecord` | POST | Access |
| `com.atproto.repo.getRecord` | GET | なし |
| `com.atproto.repo.putRecord` | POST | Access |
| `com.atproto.repo.deleteRecord` | POST | Access |
| `com.atproto.repo.listRecords` | GET | なし |
| `com.atproto.repo.describeRepo` | GET | なし |
| `com.atproto.repo.applyWrites` | POST | Access |
| `com.atproto.repo.uploadBlob` | POST | Access |
| `com.atproto.repo.importRepo` | POST | Access |
| `com.atproto.repo.listMissingBlobs` | GET | Access |
| `com.atproto.sync.getBlob` | GET | なし |
| `com.atproto.sync.getRepo` | GET | なし |
| `com.atproto.sync.getRecord` | GET | なし |
| `com.atproto.sync.subscribeRepos` | WebSocket | なし |

### Bluesky 互換の閲覧・設定エンドポイント

ローカル開発や単独 PDS での閲覧のため、次のエンドポイントも提供します。

| エンドポイント | メソッド | 認証 |
|---|---|---|
| `app.bsky.actor.getPreferences` | GET | Access |
| `app.bsky.actor.putPreferences` | POST | Access |
| `app.bsky.actor.getProfile` | GET | Access |
| `app.bsky.feed.getAuthorFeed` | GET | なし |
| `app.bsky.feed.getTimeline` | GET | Access |
| `app.bsky.feed.getPostThread` | GET | なし |
| `app.bsky.notification.listNotifications` | GET | Access |

このほか HTTP 経路 `GET /.well-known/atproto-did` がリクエストのホスト名から対応アカウントの DID を返します。ローカル開発ランタイムで起動した場合は、加えて `GET /did:plc:<id>` が組込みローカル PLC ディレクトリの DID 文書を応答します。

### 管理 API とヘルスエンドポイント

外部ダッシュボードや運用ツールからサーバー状態・アカウント・招待コード・リポジトリを操作するため、公開ヘルスエンドポイント 1 種と管理エンドポイント 9 種を提供します。管理エンドポイントでは Basic または管理者 DPoP の認証が必要です。

| エンドポイント | メソッド | 認証 | 役割 |
|---|---|---|---|
| `/xrpc/_health` | GET | なし | サーバー稼働確認とバージョン返却 |
| `/xrpc/com.atproto.admin.getAccountInfo` | GET | 管理者認証 | 単一アカウントの必須 `indexedAt`・状態・リビジョン・セッション対件数を取得 |
| `/xrpc/neco.pds.admin.listAccounts` | GET | 管理者認証 | DID 昇順でアカウント一覧 ( 必須 `indexedAt` を含む ) をページネーション取得 |
| `/xrpc/com.atproto.admin.updateSubjectStatus` | POST | 管理者認証 | テイクダウンと非アクティブ化を個別または同時に受け付け、遷移後の状態を返却 |
| `/xrpc/neco.pds.admin.updateAccountStatus` | POST | 管理者認証 | アカウントの有効化・一時停止・テイクダウンを実行し、遷移後の状態と活性を返却 |
| `/xrpc/com.atproto.server.createInviteCode` | POST | 管理者認証 | ランダム招待コードを発行して永続化 |
| `/xrpc/neco.pds.admin.listInviteCodes` | GET | 管理者認証 | 発行済み招待コード一覧と使用履歴 ( 各項目の状態付き ) を返却 |
| `/xrpc/com.atproto.admin.disableInviteCodes` | POST | 管理者認証 | 指定コードまたは紐付けアカウントの招待コードを無効化 |
| `/xrpc/neco.pds.admin.listRepos` | GET | 管理者認証 | DID 昇順でリポジトリ先頭・状態一覧をページネーション取得 |
| `/xrpc/neco.pds.admin.getServerStats` | GET | 管理者認証 | アカウント 5 区分と合計を含むサーバー統計を返却 |

- 認証要件: 管理者パスワード設定 ( `PdsBuilder::admin_password` ) がある場合は、利用者名 `admin` の認証情報を定数時間比較で検証
- 管理者登録: `PdsBuilder::admin_did` または `admin_dids` で許可対象を登録し、未設定の認証方式は 401 で拒否
- 権限の検証: 専用スコープ `neco:pds.admin` と管理者の一致を、認可・トークン交換・更新・API 実行の 4 箇所で検証
- 管理経路の拒否応答: スコープ不足は 403 の `insufficient_scope`、非管理者は 403 の `AdminAuthorizationRequired` で拒否
- 認可とトークンの拒否: 認可経路の非管理者は 403、トークン交換と更新の権限剥奪は 400 の `invalid_grant` で拒否
- 状態遷移レシート: 管理者 DPoP の遷移では、`actor_capability_identity` へ `oauth_capability_identity` の値を保存
- アカウント一覧の作成時刻: `getAccountInfo` などのアカウント情報応答では作成時刻の `indexedAt` を必須の文字列で返却
- 統計のアカウント区分: `getServerStats` の合計は以下 5 区分の総和
  - 活性: `active`
  - 一時停止: `suspended`
  - テイクダウン: `takendown`
  - 非アクティブ: `deactivated`
  - 削除済み: `deleted`
- 招待コードの使用状態: `listInviteCodes` の使用履歴は以下いずれかの `state` を返却
  - 予約中: `reserved`
  - 消費済み: `consumed`
- 招待コード必須化: `PdsBuilder::invite_code_required` を有効にすると、サーバー情報応答で必須フラグが真になり、アカウント作成では操作の準備時に予約し、確定時に消費済みへ更新 ( 提出前の取り消し時は予約を返却 )

### OAuth 2.0 認可サーバー

サーバーは AT Protocol 準拠の認可サーバーエンドポイントを提供し、アクセス認証を要する経路で DPoP 証明付きのアクセストークンを受理します。更新専用の経路では DPoP アクセストークンを 401 で拒否します。

| エンドポイント | メソッド | 役割 |
|---|---|---|
| `/.well-known/oauth-protected-resource` | GET | 保護リソースメタデータを返却 |
| `/.well-known/oauth-authorization-server` | GET | 認可サーバーメタデータを返却 |
| `/oauth/par` | POST | 事前認可要求を受理し 201 で応答 |
| `/oauth/authorize` | GET / POST | 2 ステップの認可画面を表示し認可コードを発行または拒否 |
| `/oauth/token` | POST | 認可コード交換とリフレッシュ更新を実行 |
| `/oauth/revoke` | POST | 指定した OAuth トークン対を失効 |

認可経路の `/oauth/authorize` は 2 ステップ構成であり、サインインの第 1 段階を経て同意の第 2 段階へ遷移する仕組みです。

- ブラウザ束縛: 同意段階へ進む際に同一ブラウザへ束縛する `HttpOnly` クッキーを発行し、別セッションからの閲覧と承認を拒否
- 埋め込み抑止: 認可画面の応答ヘッダへ `frame-ancestors 'none'` を付与し、他サイトからの埋め込みを禁止
- 失効時の整理: アカウント失効時は、同意待ちの `Consent` 段階にある PAR を一括で原子削除

認可サーバーおよび DPoP 認証付き XRPC の応答は、成功時とエラー時の双方で最新のノンスを応答ヘッダへ付与します。

```sh
cargo run -p neco-atproto-pds --example local_oauth_demo
```

## 永続ストレージと原子的な確定

ファイル永続化モードでは、指定ディレクトリ配下へ 3 領域の永続ストレージと署名鍵領域を分離して保存します。

- メタデータストア ( redb ): `pds-meta.redb`
  - アカウントと認可状態: アカウント可用性・ハンドルおよびセッションの副次索引・利用者設定・OAuth 状態用 5 テーブル・招待コードテーブル
  - リポジトリとイベント状態: リポジトリ先頭・ブロブメタ情報・返信通知・イベント識別子索引・取り込み候補と欠落ブロブ一覧・イベント本体の表 `events`
  - 鍵と記録: 署名鍵参照・DID 観測記録・操作完了記録
- リポジトリブロックストア ( 2 文字プレフィクスシャード ): `repository-blocks/` ( MST およびレコードブロック )
- ブロブストア ( 2 文字プレフィクスシャード ): `blobs/` ( ブロブ実体 )
- イベント本体: `pds-meta.redb` の表 `events` ( イベント CAR ペイロード ) 。旧スキーマ ( 版 7 ) の events ディレクトリは、起動時に一度だけこの表へ取り込みます。
- 署名鍵ディレクトリ: `repository-keys/`
- 現在のスキーマ版: `PDS_STORAGE_SCHEMA_VERSION = 8`
- 原子的な確定: リポジトリ更新とアカウント状態遷移では、先頭状態・イベント・索引・アカウント状態を単一の redb 書き込みトランザクションでまとめて確定します。確定の前に異常終了した場合は、確定途中の変更は破棄されて既存の状態だけが保たれ、同じ要求を再実行すれば確定できます。確定の前に書かれたブロックは内容のハッシュを鍵とするため、再実行後も状態の整合が保たれます。PLC の初期作成と更新は、保留中の意図の段を起動時に回復します。
- 旧スキーマの移行: 版 7 のディレクトリは、起動時に一度だけ版 8 へ移行します。移行の際、残っていた旧い journal は毎回の起動時に冪等に検査して完了させます。移行の処理は 0.5.0 で削除し、0.5.0 では版 7 のディレクトリを `UnsupportedSchemaVersion` として拒否します。未対応のスキーマ版や `pds-state.json` のみの旧形式ディレクトリは、起動時に `UnsupportedSchemaVersion` として拒否します。旧い記録のうち復号に失敗するものがあると、起動は失敗の位置 ( offset ) と seq を示して拒否します。完全な記録の境界の後に余剰バイト列が残る場合も、起動は位置 ( offset ) と残りのバイト長を示して拒否します。これらの場合は、サービスを止め、版 7 のディレクトリの複製を保存してから、バックアップから復元するか、`events` ディレクトリの `events.log` の該当位置の内容を確かめて境界まで末尾を切り詰めてから、起動し直します。

## firehose とカーソル再送

メソッド `PdsBuilder::enable_firehose()` を有効にすると `com.atproto.sync.subscribeRepos` の WebSocket 接続を受け付け、ファイル永続化モードでは起動時に最後の永続シーケンス番号から連番を引き継ぎます。

| カーソル指定 | 動作 |
|---|---|
| 省略 | 接続時点以降のライブイベントのみ配信 |
| 現在の最新連番より大きい値 | エラーフレーム `FutureCursor` を返して切断 |
| ファイル保存で最新連番以下 | 永続イベントログから指定値より新しい全件を再送しライブ配信へ移行 |
| メモリ保存で保持範囲より古い値 ( 0 を除く ) | 情報フレーム `OutdatedCursor` を送った後、保持中の全フレームとライブ配信を送出 |

- 新規アカウント作成時: identity、account、commit、sync を順に発行
- アカウント有効化時: identity、account、commit を順に発行

## リポジトリ取り込みと欠落ブロブ

非アクティブ状態のアカウントは、現行のリポジトリ先頭とは分離された候補領域へ CAR アーカイブを取り込めます。

- アーカイブ全体: 最大 32 MiB ( 一時ファイルへストリーム退避して検証 )
- ブロック数とブロックサイズ: 最大 200,000 ブロック、1 ブロック最大 2 MiB
- MST の最大深さ: 128

1. `com.atproto.repo.importRepo`: コミットの決定論的 DAG-CBOR 符号化・署名・MST 整合性・閉包を検証して候補を保存し、参照ブロブ一覧を生成
2. `com.atproto.repo.listMissingBlobs`: 未アップロードのブロブを確認 ( 最大 1,000 件、既定 500 件 )
3. `com.atproto.repo.uploadBlob`: 不足ブロブを補完
4. `com.atproto.server.activateAccount`: アカウントを有効化

## アカウント移行用のホスティング操作と PLC 更新

アカウント作成、取り込み、PLC 更新、および有効化・無効化に関わる標準エンドポイントは、認証・入力ダイジェスト・前後状態・外部観測を束ねた完了記録 `HostingActionReceipt` を個別に残します。移行手順の組み立てと結果の採用は呼び出し側が制御します。

メール確認を伴う操作では、ポート `EmailTokenDeliveryPort` を通じて有効期限 15 分の一回限りトークンを配信します。

- 署名・削除要求: `requestPlcOperationSignature` および `requestAccountDelete` がトークンを発行
- 更新送信: `submitPlcOperation` がサーバーのローテーション鍵、PDS サービス定義、署名鍵、および先頭ハンドル別名を検証したうえで保留記録を書き、ディレクトリ送信後に権限記録と identity イベントを確定

## アカウント設定と導出される年齢設定

設定エンドポイントは名前空間 `app.bsky` に属する設定オブジェクトの配列を保存し、読み出し時に年齢フラグを動的に補います。

- 保存 ( `app.bsky.actor.putPreferences` ): 名前空間 `app.bsky` 配下の項目のみ受理し、クライアントから送られた年齢設定は除外
- 取得 ( `app.bsky.actor.getPreferences` ): 個人情報設定に RFC 3339 の生年月日があれば、13 歳・16 歳・18 歳以上の UTC 暦日判定を計算して応答へ付与
