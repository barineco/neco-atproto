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

## 永続ストレージとクラッシュ回復

ファイル永続化モードでは、指定ディレクトリ配下へ次の領域を保存します。状態ファイルは権限 `0600` とし、一時ファイルの同期後に原子的に置き換えます。

- 状態ファイル: `pds-state.json`
- ブロックストア: `repository-blocks/`
- 署名鍵ディレクトリ: `repository-keys/`

スキーマ版、保存対象、およびクラッシュ回復の仕組みは次のとおりです。

- 現在のスキーマ版: `PDS_SCHEMA_VERSION = 6` ( 上限は状態ファイル 64 MiB、単一ブロック 16 MiB )
- 保存対象: アカウント可用性、ハッシュ化済みセッション、利用者設定、リポジトリ先頭・ブロック・レコード、ブロブ、返信通知、永続イベント列、取り込み候補と欠落ブロブ一覧、署名鍵参照、DID 観測記録、操作完了記録、および各ジャーナル
- ジャーナルによる回復: リポジトリ更新、アカウント状態遷移、PLC 初期作成、および PLC 更新のそれぞれに段階的なジャーナルを持ち、異常終了後の再起動時に未完了トランザクションを照合・回復

旧スキーマからの移行では、アカウントなしの版 1 と版 4 が起動時に版 6 へ自動変換されます。アカウントを含む版 1 は `migrate_v1_with_observed_authority`、版 2 は `migrate_v2_account_availability` で変換します。

## firehose とカーソル再送

メソッド `PdsBuilder::enable_firehose()` を有効にすると `com.atproto.sync.subscribeRepos` の WebSocket 接続を受け付け、ファイル永続化モードでは起動時に最後の永続シーケンス番号から連番を引き継ぎます。カーソル指定ごとの動作は次のとおりです。

| カーソル指定 | 動作 |
|---|---|
| 省略 | 接続時点以降のライブイベントのみ配信 |
| 現在の最新連番より大きい値 | エラーフレーム `FutureCursor` を返して切断 |
| ファイル保存で最新連番以下 | 永続イベントログから指定値より新しい全件を再送しライブ配信へ移行 |
| メモリ保存で保持範囲より古い値 ( 0 を除く ) | 情報フレーム `OutdatedCursor` を送った後、保持中の全フレームとライブ配信を送出 |

ライフサイクル操作に応じて発行されるイベント列は次のとおりです。

- 新規アカウント作成時: identity、account、commit、sync を順に発行
- アカウント有効化時: identity、account、commit を順に発行

## リポジトリ取り込みと欠落ブロブ

非アクティブ状態のアカウントは、現行のリポジトリ先頭とは分離された候補領域へ CAR アーカイブを取り込めます。取り込み時の上限は次のとおりです。

- アーカイブ全体: 最大 32 MiB ( 一時ファイルへストリーム退避して検証 )
- ブロック数とブロックサイズ: 最大 200,000 ブロック、1 ブロック最大 2 MiB
- MST の最大深さ: 128

取り込み手順は次の流れで進みます。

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
