# neco-atproto-pds

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

アカウント認証、署名付きリポジトリ、外部ブロブ保存、およびスキーマ版 8 の 3 領域永続化 ( redb の表 `events` を含む ) を備えた PDS 実装です。認証には Argon2id と JWT を採用しており、永続化では単一の原子的な commit と PLC の段の回復によって異常終了後の整合性を保ちます。さらに PLC 更新と firehose 再送に対応しており、対応環境は Rust 1.88 以降です。

エンドポイント一覧、永続スキーマ版 8 の 3 領域構成、カーソル再送規則、リポジトリ取り込み、および PLC 更新フローは [docs/pds.md](../../docs/pds.md) を参照してください。

## 導入

```toml
[dependencies]
neco-atproto-pds = "0.3"
```

## 使用例

### ローカル開発ランタイムの起動

型 `LocalPdsRuntime` はローカル専用の署名鍵と組込み PLC ディレクトリ応答を自動構成して起動します。

```rust
use std::net::SocketAddr;
use neco_atproto_pds::{LocalPdsLaunch, LocalPdsRuntime, LocalPdsStorage};

let running = LocalPdsRuntime::start(LocalPdsLaunch {
    bind: "127.0.0.1:0".parse::<SocketAddr>()?,
    storage: LocalPdsStorage::Memory,
})?;
let endpoint = running.endpoint().to_owned();
running.stop_handle().request_stop()?;
running.join()?;
```

### ローカル OAuth 実機確認デモ

同梱のデモを実行すると、テストアカウントを自動作成したローカル PDS とループバック OAuth クライアントが同時起動します。

```sh
cargo run -p neco-atproto-pds --example local_oauth_demo
```

端末へ表示されるアドレスをブラウザで開き、テストアカウント情報で認可画面へログイン・同意すると、トークン交換と DPoP 認証付きレコード作成の結果を確認できます。

### 管理ダッシュボード

[ダッシュボード](dashboard/) は、管理 API をブラウザから操作する画面で、basalt-js で作られています。運用者は、admin password か、管理者として登録したアカウントの OAuth でログインし、サーバーの統計、アカウント、招待コード、リポジトリを確認できます。各タブはプラグインであり、アプリケーションは独自のタブを追加できます。

上のデモを起動したまま、ダッシュボードと PDS への中継を起動し、表示されたアドレス ( 既定は `http://127.0.0.1:4173` ) を開いてください。

```sh
cd services/pds/dashboard
npm ci
npm run serve
```

デモは次の認証情報を用意します。

- admin password: `demo-admin-password`
- 管理者のアカウント: `admin.test`
- 管理者のアカウントのパスワード: `admin-password`

起動中の PDS に対して、二つのログインの経路と全てのパネルを確認するには、次を実行します。

```sh
npm run test:live
```

### 本番構成の構築

本番運用では `PdsBuilder::new` へ次の依存要素を渡して `build_file()` を呼び出します。

- 永続データディレクトリと 32 バイトの JWT 秘密鍵
- PLC 署名器とリポジトリ鍵ポート ( `FileRepositoryKeyPort` )
- PLC ディレクトリポート ( `TransportPlcDirectoryPort` ) とアイデンティティリゾルバー

コンテナ向けの実行バイナリ構成は [Docker 版 PDS](docker/README-ja.md) にあります。

## 主な機能と API

| 項目 | 役割 |
|---|---|
| `PdsBuilder`, `PdsApp` | 各経路 ( 管理・ヘルス・認可サーバー・識別子解決・イベント配信 ) を構築して待受 |
| `AdminSettings` | 既定拒否の管理認証設定、`/xrpc/_health`、招待コード必須化、運用統計 |
| `OwnerAction` | 所有者による型付きのアカウント状態操作 |
| `oauth` | 認可サーバーメタデータ、2 ステップ認可、証明とノンスを伴う DPoP 検証、ループバッククライアント検証、トークン発行と失効 |
| `LocalPdsRuntime`, `StopHandle` | 開発・結合試験向けのローカル PDS 起動と正常停止制御 |
| `signing::FileRepositoryKeyPort` | アカウント別のリポジトリ署名鍵管理ポート |
| `plc_directory::TransportPlcDirectoryPort` | PLC ディレクトリへの操作送信・監査ログ取得ポート |
| `EmailTokenDeliveryPort` | アカウント削除および PLC 署名要求用の 15 分有効トークン配信ポート |
| `persistent_state::PersistentStateStore` | スキーマ版 8 の 3 領域永続化 ( 表 `events` を含む ) 、原子的な commit、到達ブロック保持 |
| `hosting::HostingActionReceipt` | アカウント可用性制御と移行用ホスティング操作の完了記録 |
| `inactive_import`, `firehose` | 非アクティブアカウントへの上限付き CAR 取り込み ( 最大 32 MiB ) とカーソル再送 |

管理者 DPoP 認証では専用スコープ `neco:pds.admin` が必要です。

### 管理 API

管理エンドポイントは Basic 認証または専用スコープ `neco:pds.admin` を持つ管理者 DPoP 認証が必要です。

- アカウント状態の更新 (`updateAccountStatus`): 遷移後の状態値と活性フラグを返却
- サブジェクト状態の更新 (`updateSubjectStatus`): テイクダウンと非アクティブ化の個別または同時の指定を受け付け、遷移後の状態を返却
- アカウント時刻の必須化: アカウント情報と一覧の各項目で作成時刻 `indexedAt` を必須の文字列として返却
- 統計のアカウント区分 (`getServerStats`): 合計は以下 5 区分の総和
  - 活性: `active`
  - 一時停止: `suspended`
  - テイクダウン: `takendown`
  - 非アクティブ: `deactivated`
  - 削除済み: `deleted`
- 招待コードの使用状態 (`listInviteCodes`): 使用履歴の各項目に以下いずれかの `state` を返却
  - 予約中: `reserved`
  - 消費済み: `consumed`

機能フラグ `test-fixtures` を有効にすると、インメモリ PLC・開発用アイデンティティ解決を補完した試験向けビルダーを利用できます。

## 検証

```sh
cargo test -p neco-atproto-pds
```

## ライセンス

[MIT License](LICENSE)
