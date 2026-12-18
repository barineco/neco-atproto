# neco-atproto ( Rust SDK )

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

AT Protocol 向けのライブラリ専用 Rust SDK です。薄い HTTP クライアント入口と生成済み型・コーデックに加え、経路ポリシー検証付きクライアント、型付き操作ファサード、認可フロー、ライブ購読、および複数手順実行エンジンを備えています。対応環境は Rust 1.88 以降で、`necoherence` 0.5.0 を基盤としています。

## 導入

```toml
[dependencies]
neco-atproto = "0.3"
```

## クイックスタート

クライアント `AtprotoClient` からログイン・プロフィール取得・タイムライン取得・投稿・スレッド取得を短い記述で呼び出せます。

```rust
use neco_atproto::AtprotoClient;

let mut client = AtprotoClient::new("https://bsky.social")?;
let _session = client.login("alice.bsky.social", "app-password")?;
let profile = client.get_profile("alice.bsky.social")?;
let post = client.create_post("Hello from neco-atproto", None)?;
```

任意の XRPC 操作には `call` を、複数手順の計画実行には `run_recipe` を使えます。クライアントは現在のセッション状態を保持し、更新操作は可変参照で状態を遷移させます。

- `restore_session`: 保存済みセッションから新しいクライアントを生成
- `with_bearer`: ベアラー資格情報で新しいクライアントを生成
- `without_session`: 未認証の新しいクライアントを生成
- `login`: 認証を実行して保持セッションを更新
- `refresh_session_exchange`: 一回限りの更新交換でセッションを更新
- `delete_session_exchange`: 一回限りの削除交換でセッションを消去
- `run_recipe`: 複数手順を実行してセッションを更新

## 主なモジュール

| モジュール | 役割 |
|---|---|
| `atproto_client` | 薄い HTTP クライアント入口 ( セッション状態・汎用呼び出し・レシピ実行、クレートルートへ再エクスポート ) |
| `client` | 経路ロール・認証方式を検証しながら XRPC 操作を実行する統一クライアント |
| `sdk` | Lexicon 操作ファサードと動画アップロード関数 ( クレートルートへ再エクスポート ) |
| `execution_policy` | 経路ロール・権限モード・プロキシ・保護ヘッダーの検査規則 |
| `credentials` | ベアラーと DPoP 資格情報を保存形式で扱う `StoredSession` |
| `refresh_exchange` | 一回限りのセッション更新・削除交換を行う状態機械 |
| `http_url` | 検証済みの通信先 URL 型と解析エラー |
| `json_failure` | 構文および文字復号のエラー型 |
| `oauth` | 認可コードフロー ( PKCE・PAR・DPoP ) クライアント |
| `subscription` | firehose 購読とカーソル順序検証クライアント |
| `goals` | ゴール・レシピの静的型付き実行エンジン |
| `lexicon` | Lexicon 由来の生成型と値コーデック |
| `adapter` | 型記述子、書記素・レコードキー検証、需要部分集合での `NotMaterialized` 判定 |
| `wire`, `stream` | XRPC ワイヤー符号化と購読フレームの純粋復号 |
| `car`, `drisl` | 上限付き CAR v1 と決定論的 CBOR の純粋復号 |
| `permission` | 権限集合文書の受理・解釈・認可評価 |
| `service_auth` | サービス間 JWT の解析、クレーム検証、DID 鍵解決、署名検証 |

他四言語との機能対照は [docs/languages.md](../../docs/languages.md)、用語定義は [docs/terminology.md](../../docs/terminology.md) を参照してください。

## 詳細な使い方

### 経路ポリシー検証付きの型付き操作

経路ロールや認証種別を厳密に制御したい場合は、`Client::new()` と `ExecutionContext` 経由で型付きファサードを呼び出します。

```rust
use neco_atproto::{
    get_profile, lexicon::app_bsky_actor_getProfile__defs_main_parameters,
    xrpc_http_configuration, Client, ExecutionContext, RouteRole, RouteSelection,
};
use neco_atproto_xrpc::HttpHostAdapter;

let client = Client::new()?;
let endpoint = "https://public.api.bsky.app";
let route = RouteSelection::new(endpoint, RouteRole::PublicAppView)?;
let mut executor = HttpHostAdapter::new(endpoint, "example", xrpc_http_configuration());
let mut ctx = ExecutionContext::anonymous(route, &mut executor)?;
let params = app_bsky_actor_getProfile__defs_main_parameters {
    actor: "bsky.app".to_owned(),
    extras: vec![],
};
let response = get_profile(&client, &mut ctx, params)?;
```

実行結果は常に通信証跡を保持し、失敗時 ( `SdkFailure` ) も型付き原因と観測情報を明示的なアクセサで取得できます。デバッグ出力では機密ヘッダーや本文を伏せて表示します。

### OAuth 2.0 + DPoP

モジュール `oauth` は認可コードフローを提供します。ストレージ媒体の保存・読み込み・削除は呼び出し側が `OAuthSessionStore` トレイトで実装します。

- `oauth_begin`: 解決済みアイデンティティからメタデータを検証し認可 URL を構築
- `oauth_complete`: コールバックを検証し、トークン交換後にセッションを保存
- `oauth_resource`: 保存済み資格情報 ( ベアラーまたは DPoP ) でリソース要求へ署名・付与
- `oauth_refresh`: 一回限りのトークン更新を実行し新しいセッションを保存
- `oauth_abandon`: 途中状態の認可セッションを破棄

### firehose 購読

メソッド `Client::subscription_request` で購読要求を構築し、接続・受信・再開・終了のライフサイクルを制御します。

- 接続先検証: 本番用の `SubscriptionEndpoint::new` は標準ポート 443 の安全な WebSocket のみ受理し、開発用コンストラクタは平文接続と任意ポートを許可
- カーソル保証: 連番は 64 ビット符号付き整数で厳密に扱い、同一接続内で単調増加が崩れた場合はエラーで切断。処理済みカーソルでの再開再接続は呼び出し側が明示的に実行
- 取り消しと期限: `SubscriptionControl` で協調的キャンセル信号と絶対期限を指定可能

### 複数手順の実行と純粋コーデック層

エンジン `goals::GoalEngine` は `Client` とセッションを結び付け、静的型付きのゴールとレシピを実行します。仕組みは [docs/goals-and-foundations.md](../../docs/goals-and-foundations.md) を参照してください。オフライン用途では生成コーデック・CAR・DRISL・ストリーム・ワイヤー・権限評価の各モジュールを単体で利用できます。

## 検証

```sh
cargo test -p neco-atproto
python3 packages/rust/tests/verify_sdk_library_only.py
cargo test --manifest-path packages/rust/tests/fixtures/sdk-consumer/Cargo.toml
```

## ライセンス

[MIT License](LICENSE)
