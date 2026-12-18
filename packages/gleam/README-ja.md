# neco_atproto ( Gleam SDK )

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

AT Protocol 向けの Erlang ターゲットパッケージです。薄い HTTP クライアント入口、生成型とコーデック、CAR・DRISL・購読フレームの純粋復号、ワイヤー変換、権限集合の評価、および複数手順実行を提供します。依存先として Hex の `necoherence` 0.5.0 と `necoherence_http_adapter` 0.5.0 を利用します。

## クイックスタート

モジュール `neco_atproto/client` でログイン・プロフィール取得・タイムライン取得・投稿・スレッド取得を呼び出せます。

```gleam
import gleam/option.{None}
import neco_atproto/client

pub fn post_greeting() {
  let assert Ok(client) = client.new("https://bsky.social")
  let assert Ok(_session) =
    client.login(client, "alice.bsky.social", "app-password")
  let assert Ok(_profile) = client.get_profile(client, "alice.bsky.social")
  client.create_post(client, "Hello from neco-atproto", None)
}
```

任意の XRPC 操作には `client.call` を、複数手順のレシピ実行には `client.run_recipe` を使えます。オフラインの純粋ワイヤー変換は `lib` ファサードから直接呼び出せます。

```gleam
import lib
import necoherence/exact_json as json

pub fn encode_timeline_query() {
  let assert Ok(context) = lib.initialize_context()
  let assert Ok(op) = lib.wire_operation(context, "app.bsky.feed.getTimeline")
  lib.encode_query(op, json.JsonValueObj([#("limit", json.JsonValueNum(20))]))
}
```

## 主なモジュール

| モジュール | 役割 |
|---|---|
| `neco_atproto/client` | 薄い HTTP クライアント入口 ( 原子的なセッション保持、汎用操作呼び出し、レシピ実行、補助関数群 ) |
| `lib` | アダプター、ワイヤー、純粋復号、権限、および HTTP 実行を束ねるファサード |
| `neco_atproto/lexicon` | Lexicon 由来の生成型と値コーデック |
| `neco_atproto/adapter` | 型記述子、既定値付き復号、書記素数・レコードキー検証、需要部分集合での `NotMaterialized` 判定 |
| `neco_atproto/drisl` | 決定論的 CBOR の純粋復号 |
| `neco_atproto/car` | 上限付き CAR v1 アーカイブの純粋復号 |
| `neco_atproto/stream` | firehose フレームの復号とスキーマ検証 |
| `neco_atproto/wire` | XRPC 操作の要求符号化、応答復号、エラー分類 |
| `neco_atproto/permission` | 権限集合文書の受理、解釈、認可評価 |
| `neco_atproto/goals` | 同梱カタログ `priv/goals_catalog.json.gz` による複数手順の実行 |
| `network_binding` | 単一操作の HTTP 実行 ( `http_executor` ) と再試行規則 |

五言語間の対応は [docs/languages.md](../../docs/languages.md)、用語定義は [docs/terminology.md](../../docs/terminology.md) を参照してください。

各クライアントはセッション状態を原子的に保持します。

- `restore_session`: 保存済みセッションから新しいクライアントを生成
- `with_bearer`: ベアラー資格情報で新しいクライアントを生成
- `without_session`: 未認証の新しいクライアントを生成
- `login`: 認証を実行して保持セッションを更新
- `refresh_session_exchange`: 一回限りの更新交換でセッションを更新
- `delete_session_exchange`: 一回限りの削除交換でセッションを消去

## 検証

```sh
cd packages/gleam
gleam test
```

## ライセンス

[MIT License](../../LICENSE)
