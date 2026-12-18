# neco-atproto ( Python SDK )

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

AT Protocol の薄い HTTP クライアント入口、Lexicon 生成型とコーデック、CAR・DRISL・購読フレームの純粋復号、XRPC ワイヤー変換、権限集合の評価、および複数手順実行を提供するパッケージです。対応環境は Python 3.12 以降で、`necoherence` 0.5.0 と `necoherence-http-adapter` 0.5.0 に依存します。

## 導入

```sh
pip install ./packages/python
```

## クイックスタート

クライアント `AtprotoClient` でログイン・プロフィール取得・タイムライン取得・投稿・スレッド取得を直接呼び出せます。

```python
from neco_atproto import AtprotoClient

client = AtprotoClient("https://bsky.social")
authed, _session = client.login("alice.bsky.social", "app-password")
profile = authed.get_profile("alice.bsky.social")
post = authed.create_post("Hello from neco-atproto")
```

任意の XRPC 操作は `call`、複数手順のレシピ実行は `run_recipe` を使えます。純粋ワイヤー変換だけを使う例もそのまま動作します。

```python
from neco_atproto import adapter, encode_query, operation_value

operation = operation_value("app.bsky.feed.searchPosts")
params = adapter.codec(operation.declaration["params"]).decoder({"q": "atproto"})
query = encode_query(operation, params)
```

## 主なモジュール

| モジュール | 役割 |
|---|---|
| `neco_atproto.client` | 薄い HTTP クライアント入口 ( 原子的なセッション保持、汎用操作呼び出し、レシピ実行、型付きエラー ) |
| `neco_atproto.lexicon` | Lexicon 由来の生成型、値コーデック、型スタブ ( `lexicon.pyi` ) |
| `neco_atproto.adapter` | 型記述子、既定値付き復号、書記素数・レコードキー検証、需要部分集合での `NotMaterialized` 判定 |
| `neco_atproto.drisl` | 決定論的 CBOR の純粋復号 |
| `neco_atproto.car` | 上限付き CAR v1 アーカイブの純粋復号 |
| `neco_atproto.stream` | firehose フレームの復号とスキーマ検証 |
| `neco_atproto.wire` | XRPC 操作の要求符号化、応答復号、エラー分類 |
| `neco_atproto.permission` | 権限集合文書の受理、解釈、認可評価 |
| `neco_atproto.goals` | 同梱カタログ `goals_catalog.json.gz` による複数手順の実行 |
| `neco_atproto.network_binding` | 単一操作の HTTP 実行 ( `HttpNetworkExecutor` ) と再試行規則 |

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
python3 codegen/scripts/fetch-sources.py --group car-fixture
pip install -e "packages/python[dev]"
(cd packages/python && python3 -m pytest tests)
```

## ライセンス

[MIT License](../../LICENSE)
