# neco-atproto ( Python SDK )

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

AT Protocol の Lexicon から生成した型とコーデックに加え、CAR・DRISL・購読フレームの純粋復号、XRPC ワイヤー変換、権限集合の評価、およびゴール実行を提供するパッケージです。対応環境は Python 3.14 以降で、`necoherence` 0.3.0 と対応する HTTP アダプターに依存します。

## 導入

```sh
pip install ./packages/python
```

## 使用例

```python
from neco_atproto import adapter, encode_query, operation_value

operation = operation_value("app.bsky.feed.searchPosts")
params = adapter.codec(operation.declaration["params"]).decoder({"q": "atproto"})
query = encode_query(operation, params)
```

## 主なモジュール

| モジュール | 役割 |
|---|---|
| `neco_atproto.lexicon` | Lexicon 由来の生成型と値コーデック |
| `neco_atproto.adapter` | 型記述子、既定値付き復号、書記素数計算、レコードキー検証 |
| `neco_atproto.drisl` | 決定論的 CBOR の純粋復号 |
| `neco_atproto.car` | 上限付き CAR v1 アーカイブの純粋復号 |
| `neco_atproto.stream` | firehose フレームの復号とスキーマ検証 |
| `neco_atproto.wire` | XRPC 操作の要求符号化、応答復号、エラー分類 |
| `neco_atproto.permission` | 権限集合文書の受理、解釈、認可評価 |
| `neco_atproto.goals` | 同梱カタログ `goals_catalog.json.gz` によるゴール・レシピ実行 |
| `neco_atproto.network_binding` | 単一操作の HTTP 実行 ( `HttpNetworkExecutor` ) と再試行規則 |

五言語間の対応は [docs/languages.md](../../docs/languages.md)、用語定義は [docs/terminology.md](../../docs/terminology.md) を参照してください。

## 検証

```sh
python3 codegen/scripts/fetch-sources.py --group car-fixture
pip install -e "packages/python[dev]"
(cd packages/python && python3 -m pytest tests)
```

## ライセンス

[MIT License](../../LICENSE)
