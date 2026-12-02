# neco_atproto ( Gleam SDK )

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

AT Protocol の Lexicon から生成した型とコーデックに加え、CAR・DRISL・購読フレームの純粋復号、XRPC ワイヤー変換、権限集合の評価、およびゴール実行を提供する Erlang ターゲット向けパッケージです。依存先として Hex の `necoherence` 0.3.0 と対応する HTTP アダプターを利用します。

## 使用例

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
| `lib` | アダプター、ワイヤー、純粋復号、権限、および HTTP 実行を束ねるファサード |
| `neco_atproto/lexicon` | Lexicon 由来の生成型と値コーデック |
| `neco_atproto/adapter` | 型記述子、既定値付き復号、書記素数計算、レコードキー検証 |
| `neco_atproto/drisl` | 決定論的 CBOR の純粋復号 |
| `neco_atproto/car` | 上限付き CAR v1 アーカイブの純粋復号 |
| `neco_atproto/stream` | firehose フレームの復号とスキーマ検証 |
| `neco_atproto/wire` | XRPC 操作の要求符号化、応答復号、エラー分類 |
| `neco_atproto/permission` | 権限集合文書の受理、解釈、認可評価 |
| `neco_atproto/goals` | 同梱カタログによるゴール・レシピ実行 |
| `network_binding` | 単一操作の HTTP 実行 ( `http_executor` ) と再試行規則 |

五言語間の対応は [docs/languages.md](../../docs/languages.md)、用語定義は [docs/terminology.md](../../docs/terminology.md) を参照してください。

## 検証

```sh
cd packages/gleam
gleam test
```

## ライセンス

[MIT License](../../LICENSE)
