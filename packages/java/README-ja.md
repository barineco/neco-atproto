# neco-atproto ( Java SDK )

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

AT Protocol の Lexicon から生成した型とコーデックに加え、CAR・DRISL・購読フレームの純粋復号、XRPC ワイヤー変換、権限集合の評価、およびゴール実行を提供する Java 21 ライブラリです。ビルドには Gradle 9.8.1 を用い、`necoherence` 0.3.0 と対応アダプターに依存します。

## 使用例

```java
import neco.atproto.wire.Wire;
import necoherence.semantic.SemanticValues.Unit;

var opResult = (Wire.Success<Wire.Operation>) Wire.operation("app.bsky.feed.getTimeline");
Wire.Operation op = opResult.value();
var params = ((Wire.Success<Object>) op.decodeParameters("{\"limit\":20}")).value();
var req = ((Wire.Success<Wire.Request>) op.request(params, Unit.VALUE, null)).value();
```

## 主なクラスとパッケージ

| クラス | 役割 |
|---|---|
| `neco.atproto.lexicon.Lexicon` | Lexicon 由来の生成型と値コーデック |
| `neco.atproto.adapter.Adapter` | 型記述子、既定値付き復号、書記素数計算、レコードキー検証 |
| `neco.atproto.stream.Drisl` | 決定論的 CBOR の純粋復号 |
| `neco.atproto.stream.Car` | 上限付き CAR v1 アーカイブの純粋復号 |
| `neco.atproto.stream.Stream` | firehose フレームの復号とスキーマ検証 |
| `neco.atproto.wire.Wire` | XRPC 操作の要求符号化、応答復号、エラー分類 |
| `neco.atproto.permission.Permission` | 権限集合文書の受理、解釈、認可評価 |
| `neco.atproto.goals.Goals` | リソース `goals_catalog.json.gz` によるゴール・レシピ実行 |
| `neco.atproto.network.NetworkBinding` | 単一操作の HTTP 実行 ( `JavaNetworkExecutor` ) と再試行規則 |

五言語間の対応は [docs/languages.md](../../docs/languages.md)、用語定義は [docs/terminology.md](../../docs/terminology.md) を参照してください。

## ビルドと検証

ライブラリとスモークテスト用クラスのコンパイルは次のコマンドで行います。

```sh
cd packages/java
./gradlew build
```

CAR フィクスチャ復号 ( `CodecSmoke` ) を含むスモークテスト群の実行は、フィクスチャ取得を含めてリポジトリルートの `./release-gate.sh` から一括で走らせられます。

## ライセンス

[MIT License](../../LICENSE)
