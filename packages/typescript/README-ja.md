# neco-atproto ( TypeScript SDK )

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

AT Protocol の Lexicon から生成した型とコーデックに加え、CAR・DRISL・購読フレームの純粋復号、XRPC ワイヤー変換、権限集合の評価、およびゴール実行を提供する ESM パッケージです。対応環境は TypeScript 5・Node 22 以降で、`necoherence` 0.3.0 と対応する HTTP アダプターに依存します。

## ビルド

```sh
cd packages/typescript
npm install
npm run build
```

## 使用例

```ts
import { encodeRequest } from "neco-atproto";

const request = encodeRequest("app.bsky.feed.getTimeline", { limit: 20 });
if (request.kind !== "failure") {
  console.log(request.method, request.path, request.query);
}
```

## エクスポート構成

パッケージのルートエントリ ( `./dist/lib.js` ) は名前空間エクスポートと機能別のトップレベルエクスポートで構成されます。

### 名前空間エクスポート

| 名前空間 | 役割 |
|---|---|
| `lexicon` | Lexicon 由来の生成型と値コーデック |
| `adapter` | 型記述子、既定値付き復号、書記素数計算、レコードキー検証 |
| `goals` | 同梱カタログ `goals_catalog.json.gz` によるゴール・レシピ実行 |

### トップレベルエクスポート

| 機能領域 | 主なシンボル |
|---|---|
| DRISL 復号 | `decodeDrisl` ( 決定論的 CBOR の純粋復号 ) |
| CAR 復号 | `decodeCar` ( 上限付き CAR v1 アーカイブの純粋復号 ) |
| ストリーム復号 | `decodeFrame`, `decodeMessage` ( firehose フレーム検証 ) |
| XRPC ワイヤー | `encodeRequest`, `decodeResponse` ( XRPC 変換とエラー分類 ) |
| 権限集合 | `admitPermissionSetDocument`, `authorizePermissionSet` |
| HTTP 実行 | `FetchNetworkExecutor`, `executeNetworkOperation` |

五言語間の対応は [docs/languages.md](../../docs/languages.md)、用語定義は [docs/terminology.md](../../docs/terminology.md) を参照してください。

## 検証

```sh
cd packages/typescript
npm run build
npx --no-install vitest run
```

## ライセンス

[MIT License](../../LICENSE)
