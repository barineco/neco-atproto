# neco-atproto ( TypeScript SDK )

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

AT Protocol 向けの ESM パッケージです。薄い HTTP クライアント入口、生成型とコーデック、CAR・DRISL・購読フレームの純粋復号、ワイヤー変換、権限集合の評価、および複数手順実行を提供します。対応環境は TypeScript 5・Node 22 以降で、`necoherence` 0.5.0 と `necoherence-http-adapter` 0.5.0 に依存します。

## ビルド

```sh
cd packages/typescript
npm install
npm run build
```

## クイックスタート

クライアント `AtprotoClient` を使い、非同期呼び出しでログイン・プロフィール取得・タイムライン取得・投稿・スレッド取得を実行できます。

```ts
import { AtprotoClient } from "neco-atproto";

const client = new AtprotoClient("https://bsky.social");
const { client: authed } = await client.login("alice.bsky.social", "app-password");
const profile = await authed.getProfile("alice.bsky.social");
const post = await authed.createPost("Hello from neco-atproto");
```

任意の XRPC 操作には `call` を、複数手順のレシピ実行には `runRecipe` を使えます。純粋ワイヤー変換だけをオフラインで呼び出すこともできます。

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
| `adapter` | 型記述子、既定値付き復号、書記素数・レコードキー検証、需要部分集合での `NotMaterialized` 判定 |
| `goals` | 同梱カタログ `goals_catalog.json.gz` による複数手順の実行 |

### トップレベルエクスポート

| 機能領域 | 主なシンボル |
|---|---|
| 薄い HTTP クライアント | `AtprotoClient`, `ClientError` |
| 認証セッション型 | `Session`, `LoginResult` |
| DRISL 復号 | `decodeDrisl` ( 決定論的 CBOR の純粋復号 ) |
| CAR 復号 | `decodeCar` ( 上限付き CAR v1 アーカイブの純粋復号 ) |
| ストリーム復号 | `decodeFrame`, `decodeMessage` ( firehose フレーム検証 ) |
| XRPC 要求ワイヤー | `encodeRequest` ( 要求符号化 ) |
| XRPC 応答ワイヤー | `decodeOutput`, `decodeError` ( 応答復号、エラー分類 ) |
| 権限集合 | `admitPermissionSetDocument`, `authorizePermissionSet` |
| 低水準 HTTP 実行 | `FetchNetworkExecutor`, `executeNetworkOperation` |

五言語間の対応は [docs/languages.md](../../docs/languages.md)、用語定義は [docs/terminology.md](../../docs/terminology.md) を参照してください。

## 検証

```sh
cd packages/typescript
npm run build
npx --no-install vitest run
```

## ライセンス

[MIT License](../../LICENSE)
