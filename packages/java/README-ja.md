# neco-atproto ( Java SDK )

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

AT Protocol 向けの Java 21 ライブラリです。薄い HTTP クライアント入口、生成型とコーデック、CAR・DRISL・購読フレームの純粋復号、ワイヤー変換、権限集合の評価、および複数手順実行を提供します。ビルドには Gradle 9.8.1 を用います。依存先として Maven Central の `necoherence` 0.5.0 と `necoherence-http-adapter` 0.5.0 を利用します。

## クイックスタート

クライアント `AtprotoClient` でログイン・プロフィール取得・タイムライン取得・投稿・スレッド取得を短いコードで呼び出せます。

```java
import neco.atproto.client.AtprotoClient;

AtprotoClient client = AtprotoClient.connect("https://bsky.social");
AtprotoClient.LoginResult login = client.login("alice.bsky.social", "app-password");
var profile = login.client().getProfile("alice.bsky.social");
var post = login.client().createPost("Hello from neco-atproto");
```

任意の XRPC 操作には `call` を、複数手順のレシピ実行には `runRecipe` を使えます。純粋ワイヤー変換だけを使う例もそのまま動作します。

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
| `neco.atproto.client.AtprotoClient` | 薄い HTTP クライアント入口 ( 原子的なセッション保持、汎用操作呼び出し、レシピ実行、補助メソッド ) |
| `neco.atproto.lexicon.Lexicon` | Lexicon 由来の生成型と値コーデック |
| `neco.atproto.adapter.Adapter` | 型記述子、既定値付き復号、書記素数・レコードキー検証、需要部分集合での `NotMaterialized` 判定 |
| `neco.atproto.stream.Drisl` | 決定論的 CBOR の純粋復号 |
| `neco.atproto.stream.Car` | 上限付き CAR v1 アーカイブの純粋復号 |
| `neco.atproto.stream.Stream` | firehose フレームの復号とスキーマ検証 |
| `neco.atproto.wire.Wire` | XRPC 操作の要求符号化、応答復号、エラー分類 |
| `neco.atproto.permission.Permission` | 権限集合文書の受理、解釈、認可評価 |
| `neco.atproto.goals.Goals` | リソース `goals_catalog.json.gz` による複数手順の実行 |
| `neco.atproto.network.NetworkBinding` | 単一操作の HTTP 実行 ( `JavaNetworkExecutor` ) と再試行規則 |

五言語間の対応は [docs/languages.md](../../docs/languages.md)、用語定義は [docs/terminology.md](../../docs/terminology.md) を参照してください。

各クライアントはセッション状態を原子的に保持します。

- `restoreSession`: 保存済みセッションから新しいクライアントを生成
- `withBearer`: ベアラー資格情報で新しいクライアントを生成
- `withoutSession`: 未認証の新しいクライアントを生成
- `login`: 認証を実行して保持セッションを更新
- `refreshSessionExchange`: 一回限りの更新交換でセッションを更新
- `deleteSessionExchange`: 一回限りの削除交換でセッションを消去

## ビルドと検証

ライブラリとスモークテスト用クラスのコンパイルは以下のコマンドで行います。

```sh
cd packages/java
./gradlew build
```

スモークテスト群にはクライアント検証の `ClientSmoke` と CAR フィクスチャ復号の `CodecSmoke` を含みます。フィクスチャ取得とあわせてリポジトリルートの `./release-gate.sh` から一括実行できます。

## ライセンス

[MIT License](../../LICENSE)
