# 五言語 SDK の対応

[文書一覧](README.md) | [neco-atproto の概要](../README-ja.md)

同一の Lexicon 仕様とゴールカタログから生成した SDK を、Rust・Python・TypeScript・Java・Gleam の五言語で提供しています。各パッケージは同じ型定義・コーデック・ゴールカタログを共有し、同じ入力に対して一致する検証・復号・実行結果を返します。用語は [用語索引](terminology.md)、ゴールと基盤の関係は [ゴール・レシピと基盤構成](goals-and-foundations.md) を参照してください。

## 言語ごとのパッケージと実行環境

| 言語 | 実行環境要件 | 基盤版 | 文書 |
|---|---|---|---|
| Rust | 1.88 以降 | 0.3.2 | [Rust 向け文書](../packages/rust/README-ja.md) |
| Python | 3.14 以降 | 0.3.0 | [Python 向け文書](../packages/python/README-ja.md) |
| TypeScript | Node 22 以降・ESM | 0.3.0 | [TypeScript 向け文書](../packages/typescript/README-ja.md) |
| Java | Java 21・Gradle 9.8.1 | 0.3.0 | [Java 向け文書](../packages/java/README-ja.md) |
| Gleam | Erlang ターゲット | 0.3.0 | [Gleam 向け文書](../packages/gleam/README-ja.md) |

基盤版は依存する `necoherence` のバージョンを表します。非 Rust 四言語はいずれも対応言語版の HTTP アダプター 0.3.0 もあわせて利用します。

## 五言語で共通する機能

各言語のパッケージは次の機能領域を共通実装しています。

| 機能領域 | 内容 |
|---|---|
| Lexicon 型とコーデック | SDK 向け閉包に含まれる全型定義と値コーデック |
| AT アダプター | 型記述子、既定値付き復号、書記素数計算、レコードキー検証 |
| DRISL と CAR 復号 | 上限付き CAR v1 アーカイブと決定論的 CBOR の純粋復号 |
| 購読フレーム復号 | firehose のフレーム分割とスキーマ照合付き復号 |
| XRPC ワイヤー変換 | XRPC 操作の要求符号化、応答復号、エラー分類 |
| 権限集合の評価 | 独立した権限集合文書の受理、解釈、および認可判定 |
| ゴール実行 | 同梱カタログ `goals_catalog.json.gz` によるゴール・レシピ実行 |

各言語での具体的なモジュール名とインポート形式は次のとおりです。

```text
Rust:       neco_atproto::{lexicon, adapter, drisl, car, stream, wire, permission, goals}
Python:     neco_atproto (top-level re-exports + submodules lexicon, adapter, permission, goals)
TypeScript: neco-atproto (namespaces lexicon, adapter, goals + top-level re-exports for others)
Java:       neco.atproto.{lexicon, adapter, stream, wire, permission, goals, network}
Gleam:      lib (facade) + neco_atproto/{lexicon, adapter, drisl, car, stream, wire, permission, goals}
```

## 通信層と Rust 固有の拡張

非 Rust 四言語は、単一操作の HTTP 実行を担う低水準バインディングを持ちます。

- Python: `neco_atproto.network_binding` ( `HttpNetworkExecutor` )
- TypeScript: トップレベルエクスポートの `FetchNetworkExecutor`
- Java: `neco.atproto.network.NetworkBinding` ( `JavaNetworkExecutor` )
- Gleam: `network_binding` ( `http_executor` )

既定の再試行規則集合はいずれも空であり、認証ヘッダーと再試行制御は呼び出し側が明示的に与える設計です。

これらに加えて Rust SDK は、アプリケーション構築に必要な高水準クライアント層を提供します。

- クライアントと経路検査: 経路ロールと認証種別を検証しながら実行する `Client`
- 型付きファサード: XRPC 操作と動画アップロード経路を直接呼び出す `sdk` モジュール
- セッション資格情報: ベアラーと DPoP 資格情報を保存形式で保持する `StoredSession`
- 認可クライアント: PKCE・PAR・DPoP を実装した `oauth` モジュール
- ライブ購読: カーソル順序検証と再開制御を備えた `subscription` モジュール
- 型付きゴール実行: 静的型付き識別子でクライアントへ直結する `GoalEngine`

## 五言語の一括検証

全言語のビルド、テスト、および CAR フィクスチャ復号のスモークテストはリポジトリルートの統合スクリプトで一括実行できます。

```sh
./release-gate.sh
```

個別の言語だけを検証するコマンドは次のとおりです。

```sh
cargo test --workspace
(cd packages/python && python3 -m pytest tests)
(cd packages/typescript && npm run build && npx --no-install vitest run)
(cd packages/gleam && gleam test)
(cd packages/java && ./gradlew build)
```
