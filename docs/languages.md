# 五言語 SDK の対応

[文書一覧](README.md) | [neco-atproto の概要](../README-ja.md)

同一の Lexicon 仕様とゴールカタログから生成した SDK を、Rust・Python・TypeScript・Java・Gleam の五言語で提供しています。各パッケージは共通の型定義・コーデック・薄い HTTP クライアント入口・ゴールカタログを持ち、同じ入力に対して一致する検証・復号・通信結果を返します。用語は [用語索引](terminology.md)、複数手順の実行基盤は [ゴール・レシピと基盤構成](goals-and-foundations.md) を参照してください。

## 言語ごとのパッケージと実行環境

| 言語 | 実行環境要件 | 基盤版 | 文書 |
|---|---|---|---|
| Rust | 1.88 以降 | 0.5.0 | [Rust 向け文書](../packages/rust/README-ja.md) |
| Python | 3.12 以降 | 0.5.0 | [Python 向け文書](../packages/python/README-ja.md) |
| TypeScript | Node 22 以降・ESM | 0.5.0 | [TypeScript 向け文書](../packages/typescript/README-ja.md) |
| Java | Java 21・Gradle 9.8.1 | 0.5.0 | [Java 向け文書](../packages/java/README-ja.md) |
| Gleam | Erlang ターゲット | 0.5.0 | [Gleam 向け文書](../packages/gleam/README-ja.md) |

基盤版は依存する `necoherence` のバージョンを表し、非 Rust 四言語はいずれも対応言語版の HTTP アダプター 0.5.0 をあわせて利用します。いずれの言語版も現行の安定・LTS 系列に合わせた意図的な基準です。

## 五言語で共通する機能

| 機能領域 | 内容 |
|---|---|
| 薄い HTTP クライアント | エンドポイント接続、原子的なセッション状態保持、汎用 XRPC 呼び出し、ログイン・プロフィール・タイムライン・投稿・スレッド取得の補助関数、レシピ実行 |
| Lexicon 型とコーデック | SDK 向け閉包に含まれる型定義と値コーデック、需要部分集合での `NotMaterialized` 判定 |
| AT アダプター | 圧縮アセットから読み込む型記述子、既定値付き復号、書記素数計算、レコードキー検証 |
| DRISL と CAR 復号 | 上限付き CAR v1 アーカイブと決定論的 CBOR の純粋復号 |
| 購読フレーム復号 | firehose のフレーム分割とスキーマ照合付き復号 |
| XRPC ワイヤー変換 | XRPC 操作の要求符号化、応答復号、宣言済みエラーの分類 |
| 権限集合の評価 | 独立した権限集合文書の受理、解釈、および認可判定 |
| ゴール実行 | 共有ノード正規化済みカタログ `goals_catalog.json.gz` による複数手順の実行 |

各クライアントはセッション状態を原子的に保持します。スネークケースを採用する言語では各操作名をアンダースコア区切りで提供します。

- `restoreSession`: 保存済みセッションから新しいクライアントを生成
- `withBearer`: ベアラー資格情報で新しいクライアントを生成
- `withoutSession`: 未認証の新しいクライアントを生成
- `login`: 認証を実行して保持セッションを更新
- `refreshSessionExchange`: 一回限りの更新交換でセッションを更新
- `deleteSessionExchange`: 一回限りの削除交換でセッションを消去

各言語のモジュール名とインポート形式をまとめます。

```text
Rust:       neco_atproto::{AtprotoClient, lexicon, adapter, drisl, car, stream, wire, permission, goals}
Python:     neco_atproto (AtprotoClient + top-level re-exports + submodules client, lexicon, adapter, permission, goals)
TypeScript: neco-atproto (AtprotoClient + namespaces lexicon, adapter, goals + top-level re-exports)
Java:       neco.atproto.{client, lexicon, adapter, stream, wire, permission, goals, network}
Gleam:      lib (facade) + neco_atproto/{client, lexicon, adapter, drisl, car, stream, wire, permission, goals}
```

## 低水準通信層と Rust 固有の拡張

五言語共通の薄いクライアントの下には、単一操作の HTTP 実行を担う低水準バインディングを配置しています。既定の再試行規則集合はいずれも空であり、認証ヘッダーや再試行制御を明示的に組み立てたい用途でも直接利用できます。

- Python: `neco_atproto.network_binding` ( `HttpNetworkExecutor` )
- TypeScript: トップレベルエクスポートの `FetchNetworkExecutor`
- Java: `neco.atproto.network.NetworkBinding` ( `JavaNetworkExecutor` )
- Gleam: `network_binding` ( `http_executor` )

Rust SDK はこれらに加えて、経路ポリシー検査や OAuth・ライブ購読を備えた高水準クライアント層も同梱しています。

- ポリシー検証クライアント: 経路ロールと認証種別を検証しながら実行する `Client`
- 型付き操作ファサード: XRPC 操作と動画アップロード経路を直接呼び出す `sdk` モジュール
- セッション資格情報: ベアラーと DPoP 資格情報を保存形式で保持する `StoredSession`
- 認可クライアント: PKCE・PAR・DPoP を実装した `oauth` モジュール
- ライブ購読: カーソル順序検証と再開制御を備えた `subscription` モジュール
- 型付きゴール実行: 静的型付き識別子で `Client` へ直結する `GoalEngine`

## 五言語の一括検証

全言語のビルド、テスト、および CAR フィクスチャ復号のスモークテストはリポジトリルートの統合スクリプトで一括実行できます。

```sh
./release-gate.sh
```

個別の言語だけを検証するコマンドは以下を使います。

```sh
cargo test --workspace
(cd packages/python && python3 -m pytest tests)
(cd packages/typescript && npm run build && npx --no-install vitest run)
(cd packages/gleam && gleam test)
(cd packages/java && ./gradlew build)
```
