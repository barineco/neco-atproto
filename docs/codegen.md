# Lexicon のコード生成

[文書一覧](README.md) | [neco-atproto の概要](../README-ja.md)

五言語 SDK の型定義、コーデック、アダプター、Rust 向けファサード、およびゴールカタログは、AT Protocol の upstream 仕様から決定的に生成します。完全 CC0 の構文フィクスチャを除く外部の upstream ファイルは、マニフェストでハッシュを固定し必要時に取得して検証します。

## 対象とする Lexicon の範囲

コード生成の入力スキーマには、SDK 生成に使う閉じた集合と、網羅検証および PDS 契約生成に使う大規模コーパスの二種類があります。

| 対象集合 | 構成 | 用途 |
|---|---|---|
| SDK 向け閉包 | 標準 Lexicon と補助宣言の依存閉包 | 五言語 SDK とゴールカタログの生成 |
| 検証・PDS コーパス | 公式 Lexicon とコミュニティ拡張一式 | アダプター網羅検証と PDS 契約生成 |

SDK 向け閉包には対象とする HTTP 操作、購読 `com.atproto.sync.subscribeRepos`、および投稿・フォロー・ブロックの基本レコード型から到達する全型定義が含まれます。ゴールとレシピの仕組みおよび `necoherence` による合成の詳細は [ゴール・レシピと基盤構成](goals-and-foundations.md) を参照してください。

## 生成に関わるディレクトリ

- `codegen/adapter`: Lexicon JSON を厳密な数値・キー表現のまま読み込み、型シグニチャと AT 固有宣言へ変換
- `codegen/generator`: 入力文書の検証、依存閉包の収集、需要部分集合の計算、ゴール合成、および生成用交換データの組み立てを実行
- `codegen/declarations`: エラー応答型と外部条件など、AT 語彙へ補う補助宣言を配置
- `codegen/inputs`: 外部 upstream ソースのハッシュ固定マニフェスト、ライセンス通知、およびプロファイル定義を配置
- `codegen/scripts/fetch-sources.py`: マニフェストに基づき upstream ファイルを取得し、バイト長・SHA-256・Git blob SHA-1 を照合
- `codegen/render.py`: 生成器とレンダラーを実行し、各言語の出力ファイル、圧縮アセット、およびマニフェストを更新

## 外部 upstream ファイルの取得と再生成手順

生成や検証に必要な upstream ファイルは、取得スクリプトでキャッシュ領域 `codegen/inputs/` 配下 ( Git 無視対象 ) へ展開します。

| グループ | 内容 |
|---|---|
| `car-fixture` | CAR v1 テスト用バイナリとレイアウト定義 |
| `lexicon` | SDK 向けの Lexicon JSON と仕様文書 |
| `protocol` | CAR・DAG-CBOR・DRISL・識別子仕様と Unicode 16.0.0 データ |
| `permission` | 権限集合の仕様文書 |
| `codegen` | コード生成向け一式 ( 既定グループ ) |
| `pds` | 検証・PDS 契約生成向けコーパス一式 |
| `all` | 上記すべて |

リポジトリのルートから再生成を実行する手順です。

```sh
python3 codegen/scripts/fetch-sources.py --group codegen
python3 codegen/render.py
```

スクリプト `codegen/render.py` は既定の入力パスにキャッシュが無い場合、自動で取得スクリプトを呼び出します。用途に応じて次の切り替えを行えます。

- 自動取得の抑止: 環境変数 `NECO_ATPROTO_NO_FETCH=1` を指定
- キャッシュ整合性のみ検査: 取得スクリプトへ `--check` を付与して実行
- 需要部分集合での生成: `--demand <PATH>` で `MaterializationDemand` 形式の JSON ファイルを指定すると、指定した型とその到達可能閉包だけを具象化。閉包外の宣言済み型に対しては `NotMaterialized` を返し、未定義の型識別子に対する `UnknownTarget` と区別

## 生成される出力ファイル

再生成によって更新される主な成果物と配置先をまとめます。

- 五言語の型とコーデック: 各言語パッケージ配下の `lexicon` モジュール
- 五言語の AT アダプター: 各言語パッケージ配下の `adapter` モジュール
- 五言語の圧縮アセット: 各言語パッケージに同梱する `lexicon.graph.json.gz` および `adapter_library.json.gz`
- 五言語のゴールカタログ: 共有ノードで正規化した `goals_catalog.json.gz` ( スキーマ `atproto-goal-catalog@3` )
- Rust SDK 生成コード: `packages/rust/src/` 配下の `sdk.rs`、ポリシー、およびゴール生成ファイル

これらのダイジェストと使用した生成器の版情報は、すべて `codegen/generated-manifest.json` に記録されます。
