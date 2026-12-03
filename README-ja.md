# neco-atproto

[English](README.md)

AT Protocol のプロトコル実装、PDS とリレー、コマンドラインツール、および五言語 SDK を提供するリポジトリです。

## プロトコル crate

各層を独立したクレートとして組み合わせて利用できます。

| crate | 役割 |
|---|---|
| [`neco-atproto-core`](protocol/core/README-ja.md) | 識別子・ハンドル・日時・言語タグ・AT URI の検証済み型 |
| [`neco-atproto-xrpc`](protocol/xrpc/README-ja.md) | 要求の符号化、応答復号、通信実行境界、アプリパスワード型 |
| [`neco-atproto-identity`](protocol/identity/README-ja.md) | ハンドルと DID の双方向解決、公開鍵変換、PLC 監査ログ検証 |
| [`neco-atproto-repo`](protocol/repo/README-ja.md) | ブロックストア、MST、コミット v3 署名、CAR 入出力と包含証明 |
| [`neco-atproto-sync`](protocol/sync/README-ja.md) | firehose の符号化・復号、再送イベントバス、永続証跡、購読 |
| [`neco-atproto-datum`](protocol/datum/README-ja.md) | 二次索引、原子的射影フック、誤り訂正パリティ修復 |

## サーバー crate

用途に応じて個別クレート、または機能フラグで選択できるアンブレラクレート `neco-atproto-server` を利用できます。

| crate | 役割 |
|---|---|
| [`neco-atproto-server`](services/README-ja.md) | 下位サーバークレートを機能フラグで選択するアンブレラクレート |
| [`neco-atproto-server-core`](services/core/README-ja.md) | ルーティング抽象、ベアラー認証、組込み HTTP・WebSocket ホスト |
| [`neco-atproto-pds`](services/pds/README-ja.md) | 永続化・firehose・PLC 連携を備えた PDS |
| [`neco-atproto-relay`](services/relay/README-ja.md) | upstream PDS の購読を中継するリレー |
| [`neco-atproto-docker-pds`](services/pds/docker/README-ja.md) | コンテナ環境から環境変数設定で PDS を起動する実行バイナリ |

## 五言語 SDK

同一の Lexicon 仕様とゴールカタログから五言語の SDK を生成しています。ゴール・レシピの仕組みおよび `necoherence`・`neco-quotient` との関係は [ゴール・レシピと基盤構成](docs/goals-and-foundations.md)、用語は [用語索引](docs/terminology.md) を参照してください。

| 言語 | パッケージ | 特徴 |
|---|---|---|
| Rust | [`packages/rust`](packages/rust/README-ja.md) | 生成型・コーデックに加え、通信クライアント、OAuth、購読、型付きファサードを搭載 |
| Python | [`packages/python`](packages/python/README-ja.md) | 生成型、純粋復号、ワイヤー変換、権限評価、およびゴール実行 |
| TypeScript | [`packages/typescript`](packages/typescript/README-ja.md) | 生成型、純粋復号、ワイヤー変換、権限評価、およびゴール実行 |
| Java | [`packages/java`](packages/java/README-ja.md) | 生成型、純粋復号、ワイヤー変換、権限評価、およびゴール実行 |
| Gleam | [`packages/gleam`](packages/gleam/README-ja.md) | 生成型、純粋復号、ワイヤー変換、権限評価、およびゴール実行 |

## コマンドラインツール

対象 OS である macOS と Linux で動作するコマンドラインツールを同梱しています。

| ツール | 配置先 | 用途 |
|---|---|---|
| [`neco-atproto-cli`](cli/atproto/README-ja.md) | `cli/atproto` | ログイン、プロフィール・タイムライン・スレッド・通知の閲覧、投稿、ゴール実行、対話モード |
| [`neco-atproto-pds-cli`](cli/pds/README-ja.md) | `cli/pds` | ローカル開発用 PDS の起動・停止、状態確認、アカウント作成、対話モード |

## 詳細文書

詳細な仕様と設計は次の文書を参照してください。

- [構成と依存関係](docs/architecture.md): 各層の責務、依存グラフ、crates.io 登録対象とリポジトリ内ビルドの区分
- [用語索引](docs/terminology.md): ゴール・レシピ、DRISL、CAR、MST、権限集合など主要概念の定義
- [ゴール・レシピと基盤構成](docs/goals-and-foundations.md): ゴールとレシピの仕組み、基盤 necoherence・neco-quotient との関係、およびアーカイブ済み初期構想 ( Laplan ) との関係
- [五言語 SDK の対応](docs/languages.md): モジュール対応表、実行環境要件、および Rust 固有拡張との境界
- [Lexicon のコード生成](docs/codegen.md): 対象スキーマの範囲、外部 upstream ファイルの取得手順、生成物の一覧
- [PDS の仕様](docs/pds.md): エンドポイント一覧、永続スキーマ版 6、および PLC 更新と firehose 再送

## 検証

ワークスペース全体の書式検査、静的解析、およびテストは次のコマンドで実行します。

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

五言語すべてのビルドとテストを一括検証する場合は、リポジトリルートから `./release-gate.sh` を実行してください。必要なツールチェーン要件は [五言語 SDK の対応](docs/languages.md) に記載しています。

## セキュリティと貢献

脆弱性の報告手順は [SECURITY.md](SECURITY.md)、開発環境とコントリビューションの基準は [CONTRIBUTING.md](CONTRIBUTING.md) を参照してください。

## ライセンス

[MIT License](LICENSE)
