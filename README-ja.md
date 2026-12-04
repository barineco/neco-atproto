# neco-atproto

[English](README.md)

AT Protocol のプロトコル実装、PDS とリレー、コマンドラインツール、および Rust・Python・TypeScript・Java・Gleam の五言語 SDK を提供するリポジトリです。

## クイックスタート

### ログインして投稿する ( Rust SDK )

Rust・Python・TypeScript・Java・Gleam の全言語で、共通の薄い HTTP クライアント入口 ( `AtprotoClient` / `client` ) からすぐにログイン・閲覧・投稿を試せます。

```rust
use neco_atproto::AtprotoClient;

let client = AtprotoClient::new("https://bsky.social")?;
let (authed, _session) = client.login("alice.bsky.social", "app-password")?;
let profile = authed.get_profile("alice.bsky.social")?;
let post = authed.create_post("Hello from neco-atproto", None)?;
```

各言語の最短例と導入手順はそれぞれのパッケージ文書にまとめています。

- [Rust SDK](packages/rust/README-ja.md)
- [Python SDK](packages/python/README-ja.md)
- [TypeScript SDK](packages/typescript/README-ja.md)
- [Java SDK](packages/java/README-ja.md)
- [Gleam SDK](packages/gleam/README-ja.md)

### ローカル PDS と CLI を試す

ローカル開発用 PDS は簡易 PLC ディレクトリを内蔵しているため、外部ネットワークなしでアカウント作成からログイン・投稿までを一続きで確認できます。まず CLI インストーラーで二つのバイナリを導入してください。

```sh
cli/pds/scripts/install-neco-atproto-pds-cli
cli/atproto/scripts/install-neco-atproto-cli
```

続いて、ローカル PDS の起動・アカウント作成・投稿を順に実行します。

```sh
# 1. 端末 1: メモリ上でローカル PDS を起動
neco-atproto-pds-cli serve --port 2583 --memory

# 2. 端末 2: ローカルアカウントを作成
neco-atproto-pds-cli create-account --handle alice.test --host http://127.0.0.1:2583

# 3. 端末 2: 接続先を向けてログインし投稿
neco-atproto-cli config set pds-endpoint http://127.0.0.1:2583
neco-atproto-cli config set plc-directory http://127.0.0.1:2583
neco-atproto-cli login app-password alice.test
neco-atproto-cli post "Hello from a local PDS"
```

永続ディレクトリを指定した再起動確認や OAuth ログインの詳細は [`neco-atproto-pds-cli`](cli/pds/README-ja.md) と [`neco-atproto-cli`](cli/atproto/README-ja.md) を参照してください。

## 用途別の入口

| やりたいこと | 入口 |
|---|---|
| MST・CAR v1・コミット v3・レコード証明だけ使う | [`neco-atproto-repo`](protocol/repo/README-ja.md) |
| 識別子検証・XRPC を使う | [`neco-atproto-core`](protocol/core/README-ja.md)・[`neco-atproto-xrpc`](protocol/xrpc/README-ja.md) |
| PLC 解決・firehose 処理を使う | [`neco-atproto-identity`](protocol/identity/README-ja.md)・[`neco-atproto-sync`](protocol/sync/README-ja.md) |
| ローカル PDS やリレーを動かす | [`neco-atproto-pds-cli`](cli/pds/README-ja.md)・[`neco-atproto-server`](services/README-ja.md) |
| 各言語の SDK からログイン・閲覧・投稿する | [Rust](packages/rust/README-ja.md)・[Python](packages/python/README-ja.md)・[TypeScript](packages/typescript/README-ja.md)・[Java](packages/java/README-ja.md)・[Gleam](packages/gleam/README-ja.md) |
| 複数手順を検証済み計画として五言語で共通実行する | [ゴール・レシピと基盤構成](docs/goals-and-foundations.md) |

## プロトコル crate

各層を独立したクレートとして組み合わせて利用できます。

| crate | 役割 |
|---|---|
| [`neco-atproto-core`](protocol/core/README-ja.md) | DID・ハンドル・NSID・TID・CID・日時・言語タグ・AT URI の検証済み型 |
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

同一の Lexicon 仕様から生成した型・コーデック・純粋復号器と共通の薄い HTTP クライアント入口を五言語で提供しています。

| 言語 | パッケージ | 特徴 |
|---|---|---|
| Rust | [`packages/rust`](packages/rust/README-ja.md) | 薄い HTTP クライアント・生成型・純粋復号に加え、経路検証付き `Client`・OAuth・ライブ購読・型付きファサードを搭載 |
| Python | [`packages/python`](packages/python/README-ja.md) | 薄い HTTP クライアント、生成型、純粋復号、ワイヤー変換、権限評価、および複数手順実行 |
| TypeScript | [`packages/typescript`](packages/typescript/README-ja.md) | 薄い HTTP クライアント、生成型、純粋復号、ワイヤー変換、権限評価、および複数手順実行 |
| Java | [`packages/java`](packages/java/README-ja.md) | 薄い HTTP クライアント、生成型、純粋復号、ワイヤー変換、権限評価、および複数手順実行 |
| Gleam | [`packages/gleam`](packages/gleam/README-ja.md) | 薄い HTTP クライアント、生成型、純粋復号、ワイヤー変換、権限評価、および複数手順実行 |

## コマンドラインツール

対象 OS である macOS と Linux で動作するコマンドラインツールを同梱しています。

| ツール | 配置先 | 用途 |
|---|---|---|
| [`neco-atproto-cli`](cli/atproto/README-ja.md) | `cli/atproto` | OAuth・アプリパスワードでのログイン、プロフィール・タイムライン・スレッド・通知の閲覧、投稿、複数手順実行、対話モード |
| [`neco-atproto-pds-cli`](cli/pds/README-ja.md) | `cli/pds` | ローカル開発用 PDS の起動・停止、状態確認、アカウント作成、対話モード |

## 検証と信頼根拠

プロトコル互換性と暗号・符号化実装の妥当性は、リポジトリ内の再現可能な検証スイートで確かめています。

- 構文と識別子の相互運用テスト: `protocol/core` で公式テストベクターに対する受理・拒否を検証
- リポジトリの互換性テスト: `protocol/repo` で MST・CAR・コミット v3・包含証明を検証
- 同期と永続化の検証: アイデンティティ解決と購読フレーム再送を検証。永続化復旧と `repo_compatibility` は `services/pds` で検証
- 暗号・符号化の差分検証: 別ワークスペースの配布外パッケージ `verification/differential` で、各暗号・符号化クレートを参照実装と突き合わせて検証
- 境界ファジング: 任意バイト列と深い入れ子入力を各境界パーサへ投入。長時間の探索実行向けに `fuzz/` 配下へ `cargo-fuzz` ターゲット群を同梱
- 五言語統合検証: `./release-gate.sh` により五言語のビルド、単体・統合テスト、ループバック HTTP 通信テスト、および CAR フィクスチャ復号を一括確認

ローカル環境で各検証を再現できます。

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --manifest-path verification/differential/Cargo.toml
./release-gate.sh
```

現行の安定・LTS 系列に合わせた実行環境要件は次のとおりです。

- Rust: 1.88 以降
- Python: 3.12 以降
- TypeScript: Node 22 以降
- Java: Java 21 および Gradle 9.8.1
- Gleam: Erlang ターゲット
- 共通基盤: `necoherence` 0.4.0

検証範囲とファジングの実行手順は [検証と信頼根拠](docs/verification.md) を参照してください。

## 複数手順の検証済み実行と詳細文書

単発の XRPC 呼び出しから一歩進み、認証獲得からプロフィール取得や動画アップロードまでの一連の手順を型検査付きの計画 ( ゴール・レシピ ) として五言語で共通実行したい場合は、[ゴール・レシピと基盤構成](docs/goals-and-foundations.md) をご覧ください。その他の詳細な設計と仕様は `docs/` 配下にまとめています。

- [構成と依存関係](docs/architecture.md): 各層の責務、依存グラフ、crates.io 登録対象とリポジトリ内ビルドの区分
- [用語索引](docs/terminology.md): DRISL、CAR、MST、権限集合、ゴール・レシピなど主要概念の定義
- [ゴール・レシピと基盤構成](docs/goals-and-foundations.md): 複数手順の合成実行の仕組み、および `necoherence`・`neco-quotient` との関係
- [五言語 SDK の対応](docs/languages.md): モジュール対応表、実行環境要件、および Rust 固有拡張との境界
- [Lexicon のコード生成](docs/codegen.md): 対象スキーマの範囲、外部 upstream ファイルの取得手順、`--demand` による需要部分集合生成、生成物の一覧
- [PDS の仕様](docs/pds.md): エンドポイント一覧、永続スキーマ版 6、および PLC 更新と firehose 再送
- [検証と信頼根拠](docs/verification.md): 相互運用テスト、暗号・符号化の差分検証、境界ファジングの再現手順

## セキュリティと貢献

脆弱性の報告手順は [SECURITY.md](SECURITY.md)、開発環境とコントリビューションの基準は [CONTRIBUTING.md](CONTRIBUTING.md) を参照してください。

## ライセンス

[MIT License](LICENSE)
