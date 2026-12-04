# 検証と信頼根拠

[文書一覧](README.md) | [neco-atproto の概要](../README-ja.md)

プロトコル層・サーバー層・五言語 SDK の正しさと境界安全性は、相互運用テスト、参照実装との差分検証、境界パーサへのファジング、および五言語統合検証を組み合わせて確かめています。

## 相互運用テストとワークスペース検証

Rust ワークスペースには、AT Protocol の公式仕様とテストベクターに沿った検証スイートを収めています。

- 構文と識別子 ( `protocol/core` ): DID・ハンドル・NSID・TID・CID・日時・言語タグ・AT URI の受理と拒否
- リポジトリ互換性 ( `protocol/repo` ): MST 構造、コミット v3 署名・検証、CAR v1 入出力、レコード包含証明
- アイデンティティ ( `protocol/identity` ): `did:key` 変換と PLC 監査ログの検証
- 同期と購読 ( `protocol/sync` ): firehose フレームの分割と購読制御
- PDS ( `services/pds` ): 認証・永続化・再起動復旧・再送・PLC 更新を検証。リポジトリ互換試験は `repo_compatibility` で実施
- リレー ( `services/relay` ): upstream PDS の購読中継と配送整合性の検証

ワークスペース全体の書式、静的解析、およびテストはリポジトリルートから実行できます。

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## 暗号・符号化の差分検証と境界ファジング

本リポジトリでは、署名・CID・DAG-CBOR・CAR の実装に [neco-crypto](https://github.com/barineco/neco-crypto) を採用しています。公開対象クレートの依存ツリーへ外部の参照実装を混ぜずに挙動を客観検証するため、Cargo ワークスペースを分けた crates.io 配布外の検証パッケージ `verification/differential` を設けています。

### 差分検証の対象と参照実装

| 検証対象 | 参照実装 | 観測する性質 |
|---|---|---|
| secp256k1 鍵生成と署名検証 ( `neco-secp` ) | `k256` | 圧縮公開鍵・低 S 署名の一致、相互検証、高 S 値および改ざん入力の拒否 |
| SHA-256 ダイジェスト ( `neco-sha2` ) | `sha2` | 任意入力バイト列に対するハッシュ値の完全一致 |
| P-256 鍵生成と署名検証 ( `neco-p256` ) | `p256` | 圧縮公開鍵・低 S 署名の一致、相互検証、高 S 値および改ざん入力の拒否 |
| コミット v3 署名検証・secp256k1 ( `neco-atproto-repo` ) | `k256` | 双方向検証と鍵種不一致の拒否 |
| コミット v3 署名検証・P-256 ( `neco-atproto-repo` ) | `p256` | 双方向検証と鍵種不一致の拒否 |
| CID v1 の Raw 表現 ( `neco-cid` ) | `cid` | バイト列・文字列表現の一致と相互再解析 |
| CID v1 の DAG-CBOR 表現 ( `neco-cid` ) | `cid` | バイト列・文字列表現の一致と相互再解析 |
| DAG-CBOR 符号化と復号 ( `neco-cbor` ) | `serde_ipld_dagcbor` | 生成木に対するバイト列完全一致、往復復号一致、非正規ベクターの拒否 |
| DRISL 厳密復号 ( `neco-atproto::drisl` ) | `serde_ipld_dagcbor` | 正規出力の受理と正規化変換、および禁止型・非正規表現の拒否 |
| MST とレコード包含証明 ( `neco-atproto-repo` ) | 内部不変量検査 | 挿入順不変性とレコード包含証明の検証 |
| CAR v1 復号と入出力 ( `neco-atproto::car` ) | 内部不変量検査 | アーカイブ往復一致と切り詰め入力の拒否 |

### 境界パーサの異常入力検査

同じパッケージの `boundary_fuzz` では、外部入力を受け取る境界パーサへ生成バイト列と深い入れ子などの敵対的入力を投入し、不正入力をすべて明示的な失敗値 ( `Result::Err` ) として返すことを確かめます。検証対象の境界は次のとおりです。

- CAR 復号と有界リポジトリ取り込み
- DRISL と DAG-CBOR の復号
- firehose のフレーム分割とメッセージ復号
- 識別子・日時・言語タグ・AT URI の構文解析
- PDS のトークン署名検証 ( JWT HS256 )

差分テストと有界の境界検査は、単一コマンドでローカル再現できます。

```sh
cargo test --manifest-path verification/differential/Cargo.toml
```

### `cargo-fuzz` ターゲット

長時間の探索的ファジング向けには、Cargo ワークスペースを分けた `fuzz/` パッケージに libFuzzer ターゲットを用意しています。

- `car_decode`: CAR v1 復号と有界リポジトリ取り込み
- `drisl_decode`: DRISL と DAG-CBOR 復号
- `firehose_frame`: firehose フレーム分割とスキーマ照合復号
- `identifiers`: 識別子・日時・言語タグ・AT URI の構文解析
- `pds_jwt`: PDS トークン検証

ツールチェーン nightly と `cargo-fuzz` を導入した環境での実行例です。

```sh
cargo +nightly fuzz run --fuzz-dir fuzz drisl_decode -- -max_total_time=60
```

検証範囲はローカルおよび CI での有界実行と `cargo-fuzz` ターゲットによる再現に絞っており、常駐の外部ファジングサービスは対象外としています。

## 五言語統合検証

Rust・Python・TypeScript・Java・Gleam のビルド、単体・統合テスト、実 HTTP ループバックを使ったクライアント検証、および CAR フィクスチャ復号は、リポジトリルートの統合スクリプトで一括検証できます。

```sh
./release-gate.sh
```

Rust SDK 単独のライブラリ境界と外部利用者のビルド確認も、続けて検証できます。

```sh
python3 packages/rust/tests/verify_sdk_library_only.py
cargo test --manifest-path packages/rust/tests/fixtures/sdk-consumer/Cargo.toml
```
