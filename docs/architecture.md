# 構成と依存関係

[文書一覧](README.md) | [neco-atproto の概要](../README-ja.md)

プロトコル層・サーバー層・五言語 SDK・コマンドラインツールの依存方向は、外部基盤から上位へ向かう一方向です。各用語は [用語索引](terminology.md)、ゴールと基盤の関係は [ゴール・レシピと基盤構成](goals-and-foundations.md) を参照してください。

## クレートの依存方向

ライブラリおよび実行バイナリの直接依存を図にまとめます。設計時コード生成器と共通対話補助クレートは後段の表に示します。

```mermaid
graph LR
    CORE["neco-atproto-core"]
    XRPC["neco-atproto-xrpc"]
    ID["neco-atproto-identity"]
    REPO["neco-atproto-repo"]
    SYNC["neco-atproto-sync"]
    DATUM["neco-atproto-datum"]

    SDK["neco-atproto"]
    SC["neco-atproto-server-core"]
    PDS["neco-atproto-pds"]
    RELAY["neco-atproto-relay"]
    SRV["neco-atproto-server"]

    CLI["neco-atproto-cli"]
    PDSCLI["neco-atproto-pds-cli"]
    DOCKER["neco-atproto-docker-pds"]

    CORE --> XRPC
    CORE --> ID
    XRPC --> ID
    CORE --> REPO
    CORE --> SYNC
    REPO --> SYNC
    CORE --> DATUM
    REPO --> DATUM

    CORE --> SDK
    XRPC --> SDK
    ID --> SDK
    SYNC --> SDK

    CORE --> SC
    REPO --> SC
    XRPC --> SC

    CORE --> PDS
    ID --> PDS
    REPO --> PDS
    SC --> PDS
    SYNC --> PDS
    XRPC --> PDS
    DATUM --> PDS

    SDK --> RELAY
    CORE --> RELAY
    REPO --> RELAY
    XRPC --> RELAY
    SC --> RELAY
    SYNC --> RELAY
    DATUM --> RELAY

    SC --> SRV
    PDS --> SRV
    RELAY --> SRV
    SYNC --> SRV

    SDK --> CLI
    ID --> CLI
    CORE --> CLI
    XRPC --> CLI

    PDS --> PDSCLI
    SDK --> PDSCLI
    XRPC --> PDSCLI

    PDS --> DOCKER
    CORE --> DOCKER
    ID --> DOCKER
    XRPC --> DOCKER
```

依存はすべて外部基盤からプロトコル層、サーバー層およびクライアント層へ向かう一方向で閉じているため、各機能を個別のライブラリとして組み合わせて利用できます。

## ワークスペースのクレート一覧

### crates.io 登録クレート

| クレート | MSRV | 役割 |
|---|---|---|
| [`neco-atproto-core`](../protocol/core/) | 1.82 | 基本識別子・日時・言語タグ・AT URI の検証済み型 |
| [`neco-atproto-xrpc`](../protocol/xrpc/) | 1.88 | XRPC 要求の符号化、応答復号、通信実行境界とアプリパスワード型 |
| [`neco-atproto-identity`](../protocol/identity/) | 1.88 | ハンドルと DID の解決、公開鍵変換、PLC 操作と監査ログ検証 |
| [`neco-atproto-repo`](../protocol/repo/) | 1.82 | ブロックストア、MST、コミット v3 署名、CAR 入出力と包含証明 |
| [`neco-atproto-sync`](../protocol/sync/) | 1.82 | firehose のフレーム符号化・復号、再送バス、購読クライアント |
| [`neco-atproto-datum`](../protocol/datum/) | 1.82 | MST 二次索引、原子的射影フック、パリティ修復 |
| [`neco-atproto`](../packages/rust/) | 1.88 | 生成型・コーデックに加え、通信クライアント・OAuth・購読を備えた SDK |
| [`neco-atproto-server-core`](../services/core/) | 1.88 | ルーティング抽象、ベアラー認証、組込み HTTP・WebSocket ホスト |
| [`neco-atproto-pds`](../services/pds/) | 1.88 | 永続化・firehose・PLC 連携を備えた PDS |
| [`neco-atproto-relay`](../services/relay/) | 1.88 | upstream PDS の購読を中継するリレー |
| [`neco-atproto-server`](../services/) | 1.88 | サーバー層各クレートを機能フラグで選択するアンブレラクレート |

### リポジトリから直接ビルドするクレート

実行バイナリと設計時コード生成器は `Cargo.toml` で `publish = false` を指定しており、リポジトリから直接ビルドして利用します。

| クレート | 役割 |
|---|---|
| [`neco-atproto-cli`](../cli/atproto/) | アカウント操作と閲覧・投稿を担うクライアント CLI |
| [`neco-atproto-pds-cli`](../cli/pds/) | ローカル開発用 PDS の起動とアカウント作成を担う CLI |
| [`neco-atproto-cli-interaction`](../cli/interaction/) | 両 CLI 共通の対話入力・確認プロンプト・REPL 基盤 |
| [`neco-atproto-docker-pds`](../services/pds/docker/) | 環境変数から本番構成の PDS を起動するコンテナ用バイナリ |
| [`neco-atproto-adapter`](../codegen/adapter/) | Lexicon 解析と型シグニチャ・AT 宣言への変換 |
| [`neco-atproto-generator`](../codegen/generator/) | 閉包収集、ゴール合成、五言語向け生成データの出力 |

これらとは Cargo ワークスペースを分けた crates.io 配布外の検証パッケージとして、暗号・符号化の差分テストと有界ファジングを担う `verification/differential` を配置しています。加えて、`fuzz/` には探索的ファジング用のターゲット群をまとめています。参照実装クレートはこの検証境界のみに閉じており、配布クレートの依存グラフから分離されています。検証範囲と再現手順は [検証と信頼根拠](verification.md) を参照してください。

## 外部依存の基盤

プロトコル層と五言語 SDK の外部依存はすべてレジストリから解決されます。主要な依存群を挙げます。

- [neco-crypto](https://github.com/barineco/neco-crypto): ハッシュ、署名、CID、DAG-CBOR、および CAR ライブラリ群
- [necoherence](https://github.com/barineco/necoherence): 型検証・コード生成・合成実行基盤と各言語の HTTP アダプター
- [neco-quotient](https://github.com/barineco/neco-quotient): `necoherence` が内部で利用する商・証明書照合・保持判定・正規符号化基盤 ( 詳細は [ゴール・レシピと基盤構成](goals-and-foundations.md) )
- [neco-server](https://github.com/barineco/neco-server): 組込み HTTP サーバー基盤
- 補助ライブラリ: 厳密 JSON 解析、有限体演算、および誤り訂正符号クレート群
