# neco-atproto-server

[English](README.md) | [プロジェクトの概要](../README-ja.md)

AT Protocol のサーバー層クレート群 ( コア・PDS・リレー・同期 ) を機能フラグで選択して利用できるアンブレラクレートです。対応環境は Rust 1.88 以降です。

## 導入

必要な機能だけを有効化して依存へ追加します。既定では `core` のみが有効です。

```toml
[dependencies]
# PDS を利用する場合 ( core と sync を自動有効化 )
neco-atproto-server = { version = "0.2", features = ["pds"] }

# リレーを利用する場合 ( core と sync を自動有効化 )
neco-atproto-server = { version = "0.2", features = ["bgs"] }

# すべてのサーバー機能を有効にする場合
neco-atproto-server = { version = "0.2", features = ["full"] }
```

## 機能フラグとモジュール対応

| 機能フラグ | モジュール | 対象 |
|---|---|---|
| `core` ( 既定 ) | `neco_atproto_server::core` | [サーバーコア](core/README-ja.md) |
| `pds` | `neco_atproto_server::pds` | [PDS](pds/README-ja.md) ( コアと同期を含む ) |
| `bgs` | `neco_atproto_server::bgs` | [リレー](relay/README-ja.md) ( コアと同期を含む ) |
| `sync` | `neco_atproto_server::sync` | [同期・firehose](../protocol/sync/README-ja.md) |
| `full` | 上記すべて | 全機能の有効化 |

## ライセンス

[MIT License](LICENSE)
