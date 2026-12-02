# neco-atproto-server-core

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

サーバー構築に必要なルーティング抽象、ベアラー認証、リポジトリ操作コンテキスト、決定論的レコード変換、および組込み HTTP・WebSocket ホスト ( 機能フラグ `host-adapter` ) を提供するライブラリです。対応環境は Rust 1.88 以降です。

## 導入

```toml
[dependencies]
neco-atproto-server-core = "0.1"

# 組込み HTTP・WebSocket ホストを有効にする場合
neco-atproto-server-core = { version = "0.1", features = ["host-adapter"] }
```

## 使用例

```rust
use std::sync::{Arc, Mutex};
use neco_atproto_server_core::http_host::{App, bind_listener, from_fn_with_state, serve};
use neco_atproto_server_core::{Router, bearer_auth};

let app = App::new(Arc::new(Mutex::new(state)))
    .route_query("com.example.ping", |state, params, auth| { /* ... */ })
    .layer(from_fn_with_state(validator, bearer_auth));
let listener = bind_listener("127.0.0.1:8080".parse()?)?;
serve(listener, app)?;
```

## 主な API

| 項目 | 役割 |
|---|---|
| `Router`, `xrpc_route` | XRPC クエリ・プロシージャ・バイナリ経路の登録抽象 |
| `auth::TokenValidator` | ベアラートークン検証と認証情報の抽出 |
| `context::PdsContext` | レコード CRUD・一括書き込み・証明取得・ブロブ操作の共通トレイト |
| `state::PdsState` | コミット管理を包んで操作コンテキストを実装するリポジトリ状態 |
| `dag_cbor::encode_record` | JSON レコードを決定論的 DAG-CBOR へ符号化 |
| `dag_cbor::decode_record` | 決定論的 DAG-CBOR を JSON レコードへ復号 |
| `host_adapter::bearer_auth` | 組込みサーバー向けの XRPC ハンドラと認証ミドルウェア ( 機能 `host-adapter` ) |
| `http_host::App` | 組込みサーバー実行と 32 MiB 上限の取り込みスプール ( 機能 `host-adapter` ) |

## 検証

```sh
cargo test -p neco-atproto-server-core --all-features
```

## ライセンス

[MIT License](LICENSE)
