# neco-atproto-relay

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

指定した upstream PDS から firehose を購読し、連番を振り直して購読者へ中継するリレー実装です。対応環境は Rust 1.88 以降で、必要に応じて `neco-atproto-datum` の二次索引へ受信コミットを自動で書き込んで更新できます。

## 導入

```toml
[dependencies]
neco-atproto-relay = "0.3"
```

アンブレラクレート `neco-atproto-server` の機能フラグ `bgs` からも利用できます。

## 使用例

```rust
use std::sync::{Arc, Mutex};
use neco_atproto::subscription::{
    SubscribeReposParameters, SubscriptionControl, SubscriptionEndpoint,
};
use neco_atproto_datum::MstIndexStore;
use neco_atproto_relay::BgsBuilder;

let request = neco_atproto::Client::new()?.subscription_request(
    SubscriptionEndpoint::development("ws://127.0.0.1:2583")?,
    SubscribeReposParameters { cursor: None, extras: vec![] },
)?;
let builder = BgsBuilder::new(request)
    .event_bus_capacity(1024)
    .with_host("http://127.0.0.1:2583", "did:web:pds.test")
    .with_datum_index(Arc::new(Mutex::new(MstIndexStore::new())));
let (app, state) = builder.build_app_with_state();
let _worker = builder.start_consumer(state.event_bus().clone(), SubscriptionControl::default());
app.serve("127.0.0.1:2584".parse()?)?;
```

## 提供するエンドポイント

| エンドポイント | メソッド | 役割 |
|---|---|---|
| `com.atproto.sync.subscribeRepos` | WebSocket | カーソル再送と期限切れ通知を備えた firehose 中継 |
| `com.atproto.sync.listHosts` | GET | 登録済み upstream ホスト一覧のページング取得 ( 上限 1 から 100 件、既定 100 件 ) |
| `com.atproto.sync.getHostStatus` | GET | 指定ホスト名の稼働状態取得 ( 未登録時は 404 を返却 ) |

## 主な API

| 型 / 関数 | 役割 |
|---|---|
| `BgsBuilder` | 接続先 upstream 購読要求・イベントバス容量 ( 既定 1024 )・ホスト一覧・二次索引のビルダー |
| `BgsApp`, `BgsState` | サーバー実行器と共有状態 ( 登録ホスト一覧を含む ) |
| `BgsEventBus`, `build_bgs_event_bus` | 購読者への配信と履歴再送を担うイベントバス型と構築関数 |
| `BgsConsumerHandler`, `consumer::run_consumer` | 受信処理、処理済みカーソルでの再接続、および受信コミットの索引更新 |
| `error::BgsFailure`, `error::BgsCause` | 処理済みカーソルと失敗原因 ( 購読・索引・射影・配信・期限超過 ) のエラー型 |

## 検証

```sh
cargo test -p neco-atproto-relay --features test-fixtures
```

## ライセンス

[MIT License](LICENSE)
