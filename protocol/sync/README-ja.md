# neco-atproto-sync

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

AT Protocol の購読ストリーム向けに、フレームの符号化・復号、連番付与とカーソル再送を備えたイベントバス、永続イベント証跡の検証、および購読クライアントを提供するライブラリです。対応環境は Rust 1.82 以降です。

## 導入

```toml
[dependencies]
neco-atproto-sync = "0.1"

# WebSocket クライアント機能を有効にする場合
neco-atproto-sync = { version = "0.1", features = ["websocket"] }
```

## 使用例

```rust
use neco_atproto_core::{Cid, Did, Tid};
use neco_atproto_sync::decode::{CommitEvent, SyncEvent};
use neco_atproto_sync::helper::{SubscribeReposCursor, SubscribeReposKind};
use neco_atproto_sync::{
    build_commit_frame, encode_commit_event, split_frame, EventBus, ReplayClassification,
    SubscribeReposFrame, UnboundedEventChannel,
};

let event = CommitEvent::new(
    SubscribeReposCursor::new(1),
    Did::new("did:plc:z72i7hdynmk6r22z27h6tvur")?,
    Cid::new("bafyreib2rxk3rybk3aobmv5cjuql3bm2twh4jo5uttv5tldsdmqpfwhxva")?,
    Tid::new("3kfxw7r2k4j2x")?,
    None,
    vec![],
    vec![],
    Some("2024-01-01T00:00:00Z".to_owned()),
    false,
    false,
);
let wire = build_commit_frame(&event)?;
let decoded = SyncEvent::decode(split_frame(&wire)?)?;
assert_eq!(decoded, SyncEvent::Commit(event.clone()));

let bus = EventBus::new(UnboundedEventChannel::new(), 64);
let seq = bus.publish_commit(|seq| {
    let payload = encode_commit_event(&event)?;
    Ok(SubscribeReposFrame { seq, kind: SubscribeReposKind::Commit, payload })
})?;
assert!(matches!(bus.classify_replay(0)?, ReplayClassification::Within(_)));
assert_eq!(seq, 1);
```

## 主な API

| 項目 | 役割 |
|---|---|
| `split_frame` | 2 連続フレームのヘッダーと本文を分割 |
| `decode::SyncEvent::decode` | 分割済みフレームを型付きイベントへ復号 |
| `build_commit_frame`, `build_error_frame` | コミットフレームおよびエラーフレームの符号化 |
| `EventBus`, `UnboundedEventChannel` | 厳密な連番割り当てと履歴保持・購読者分配を行うイベントバス |
| `ReplayClassification` | カーソルの分類結果 ( 未来・保持範囲内・期限切れ ) |
| `verify_repository_event`, `PdsEventWitness` | 永続イベント・差分 CAR・配信証跡の一致検証 |
| `WebSocketFrameSource` | 協調的キャンセルと期限に対応した購読クライアント ( 機能 `websocket` ) |
| `RawWebSocketReceive`, `WebSocketFailure` | 復号前の生フレーム観測と原因参照アクセサを持つ通信失敗 |

## カーソル分類と WebSocket 機能

イベントバスの `classify_replay(cursor)` は次の規則で再送範囲を決定します。

- `cursor` が最新連番より大きい場合: `Future`
- `cursor` が 0 以外かつ保持中の最古連番の直前より古い場合: 保持中の全フレームを添えた `Outdated`
- 上記以外: 指定カーソルより新しいフレーム一覧を添えた `Within`

機能フラグ `websocket` を有効にすると、TLS 通信と非同期名前解決を備えた `WebSocketFrameSource` を利用できます。テキストフレームはプロトコル違反として拒否し、`WebSocketCancellation` ごとに単一接続所有を保証します。

## 検証

```sh
cargo test -p neco-atproto-sync --all-features
```

## ライセンス

[MIT License](LICENSE)
