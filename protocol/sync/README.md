# neco-atproto-sync

[日本語](README-ja.md) | [Project overview](../../README.md)

AT Protocol firehose wire frame codec, replayable multi-subscriber event bus, durable event/delivery verification, and optional cancellable TLS WebSocket client (`websocket` feature). Requires Rust 1.82+.

## Installation

```toml
[dependencies]
neco-atproto-sync = "0.3"

# Enable WebSocket frame client
neco-atproto-sync = { version = "0.3", features = ["websocket"] }
```

## Usage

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

## Key API

| Item | Role |
|---|---|
| `split_frame` | Two-part CBOR wire frame splitting into header and payload |
| `decode::SyncEvent::decode` | Typed event decoding from split frames |
| `build_commit_frame`, `build_error_frame` | Commit and error frame encoding |
| `EventBus`, `UnboundedEventChannel` | Strictly sequenced history buffer and fan-out event bus |
| `ReplayClassification` | Cursor classification (future, within retained range, or outdated) |
| `verify_repository_event`, `PdsEventWitness` | Durable event, diff-CAR, delivery, and subscription witness verification |
| `WebSocketFrameSource` | Cancellable, deadline-bounded TLS WebSocket source (feature `websocket`) |
| `RawWebSocketReceive`, `WebSocketFailure` | Pre-decode WebSocket observations and typed cause accessors |

## Replay classification and WebSocket feature

`EventBus::classify_replay(cursor)` returns:

- `Future` when `cursor` is ahead of the current sequence
- `Outdated` with all retained frames when `cursor` is nonzero and older than the retained history
- `Within` with retained frames newer than `cursor` otherwise

Enabling the `websocket` feature adds `WebSocketFrameSource` with TLS and cancellable DNS resolution, enforcing binary-only frames and single-connection ownership per cancellation handle.

## Verification

```sh
cargo test -p neco-atproto-sync --all-features
```

## License

[MIT License](LICENSE)
