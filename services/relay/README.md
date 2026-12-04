# neco-atproto-relay

[日本語](README-ja.md) | [Project overview](../../README.md)

AT Protocol Relay (Big Graph Service) server in Rust (Rust 1.88+). Subscribes to an upstream PDS firehose stream, optionally writes incoming commit operations into a datum `MstIndexStore`, re-sequences frames onto an `EventBus`, and serves downstream subscribers and host-status endpoints.

## Installation

```toml
[dependencies]
neco-atproto-relay = "0.2"
```

Also available via the `bgs` feature on `neco-atproto-server`.

## Usage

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

## Exposed endpoints

| Endpoint | Method | Role |
|---|---|---|
| `com.atproto.sync.subscribeRepos` | WebSocket | Firehose relay supporting cursor replay and outdated/future cursor handling |
| `com.atproto.sync.listHosts` | GET | Paginated list of registered hosts (limit 1 to 100, default 100) |
| `com.atproto.sync.getHostStatus` | GET | Status lookup by hostname (returns 404 when unknown) |

## Key API

| Type / Function | Role |
|---|---|
| `BgsBuilder` | Configures upstream request, event bus capacity (default 1024), known hosts, and optional datum index |
| `BgsApp`, `BgsState` | HTTP/WebSocket server runner and shared state with registered hosts |
| `BgsEventBus`, `build_bgs_event_bus` | Downstream fan-out and replay buffer type and constructor |
| `BgsConsumerHandler`, `consumer::run_consumer` | Upstream consumer loop, cursor-resuming reconnects, and commit indexing |
| `error::BgsFailure`, `error::BgsCause` | Error carrying last processed cursor and cause (subscription, index, projection, publication, deadline) |

## Verification

```sh
cargo test -p neco-atproto-relay --features test-fixtures
```

## License

[MIT License](LICENSE)
