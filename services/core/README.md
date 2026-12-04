# neco-atproto-server-core

[日本語](README-ja.md) | [Project overview](../../README.md)

Shared XRPC server abstraction layer for AT Protocol (Rust 1.88+): routing traits, Bearer token validation, repository contexts, deterministic record codecs, and an embedded HTTP and WebSocket host behind the `host-adapter` feature.

## Installation

```toml
[dependencies]
neco-atproto-server-core = "0.2"

# Enable embedded HTTP and WebSocket host
neco-atproto-server-core = { version = "0.2", features = ["host-adapter"] }
```

## Usage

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

## Key API

| Item | Role |
|---|---|
| `Router`, `xrpc_route` | XRPC query, procedure, and binary route registration traits |
| `auth::TokenValidator` | Bearer header validation and authentication extraction |
| `context::PdsContext` | Common repository CRUD, batch writes, record proofs, and blob traits |
| `state::PdsState` | Commit-manager wrapper implementing `PdsContext` |
| `dag_cbor::encode_record` | Encode JSON records into deterministic DAG-CBOR |
| `dag_cbor::decode_record` | Decode deterministic DAG-CBOR into JSON records |
| `host_adapter::bearer_auth` | XRPC handlers and Bearer auth middleware (`host-adapter`) |
| `http_host::App` | Embedded HTTP/WebSocket host with 32 MiB disk-spooled import body (`host-adapter`) |

## Verification

```sh
cargo test -p neco-atproto-server-core --all-features
```

## License

[MIT License](LICENSE)
