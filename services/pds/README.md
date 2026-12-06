# neco-atproto-pds

[日本語](README-ja.md) | [Project overview](../../README.md)

AT Protocol Personal Data Server (PDS) in Rust (Rust 1.88+) with Argon2id/JWT authentication, signed repositories, external sharded blobs, schema v7 4-domain durable storage, crash-recoverable journals, PLC directory integration, and WebSocket firehose replay.

See [docs/pds.md](../../docs/pds.md) (Japanese) for the full endpoint table, storage schema v7 4-domain layout, firehose cursor rules, repository import limits, and PLC update flows.

## Installation

```toml
[dependencies]
neco-atproto-pds = "0.3"
```

## Usage

### Starting a local development runtime

`LocalPdsRuntime` wires local signing keys and an embedded PLC directory (`GET /did:plc:<id>`) automatically:

```rust
use std::net::SocketAddr;
use neco_atproto_pds::{LocalPdsLaunch, LocalPdsRuntime, LocalPdsStorage};

let running = LocalPdsRuntime::start(LocalPdsLaunch {
    bind: "127.0.0.1:0".parse::<SocketAddr>()?,
    storage: LocalPdsStorage::Memory,
})?;
let endpoint = running.endpoint().to_owned();
running.stop_handle().request_stop()?;
running.join()?;
```

### Local OAuth interactive demo

Run the bundled loopback demo to start a local PDS with a pre-created account and a browser-driven OAuth client:

```sh
cargo run -p neco-atproto-pds --example local_oauth_demo
```

Open the printed URL in a browser to sign in, approve consent, exchange DPoP-bound tokens, and create a repository record.

### Production construction

For production deployments, configure `PdsBuilder::new` with these dependencies and call `build_file()`:

- durable data directory and 32-byte JWT secret
- PLC signer and repository key port (`FileRepositoryKeyPort`)
- PLC directory port (`TransportPlcDirectoryPort`) and identity resolver

See [Docker PDS](docker/README.md) for a ready-to-run container binary.

## Key API

| Item | Role |
|---|---|
| `PdsBuilder`, `PdsApp` | Builds and serves HTTP XRPC routes, admin and health endpoints, OAuth authorization server endpoints, well-known DID lookup, and firehose |
| `admin` | Fail-closed Basic-authenticated admin API, `/xrpc/_health`, atomic invite code lifecycle, account status administration, and server stats |
| `oauth` | OAuth authorization server metadata, DPoP proof and nonce validation, loopback client checks, and token lifecycle |
| `LocalPdsRuntime`, `StopHandle` | Local development PDS lifecycle and graceful shutdown |
| `signing::FileRepositoryKeyPort` | Per-account repository signing key storage port |
| `plc_directory::TransportPlcDirectoryPort` | PLC directory submission and audit-log transport port |
| `EmailTokenDeliveryPort` | 15-minute one-use token delivery for account deletion and PLC signatures |
| `persistent_state::PersistentStateStore` | Schema v7 4-domain durable storage, crash-recovery journals, and retention |
| `hosting::HostingActionReceipt` | Account lifecycle administration and receipted hosting actions |
| `inactive_import`, `firehose` | Staged CAR repository import (up to 32 MiB) and cursor replay |

Enabling the `test-fixtures` feature adds fixture builders with in-memory development identity and PLC services.

## Verification

```sh
cargo test -p neco-atproto-pds
```

## License

[MIT License](LICENSE)
