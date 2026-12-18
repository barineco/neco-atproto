# neco-atproto-pds

[日本語](README-ja.md) | [Project overview](../../README.md)

AT Protocol Personal Data Server (PDS) in Rust (Rust 1.88+) with Argon2id/JWT authentication, signed repositories, external sharded blobs, schema v8 3-domain durable storage (including the `events` table in redb), atomic commits with PLC stage recovery, PLC directory integration, and WebSocket firehose replay.

See [docs/pds.md](../../docs/pds.md) (Japanese) for the full endpoint table, storage schema v8 3-domain layout, firehose cursor rules, repository import limits, and PLC update flows.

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

### Admin dashboard

The [dashboard](dashboard/) is a browser UI for the admin API, built on basalt-js.

- Operators sign in with the admin password, or through OAuth with an account registered as an administrator.
- It shows server statistics, accounts, invite codes, and repositories.
- Each tab is a plugin, so applications can add their own tabs.

With the demo above running, serve the dashboard and its proxy to the PDS, then open the printed address (`http://127.0.0.1:4173` by default):

```sh
cd services/pds/dashboard
npm ci
npm run serve
```

The demo prepares these credentials:

- Admin password: `demo-admin-password`
- Administrator account: `admin.test`
- Administrator account password: `admin-password`

To check both sign-in routes and every panel against the running PDS, run:

```sh
npm run test:live
```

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
| `AdminSettings` | Fail-closed Basic and admin DPoP settings, `/xrpc/_health`, invite requirements, and server stats |
| `OwnerAction` | Typed owner-initiated account lifecycle actions |
| `oauth` | OAuth authorization server metadata, two-step authorization, DPoP proof and nonce validation, loopback client checks, and token lifecycle |
| `LocalPdsRuntime`, `StopHandle` | Local development PDS lifecycle and graceful shutdown |
| `signing::FileRepositoryKeyPort` | Per-account repository signing key storage port |
| `plc_directory::TransportPlcDirectoryPort` | PLC directory submission and audit-log transport port |
| `EmailTokenDeliveryPort` | 15-minute one-use token delivery for account deletion and PLC signatures |
| `persistent_state::PersistentStateStore` | Schema v8 3-domain durable storage (including `events` table), atomic commits, and retention |
| `hosting::HostingActionReceipt` | Account lifecycle administration and receipted hosting actions |
| `inactive_import`, `firehose` | Staged CAR repository import (up to 32 MiB) and cursor replay |

Admin DPoP authentication requires the dedicated `neco:pds.admin` scope.

### Admin API

Admin endpoints require Basic auth or admin DPoP with the `neco:pds.admin` scope:

- Account status updates (`updateAccountStatus`): returns the post-transition state and active flag
- Subject status updates (`updateSubjectStatus`): accepts takedown and deactivation attributes individually or together and returns the resulting state
- Required account timestamps: account info and listing entries return a non-null `indexedAt` timestamp on every entry
- Account stats (`getServerStats`): the account total equals the sum of five status buckets
  - Active: `active`
  - Suspended: `suspended`
  - Takendown: `takendown`
  - Deactivated: `deactivated`
  - Deleted: `deleted`
- Invite use state (`listInviteCodes`): each use entry records its `state` as one of two values
  - Reserved: `reserved`
  - Consumed: `consumed`

Enabling the `test-fixtures` feature adds fixture builders with in-memory development identity and PLC services.

## Verification

```sh
cargo test -p neco-atproto-pds
```

## License

[MIT License](LICENSE)
