# neco-atproto-server

[日本語](README-ja.md) | [Project overview](../README.md)

Umbrella Rust crate (Rust 1.88+) re-exporting the AT Protocol server crates behind feature flags.

## Installation

Enable only the server components you need (`core` is enabled by default):

```toml
[dependencies]
# Personal Data Server (enables core and sync)
neco-atproto-server = { version = "0.1", features = ["pds"] }

# Relay / Big Graph Service (enables core and sync)
neco-atproto-server = { version = "0.1", features = ["bgs"] }

# All server crates
neco-atproto-server = { version = "0.1", features = ["full"] }
```

## Features and re-exports

| Feature | Re-exported module | Backing crate |
|---|---|---|
| `core` (default) | `neco_atproto_server::core` | [Server core](core/README.md) |
| `pds` | `neco_atproto_server::pds` | [Personal Data Server](pds/README.md) (includes core and sync) |
| `bgs` | `neco_atproto_server::bgs` | [Relay server](relay/README.md) (includes core and sync) |
| `sync` | `neco_atproto_server::sync` | [Sync and firehose](../protocol/sync/README.md) |
| `full` | All of the above | Enables all server features |

## License

[MIT License](LICENSE)
