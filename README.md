# neco-atproto

[日本語](README-ja.md)

Rust protocol crates, PDS and relay servers, command-line tools, and Lexicon-derived SDKs for AT Protocol in Rust, Python, TypeScript, Java, and Gleam.

## Protocol crates

Each protocol layer is an independent Rust crate that can be used standalone or combined.

| Crate | Role |
|---|---|
| [`neco-atproto-core`](protocol/core/README.md) | Validated types for DID, handle, NSID, TID, CID, datetime, language tag, and AT URI |
| [`neco-atproto-xrpc`](protocol/xrpc/README.md) | XRPC request encoding, response decoding, HTTP execution boundary, and app-password type |
| [`neco-atproto-identity`](protocol/identity/README.md) | Handle and DID resolution, `did:key` conversion, PLC operations, and audit-log verification |
| [`neco-atproto-repo`](protocol/repo/README.md) | Content-addressed blockstores, MST, commit v3 signing/verification, CAR archives, and record proofs |
| [`neco-atproto-sync`](protocol/sync/README.md) | Firehose frame codec, replayable event bus, durable witnesses, and WebSocket subscription |
| [`neco-atproto-datum`](protocol/datum/README.md) | MST secondary indexes, atomic commit projection hooks, and Reed-Solomon parity recovery |

## Server crates

Use individual server crates directly or select features through the umbrella crate `neco-atproto-server`.

| Crate | Role |
|---|---|
| [`neco-atproto-server`](services/README.md) | Umbrella crate selecting server sub-crates via feature flags |
| [`neco-atproto-server-core`](services/core/README.md) | XRPC routing, Bearer auth, and embedded HTTP/WebSocket host |
| [`neco-atproto-pds`](services/pds/README.md) | PDS with durable storage, firehose replay, and PLC updates |
| [`neco-atproto-relay`](services/relay/README.md) | Relay (Big Graph Service) server re-broadcasting upstream PDS subscriptions |
| [`neco-atproto-docker-pds`](services/pds/docker/README.md) | Environment-configured PDS binary for Docker deployments |

## Five-language SDKs

All five language packages are generated from the same Lexicon closure and share the same declarative XRPC goal and recipe catalog (see [Goals, recipes, and foundations](docs/goals-and-foundations.md)).

| Language | Package | Scope |
|---|---|---|
| Rust | [`packages/rust`](packages/rust/README.md) | Generated types and codecs plus HTTP client, OAuth, live subscriptions, and typed SDK facades |
| Python | [`packages/python`](packages/python/README.md) | Generated types, pure decoders, XRPC wire codecs, permissions, and goal execution |
| TypeScript | [`packages/typescript`](packages/typescript/README.md) | Generated types, pure decoders, XRPC wire codecs, permissions, and goal execution |
| Java | [`packages/java`](packages/java/README.md) | Generated types, pure decoders, XRPC wire codecs, permissions, and goal execution |
| Gleam | [`packages/gleam`](packages/gleam/README.md) | Generated types, pure decoders, XRPC wire codecs, permissions, and goal execution |

## Command-line tools

Command-line tools are included for macOS and Linux.

| Tool | Path | Purpose |
|---|---|---|
| [`neco-atproto-cli`](cli/atproto/README.md) | `cli/atproto` | OAuth and app-password login, profile/timeline/thread/notification views, posting, goal execution, and REPL |
| [`neco-atproto-pds-cli`](cli/pds/README.md) | `cli/pds` | Local development PDS lifecycle, status checks, account creation, and REPL |

## Documentation

Detailed Japanese documentation is available under `docs/`:

- [Architecture and dependencies](docs/architecture.md): layer responsibilities, crate dependency graph, and crates.io vs workspace-built crates
- [Terminology](docs/terminology.md): definitions of goals/recipes, DRISL, CAR, MST, permission sets, and server components
- [Goals, recipes, and foundations](docs/goals-and-foundations.md): how goals and recipes work, how neco-atproto builds on necoherence and neco-quotient, and how it relates to the archived Laplan concept
- [Five-language SDK correspondence](docs/languages.md): module matrix, runtime requirements, and Rust-specific extensions
- [Lexicon code generation](docs/codegen.md): Lexicon scope, hash-verified on-demand upstream fetching, and generated outputs
- [PDS specification](docs/pds.md): HTTP XRPC routes, schema v6 persistence, firehose replay, imports, and PLC updates

## Verification

Run formatting, linting, and tests across the Rust workspace:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Run `./release-gate.sh` from the repository root to verify all five languages together (see [docs/languages.md](docs/languages.md) for toolchain requirements).

## Security and contributing

See [SECURITY.md](SECURITY.md) for vulnerability reporting and [CONTRIBUTING.md](CONTRIBUTING.md) for development guidelines.

## License

[MIT License](LICENSE)
