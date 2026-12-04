# neco-atproto

[日本語](README-ja.md)

AT Protocol Rust crates, PDS and relay servers, command-line tools, and Lexicon-derived SDKs in Rust, Python, TypeScript, Java, and Gleam.

## Quickstart

### Log in and post (Rust SDK)

All five languages share a thin HTTP client entry point (`AtprotoClient` / `client`) for logging in, reading profiles and timelines, and publishing posts:

```rust
use neco_atproto::AtprotoClient;

let client = AtprotoClient::new("https://bsky.social")?;
let (authed, _session) = client.login("alice.bsky.social", "app-password")?;
let profile = authed.get_profile("alice.bsky.social")?;
let post = authed.create_post("Hello from neco-atproto", None)?;
```

See each language package README for installation and the matching quickstart:

- [Rust SDK](packages/rust/README.md)
- [Python SDK](packages/python/README.md)
- [TypeScript SDK](packages/typescript/README.md)
- [Java SDK](packages/java/README.md)
- [Gleam SDK](packages/gleam/README.md)

### Run a local PDS and post from the CLI

The local development PDS includes a built-in PLC directory so you can run account creation, login, and posting completely offline. First install both binaries:

```sh
cli/pds/scripts/install-neco-atproto-pds-cli
cli/atproto/scripts/install-neco-atproto-cli
```

Then start the server, create an account, and publish a post:

```sh
# 1. Terminal 1: start an ephemeral local PDS
neco-atproto-pds-cli serve --port 2583 --memory

# 2. Terminal 2: create a local account
neco-atproto-pds-cli create-account --handle alice.test --host http://127.0.0.1:2583

# 3. Terminal 2: point the CLI at the local PDS, log in, and post
neco-atproto-cli config set pds-endpoint http://127.0.0.1:2583
neco-atproto-cli config set plc-directory http://127.0.0.1:2583
neco-atproto-cli login app-password alice.test
neco-atproto-cli post "Hello from a local PDS"
```

See [`neco-atproto-pds-cli`](cli/pds/README.md) and [`neco-atproto-cli`](cli/atproto/README.md) for persistent storage, restart recovery, and OAuth login.

## Choose what you need

| Task | Starting point |
|---|---|
| Use MST, CAR v1, commit v3, and record proofs only | [`neco-atproto-repo`](protocol/repo/README.md) |
| Use validated identifiers or XRPC codecs | [`neco-atproto-core`](protocol/core/README.md), [`neco-atproto-xrpc`](protocol/xrpc/README.md) |
| Use PLC resolution or firehose codecs | [`neco-atproto-identity`](protocol/identity/README.md), [`neco-atproto-sync`](protocol/sync/README.md) |
| Run a local PDS or relay server | [`neco-atproto-pds-cli`](cli/pds/README.md), [`neco-atproto-server`](services/README.md) |
| Call AT Protocol endpoints from Rust, Python, TypeScript, Java, or Gleam | [Rust](packages/rust/README.md), [Python](packages/python/README.md), [TypeScript](packages/typescript/README.md), [Java](packages/java/README.md), [Gleam](packages/gleam/README.md) |
| Run verified multi-step workflows across all five languages | [Goals, recipes, and foundations](docs/goals-and-foundations.md) |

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

All five language packages are generated from the same Lexicon closure and expose a consistent thin HTTP client alongside generated types, pure binary decoders, and wire codecs.

| Language | Package | Scope |
|---|---|---|
| Rust | [`packages/rust`](packages/rust/README.md) | Thin HTTP client, generated types, and pure codecs plus policy-checked `Client`, OAuth, live subscriptions, and typed SDK facades |
| Python | [`packages/python`](packages/python/README.md) | Thin HTTP client, generated types, pure decoders, XRPC wire codecs, permissions, and multi-step workflow execution |
| TypeScript | [`packages/typescript`](packages/typescript/README.md) | Thin HTTP client, generated types, pure decoders, XRPC wire codecs, permissions, and multi-step workflow execution |
| Java | [`packages/java`](packages/java/README.md) | Thin HTTP client, generated types, pure decoders, XRPC wire codecs, permissions, and multi-step workflow execution |
| Gleam | [`packages/gleam`](packages/gleam/README.md) | Thin HTTP client, generated types, pure decoders, XRPC wire codecs, permissions, and multi-step workflow execution |

## Command-line tools

Command-line tools are included for macOS and Linux.

| Tool | Path | Purpose |
|---|---|---|
| [`neco-atproto-cli`](cli/atproto/README.md) | `cli/atproto` | OAuth and app-password login, profile/timeline/thread/notification views, posting, multi-step workflow execution, and REPL |
| [`neco-atproto-pds-cli`](cli/pds/README.md) | `cli/pds` | Local development PDS lifecycle, status checks, account creation, and REPL |

## Verification and trust evidence

Protocol conformance and cryptographic/encoding behavior are backed by reproducible test suites in this repository:

- Syntax interop suites: identifier fixtures in `protocol/core` verify acceptance and rejection against official vectors.
- Repository compatibility: MST, CAR v1, commit v3, and record proofs are verified in `protocol/repo`.
- Identity, sync, and server verification: resolution, firehose replay, durable storage recovery, and repository compatibility in `services/pds`.
- Cryptographic and encoding differential testing: a separate-workspace unpublished package (`verification/differential`) compares the cryptography, CID, CBOR, and DRISL implementations against established reference crates.
- Boundary fuzzing: generated and adversarial inputs exercise CAR, CBOR/DRISL, firehose, identifier, and JWT boundaries, with longer libFuzzer runs available via `cargo-fuzz` targets under `fuzz/`.
- Five-language integration verification: `./release-gate.sh` builds and tests all five SDK packages together, including loopback HTTP client tests and CAR fixture decoding.

Reproduce locally:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --manifest-path verification/differential/Cargo.toml
./release-gate.sh
```

Current runtime baselines intentionally target current stable and LTS series:

- Rust: 1.88 or later
- Python: 3.12 or later
- TypeScript: Node 22 or later
- Java: Java 21 with Gradle 9.8.1
- Gleam: Erlang target
- Shared foundation: `necoherence` 0.4.0

See [docs/verification.md](docs/verification.md) for detailed verification scope and fuzzing commands.

## Verified multi-step workflows and detailed documentation

When you want to move beyond single XRPC calls and run validated multi-step plans (goals and recipes such as login-and-fetch or video upload) identically across all five languages, see [Goals, recipes, and foundations](docs/goals-and-foundations.md). Detailed Japanese documentation is available under `docs/`:

- [Architecture and dependencies](docs/architecture.md): layer responsibilities, crate dependency graph, and crates.io vs workspace-built crates
- [Terminology](docs/terminology.md): definitions of DRISL, CAR, MST, permission sets, goals/recipes, and server components
- [Goals, recipes, and foundations](docs/goals-and-foundations.md): how multi-step goals and recipes work and how neco-atproto builds on necoherence and neco-quotient
- [Five-language SDK correspondence](docs/languages.md): module matrix, runtime requirements, and Rust-specific extensions
- [Lexicon code generation](docs/codegen.md): Lexicon scope, hash-verified upstream fetching, `--demand` subset materialization, and generated outputs
- [PDS specification](docs/pds.md): HTTP XRPC routes, schema v6 persistence, firehose replay, imports, and PLC updates
- [Verification and trust evidence](docs/verification.md): interop suites, crypto/encoding differential tests, and boundary fuzzing reproduction

## Security and contributing

See [SECURITY.md](SECURITY.md) for vulnerability reporting and [CONTRIBUTING.md](CONTRIBUTING.md) for development guidelines.

## License

[MIT License](LICENSE)
