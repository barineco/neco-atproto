# neco-atproto (Rust SDK)

[日本語](README-ja.md) | [Project overview](../../README.md)

Library-only Rust SDK for AT Protocol targeting Rust 1.88+ on `necoherence` 0.5.0.

It provides a thin HTTP client entry point and Lexicon-generated types and codecs alongside a policy-checked client, typed SDK facades, OAuth 2.0 with DPoP, live WebSocket firehose subscriptions, and a multi-step workflow engine.

## Installation

```toml
[dependencies]
neco-atproto = "0.3"
```

## Quickstart

Use `AtprotoClient` to log in, read profiles and timelines, publish posts, and inspect post threads:

```rust
use neco_atproto::AtprotoClient;

let mut client = AtprotoClient::new("https://bsky.social")?;
let _session = client.login("alice.bsky.social", "app-password")?;
let profile = client.get_profile("alice.bsky.social")?;
let post = client.create_post("Hello from neco-atproto", None)?;
```

Use `call` for any XRPC operation and `run_recipe` for multi-step workflows.

Each `AtprotoClient` holds its active session state and updates it on `&mut self` where mutation is required:

- `restore_session`: returns a new client from a saved session
- `with_bearer`: returns a new client with a bearer token
- `without_session`: returns a new anonymous client
- `login`: signs in via `&mut self` and stores the session
- `refresh_session_exchange`: refreshes the session via `&mut self`
- `delete_session_exchange`: deletes the session via `&mut self`
- `run_recipe`: runs a multi-step recipe and updates the session via `&mut self`

## Public modules

| Module | Role |
|---|---|
| `atproto_client` | Thin HTTP client entry point (session state, generic calls, recipes, re-exported at root) |
| `client` | Unified client executing XRPC calls with route and authority checks |
| `sdk` | Lexicon operation facades plus Bluesky video upload (re-exported at root) |
| `execution_policy` | Route roles, policy authority modes, proxy validation, and protected-header rules |
| `credentials` | Serializable `StoredSession` for Bearer and OAuth DPoP credentials |
| `refresh_exchange` | Single-use session refresh and delete exchange state machine |
| `http_url` | Validated endpoint URL type and parse failure |
| `json_failure` | Structured syntax and UTF-8 error type |
| `oauth` | AT Protocol OAuth 2.0 client implementing PKCE, PAR, and DPoP |
| `subscription` | Live WebSocket firehose client with cursor verification |
| `goals` | Statically typed `GoalEngine` for declarative multi-step goals and recipes |
| `lexicon` | Lexicon-derived generated types and value codecs |
| `adapter` | Type descriptors, grapheme and rkey validation, and `NotMaterialized` lookup |
| `wire`, `stream` | Pure XRPC wire codecs and firehose frame decoding |
| `car`, `drisl` | Pure bounded CAR v1 and deterministic CBOR decoding |
| `permission` | Permission-set admission, interpretation, and authorization |
| `service_auth` | Inter-service JWT parsing, claims validation, DID key resolution, and signature verification |

See [docs/languages.md](../../docs/languages.md) for cross-language correspondence and [docs/terminology.md](../../docs/terminology.md) for concept definitions.

## Detailed usage

### Policy-checked typed operations

When you need strict route-role and authority enforcement, initialize `Client::new()` and pair a route selection and HTTP executor in an `ExecutionContext`:

```rust
use neco_atproto::{
    get_profile, lexicon::app_bsky_actor_getProfile__defs_main_parameters,
    xrpc_http_configuration, Client, ExecutionContext, RouteRole, RouteSelection,
};
use neco_atproto_xrpc::HttpHostAdapter;

let client = Client::new()?;
let endpoint = "https://public.api.bsky.app";
let route = RouteSelection::new(endpoint, RouteRole::PublicAppView)?;
let mut executor = HttpHostAdapter::new(endpoint, "example", xrpc_http_configuration());
let mut ctx = ExecutionContext::anonymous(route, &mut executor)?;
let params = app_bsky_actor_getProfile__defs_main_parameters {
    actor: "bsky.app".to_owned(),
    extras: vec![],
};
let response = get_profile(&client, &mut ctx, params)?;
```

Responses carry transport evidence, and `SdkFailure` exposes typed causes and observations through explicit accessors while keeping debug formatting redacted.

### OAuth 2.0 + DPoP

The `oauth` module implements the AT Protocol authorization code flow with PKCE, PAR, and DPoP. Consumers supply persistence by implementing `OAuthSessionStore`:

- `oauth_begin`: validates server metadata for a resolved identity and builds the authorization URL
- `oauth_complete`: validates the callback, exchanges the code, and saves the session
- `oauth_resource`: attaches Bearer or DPoP proof credentials to a resource request
- `oauth_refresh`: performs a single-use refresh and saves the replacement session
- `oauth_abandon`: clears a pending authorization

### Firehose subscriptions

Build a request with `Client::subscription_request` and drive its open, receive, resume, and close lifecycle:

- Endpoints: `SubscriptionEndpoint::new` admits TLS WebSocket origins on port 443; the development constructor adds plain WebSocket and custom ports for local testing.
- Cursors: sequences are exact 64-bit signed integers checked for strict monotonicity per connection. Reconnecting via `resume` is an explicit caller action.
- Cancellation and deadlines: `SubscriptionControl` carries cooperative cancellation and an optional absolute deadline.

### Multi-step workflows and pure codecs

`goals::GoalEngine` executes typed goals and recipes over `Client` (see [docs/goals-and-foundations.md](../../docs/goals-and-foundations.md)). The pure codec, DRISL, CAR, stream, wire, and permission modules also work offline without a network layer.

## Verification

```sh
cargo test -p neco-atproto
python3 packages/rust/tests/verify_sdk_library_only.py
cargo test --manifest-path packages/rust/tests/fixtures/sdk-consumer/Cargo.toml
```

## License

[MIT License](LICENSE)
