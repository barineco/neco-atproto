# neco-atproto (Rust SDK)

[日本語](README-ja.md) | [Project overview](../../README.md)

Library-only Rust SDK for AT Protocol (Rust 1.88+). Combines Lexicon-generated types and codecs with a policy-checked HTTP client, typed SDK facade functions, OAuth 2.0 + DPoP, live WebSocket firehose subscriptions, and a goal execution engine.

## Installation

```toml
[dependencies]
neco-atproto = "0.1"
```

## Public modules

| Module | Role |
|---|---|
| `client` | Unified client executing XRPC calls with route and authority checks |
| `sdk` | Lexicon operation facades plus Bluesky video upload (re-exported at root) |
| `execution_policy` | Route roles, policy authority modes, proxy validation, and protected-header rules |
| `credentials` | Serializable `StoredSession` for Bearer and OAuth DPoP credentials |
| `oauth` | AT Protocol OAuth 2.0 client implementing PKCE, PAR, and DPoP |
| `subscription` | Live WebSocket firehose client with cursor verification |
| `goals` | Statically typed `GoalEngine` for declarative goals and recipes |
| `lexicon`, `adapter` | Generated Lexicon types, codecs, descriptors, grapheme and rkey validation |
| `wire`, `stream` | Pure XRPC wire codecs and firehose frame decoding |
| `car`, `drisl` | Pure bounded CAR v1 and deterministic CBOR decoding |
| `permission` | Permission-set admission, interpretation, and authorization |

See [docs/languages.md](../../docs/languages.md) for cross-language correspondence and [docs/terminology.md](../../docs/terminology.md) for concept definitions.

## Usage

### Calling typed operations

Initialize the Lexicon context and execution policy with `Client::new()`, then pair a route selection and HTTP executor in an `ExecutionContext` (via the anonymous, bearer, OAuth, or service constructor):

```rust
use neco_atproto::{
    get_profile, lexicon::app_bsky_actor_getProfile__defs_main_parameters,
    xrpc_http_configuration, Client, ExecutionContext, RouteRole, RouteSelection,
};
use neco_atproto_xrpc::HttpHostAdapter;
use necoherence::exact_json::JsonValue;

let client = Client::new()?;
let endpoint = "https://public.api.bsky.app";
let route = RouteSelection::new(endpoint, RouteRole::PublicAppView)?;
let mut executor = HttpHostAdapter::new(endpoint, "example", xrpc_http_configuration());
let mut ctx = ExecutionContext::anonymous(route, &mut executor)?;
let params = app_bsky_actor_getProfile__defs_main_parameters {
    actor: Some(JsonValue::Str("bsky.app".to_owned())),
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

### Goal engine and pure codecs

`goals::GoalEngine` executes typed goals and recipes over `Client` (see [docs/goals-and-foundations.md](../../docs/goals-and-foundations.md)). The pure codec, DRISL, CAR, stream, wire, and permission modules also work offline without a network layer.

## Verification

```sh
cargo test -p neco-atproto
python3 packages/rust/tests/verify_sdk_library_only.py
cargo test --manifest-path packages/rust/tests/fixtures/sdk-consumer/Cargo.toml
```

## License

[MIT License](LICENSE)
