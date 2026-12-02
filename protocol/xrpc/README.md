# neco-atproto-xrpc

[日本語](README-ja.md) | [Project overview](../../README.md)

Typed XRPC query and procedure encoding, HTTP execution boundary, response/error decoding, and shared server auth and app-password types for AT Protocol. Requires Rust 1.88+.

## Installation

```toml
[dependencies]
neco-atproto-xrpc = "0.1"
```

## Usage

```rust
use neco_atproto_core::Nsid;
use neco_atproto_xrpc::{
    build_wire, execute_xrpc, OperationExecutor, QueryValue, XrpcBody, XrpcFailure, XrpcMethod,
    XrpcRequest,
};

let request = XrpcRequest::new(
    Nsid::new("com.atproto.identity.resolveHandle")?,
    XrpcMethod::Query,
    vec![("handle".into(), QueryValue::String("bsky.app".into()))],
    XrpcBody::Absent,
    vec![],
)?;
let wire = build_wire("https://bsky.social", &request)?;
assert_eq!(wire.method, "GET");

fn call_json(
    executor: &mut dyn OperationExecutor,
    request: &XrpcRequest,
) -> Result<serde_json::Value, XrpcFailure> {
    execute_xrpc(executor, request)?.decode_json()
}
```

## Key API

| Item | Role |
|---|---|
| `XrpcRequest`, `XrpcBody` | Validated XRPC request with NSID, query parameters, typed body, and headers |
| `XrpcOrigin` | Origin-only HTTP/HTTPS URL parsing and borrowing |
| `build_wire` | Converts a request into an `HttpWireInstruction` for XRPC endpoints |
| `OperationExecutor`, `HttpHostAdapter` | Network execution boundary trait and standard host adapter |
| `execute_xrpc`, `XrpcResponse` | Executes a request and decodes JSON, unit, or binary 2xx responses |
| `XrpcFailure`, `XrpcFailureKind` | Structured input, encode, decode, remote XRPC error, HTTP, and transport failures |
| `auth::AppPassword` | Validated app-password value with explicit `expose()` access |
| `server::XrpcErrorResponse`, `server::AuthInfo` | Shared server error response and authentication info types |

## Design properties

The transport layer enforces three core boundaries:

- Redacted diagnostics: debug formatting on requests, responses, and failures reports header names and body lengths only; raw values require explicit accessors.
- Consumer-owned auth and retries: Bearer headers, OAuth (`neco_atproto::oauth`), and retry policies belong to higher layers.
- Strict MIME validation: `XrpcBody` owns `Content-Type` and rejects invalid MIME types or ambiguous response headers.

## Verification

```sh
cargo test -p neco-atproto-xrpc
```

## License

[MIT License](LICENSE)
