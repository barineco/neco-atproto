# neco-atproto-identity

[日本語](README-ja.md) | [Project overview](../../README.md)

Bidirectional handle and DID resolution, key encoding and parsing, and DID PLC operation building, signing, audit-log verification, and directory submission for AT Protocol. Requires Rust 1.88+.

## Installation

```toml
[dependencies]
neco-atproto-identity = "0.3"
```

## Usage

Combine `ResolvingIdentity` with a pluggable transport (standard HTTP/XRPC or deterministic offline fixtures):

```rust
use neco_atproto_core::AtIdentifier;
use neco_atproto_identity::{
    IdentityFailure, IdentityInfo, IdentityResolver, IdentityTransport,
    ResolutionEnvironment, ResolvingIdentity,
};

fn resolve<T: IdentityTransport>(
    transport: T,
    identifier: &AtIdentifier,
) -> Result<IdentityInfo, IdentityFailure> {
    let mut resolver = ResolvingIdentity::new(transport, ResolutionEnvironment::Public);
    resolver.resolve_identity(identifier)
}
```

## Key API

| Module / Type | Role |
|---|---|
| `IdentityTransport`, `IdentityResolver` | Pluggable transport and resolution traits |
| `ResolvingIdentity` | Resolver enforcing bidirectional handle verification |
| `StandardIdentityTransport` | Production HTTP and XRPC transport |
| `fixture::FixtureIdentityTransport` | Deterministic offline fixture transport |
| `ResolutionEnvironment` | Public mode vs development mode permitting `.test` handles and localhost |
| `DidDocument`, `HandleStatus` | Validated DID document (arbitrary-precision JSON) and handle verification state |
| `did_key::ParsedDidKey` | On-curve validated compressed secp256k1 and P-256 key conversion and `verify_prehash` signature verification |
| `plc::PlcOperationBuilder` | PLC operation building and signature checks |
| `plc::AuditLog` | Audit log verification including the 72-hour fork recovery rule |
| `plc_directory::HttpPlcDirectoryTransport` | PLC directory submission transport and receipt handling |

## Key guarantees and limits

Resolution and PLC verification enforce these constraints:

- Account methods: resolves `did:plc` (24 lowercase base32 chars) and hostname-only `did:web`.
- Public keys: parses and encodes compressed `did:key` keys with on-curve validation.
- Bidirectional check: handle lookups require the DID document's first valid claim to resolve back to the same DID; DID lookups return the document alongside `HandleStatus`.
- PLC enforcement: validates 1 to 5 unique rotation keys, signed DAG-CBOR up to 7,500 bytes, raw64 low-S signatures, and the 72-hour higher-priority rotation key recovery window.
- HTTP body caps: `IDENTITY_HTTP_BODY_LIMITS` sets a 4,096-byte request body cap and an 8,192-byte response body cap.

## Verification

```sh
cargo test -p neco-atproto-identity
```

## License

[MIT License](LICENSE)
