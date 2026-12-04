# neco-atproto-core

[日本語](README-ja.md) | [Project overview](../../README.md)

Validated, `serde`-serializable Rust types for AT Protocol string primitives (DID, handle, NSID, TID, record key, CID, datetime, language tag, AT identifier, and AT URI). Requires Rust 1.82+.

## Installation

```toml
[dependencies]
neco-atproto-core = "0.2"
```

## Usage

```rust
use neco_atproto_core::{AtUri, Handle, Tid};

let handle = Handle::new("Alice.Example")?;
assert_eq!(handle.as_str(), "alice.example");

let t1 = Tid::next(None, 1_700_000_000_000_000, 7)?;
let t2 = Tid::next(Some(&t1), 1_700_000_000_000_000, 7)?;
assert!(t2.as_str() > t1.as_str());

let uri = AtUri::new(format!(
    "at://did:plc:z72i7hdynmk6r22z27h6tvur/app.bsky.feed.post/{}",
    t1.as_str()
))?;
assert_eq!(uri.collection().unwrap().as_str(), "app.bsky.feed.post");
```

## Types and validation rules

Each type validates on construction via `new`, exposes `as_str`, and returns a structured error carrying the input and failed condition.

| Type | Role and key constraints |
|---|---|
| `Did` | DID string up to 2048 bytes (lowercase method, preserves identifier case) |
| `Handle` | Domain handle up to 253 bytes (normalized to ASCII lowercase) |
| `Nsid` | Namespace ID up to 317 bytes (3+ segments, lowercased authority, case-preserved name) |
| `Tid` | 13-char sortable timestamp ID (`Tid::next` enforces 10-bit clock ID and strict monotonicity) |
| `RecordKey` | Repository record key of 1 to 512 bytes (rejects single and double dots) |
| `Cid` | Lowercase base32 multibase CIDv1 validated via `neco-cid` |
| `Datetime` | Strict RFC 3339 timestamp preserving exact fractional seconds for ordering and window checks |
| `Language` | RFC 5646 syntax-validated language tag (registry lookup belongs to callers) |
| `AtIdentifier` | Enum holding either a validated DID or handle |
| `AtUri` | Parsed and normalized `at://` URI exposing authority, collection, and record key |

## Verification

```sh
cargo test -p neco-atproto-core
```

## License

[MIT License](LICENSE)
