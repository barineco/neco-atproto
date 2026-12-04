# neco-atproto-datum

[日本語](README-ja.md) | [Project overview](../../README.md)

MST-backed secondary indexing and atomic commit projection hooks for AT Protocol repositories, plus `GF(2^8)` Reed-Solomon parity sidecars (`RSPC`) and self-healing blockstore recovery. Requires Rust 1.82+.

## Installation

```toml
[dependencies]
neco-atproto-datum = "0.2"
```

## Usage

```rust
use neco_atproto_datum::mst_store::make_cursor;
use neco_atproto_datum::{
    encode_car_parity, recover_car, IndexQuery, IndexStore, MstIndexStore, ParityConfig,
};

let mut store = MstIndexStore::new();
store.insert("did:plc:alice", "by-author", b"alice", "rk1")?;
store.insert("did:plc:alice", "by-author", b"alice", "rk2")?;

let page1 = store.query(&IndexQuery {
    repo: "did:plc:alice".to_owned(),
    index_name: "by-author".to_owned(),
    prefix: Some(b"alice".to_vec()),
    cursor: None,
    limit: 1,
    reverse: false,
})?;
let page2 = store.query(&IndexQuery {
    repo: "did:plc:alice".to_owned(),
    index_name: "by-author".to_owned(),
    prefix: Some(b"alice".to_vec()),
    cursor: Some(make_cursor(&page1[0].index_key, &page1[0].rkey)),
    limit: 1,
    reverse: false,
})?;
assert_eq!(page2.len(), 1);

let config = ParityConfig::new(16, 4)?;
let parity = encode_car_parity(car_bytes, &config)?;
let repaired = recover_car(damaged_car_bytes, &parity)?;
```

## Key API

| Item | Role |
|---|---|
| `IndexStore`, `MstIndexStore` | Secondary index store with prefix, cursor, reverse queries, and freshness checks |
| `SharedIndexStore`, `IndexSchema` | Thread-safe wrapper and versioned index schema trait |
| `DatumCommitHook`, `IndexedRevision` | Atomic projection and rebuild hook implementing repository commit hooks |
| `ParityConfig`, `ParityCommitHook` | Reed-Solomon parity settings and commit-time maintenance hook |
| `RecoveringBlockStore`, `RepairOutcome` | Self-healing blockstore verifying reconstructed CIDs and writing repairs back |
| `encode_car_parity`, `recover_car` | CAR archive parity sidecar (RSPC v1) encoding and recovery |

## Atomic projection and parity limits

Index projection and parity recovery enforce these guarantees and caps:

- Atomic projection: validates commit continuity, strict TID monotonicity, MST integrity, and diff inversion on an isolated candidate snapshot before swapping live state (identical replays are idempotent; failures preserve live state).
- Parity groups: defaults to 16 data + 4 parity shards (max 255 shards total, max 65,535 bytes per block), recovering up to `parity_shards` missing or corrupt blocks per group with CID hash verification.
- Sidecar limits: caps sidecars at 64 MiB / 65,536 groups and input CARs at 256 MiB / 1,000,000 blocks.

## Verification

```sh
cargo test -p neco-atproto-datum
```

## License

[MIT License](LICENSE)
