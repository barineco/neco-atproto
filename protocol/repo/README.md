# neco-atproto-repo

[日本語](README-ja.md) | [Project overview](../../README.md)

AT Protocol v3 repository primitives in Rust (Rust 1.82+): content-addressed blockstores, Merkle Search Trees (MST), K256/P256 commit signing and verification, two-phase CAS batch mutations, and CAR v1 archive export, import, diff, and record proofs.

## Installation

```toml
[dependencies]
neco-atproto-repo = "0.3"
```

## Usage

```rust
use neco_atproto_core::{Cid, Did, Nsid, RecordKey, Tid};
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::{
    export_repo, import_repo, verify_commit_signature, CommitManager, CommitSigner,
    RecordLocator, RepoWrite, SigningKey,
};

fn commit_and_roundtrip(
    signer: &dyn CommitSigner,
    signing_key: &SigningKey,
    record_cid: Cid,
    record_bytes: Vec<u8>,
) -> Result<(), Box<dyn std::error::Error>> {
    let did = Did::new("did:plc:z72i7hdynmk6r22z27h6tvur")?;
    let mut store = MemoryBlockStore::new();
    store.write_block(record_cid.clone(), record_bytes)?;

    let mut manager = CommitManager::new(store, did.as_str(), None);
    let locator = RecordLocator::new(
        did,
        Nsid::new("app.bsky.feed.post")?,
        RecordKey::new("3jqfcqzm3fo2j")?,
    );
    let rev = Tid::next(None, 1_700_000_000_000_000, 0)?;
    let candidate =
        manager.apply(vec![RepoWrite::create(locator, record_cid, None)], signer, &rev)?;
    let outcome = manager.publish(candidate, None)?;

    let car = export_repo(manager.store(), outcome.sealed().cid())?;
    let (_imported_store, commit, _root_cid) = import_repo(&car)?;
    verify_commit_signature(&commit, signing_key)?;
    Ok(())
}
```

## Key API

| Item | Role |
|---|---|
| `blockstore::BlockStore` | Content-addressed blockstore trait (memory, file, and candidate implementations) |
| `mst::MstWalker`, `MstWriter` | MST traversal and write operations |
| `diff_mst`, `verify_mst_integrity` | MST diffing and bounded integrity verification |
| `get_covering_proof` | Extracts covering MST nodes for inclusion or exclusion proofs |
| `CommitData`, `CommitSigner` | Deterministic DAG-CBOR commit v3 encoding and K256/P256 signing and verification |
| `CommitManager`, `RepoWrite` | Two-phase staged CAS mutations and post-publication hook dispatch |
| `export_repo`, `import_repo` | Full CAR v1 export/import (plus diff CAR building and inversion verification) |
| `build_record_proof_car`, `verify_record_proof_car` | Single-record inclusion and exclusion proof CAR creation and verification |
| `RecordLocator`, `admit_record` | Resolved-DID record locators and deterministic DAG-CBOR record admission (max 1 MiB) |

## Integrity guarantees and default limits

Repository updates and archive imports enforce these rules and caps:

- Two-phase mutations: `CommitManager::apply` stages blocks while checking strict TID monotonicity, `RecordCas`, and head match; publication writes blocks, verifies closure, and runs hooks.
- Record admission: `admit_record` enforces max 1 MiB, CIDv1 DAG-CBOR, non-empty `$type`, signed 64-bit integers, and valid tag-42 links.
- Bounded verification: default limits cap archives at 256 MiB, 1,000,000 blocks, 1 MiB per block, and max depth 128, retaining only reachable blocks on import.

## Verification

```sh
cargo test -p neco-atproto-repo
```

## License

[MIT License](LICENSE)
