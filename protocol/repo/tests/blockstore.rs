use neco_atproto_core::{Cid, Nsid, RecordKey};
use neco_atproto_repo::blockstore::{BlockStore, FileBlockStore, MemoryBlockStore};
use neco_atproto_repo::car::{export_repo, import_repo};
use neco_atproto_repo::mutation::{MutationBatch, RepoWrite};
use neco_atproto_repo::record::RecordLocator;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn memory_blockstore_returns_inserted_block_bytes() {
    let cid = raw_cid(&[1, 2, 3, 4]);
    let mut store = MemoryBlockStore::new();

    store.insert(cid.clone(), vec![1, 2, 3, 4]);

    assert_eq!(store.read_block(&cid).unwrap(), Some(vec![1, 2, 3, 4]));
}

#[test]
fn memory_blockstore_write_block_roundtrips_bytes() {
    let cid = raw_cid(&[9, 8, 7, 6]);
    let mut store = MemoryBlockStore::new();

    store.write_block(cid.clone(), vec![9, 8, 7, 6]).unwrap();

    assert_eq!(store.read_block(&cid).unwrap(), Some(vec![9, 8, 7, 6]));
}

#[test]
fn file_blockstore_roundtrips_bytes() {
    let cid = raw_cid(&[9, 8, 7, 6]);
    let mut store = FileBlockStore::new(unique_temp_dir("roundtrip")).unwrap();

    store.write_block(cid.clone(), vec![9, 8, 7, 6]).unwrap();

    assert_eq!(store.read_block(&cid).unwrap(), Some(vec![9, 8, 7, 6]));
}

#[test]
fn file_blockstore_returns_none_for_missing_cid() {
    let cid = Cid::new("bafyreid6x4m5v5qtk2bnk2kpx5v2vceoxkq4w2m7ip6d7qkvw7x4f5x3iq").unwrap();
    let store = FileBlockStore::new(unique_temp_dir("missing")).unwrap();

    assert_eq!(store.read_block(&cid).unwrap(), None);
}

#[test]
fn file_blockstore_write_is_idempotent() {
    let cid = raw_cid(&[1, 2, 3]);
    let mut store = FileBlockStore::new(unique_temp_dir("idempotent")).unwrap();

    store.write_block(cid.clone(), vec![1, 2, 3]).unwrap();
    store.write_block(cid.clone(), vec![1, 2, 3]).unwrap();
    assert!(store.write_block(cid.clone(), vec![9, 9, 9]).is_err());

    assert_eq!(store.read_block(&cid).unwrap(), Some(vec![1, 2, 3]));
}

#[test]
fn file_blockstore_car_roundtrip() {
    let (memory_store, commit_cid) = build_repo();
    let car_bytes = export_repo(&memory_store, &commit_cid).unwrap();
    let (imported_store, _commit, imported_cid) = import_repo(&car_bytes).unwrap();
    let mut file_store = FileBlockStore::new(unique_temp_dir("car-roundtrip")).unwrap();

    for (cid, data) in imported_store.iter() {
        file_store.write_block(cid.clone(), data.to_vec()).unwrap();
    }

    let exported = export_repo(&file_store, &imported_cid).unwrap();

    assert_eq!(exported, car_bytes);
}

fn build_repo() -> (MemoryBlockStore, Cid) {
    let secret = neco_secp::SecretKey::from_bytes([11; 32]).expect("secret");
    let signer = neco_atproto_repo::commit_sign::SecpCommitSigner::new(secret);
    let did = "did:plc:alice123";
    let post_1 = locator("app.bsky.feed.post", "3k7c4o5j7z2");
    let post_2 = locator("app.bsky.feed.post", "3k7c4o5j7z3");
    let post_3 = locator("app.bsky.feed.post", "3k7c4o5j7z4");
    let mut store = MemoryBlockStore::new();
    let record_1 = cid_for_record(b"car-export-post-1");
    let record_2 = cid_for_record(b"car-export-post-2");
    let record_3 = cid_for_record(b"car-export-post-3");
    let record_3_updated = cid_for_record(b"car-export-post-3-updated");

    store
        .write_block(record_1.clone(), record_bytes(b"car-export-post-1"))
        .unwrap();
    store
        .write_block(record_2.clone(), record_bytes(b"car-export-post-2"))
        .unwrap();
    store
        .write_block(record_3.clone(), record_bytes(b"car-export-post-3"))
        .unwrap();
    store
        .write_block(
            record_3_updated.clone(),
            record_bytes(b"car-export-post-3-updated"),
        )
        .unwrap();

    let batch = MutationBatch::new(
        vec![
            RepoWrite::create(post_1, record_1, None),
            RepoWrite::create(post_2.clone(), record_2, None),
            RepoWrite::create(post_3.clone(), record_3, None),
            RepoWrite::delete(post_2, neco_atproto_repo::mutation::RecordCas::Any, None),
            RepoWrite::put(
                post_3,
                record_3_updated,
                neco_atproto_repo::mutation::RecordCas::Any,
                None,
            ),
        ],
        None,
    );
    let publication = batch
        .apply(
            &store,
            &signer,
            None,
            did,
            &neco_atproto_core::Tid::next(None, 1, 0).unwrap(),
        )
        .expect("apply")
        .into_publication();
    let commit_cid = publication.signed_commit_cid().clone();
    for (cid, bytes) in publication.staged_blocks() {
        store.write_block(cid.clone(), bytes.clone()).unwrap();
    }

    (store, commit_cid)
}

fn locator(collection: &str, record_key: &str) -> RecordLocator {
    RecordLocator::new(
        neco_atproto_core::Did::new("did:plc:alice123").expect("repo"),
        Nsid::new(collection).expect("collection"),
        RecordKey::new(record_key).expect("record key"),
    )
}

fn raw_cid(seed: &[u8]) -> Cid {
    use neco_cid::{Base, Codec};

    Cid::new(
        neco_cid::Cid::compute(Codec::Raw, seed)
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .expect("valid cid")
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();

    std::env::temp_dir().join(format!(
        "atproto-repo-{label}-{}-{nanos}",
        std::process::id()
    ))
}

fn record_bytes(seed: &[u8]) -> Vec<u8> {
    neco_cbor::encode_dag(&neco_cbor::CborValue::Map(vec![
        (
            neco_cbor::CborValue::Text("$type".into()),
            neco_cbor::CborValue::Text("app.bsky.feed.post".into()),
        ),
        (
            neco_cbor::CborValue::Text("payload".into()),
            neco_cbor::CborValue::Bytes(seed.to_vec()),
        ),
    ]))
    .unwrap()
}

fn cid_for_record(seed: &[u8]) -> Cid {
    Cid::new(
        neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &record_bytes(seed))
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower),
    )
    .unwrap()
}

#[test]
fn file_store_io_failure_retains_operation_path_and_original_io_cause() {
    let dir = unique_temp_dir("typed-io");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("not-a-directory");
    std::fs::write(&file, b"x").unwrap();
    let error = FileBlockStore::new(&file).unwrap_err();
    assert!(
        matches!(&error, neco_atproto_repo::blockstore::BlockStoreError::FileIo { operation: "create block directory", path, .. } if path == &file)
    );
    assert!(std::error::Error::source(&error)
        .unwrap()
        .downcast_ref::<std::io::Error>()
        .is_some());
}
