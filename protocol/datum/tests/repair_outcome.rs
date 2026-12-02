use neco_atproto_core::Cid;
use neco_atproto_datum::{
    DatumError, MemoryParityStore, ParityCommitHook, ParityConfig, RecoveringBlockStore,
};
use neco_atproto_repo::blockstore::{BlockStore, BlockStoreError, MemoryBlockStore};
use std::sync::{Arc, Mutex};
struct Store {
    memory: Arc<Mutex<MemoryBlockStore>>,
    fail: bool,
}
impl BlockStore for Store {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        self.memory.lock().unwrap().read_block(cid)
    }
    fn write_block(&mut self, cid: Cid, bytes: Vec<u8>) -> Result<(), BlockStoreError> {
        if self.fail {
            Err(BlockStoreError::Io(
                "injected repair-write permission".into(),
            ))
        } else {
            self.memory.lock().unwrap().write_block(cid, bytes)
        }
    }
}
fn setup() -> (MemoryBlockStore, Cid, MemoryParityStore) {
    let mut memory = MemoryBlockStore::new();
    let cid = Cid::new(
        neco_cid::Cid::compute(neco_cid::Codec::Raw, b"payload")
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower),
    )
    .unwrap();
    memory
        .write_block(cid.clone(), b"payload".to_vec())
        .unwrap();
    let root = neco_atproto_repo::MstWriter::new(&mut memory)
        .insert(None, "app.test.record/a", cid.clone())
        .unwrap();
    let mut hook = ParityCommitHook::new(MemoryParityStore::new(), ParityConfig::default());
    hook.rebuild("did:plc:alice123", &memory, &root).unwrap();
    (memory, cid, hook.store().clone())
}
#[test]
fn recovered_bytes_are_cid_verified_then_repair_written_and_reported() {
    let (memory, cid, parity) = setup();
    let mut degraded = MemoryBlockStore::new();
    for (member, bytes) in memory.iter() {
        if member != &cid {
            degraded
                .write_block(member.clone(), bytes.to_vec())
                .unwrap();
        }
    }
    let shared = Arc::new(Mutex::new(degraded));
    let recovering = RecoveringBlockStore::new(
        Box::new(Store {
            memory: shared.clone(),
            fail: false,
        }),
        parity,
        "did:plc:alice123".into(),
    )
    .unwrap();
    let outcome = recovering.read_repaired(&cid).unwrap().unwrap();
    assert!(outcome.repaired());
    assert_eq!(outcome.cid(), &cid);
    assert_eq!(outcome.bytes(), b"payload");
    assert_eq!(
        shared.lock().unwrap().read_block(&cid).unwrap().unwrap(),
        b"payload"
    );
    assert!(!recovering.read_repaired(&cid).unwrap().unwrap().repaired());
}
#[test]
fn repair_write_failure_keeps_original_store_cause() {
    let (memory, cid, parity) = setup();
    let mut degraded = MemoryBlockStore::new();
    for (member, bytes) in memory.iter() {
        if member != &cid {
            degraded
                .write_block(member.clone(), bytes.to_vec())
                .unwrap();
        }
    }
    let recovering = RecoveringBlockStore::new(
        Box::new(Store {
            memory: Arc::new(Mutex::new(degraded)),
            fail: true,
        }),
        parity,
        "did:plc:alice123".into(),
    )
    .unwrap();
    let failure = recovering.read_repaired(&cid).unwrap_err();
    assert!(
        matches!(&failure,DatumError::BlockStoreCause(cause)if matches!(cause.as_ref(),BlockStoreError::Io(message)if message=="injected repair-write permission"))
    );
    assert!(std::error::Error::source(&failure)
        .unwrap()
        .downcast_ref::<BlockStoreError>()
        .is_some());
}

#[test]
fn file_store_repairs_verified_payload_and_preserves_valid_idempotence() {
    use neco_atproto_repo::blockstore::FileBlockStore;
    let (source, cid, parity) = setup();
    let directory = tempfile::tempdir().unwrap();
    let mut files = FileBlockStore::new(directory.path()).unwrap();
    for (member, bytes) in source.iter() {
        files.write_block(member.clone(), bytes.to_vec()).unwrap();
    }
    std::fs::write(directory.path().join(cid.as_str()), b"corrupted").unwrap();
    let recovering =
        RecoveringBlockStore::new(Box::new(files), parity, "did:plc:alice123".into()).unwrap();
    let repaired = recovering.read_repaired(&cid).unwrap().unwrap();
    assert!(repaired.repaired());
    assert_eq!(repaired.bytes(), b"payload");
    assert_eq!(
        std::fs::read(directory.path().join(cid.as_str())).unwrap(),
        b"payload"
    );
    assert!(!recovering.read_repaired(&cid).unwrap().unwrap().repaired());
    let mut files = FileBlockStore::new(directory.path()).unwrap();
    files.write_block(cid.clone(), b"payload".to_vec()).unwrap();
    assert!(files.write_block(cid.clone(), b"wrong".to_vec()).is_err());
    assert_eq!(
        std::fs::read(directory.path().join(cid.as_str())).unwrap(),
        b"payload"
    );
}

#[test]
fn file_store_write_preserves_existing_file_io_failure() {
    use neco_atproto_repo::blockstore::FileBlockStore;
    let (_, cid, _) = setup();
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir(directory.path().join(cid.as_str())).unwrap();
    let mut files = FileBlockStore::new(directory.path()).unwrap();
    let failure = files
        .write_block(cid.clone(), b"payload".to_vec())
        .unwrap_err();
    assert!(
        matches!(&failure, BlockStoreError::FileIo { operation: "read block file", path, .. } if path == &directory.path().join(cid.as_str()))
    );
    assert!(std::error::Error::source(&failure)
        .unwrap()
        .downcast_ref::<std::io::Error>()
        .is_some());
    assert!(directory.path().join(cid.as_str()).is_dir());
}
