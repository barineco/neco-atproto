use neco_atproto_core::{Cid, Did, Nsid, RecordKey, Tid};
use neco_atproto_repo::blockstore::{BlockStore, BlockStoreError, MemoryBlockStore};
use neco_atproto_repo::mutation::MutationError;
use neco_atproto_repo::{
    CommitManager, CommitSignError, CommitSigner, RecordCas, RecordLocator, RepoWrite,
    VerifiedUnsignedCommit,
};
struct Store {
    memory: MemoryBlockStore,
    refuse: bool,
}
impl BlockStore for Store {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        if self.refuse {
            Err(BlockStoreError::Io(
                "injected staged read permission".into(),
            ))
        } else {
            self.memory.read_block(cid)
        }
    }
    fn write_block(&mut self, cid: Cid, bytes: Vec<u8>) -> Result<(), BlockStoreError> {
        self.memory.write_block(cid, bytes)
    }
}
struct Signer;
impl CommitSigner for Signer {
    fn sign(&self, _: &VerifiedUnsignedCommit) -> Result<[u8; 64], CommitSignError> {
        Ok([1; 64])
    }
    fn sign_prehash(&self, _: [u8; 32]) -> Result<[u8; 64], CommitSignError> {
        Ok([1; 64])
    }
}
#[test]
fn adoption_retains_staged_read_operation_cid_and_original_cause() {
    let mut manager = CommitManager::new(
        Store {
            memory: MemoryBlockStore::new(),
            refuse: false,
        },
        "did:plc:alice",
        None,
    );
    let locator = RecordLocator::new(
        Did::new("did:plc:alice").unwrap(),
        Nsid::new("app.test.record").unwrap(),
        RecordKey::new("a").unwrap(),
    );
    let publication = manager
        .apply(
            vec![RepoWrite::delete(locator, RecordCas::Any, None)],
            &Signer,
            &Tid::next(None, 1, 0).unwrap(),
        )
        .unwrap()
        .into_publication();
    for (cid, bytes) in publication.staged_blocks() {
        manager
            .store_mut()
            .write_block(cid.clone(), bytes.clone())
            .unwrap();
    }
    let expected = publication.staged_blocks()[0].0.clone();
    manager.store_mut().refuse = true;
    match manager.adopt_published(&publication).unwrap_err() {
        MutationError::Store {
            operation,
            cid,
            cause,
        } => {
            assert_eq!(operation, "adopt staged block read");
            assert_eq!(cid, expected);
            assert_eq!(
                *cause,
                BlockStoreError::Io("injected staged read permission".into())
            );
        }
        other => panic!("typed staged store cause required: {other:?}"),
    }
    assert!(manager.head().is_none());
}
