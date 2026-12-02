use neco_atproto_core::{Cid, Nsid, RecordKey, Tid};
use neco_atproto_repo::blockstore::{BlockStore, BlockStoreError, MemoryBlockStore};
use neco_atproto_repo::record::RecordLocator;
use neco_atproto_repo::{CommitManager, RecordCas, RepoWrite, SecpCommitSigner, ValidateMode};
use neco_cbor::{encode_dag, CborValue};
use neco_cid::{Base, Codec};
#[derive(Default)]
struct Store {
    memory: MemoryBlockStore,
    hidden: Option<Cid>,
}
impl BlockStore for Store {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        if self.hidden.as_ref() == Some(cid) {
            Ok(None)
        } else {
            self.memory.read_block(cid)
        }
    }
    fn write_block(&mut self, cid: Cid, bytes: Vec<u8>) -> Result<(), BlockStoreError> {
        self.memory.write_block(cid, bytes)
    }
}
fn locator(key: &str) -> RecordLocator {
    RecordLocator::new(
        neco_atproto_core::Did::new("did:plc:alice123").unwrap(),
        Nsid::new("app.bsky.feed.post").unwrap(),
        RecordKey::new(key).unwrap(),
    )
}
fn record(value: &str) -> (Cid, Vec<u8>) {
    let bytes = encode_dag(&CborValue::Map(vec![
        (
            CborValue::Text("$type".into()),
            CborValue::Text("app.bsky.feed.post".into()),
        ),
        (
            CborValue::Text("text".into()),
            CborValue::Text(value.into()),
        ),
    ]))
    .unwrap();
    let cid = Cid::new(
        neco_cid::Cid::compute(Codec::DagCbor, &bytes)
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();
    (cid, bytes)
}
#[test]
fn adoption_rechecks_untouched_record_closure_before_exchanging_the_head() {
    let signer = SecpCommitSigner::new(neco_secp::SecretKey::from_bytes([7; 32]).unwrap());
    let mut manager = CommitManager::new(Store::default(), "did:plc:alice123", None);
    let old = record("old");
    let candidate = manager
        .apply_batch_with_record_blocks(
            vec![RepoWrite::put(
                locator("a"),
                old.0.clone(),
                RecordCas::Absent,
                None,
            )],
            None,
            ValidateMode::Disabled,
            None,
            &signer,
            std::slice::from_ref(&old),
            &Tid::next(None, 1, 0).unwrap(),
        )
        .unwrap();
    let publication = candidate.into_publication();
    for (cid, bytes) in publication.staged_blocks() {
        manager
            .store_mut()
            .write_block(cid.clone(), bytes.clone())
            .unwrap();
    }
    let sealed = manager.adopt_published(&publication).unwrap();
    assert_eq!(sealed.cid(), manager.head().unwrap().0);
    assert_eq!(sealed.did().as_str(), manager.did());
    let new = record("new");
    let candidate = manager
        .apply_batch_with_record_blocks(
            vec![RepoWrite::create(locator("b"), new.0.clone(), None)],
            None,
            ValidateMode::Disabled,
            None,
            &signer,
            &[new],
            &Tid::next(Some(sealed.revision()), 2, 0).unwrap(),
        )
        .unwrap();
    let publication = candidate.into_publication();
    for (cid, bytes) in publication.staged_blocks() {
        manager
            .store_mut()
            .write_block(cid.clone(), bytes.clone())
            .unwrap();
    }
    manager.store_mut().hidden = Some(old.0);
    assert!(manager.adopt_published(&publication).is_err());
    assert_eq!(manager.head().unwrap().0, sealed.cid());
    manager.store_mut().hidden = None;
    let next = manager.adopt_published(&publication).unwrap();
    assert_eq!(next.cid(), publication.signed_commit_cid());
    assert!(next.revision().as_str() > sealed.revision().as_str());
}
