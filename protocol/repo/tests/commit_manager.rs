use neco_atproto_core::{Cid, Nsid, RecordKey};
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::commit_manager::{
    CommitManager, RecordSchemaFailure, RecordSchemaIdentity, RecordSchemaValidator,
    RecordValidationStatus, RepoOp, ValidateMode,
};
use neco_atproto_repo::commit_sign::SecpCommitSigner;
use neco_atproto_repo::commit_sign::{CommitSignError, CommitSigner};
use neco_atproto_repo::mutation::{MutationError, RepoWrite};
use neco_atproto_repo::record::RecordLocator;
use neco_atproto_repo::{CommitEvent, VerifiedRepositoryMutationCandidate};
use std::sync::atomic::{AtomicUsize, Ordering};

fn publish_candidate(
    manager: &mut CommitManager<MemoryBlockStore>,
    candidate: VerifiedRepositoryMutationCandidate,
) -> CommitEvent {
    let event = candidate.event().clone();
    let publication = candidate.into_publication();
    for (cid, bytes) in publication.staged_blocks() {
        manager
            .store_mut()
            .write_block(cid.clone(), bytes.clone())
            .unwrap();
    }
    manager.adopt_published(&publication).unwrap();
    event
}

fn apply_published(
    manager: &mut CommitManager<MemoryBlockStore>,
    writes: Vec<RepoWrite>,
    signer: &SecpCommitSigner,
) -> CommitEvent {
    let candidate = manager.apply(writes, signer, &revision(manager)).unwrap();
    publish_candidate(manager, candidate)
}

#[test]
fn apply_creates_record_and_updates_head() {
    let signer = signer();
    let locator = locator("app.bsky.feed.post", "3k7c4o5j7z2");
    let record_cid = cid_for_record(b"commit-manager-create");
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);

    manager
        .store_mut()
        .write_block(record_cid.clone(), record_bytes(b"commit-manager-create"))
        .unwrap();

    let event = apply_published(
        &mut manager,
        vec![RepoWrite::create(locator.clone(), record_cid.clone(), None)],
        &signer,
    );

    assert_eq!(event.commit_cid, manager.head().unwrap().0.clone());
    assert_eq!(event.commit, manager.head().unwrap().1.clone());
    assert_eq!(event.prev, None);
    assert_eq!(event.commit.prev(), None);
    assert_eq!(
        event.ops,
        vec![RepoOp::Create {
            path: mst_path(&locator),
            cid: record_cid,
        }]
    );
}

#[test]
fn adoption_requires_the_verified_publication_blocks() {
    let signer = signer();
    let locator = locator("app.bsky.feed.post", "3k7c4o5j7z2");
    let record_cid = cid_for_record(b"publication-blocks");
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);
    manager
        .store_mut()
        .write_block(record_cid.clone(), record_bytes(b"publication-blocks"))
        .unwrap();
    let publication = manager
        .apply(
            vec![RepoWrite::create(locator, record_cid, None)],
            &signer,
            &revision(&manager),
        )
        .unwrap()
        .into_publication();

    assert_eq!(
        manager.adopt_published(&publication),
        Err(MutationError::PublishFailed)
    );
    assert!(manager.head().is_none());

    for (cid, bytes) in publication.staged_blocks() {
        manager
            .store_mut()
            .write_block(cid.clone(), bytes.clone())
            .unwrap();
    }
    manager.store_mut().insert(
        publication.signed_commit_cid().clone(),
        b"substituted commit".to_vec(),
    );
    assert!(matches!(
        manager.adopt_published(&publication),
        Err(MutationError::Store {
            operation: "adopt staged block read",
            ref cid,
            ..
        }) if cid == publication.signed_commit_cid()
    ));
    assert!(manager.head().is_none());
}

#[test]
fn apply_sequential_commits_build_prev_chain() {
    let signer = signer();
    let locator_1 = locator("app.bsky.feed.post", "3k7c4o5j7z2");
    let locator_2 = locator("app.bsky.feed.post", "3k7c4o5j7z3");
    let record_1 = cid_for_record(b"commit-manager-chain-1");
    let record_2 = cid_for_record(b"commit-manager-chain-2");
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);

    manager
        .store_mut()
        .write_block(record_1.clone(), record_bytes(b"commit-manager-chain-1"))
        .unwrap();
    manager
        .store_mut()
        .write_block(record_2.clone(), record_bytes(b"commit-manager-chain-2"))
        .unwrap();

    let first = apply_published(
        &mut manager,
        vec![RepoWrite::create(locator_1, record_1, None)],
        &signer,
    );
    let second = apply_published(
        &mut manager,
        vec![RepoWrite::create(locator_2, record_2, None)],
        &signer,
    );

    assert_eq!(first.prev, None);
    assert_eq!(first.commit.prev(), None);
    assert_eq!(second.prev, Some(first.commit_cid.clone()));
    assert_eq!(second.commit.prev(), Some(&first.commit_cid));
    assert_eq!(manager.head().unwrap().0, &second.commit_cid);
    assert_eq!(manager.head().unwrap().1, &second.commit);
}

#[test]
fn apply_rejects_invalid_swap_and_preserves_head() {
    let signer = signer();
    let locator = locator("app.bsky.feed.post", "3k7c4o5j7z2");
    let initial_cid = cid_for_record(b"commit-manager-swap-initial");
    let updated_cid = cid_for_record(b"commit-manager-swap-updated");
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);

    manager
        .store_mut()
        .write_block(
            initial_cid.clone(),
            record_bytes(b"commit-manager-swap-initial"),
        )
        .unwrap();
    manager
        .store_mut()
        .write_block(
            updated_cid.clone(),
            record_bytes(b"commit-manager-swap-updated"),
        )
        .unwrap();

    apply_published(
        &mut manager,
        vec![RepoWrite::create(
            locator.clone(),
            initial_cid.clone(),
            None,
        )],
        &signer,
    );
    let expected_head = manager
        .head()
        .map(|(cid, commit)| (cid.clone(), commit.clone()));

    let error = manager
        .apply(
            vec![RepoWrite::put(
                locator,
                updated_cid,
                neco_atproto_repo::mutation::RecordCas::Exact(cid_for_record(
                    b"commit-manager-wrong-swap",
                )),
                None,
            )],
            &signer,
            &revision(&manager),
        )
        .unwrap_err();

    assert_eq!(
        error,
        MutationError::InvalidSwap {
            expected: neco_atproto_repo::mutation::RecordCas::Exact(cid_for_record(
                b"commit-manager-wrong-swap"
            )),
            actual: Some(initial_cid),
        }
    );
    assert_eq!(
        manager
            .head()
            .map(|(cid, commit)| (cid.clone(), commit.clone())),
        expected_head
    );
}

#[test]
fn apply_returns_update_op_for_existing_record() {
    let signer = signer();
    let locator = locator("app.bsky.feed.post", "3k7c4o5j7z2");
    let initial_cid = cid_for_record(b"commit-manager-update-initial");
    let updated_cid = cid_for_record(b"commit-manager-update-next");
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);

    manager
        .store_mut()
        .write_block(
            initial_cid.clone(),
            record_bytes(b"commit-manager-update-initial"),
        )
        .unwrap();
    manager
        .store_mut()
        .write_block(
            updated_cid.clone(),
            record_bytes(b"commit-manager-update-next"),
        )
        .unwrap();

    apply_published(
        &mut manager,
        vec![RepoWrite::create(
            locator.clone(),
            initial_cid.clone(),
            None,
        )],
        &signer,
    );

    let event = apply_published(
        &mut manager,
        vec![RepoWrite::put(
            locator.clone(),
            updated_cid.clone(),
            neco_atproto_repo::mutation::RecordCas::Any,
            None,
        )],
        &signer,
    );

    assert_eq!(
        event.ops,
        vec![RepoOp::Update {
            path: mst_path(&locator),
            prev_cid: initial_cid,
            cid: updated_cid,
        }]
    );
}

#[test]
fn apply_returns_delete_op() {
    let signer = signer();
    let locator = locator("app.bsky.feed.post", "3k7c4o5j7z2");
    let record_cid = cid_for_record(b"commit-manager-delete");
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);

    manager
        .store_mut()
        .write_block(record_cid.clone(), record_bytes(b"commit-manager-delete"))
        .unwrap();

    apply_published(
        &mut manager,
        vec![RepoWrite::create(locator.clone(), record_cid.clone(), None)],
        &signer,
    );

    let event = apply_published(
        &mut manager,
        vec![RepoWrite::delete(
            locator.clone(),
            neco_atproto_repo::mutation::RecordCas::Any,
            None,
        )],
        &signer,
    );

    assert_eq!(
        event.ops,
        vec![RepoOp::Delete {
            path: mst_path(&locator),
            prev_cid: record_cid,
        }]
    );
}

#[test]
fn mixed_batch_failure_preserves_head_and_blocks() {
    let signer = signer();
    let first = locator("app.bsky.feed.post", "3k7c4o5j7z2");
    let missing = locator("app.bsky.feed.post", "3k7c4o5j7z3");
    let record = cid_for_record(b"atomic-record");
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);
    manager
        .store_mut()
        .write_block(record.clone(), record_bytes(b"atomic-record"))
        .unwrap();
    let before = manager.store().iter().count();

    let error = manager
        .apply_batch(
            vec![
                RepoWrite::create(first, record.clone(), None),
                RepoWrite::update(
                    missing,
                    record,
                    neco_atproto_repo::mutation::RecordCas::Any,
                    None,
                ),
            ],
            None,
            ValidateMode::Disabled,
            None,
            &signer,
            &revision(&manager),
        )
        .unwrap_err();

    assert_eq!(error, MutationError::RecordMissing);
    assert!(manager.head().is_none());
    assert_eq!(manager.store().iter().count(), before);
}

#[test]
fn candidate_record_blocks_are_not_published_on_batch_failure() {
    let signer = signer();
    let first = locator("app.bsky.feed.post", "3k7c4o5j7z2");
    let missing = locator("app.bsky.feed.post", "3k7c4o5j7z3");
    let record = cid_for_record(b"candidate-record");
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);

    let error = manager
        .apply_batch_with_record_blocks(
            vec![
                RepoWrite::create(first, record.clone(), None),
                RepoWrite::update(
                    missing,
                    record.clone(),
                    neco_atproto_repo::mutation::RecordCas::Any,
                    None,
                ),
            ],
            None,
            ValidateMode::Disabled,
            None,
            &signer,
            &[(record, record_bytes(b"candidate-record"))],
            &revision(&manager),
        )
        .unwrap_err();

    assert_eq!(error, MutationError::RecordMissing);
    assert!(manager.head().is_none());
    assert_eq!(manager.store().iter().count(), 0);
}

#[test]
fn empty_batch_initializes_repository_and_is_rejected_after_genesis() {
    let signer = signer();
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);
    let genesis = apply_published(&mut manager, Vec::new(), &signer);
    assert!(genesis.ops.is_empty());
    assert!(genesis.prev.is_none());
    assert!(!genesis.commit.sig().is_empty());
    let block_count = manager.store().iter().count();
    let error = manager
        .apply(Vec::new(), &signer, &revision(&manager))
        .unwrap_err();
    assert_eq!(error, MutationError::EmptyBatch);
    assert_eq!(manager.head().unwrap().0, &genesis.commit_cid);
    assert_eq!(manager.store().iter().count(), block_count);
}

#[test]
fn global_swap_failure_preserves_head_and_blocks() {
    let signer = signer();
    let first = locator("app.bsky.feed.post", "3k7c4o5j7z2");
    let record = cid_for_record(b"global-swap-record");
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);
    manager
        .store_mut()
        .write_block(record.clone(), record_bytes(b"global-swap-record"))
        .unwrap();
    let before = manager.store().iter().count();
    let wrong = cid_for_record(b"wrong-global-head");

    let error = manager
        .apply_batch(
            vec![RepoWrite::create(first, record, None)],
            Some(wrong.clone()),
            ValidateMode::Disabled,
            None,
            &signer,
            &revision(&manager),
        )
        .unwrap_err();

    assert_eq!(
        error,
        MutationError::InvalidSwapCommit {
            expected: Some(wrong),
            actual: None,
        }
    );
    assert!(manager.head().is_none());
    assert_eq!(manager.store().iter().count(), before);
}

#[test]
fn independent_write_order_produces_same_data_cid() {
    let signer = signer();
    let writes = [
        (
            locator("app.bsky.feed.post", "3k7c4o5j7z2"),
            b"order-a".as_slice(),
        ),
        (
            locator("app.bsky.feed.post", "3k7c4o5j7z3"),
            b"order-b".as_slice(),
        ),
        (
            locator("app.bsky.feed.post", "3k7c4o5j7z4"),
            b"order-c".as_slice(),
        ),
    ];
    let build = |reversed: bool| {
        let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);
        for (_, bytes) in &writes {
            manager
                .store_mut()
                .write_block(cid_for_record(bytes), record_bytes(bytes))
                .unwrap();
        }
        let iterator: Box<dyn Iterator<Item = &(RecordLocator, &[u8])>> = if reversed {
            Box::new(writes.iter().rev())
        } else {
            Box::new(writes.iter())
        };
        let batch = iterator
            .map(|(locator, bytes)| RepoWrite::create(locator.clone(), cid_for_record(bytes), None))
            .collect();
        manager
            .apply(batch, &signer, &revision(&manager))
            .unwrap()
            .event()
            .commit
            .data()
            .clone()
    };

    assert_eq!(build(false), build(true));
}

struct TestValidator {
    known: bool,
    accepts: bool,
}

struct CountingSigner(AtomicUsize);

impl CommitSigner for CountingSigner {
    fn sign(
        &self,
        _unsigned_commit: &neco_atproto_repo::VerifiedUnsignedCommit,
    ) -> Result<[u8; 64], CommitSignError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok([1; 64])
    }

    fn sign_prehash(&self, _prehash: [u8; 32]) -> Result<[u8; 64], CommitSignError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok([1; 64])
    }
}

impl RecordSchemaValidator for TestValidator {
    fn identity(&self) -> &str {
        "test-validator@1"
    }

    fn schema_for(&self, collection: &str) -> Option<RecordSchemaIdentity> {
        self.known
            .then(|| RecordSchemaIdentity::new(collection, "2026-07-17"))
    }

    fn validate(
        &self,
        _schema: &RecordSchemaIdentity,
        _record: &[u8],
    ) -> Result<(), RecordSchemaFailure> {
        self.accepts
            .then_some(())
            .ok_or_else(|| RecordSchemaFailure::new("record rejected"))
    }
}

#[test]
fn required_validation_produces_cid_bound_receipt() {
    let signer = signer();
    let bytes = b"validated-record".to_vec();
    let record = cid_for_record(&bytes);
    let manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);
    let mut manager = manager;
    let candidate = manager
        .apply_batch_with_record_blocks(
            vec![RepoWrite::create(
                locator("app.bsky.feed.post", "3k7c4o5j7z2"),
                record.clone(),
                None,
            )],
            None,
            ValidateMode::Required,
            Some(&TestValidator {
                known: true,
                accepts: true,
            }),
            &signer,
            &[(record.clone(), record_bytes(&bytes))],
            &revision(&manager),
        )
        .unwrap();

    let receipt = &candidate.validation_receipts()[0];
    assert_eq!(receipt.record_cid(), &record);
    assert_eq!(receipt.collection(), "app.bsky.feed.post");
    assert_eq!(receipt.schema().unwrap().version(), "2026-07-17");
    assert_eq!(receipt.validator_identity(), "test-validator@1");
    assert_eq!(receipt.status(), RecordValidationStatus::Valid);
}

#[test]
fn required_validation_rejects_unknown_schema_without_publishing() {
    let signer = signer();
    let bytes = b"unknown-schema".to_vec();
    let record = cid_for_record(&bytes);
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);
    let error = manager
        .apply_batch_with_record_blocks(
            vec![RepoWrite::create(
                locator("app.unknown.record", "3k7c4o5j7z2"),
                record.clone(),
                None,
            )],
            None,
            ValidateMode::Required,
            Some(&TestValidator {
                known: false,
                accepts: true,
            }),
            &signer,
            &[(record, record_bytes(&bytes))],
            &revision(&manager),
        )
        .unwrap_err();

    assert_eq!(
        error,
        MutationError::UnknownRecordSchema("app.unknown.record".to_owned())
    );
    assert!(manager.head().is_none());
    assert_eq!(manager.store().iter().count(), 0);
}

#[test]
fn required_validation_rejects_invalid_record_without_publishing() {
    let signer = signer();
    let bytes = b"invalid-record".to_vec();
    let record = cid_for_record(&bytes);
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);
    let error = manager
        .apply_batch_with_record_blocks(
            vec![RepoWrite::create(
                locator("app.bsky.feed.post", "3k7c4o5j7z2"),
                record.clone(),
                None,
            )],
            None,
            ValidateMode::Required,
            Some(&TestValidator {
                known: true,
                accepts: false,
            }),
            &signer,
            &[(record, record_bytes(&bytes))],
            &revision(&manager),
        )
        .unwrap_err();

    assert_eq!(
        error,
        MutationError::RecordValidationRejected {
            collection: "app.bsky.feed.post".to_owned(),
            reason: RecordSchemaFailure::new("record rejected"),
        }
    );
    assert!(manager.head().is_none());
    assert_eq!(manager.store().iter().count(), 0);
}

#[test]
fn swap_and_record_validation_fail_before_signing() {
    let bytes = b"invalid-record".to_vec();
    let record = cid_for_record(&bytes);
    let signer = CountingSigner(AtomicUsize::new(0));
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);
    let write = RepoWrite::create(
        locator("app.bsky.feed.post", "3k7c4o5j7z2"),
        record.clone(),
        None,
    );
    let invalid_swap =
        Cid::new("bafyreic2w4vu4xgucmfbqxt3z7jol2mk4xjv2l7zv5b6jy6z2sg5r4a4oe").unwrap();
    assert!(matches!(
        manager.apply_batch_with_record_blocks(
            vec![write.clone()],
            Some(invalid_swap),
            ValidateMode::Required,
            Some(&TestValidator {
                known: true,
                accepts: true,
            }),
            &signer,
            &[(record.clone(), record_bytes(&bytes))],
            &revision(&manager),
        ),
        Err(MutationError::InvalidSwapCommit { .. })
    ));
    assert!(matches!(
        manager.apply_batch_with_record_blocks(
            vec![write],
            None,
            ValidateMode::Required,
            Some(&TestValidator {
                known: true,
                accepts: false,
            }),
            &signer,
            &[(record, record_bytes(&bytes))],
            &revision(&manager),
        ),
        Err(MutationError::RecordValidationRejected { .. })
    ));
    assert_eq!(signer.0.load(Ordering::SeqCst), 0);
    assert!(manager.head().is_none());
}

fn signer() -> SecpCommitSigner {
    let secret = neco_secp::SecretKey::from_bytes([13; 32]).expect("secret");
    SecpCommitSigner::new(secret)
}

fn locator(collection: &str, record_key: &str) -> RecordLocator {
    RecordLocator::new(
        neco_atproto_core::Did::new("did:plc:alice123").expect("repo"),
        Nsid::new(collection).expect("collection"),
        RecordKey::new(record_key).expect("record key"),
    )
}

fn mst_path(locator: &RecordLocator) -> String {
    format!(
        "{}/{}",
        locator.collection().as_str(),
        locator.record_key().as_str()
    )
}

fn cid_for_record(seed: &[u8]) -> Cid {
    Cid::new(
        neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &record_bytes(seed))
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower),
    )
    .unwrap()
}

fn revision(manager: &CommitManager<MemoryBlockStore>) -> neco_atproto_core::Tid {
    neco_atproto_core::Tid::next(manager.head().map(|(_, commit)| commit.rev()), 1, 0).unwrap()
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
