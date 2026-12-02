use neco_atproto_core::{Cid, Nsid, RecordKey, Tid};
use neco_atproto_repo::blockstore::MemoryBlockStore;
use neco_atproto_repo::mutation::{MutationError, RecordCas, RepoWrite};
use neco_atproto_repo::record::{admit_record, RecordAdmissionCondition, RecordLocator};
use neco_atproto_repo::{CommitManager, RepoOp, RepoWriteResult, SecpCommitSigner, ValidateMode};
use neco_cbor::{encode_dag, CborValue};
use neco_cid::{Base, Codec};

fn locator(key: &str) -> RecordLocator {
    RecordLocator::new(
        neco_atproto_core::Did::new("did:plc:alice123").unwrap(),
        Nsid::new("app.bsky.feed.post").unwrap(),
        RecordKey::new(key).unwrap(),
    )
}
fn block(value: CborValue) -> (Cid, Vec<u8>) {
    let bytes = encode_dag(&value).unwrap();
    let cid = Cid::new(
        neco_cid::Cid::compute(Codec::DagCbor, &bytes)
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();
    (cid, bytes)
}
fn record(payload: &str) -> (Cid, Vec<u8>) {
    block(CborValue::Map(vec![
        (
            CborValue::Text("$type".into()),
            CborValue::Text("app.bsky.feed.post".into()),
        ),
        (
            CborValue::Text("text".into()),
            CborValue::Text(payload.into()),
        ),
    ]))
}
fn signer() -> SecpCommitSigner {
    SecpCommitSigner::new(neco_secp::SecretKey::from_bytes([7; 32]).unwrap())
}

#[test]
fn put_upserts_update_requires_existing_and_delete_ensures_absent() {
    let (cid, _) = record("record");
    assert_eq!(
        RepoWrite::put(locator("a"), cid.clone(), RecordCas::Any, None)
            .validate_preconditions(None, None),
        Ok(())
    );
    assert_eq!(
        RepoWrite::put(locator("a"), cid.clone(), RecordCas::Absent, None)
            .validate_preconditions(None, None),
        Ok(())
    );
    assert_eq!(
        RepoWrite::update(locator("a"), cid.clone(), RecordCas::Any, None)
            .validate_preconditions(None, None),
        Err(MutationError::RecordMissing)
    );
    assert_eq!(
        RepoWrite::create(locator("a"), cid.clone(), None).validate_preconditions(Some(&cid), None),
        Err(MutationError::RecordAlreadyExists)
    );
    assert_eq!(
        RepoWrite::delete(locator("a"), RecordCas::Any, None).validate_preconditions(None, None),
        Ok(())
    );
    assert_eq!(
        RepoWrite::delete(locator("a"), RecordCas::Absent, None).validate_preconditions(None, None),
        Ok(())
    );
    assert!(
        RepoWrite::delete(locator("a"), RecordCas::Exact(cid.clone()), None)
            .validate_preconditions(None, None)
            .is_err()
    );
    assert!(
        RepoWrite::put(locator("a"), cid.clone(), RecordCas::Absent, None)
            .validate_preconditions(Some(&cid), None)
            .is_err()
    );
    assert_eq!(
        RepoWrite::update(
            locator("a"),
            cid.clone(),
            RecordCas::Exact(cid.clone()),
            None
        )
        .validate_preconditions(Some(&cid), None),
        Ok(())
    );
}

#[test]
fn prepared_results_are_positional_and_final_diff_is_one_per_path() {
    let first = record("first");
    let second = record("second");
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);
    let candidate = manager
        .apply_batch_with_record_blocks(
            vec![
                RepoWrite::put(locator("a"), first.0.clone(), RecordCas::Absent, None),
                RepoWrite::update(
                    locator("a"),
                    second.0.clone(),
                    RecordCas::Exact(first.0.clone()),
                    None,
                ),
                RepoWrite::delete(locator("missing"), RecordCas::Absent, None),
                RepoWrite::create(locator("b"), first.0.clone(), None),
                RepoWrite::delete(locator("b"), RecordCas::Exact(first.0.clone()), None),
            ],
            None,
            ValidateMode::Disabled,
            None,
            &signer(),
            &[first, second.clone()],
            &Tid::next(None, 1, 0).unwrap(),
        )
        .unwrap();
    assert_eq!(candidate.results().len(), 5);
    assert!(matches!(
        candidate.results()[0],
        RepoWriteResult::Create { .. }
    ));
    assert!(matches!(
        candidate.results()[1],
        RepoWriteResult::Update { .. }
    ));
    assert!(matches!(candidate.results()[2], RepoWriteResult::Delete));
    assert!(matches!(
        candidate.results()[3],
        RepoWriteResult::Create { .. }
    ));
    assert!(matches!(candidate.results()[4], RepoWriteResult::Delete));
    assert_eq!(
        candidate.event().ops,
        vec![RepoOp::Create {
            path: "app.bsky.feed.post/a".into(),
            cid: second.0
        }]
    );
    assert!(manager.head().is_none());
    assert_eq!(manager.store().iter().count(), 0);
}

#[test]
fn disabled_schema_validation_still_rejects_missing_type_and_invalid_data_model() {
    for value in [
        CborValue::Map(vec![]),
        CborValue::Array(vec![]),
        CborValue::Map(vec![
            (
                CborValue::Text("$type".into()),
                CborValue::Text("app.bsky.feed.post".into()),
            ),
            (
                CborValue::Text("number".into()),
                CborValue::Unsigned(u64::MAX),
            ),
        ]),
    ] {
        let (cid, bytes) = block(value);
        let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);
        let result = manager.apply_batch_with_record_blocks(
            vec![RepoWrite::put(
                locator("a"),
                cid.clone(),
                RecordCas::Any,
                None,
            )],
            None,
            ValidateMode::Disabled,
            None,
            &signer(),
            &[(cid, bytes)],
            &Tid::next(None, 1, 0).unwrap(),
        );
        assert!(matches!(result, Err(MutationError::RecordAdmission { .. })));
        assert!(manager.head().is_none());
        assert_eq!(manager.store().iter().count(), 0);
    }
}

#[test]
fn record_admission_distinguishes_codec_content_and_encoding() {
    let (_, bytes) = record("valid");
    let raw = Cid::new(
        neco_cid::Cid::compute(Codec::Raw, &bytes)
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();
    assert!(matches!(
        admit_record(&raw, &bytes).unwrap_err().condition,
        RecordAdmissionCondition::Codec(Codec::Raw)
    ));
    let (cid, _) = record("other");
    assert!(matches!(
        admit_record(&cid, &bytes).unwrap_err().condition,
        RecordAdmissionCondition::Cid(_)
    ));
    let malformed = [0xf9, 0, 0];
    let cid = Cid::new(
        neco_cid::Cid::compute(Codec::DagCbor, &malformed)
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();
    assert!(matches!(
        admit_record(&cid, &malformed).unwrap_err().condition,
        RecordAdmissionCondition::Decode(_)
    ));
}
