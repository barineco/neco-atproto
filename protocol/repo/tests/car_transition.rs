use neco_atproto_core::{Cid, Nsid, RecordKey, Tid};
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::car::{
    build_diff_car, export_repo, import_repo_bounded, import_repo_reader_bounded, invert_diff_car,
    CarArchive, CarBlock, ImportRepoLimits,
};
use neco_atproto_repo::record::RecordLocator;
use neco_atproto_repo::{
    CommitManager, RecordCas, RepoOp, RepoWrite, SecpCommitSigner, ValidateMode,
};
use neco_cbor::{encode_dag, CborValue};
use neco_cid::{Base, Codec};
fn locator(key: &str) -> RecordLocator {
    RecordLocator::new(
        neco_atproto_core::Did::new("did:plc:alice123").unwrap(),
        Nsid::new("app.bsky.feed.post").unwrap(),
        RecordKey::new(key).unwrap(),
    )
}
fn record(seed: &str) -> (Cid, Vec<u8>) {
    let bytes = encode_dag(&CborValue::Map(vec![
        (
            CborValue::Text("$type".into()),
            CborValue::Text("app.bsky.feed.post".into()),
        ),
        (CborValue::Text("text".into()), CborValue::Text(seed.into())),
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
fn publish(
    manager: &mut CommitManager<MemoryBlockStore>,
    candidate: neco_atproto_repo::VerifiedRepositoryMutationCandidate,
) -> neco_atproto_repo::CommitEvent {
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
fn history() -> (
    CommitManager<MemoryBlockStore>,
    neco_atproto_repo::CommitEvent,
    neco_atproto_repo::CommitEvent,
    Cid,
) {
    let signer = SecpCommitSigner::new(neco_secp::SecretKey::from_bytes([7; 32]).unwrap());
    let records = [record("left"), record("center"), record("right")];
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);
    let candidate = manager
        .apply_batch_with_record_blocks(
            vec![
                RepoWrite::create(locator("0010"), records[0].0.clone(), None),
                RepoWrite::create(locator("0011"), records[1].0.clone(), None),
                RepoWrite::create(locator("0012"), records[2].0.clone(), None),
            ],
            None,
            ValidateMode::Disabled,
            None,
            &signer,
            &records,
            &Tid::next(None, 1, 0).unwrap(),
        )
        .unwrap();
    let old = publish(&mut manager, candidate);
    let updated = record("center updated");
    let added = record("added");
    let candidate = manager
        .apply_batch_with_record_blocks(
            vec![
                RepoWrite::update(
                    locator("0011"),
                    updated.0.clone(),
                    RecordCas::Exact(records[1].0.clone()),
                    None,
                ),
                RepoWrite::delete(
                    locator("0010"),
                    RecordCas::Exact(records[0].0.clone()),
                    None,
                ),
                RepoWrite::put(locator("0013"), added.0.clone(), RecordCas::Absent, None),
            ],
            None,
            ValidateMode::Disabled,
            None,
            &signer,
            &[updated, added],
            &Tid::next(Some(old.commit.rev()), 2, 0).unwrap(),
        )
        .unwrap();
    let new = publish(&mut manager, candidate);
    (manager, old, new, records[2].0.clone())
}

#[test]
fn full_export_contains_current_closure_and_import_ignores_unreachable_blocks() {
    let (manager, old, new, _) = history();
    let full = export_repo(manager.store(), &new.commit_cid).unwrap();
    let archive = CarArchive::from_bytes(&full).unwrap();
    assert!(archive
        .blockstore()
        .read_block(&old.commit_cid)
        .unwrap()
        .is_none());
    let (store, commit, cid) = import_repo_bounded(&full, ImportRepoLimits::default()).unwrap();
    assert_eq!(commit, new.commit);
    assert_eq!(cid, new.commit_cid);
    let mut blocks = archive
        .blockstore()
        .iter()
        .map(|(cid, bytes)| CarBlock::new(cid.clone(), bytes.to_vec()))
        .collect::<Vec<_>>();
    let extra = record("unreachable");
    blocks.push(CarBlock::new(extra.0.clone(), extra.1));
    let with_extra = CarArchive::from_blocks(vec![cid.clone(), commit.data().clone()], blocks)
        .unwrap()
        .to_bytes()
        .unwrap();
    let (filtered, _, _) = import_repo_bounded(&with_extra, ImportRepoLimits::default()).unwrap();
    assert!(filtered.read_block(&extra.0).unwrap().is_none());
    assert_eq!(filtered.iter().count(), store.iter().count());
    let mut reader = std::io::Cursor::new(with_extra.clone());
    let (streamed, _, streamed_cid) =
        import_repo_reader_bounded(&mut reader, with_extra.len(), ImportRepoLimits::default())
            .unwrap();
    assert_eq!(streamed_cid, cid);
    assert_eq!(streamed.iter().count(), filtered.iter().count());
}

#[test]
fn framing_accepts_identical_duplicates_arbitrary_order_and_metadata_roots() {
    let (manager, _, new, _) = history();
    let full = export_repo(manager.store(), &new.commit_cid).unwrap();
    let archive = CarArchive::from_bytes(&full).unwrap();
    let mut entries = archive
        .blockstore()
        .iter()
        .map(|(cid, bytes)| {
            (
                neco_cid::Cid::from_multibase(cid.as_str()).unwrap(),
                bytes.to_vec(),
            )
        })
        .collect::<Vec<_>>();
    entries.reverse();
    entries.push(entries[0].clone());
    let refs = entries
        .iter()
        .map(|(cid, bytes)| (cid.clone(), bytes.as_slice()))
        .collect::<Vec<_>>();
    let roots = [
        neco_cid::Cid::from_multibase(new.commit_cid.as_str()).unwrap(),
        neco_cid::Cid::from_multibase(new.commit.data().as_str()).unwrap(),
    ];
    let bytes = neco_car::write_v1(&roots, &refs).unwrap();
    let (_, commit, cid) = import_repo_bounded(&bytes, ImportRepoLimits::default()).unwrap();
    assert_eq!(cid, new.commit_cid);
    assert_eq!(commit, new.commit);
    assert_eq!(CarArchive::from_bytes(&bytes).unwrap().roots().len(), 2);
}

#[test]
fn diff_alone_in_a_new_store_inverts_to_previous_data_and_rejects_incomplete_ops() {
    let (manager, old, new, unchanged) = history();
    let diff = build_diff_car(manager.store(), Some(&old.commit_cid), &new.commit_cid).unwrap();
    let archive = CarArchive::from_bytes(&diff).unwrap();
    assert!(archive
        .blockstore()
        .read_block(&unchanged)
        .unwrap()
        .is_none());
    assert!(archive
        .blockstore()
        .read_block(&old.commit_cid)
        .unwrap()
        .is_none());
    assert_eq!(
        invert_diff_car(
            &diff,
            old.commit.data(),
            old.commit.rev(),
            &new.ops,
            ImportRepoLimits::default()
        )
        .unwrap(),
        *old.commit.data()
    );
    assert!(invert_diff_car(
        &diff,
        old.commit.data(),
        old.commit.rev(),
        &new.ops[..new.ops.len() - 1],
        ImportRepoLimits::default()
    )
    .is_err());
    let mut doubled = new.ops.clone();
    doubled.push(new.ops[0].clone());
    assert!(invert_diff_car(
        &diff,
        old.commit.data(),
        old.commit.rev(),
        &doubled,
        ImportRepoLimits::default()
    )
    .is_err());
    assert!(invert_diff_car(
        &diff,
        old.commit.data(),
        new.commit.rev(),
        &new.ops,
        ImportRepoLimits::default()
    )
    .is_err());
    assert!(new.ops.iter().any(|op| matches!(op, RepoOp::Delete { .. })));
}

#[test]
fn full_import_rejects_missing_record_closure_and_impossible_framing_lengths() {
    let (manager, _, new, unchanged) = history();
    let full = export_repo(manager.store(), &new.commit_cid).unwrap();
    let archive = CarArchive::from_bytes(&full).unwrap();
    let blocks = archive
        .blockstore()
        .iter()
        .filter(|(cid, _)| **cid != unchanged)
        .map(|(cid, bytes)| CarBlock::new(cid.clone(), bytes.to_vec()))
        .collect();
    let incomplete = CarArchive::from_blocks(vec![new.commit_cid], blocks)
        .unwrap()
        .to_bytes()
        .unwrap();
    assert!(import_repo_bounded(&incomplete, ImportRepoLimits::default()).is_err());
    let impossible = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
    assert!(std::panic::catch_unwind(|| import_repo_bounded(
        &impossible,
        ImportRepoLimits::default()
    ))
    .unwrap()
    .is_err());
}

#[test]
fn multi_level_inclusion_and_exclusion_proofs_use_a_complete_canonical_covering_graph() {
    use neco_atproto_repo::{
        build_record_proof_car, inspect_record_proof_car, CurrentHeadSnapshot, RecordProofLimits,
        RecordProofOutcome, SigningKey,
    };
    let (manager, _, new, _) = history();
    let signer = SecpCommitSigner::new(neco_secp::SecretKey::from_bytes([7; 32]).unwrap());
    let key = SigningKey::new(
        neco_atproto_identity::KeyAlgorithm::Secp256k1,
        &signer.public_key().unwrap().to_sec1_bytes(),
    )
    .unwrap();
    let snapshot = CurrentHeadSnapshot::verify(
        manager.store(),
        manager.did(),
        new.commit_cid.clone(),
        "generation",
    )
    .unwrap();
    let limits = RecordProofLimits {
        max_total_bytes: 1024 * 1024,
        max_block_count: 100,
        max_block_bytes: 65536,
        max_depth: 32,
    };
    for path in ["app.bsky.feed.post/0012", "app.bsky.feed.post/0010"] {
        let (proof, expected) =
            build_record_proof_car(manager.store(), &snapshot, path, limits).unwrap();
        assert_eq!(
            inspect_record_proof_car(&proof, &snapshot, &snapshot, path, &key, limits).unwrap(),
            expected
        );
        if path.ends_with("0010") {
            assert_eq!(expected, RecordProofOutcome::Exclusion);
        }
    }
}
