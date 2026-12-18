use neco_atproto_core::{Cid, Tid};
use neco_atproto_core::{Nsid, RecordKey};
use neco_atproto_repo::blockstore::MemoryBlockStore;
use neco_atproto_repo::commit_data::UnsignedCommitData;
use neco_atproto_repo::commit_sign::{sign_commit, SecpCommitSigner};
use neco_atproto_repo::mutation::{MutationBatch, MutationError, RepoWrite};
use neco_atproto_repo::record::RecordLocator;
use neco_cid::{Base, Codec};

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
}

#[test]
fn rd07_p256_rfc6979_sha256_sample_signature() {
    let key = neco_p256::SecretKey::from_hex(
        "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
    )
    .unwrap();
    let digest = neco_sha2::Sha256::digest(b"sample").expect("SHA-256");
    let signature = key.sign_ecdsa_prehash(digest).unwrap();
    assert_eq!(
        &signature.to_bytes()[..32],
        &bytes::<32>("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"),
    );
    let parsed_key = neco_atproto_identity::ParsedDidKey::new(
        neco_atproto_identity::KeyAlgorithm::P256,
        &key.public_key().unwrap().to_sec1_bytes(),
    )
    .unwrap();
    parsed_key
        .verify_prehash(
            &digest,
            &neco_atproto_identity::EcdsaSignature::from_array(signature.to_bytes()),
            neco_atproto_identity::SRule::LowSRequired,
        )
        .unwrap();
}

#[test]
fn rd07_explicit_revision_must_increase_before_staging() {
    let root = Cid::new(
        neco_cid::Cid::compute(Codec::DagCbor, b"root")
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();
    let revision = Tid::next(None, 1, 0).unwrap();
    let base = UnsignedCommitData::new(
        "did:plc:alice123".into(),
        revision.as_str().into(),
        root,
        None,
    )
    .unwrap();
    let signer = SecpCommitSigner::new(neco_secp::SecretKey::from_bytes([7; 32]).unwrap());
    let mut store = MemoryBlockStore::new();
    let (base, base_cid) = sign_commit(&signer, &base, &mut store).unwrap();
    let locator = RecordLocator::new(
        neco_atproto_core::Did::new("did:plc:alice123").unwrap(),
        Nsid::new("app.bsky.feed.post").unwrap(),
        RecordKey::new("a").unwrap(),
    );
    let batch = MutationBatch::new(
        vec![RepoWrite::delete(
            locator,
            neco_atproto_repo::mutation::RecordCas::Any,
            None,
        )],
        None,
    );
    let count = store.iter().count();
    assert_eq!(
        batch
            .apply(
                &store,
                &signer,
                Some((&base_cid, &base)),
                "did:plc:alice123",
                &revision
            )
            .unwrap_err(),
        MutationError::RevisionNotIncreasing {
            previous: revision.clone(),
            proposed: revision
        }
    );
    assert_eq!(store.iter().count(), count);
}

#[test]
fn rd14_core_cid_error_retains_supplied_input_and_condition() {
    let cause = Cid::new("not-a-cid").unwrap_err();
    assert_eq!(cause.input(), "not-a-cid");
    assert_eq!(cause.operation(), "Cid::new");
    assert!(matches!(
        cause.condition(),
        neco_atproto_core::CidCondition::MissingMultibasePrefix
    ));
}

#[test]
fn rd01_memory_and_candidate_stores_reject_content_substitution() {
    use neco_atproto_repo::blockstore::{BlockStore, BlockStoreError, CandidateBlockStore};
    use neco_atproto_repo::cid_bridge::CidBridgeError;
    let cid = Cid::new(
        neco_cid::Cid::compute(Codec::Raw, b"original")
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();
    let mut store = MemoryBlockStore::new();
    let cause = store
        .write_block(cid.clone(), b"substitution".to_vec())
        .unwrap_err();
    assert!(matches!(
        cause,
        BlockStoreError::Content {
            operation: "memory write",
            cause: CidBridgeError::ContentMismatch { .. },
            ..
        }
    ));
    assert_eq!(store.read_block(&cid).unwrap(), None);
    let mut candidate = CandidateBlockStore::new(&store);
    assert!(candidate
        .write_block(cid.clone(), b"substitution".to_vec())
        .is_err());
    assert_eq!(candidate.read_block(&cid).unwrap(), None);
    drop(candidate);
    store.insert(cid.clone(), b"substitution".to_vec());
    assert!(matches!(
        store.read_block(&cid).unwrap_err(),
        BlockStoreError::Content {
            operation: "memory read",
            ..
        }
    ));
}

#[test]
fn rd03_malformed_declared_entry_count_returns_typed_failure() {
    use neco_atproto_repo::blockstore::BlockStore;
    use neco_atproto_repo::{verify_mst_integrity_bounded, MstVerifyLimits};
    let bytes = [
        0xa2, 0x61, 0x65, 0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x61, 0x6c, 0xf6,
    ];
    let cid = Cid::new(
        neco_cid::Cid::compute(Codec::DagCbor, &bytes)
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();
    let mut store = MemoryBlockStore::new();
    store.write_block(cid.clone(), bytes.to_vec()).unwrap();
    let outcome = std::panic::catch_unwind(|| {
        verify_mst_integrity_bounded(
            &store,
            &neco_atproto_repo::DagCborMstDecoder,
            &cid,
            MstVerifyLimits {
                max_blocks: 1,
                max_edges: 1,
                max_depth: 1,
                max_revisits: 0,
                ..MstVerifyLimits::default()
            },
        )
    });
    assert!(
        outcome.is_ok(),
        "15 input bytes must produce a typed decoding failure"
    );
    assert!(outcome.unwrap().is_err());
}

#[test]
fn rd02_rd03_reads_reject_out_of_range_child_and_empty_root_wrapper() {
    use neco_atproto_repo::blockstore::BlockStore;
    use neco_atproto_repo::dag_cbor_mst::encode_mst_node;
    use neco_atproto_repo::mst::{compute_key_depth, MstError, MstNode, MstNodeEntry, MstWalker};
    use neco_atproto_repo::MstVerifyError;
    let value = Cid::new(
        neco_cid::Cid::compute(Codec::Raw, b"historical-leaf")
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();
    let child_key = (0..128)
        .map(|i| format!("z{i}"))
        .find(|key| compute_key_depth(key).expect("key depth") == 0)
        .unwrap();
    let mut store = MemoryBlockStore::new();
    let mut put = |node: MstNode| {
        let bytes = encode_mst_node(&node).unwrap();
        let cid = Cid::new(
            neco_cid::Cid::compute(Codec::DagCbor, &bytes)
                .expect("CID")
                .to_multibase(Base::Base32Lower),
        )
        .unwrap();
        store.write_block(cid.clone(), bytes).unwrap();
        cid
    };
    let child = put(MstNode::new(
        None,
        vec![MstNodeEntry::new(child_key, value.clone(), None)],
    ));
    let root = put(MstNode::new(
        Some(child.clone()),
        vec![MstNodeEntry::new("blue".into(), value, None)],
    ));
    let wrapper = put(MstNode::new(Some(child), Vec::new()));
    let walker = MstWalker::new(&store, &neco_atproto_repo::DagCborMstDecoder);
    assert!(
        matches!(walker.find(&root, "blue"), Err(MstError::Verification(cause)) if matches!(*cause, MstVerifyError::KeyRange { .. }))
    );
    assert!(walker.list_by_prefix(&root, "", None, Some(0)).is_err());
    assert!(walker.find(&wrapper, "blue").is_err());
}

#[test]
fn rd03_read_and_write_limits_bound_entries_bytes_nodes_edges_and_depth() {
    use neco_atproto_repo::mst::{MstError, MstWalker};
    use neco_atproto_repo::{MstVerifyBudget, MstVerifyError, MstVerifyLimits, MstWriter};
    let value = Cid::new(
        neco_cid::Cid::compute(Codec::Raw, b"historical-leaf")
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();
    let records = std::collections::BTreeMap::from([
        ("blue".to_owned(), value.clone()),
        ("2653ae71".to_owned(), value),
    ]);
    let mut store = MemoryBlockStore::new();
    let root = MstWriter::new(&mut store).build_map(&records).unwrap();
    for (limits, budget) in [
        (
            MstVerifyLimits {
                max_entries: 0,
                ..Default::default()
            },
            MstVerifyBudget::Entries,
        ),
        (
            MstVerifyLimits {
                max_bytes: 0,
                ..Default::default()
            },
            MstVerifyBudget::Bytes,
        ),
        (
            MstVerifyLimits {
                max_node_bytes: 1,
                ..Default::default()
            },
            MstVerifyBudget::NodeBytes,
        ),
        (
            MstVerifyLimits {
                max_blocks: 1,
                ..Default::default()
            },
            MstVerifyBudget::Blocks,
        ),
        (
            MstVerifyLimits {
                max_edges: 0,
                ..Default::default()
            },
            MstVerifyBudget::Edges,
        ),
        (
            MstVerifyLimits {
                max_depth: 1,
                ..Default::default()
            },
            MstVerifyBudget::Depth,
        ),
    ] {
        let failure = MstWalker::new(&store, &neco_atproto_repo::DagCborMstDecoder)
            .with_limits(limits)
            .find(&root, "blue")
            .unwrap_err();
        assert!(
            matches!(failure, MstError::Verification(cause) if matches!(*cause, MstVerifyError::BudgetExceeded(actual) if actual == budget))
        );
    }
    assert!(MstWriter::new(&mut store)
        .with_limits(MstVerifyLimits {
            max_entries: 1,
            ..Default::default()
        })
        .build_map(&records)
        .is_err());
}

#[test]
fn rd02_rd04_full_map_builder_preserves_exact_leaf_cids_and_shape_change_diff() {
    use neco_atproto_repo::mst::MstWalker;
    use neco_atproto_repo::{diff_mst, MstWriter};
    let value = Cid::new(
        neco_cid::Cid::compute(Codec::Raw, b"historical-leaf")
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();
    let mut records = std::collections::BTreeMap::from([("2653ae71".to_owned(), value.clone())]);
    let mut store = MemoryBlockStore::new();
    let old = MstWriter::new(&mut store).build_map(&records).unwrap();
    records.insert("blue".to_owned(), value.clone());
    let new = MstWriter::new(&mut store).build_map(&records).unwrap();
    let diff = diff_mst(
        &store,
        &neco_atproto_repo::DagCborMstDecoder,
        Some(&old),
        &new,
    )
    .unwrap();
    assert_eq!(diff.len(), 1);
    assert_eq!(diff[0].path, "blue");
    assert_eq!(diff[0].old_cid, None);
    assert_eq!(diff[0].new_cid, Some(value));
    assert_eq!(
        MstWalker::new(&store, &neco_atproto_repo::DagCborMstDecoder)
            .verified_map(&new)
            .unwrap(),
        records
    );
    let mut second = MemoryBlockStore::new();
    let rebuilt = records
        .into_iter()
        .rev()
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(
        MstWriter::new(&mut second).build_map(&rebuilt).unwrap(),
        new
    );
}

#[test]
fn rd04_rd08_input_results_remain_positional_while_publication_diff_is_final() {
    use neco_atproto_repo::blockstore::BlockStore;
    use neco_atproto_repo::{CommitManager, RepoOp, RepoWriteResult};
    let did = "did:plc:alice123";
    let locator = |key| {
        RecordLocator::new(
            neco_atproto_core::Did::new(did).unwrap(),
            Nsid::new("app.bsky.feed.post").unwrap(),
            RecordKey::new(key).unwrap(),
        )
    };
    let mut store = MemoryBlockStore::new();
    let bytes = neco_cbor::encode_dag(&neco_cbor::CborValue::Map(vec![(
        neco_cbor::CborValue::Text("$type".into()),
        neco_cbor::CborValue::Text("app.bsky.feed.post".into()),
    )]))
    .unwrap();
    let cid = Cid::new(
        neco_cid::Cid::compute(Codec::DagCbor, &bytes)
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();
    store.write_block(cid.clone(), bytes).unwrap();
    let signer = SecpCommitSigner::new(neco_secp::SecretKey::from_bytes([7; 32]).unwrap());
    let mut manager = CommitManager::new(store, did, None);
    let candidate = manager
        .apply(
            vec![
                RepoWrite::create(locator("a"), cid.clone(), None),
                RepoWrite::put(
                    locator("a"),
                    cid.clone(),
                    neco_atproto_repo::mutation::RecordCas::Any,
                    None,
                ),
                RepoWrite::delete(
                    locator("a"),
                    neco_atproto_repo::mutation::RecordCas::Any,
                    None,
                ),
                RepoWrite::create(locator("b"), cid.clone(), None),
            ],
            &signer,
            &Tid::next(None, 1, 0).unwrap(),
        )
        .unwrap();
    assert_eq!(candidate.results().len(), 4);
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
    assert_eq!(
        candidate.event().ops,
        vec![RepoOp::Create {
            path: "app.bsky.feed.post/b".to_owned(),
            cid
        }]
    );
    assert_eq!(candidate.into_publication().final_diff().len(), 1);
    assert!(manager.head().is_none());
}

#[test]
fn rd01_repository_path_admission_keeps_input_and_rejects_foreign_write_authority() {
    use neco_atproto_repo::record::{RepositoryPath, RepositoryPathCondition};
    assert_eq!(
        RepositoryPath::parse("app.bsky.feed.post/a")
            .unwrap()
            .as_str(),
        "app.bsky.feed.post/a"
    );
    for input in [
        "app.bsky.feed.post",
        "/app.bsky.feed.post/a",
        "app.bsky.feed.post/a/b",
        "app.bsky.feed.post/..",
    ] {
        assert_eq!(RepositoryPath::parse(input).unwrap_err().input, input);
    }
    assert!(matches!(
        RepositoryPath::parse("app.bsky.feed.post/a/b")
            .unwrap_err()
            .condition,
        RepositoryPathCondition::SegmentCount
    ));
    let signer = SecpCommitSigner::new(neco_secp::SecretKey::from_bytes([7; 32]).unwrap());
    let foreign = RecordLocator::new(
        neco_atproto_core::Did::new("did:plc:bob").unwrap(),
        Nsid::new("app.bsky.feed.post").unwrap(),
        RecordKey::new("a").unwrap(),
    );
    let batch = MutationBatch::new(
        vec![RepoWrite::delete(
            foreign,
            neco_atproto_repo::mutation::RecordCas::Any,
            None,
        )],
        None,
    );
    assert!(matches!(
        batch.apply(
            &MemoryBlockStore::new(),
            &signer,
            None,
            "did:plc:alice123",
            &Tid::next(None, 1, 0).unwrap()
        ),
        Err(MutationError::ForeignRepository { .. })
    ));
}
