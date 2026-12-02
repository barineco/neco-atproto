use std::collections::BTreeMap;

use neco_atproto_core::{AtIdentifier, Did, Nsid, RecordKey};
use neco_atproto_pds::persistent_state::{
    materialize_repository_head, DurableEvent, PdsPersistentState, PersistenceFailure,
    PersistentStateStore, RepoHead, StoredBlock,
};
use neco_atproto_pds::repository_store::{CrashPoint, PublishFailure, RepositoryStore};
use neco_atproto_pds::retention::{RepositoryRetention, RetentionOwner};
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::commit_sign::{CommitSignError, CommitSigner};
use neco_atproto_repo::mst::MstWalker;
use neco_atproto_repo::mutation::{MutationBatch, RepoWrite};
use neco_atproto_repo::record::RecordLocator;
use neco_atproto_repo::{CommitData, DagCborMstDecoder, RepoOp};
use neco_atproto_sync::{
    verify_repository_event, PdsEventAuthScope, PdsEventCoverage, PdsEventCursor, PdsEventIdentity,
    PdsEventNamespace, PdsEventProvenance, PdsSourceGeneration,
};
use neco_cid::{Base, Cid, Codec};
use necoherence::exact_json::JsonValue;

struct FixtureSigner;

impl CommitSigner for FixtureSigner {
    fn sign(
        &self,
        _unsigned_commit: &neco_atproto_repo::VerifiedUnsignedCommit,
    ) -> Result<[u8; 64], CommitSignError> {
        Ok([1; 64])
    }

    fn sign_prehash(&self, _prehash: [u8; 32]) -> Result<[u8; 64], CommitSignError> {
        Ok([1; 64])
    }
}
fn raw_cid(bytes: &[u8]) -> String {
    Cid::compute(Codec::Raw, bytes)
        .expect("CID")
        .to_multibase(Base::Base32Lower)
}

fn transaction(
    revision: &str,
) -> (
    RepoHead,
    BTreeMap<String, StoredBlock>,
    BTreeMap<String, Vec<u8>>,
    DurableEvent,
) {
    transaction_with_generation(revision, "generation-1", 1)
}

fn transaction_with_generation(
    revision: &str,
    generation_identity: &str,
    first_cursor: u64,
) -> (
    RepoHead,
    BTreeMap<String, StoredBlock>,
    BTreeMap<String, Vec<u8>>,
    DurableEvent,
) {
    let mut store = MemoryBlockStore::new();
    let value = JsonValue::Obj(vec![
        (
            "text".to_owned(),
            JsonValue::Str(format!("record-{revision}")),
        ),
        (
            "$type".to_owned(),
            JsonValue::Str("app.bsky.feed.post".to_owned()),
        ),
    ]);
    let (record_bytes, record_cid) =
        neco_atproto_server_core::dag_cbor::encode_record(&value).expect("record");
    store
        .write_block(record_cid.clone(), record_bytes)
        .expect("write record");
    let locator = RecordLocator::new(
        neco_atproto_core::Did::new("did:plc:alice").expect("identifier"),
        Nsid::new("app.bsky.feed.post").expect("nsid"),
        RecordKey::new(format!("record{revision}")).expect("rkey"),
    );
    let prepared = MutationBatch::new(vec![RepoWrite::create(locator, record_cid, None)], None)
        .apply(
            &store,
            &FixtureSigner,
            None,
            "did:plc:alice",
            &neco_atproto_core::Tid::next(None, 1, 0).expect("revision"),
        )
        .expect("commit");
    let publication = prepared.into_publication();
    let commit = publication.signed_commit().clone();
    let commit_cid = publication.signed_commit_cid().clone();
    for (cid, bytes) in publication.staged_blocks() {
        store
            .write_block(cid.clone(), bytes.clone())
            .expect("publish block");
    }
    let (head, blocks) =
        materialize_repository_head(&store, &commit_cid).expect("materialize head");
    let blob = format!("blob-{revision}").into_bytes();
    let blob_cid = raw_cid(&blob);
    let mut blobs = BTreeMap::new();
    blobs.insert(blob_cid, blob);
    let event = build_event(
        &store,
        &commit,
        &commit_cid,
        None,
        revision,
        generation_identity,
        first_cursor,
    );
    (head, blocks, blobs, event)
}

fn build_event(
    store: &MemoryBlockStore,
    commit: &neco_atproto_repo::CommitData,
    commit_cid: &neco_atproto_core::Cid,
    previous: Option<&neco_atproto_core::Cid>,
    sequence: &str,
    generation_identity: &str,
    first_cursor: u64,
) -> DurableEvent {
    let payload =
        neco_atproto_repo::build_diff_car(store, previous, commit_cid).expect("event CAR");
    let payload_cid = raw_cid(&payload);
    let sequence = sequence.parse().expect("numeric sequence");
    let namespace = PdsEventNamespace::new(
        "did:web:pds.example".to_owned(),
        "https://pds.example".to_owned(),
        "com.atproto.sync.subscribeRepos".to_owned(),
    )
    .expect("namespace");
    let provenance = PdsEventProvenance::new(
        generation_identity.to_owned(),
        sequence,
        payload_cid.clone(),
        "#commit".to_owned(),
        commit.rev().as_str().to_owned(),
    )
    .expect("provenance");
    let identity = PdsEventIdentity::new(namespace.clone(), provenance);
    let generation = PdsSourceGeneration::new(
        "source-1".to_owned(),
        generation_identity.to_owned(),
        "observation-1".to_owned(),
        first_cursor,
    )
    .expect("generation");
    let cursor =
        PdsEventCursor::new(namespace, generation_identity.to_owned(), sequence).expect("cursor");
    let auth_scope = PdsEventAuthScope::PublicSync {
        capability_identity: "public-sync-v1".to_owned(),
        declaration_revision: 1,
    };
    let coverage = PdsEventCoverage::new(
        "source-1".to_owned(),
        generation_identity.to_owned(),
        vec!["did:plc:alice".to_owned()],
        vec!["#commit".to_owned()],
        auth_scope.clone(),
        100,
        sequence,
    )
    .expect("coverage");
    let (receipt, witness) =
        verify_repository_event(store, &identity, commit_cid, previous, &payload).expect("Witness");
    let records = |root: &neco_atproto_core::Cid| {
        MstWalker::new(store, &DagCborMstDecoder)
            .list_by_prefix(root, "", None, None)
            .expect("records")
            .into_iter()
            .collect::<BTreeMap<_, _>>()
    };
    let previous_records = previous.map_or_else(BTreeMap::new, |cid| {
        let bytes = store.read_block(cid).expect("read").expect("commit");
        let previous_commit = CommitData::decode(&bytes).expect("decode");
        records(previous_commit.data())
    });
    let current_records = records(commit.data());
    let mut ops = Vec::new();
    for (path, cid) in &current_records {
        match previous_records.get(path) {
            None => ops.push(RepoOp::Create {
                path: path.clone(),
                cid: cid.clone(),
            }),
            Some(prev_cid) if prev_cid != cid => ops.push(RepoOp::Update {
                path: path.clone(),
                prev_cid: prev_cid.clone(),
                cid: cid.clone(),
            }),
            Some(_) => {}
        }
    }
    for (path, prev_cid) in &previous_records {
        if !current_records.contains_key(path) {
            ops.push(RepoOp::Delete {
                path: path.clone(),
                prev_cid: prev_cid.clone(),
            });
        }
    }
    DurableEvent::new(
        identity,
        generation,
        cursor,
        "2026-10-15T10:00:00.123456Z".to_owned(),
        "#commit".to_owned(),
        commit.rev().as_str().to_owned(),
        payload,
        ops,
        receipt,
        witness,
        coverage,
        auth_scope,
        "public-sync-v1".to_owned(),
    )
    .expect("event")
}

#[test]
fn restart_restores_all_roots() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (head, blocks, blobs, event) = transaction("1");
    let commit_cid = head.commit_cid.clone();
    let blob_cid = blobs.keys().next().expect("blob").clone();
    let mut gc = RepositoryRetention::default();
    gc.retain(
        RetentionOwner::PublishedRepository("owner-1".to_owned()),
        [commit_cid.clone()],
        [blob_cid.clone()],
    );

    let mut state = PdsPersistentState::default();
    let account_did = Did::new("did:plc:alice").expect("did");
    let availability = neco_atproto_pds::account::AccountAvailability::from_wire(
        &account_did,
        "https://pds.example",
        true,
        None,
        1,
    )
    .expect("availability");
    state.accounts.insert(
        "did:plc:alice".to_owned(),
        serde_json::to_vec(&serde_json::json!({
            "did": account_did.as_str(),
            "handle": "alice.test",
            "passwordHash": "hash",
            "hosted": true,
            "availability": availability,
            "lifecycle": "EmbeddedPdsActive",
            "lifecycleRevision": 1,
        }))
        .expect("account"),
    );
    state.sessions.insert(
        "session-1".to_owned(),
        br#"{"did":"did:plc:alice","pairedTokenHash":"paired"}"#.to_vec(),
    );
    state.repo_blocks = blocks;
    state.repo_heads.insert("did:plc:alice".to_owned(), head);
    state.blobs = blobs;
    state.events.push(event);
    state
        .signing_key_references
        .insert("did:plc:alice".to_owned(), "key-1".to_owned());
    state
        .did_document_receipts
        .insert("did:plc:alice".to_owned(), b"did-receipt".to_vec());
    state
        .repository_retention
        .insert("did:plc:alice".to_owned(), gc);

    let mut store = PersistentStateStore::open(directory.path()).expect("open");
    store.replace(state).expect("persist");
    let expected = store.state().clone();
    let reopened = PersistentStateStore::open(directory.path()).expect("reopen");

    assert_eq!(reopened.state(), &expected);
    assert!(reopened.state().repository_retention["did:plc:alice"].retained_block(&commit_cid));
    assert!(reopened.state().repository_retention["did:plc:alice"].retained_blob(&blob_cid));
}

#[test]
fn firehose_replay_survives_disconnect_and_restart() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (head, blocks, blobs, event) = transaction("1");
    let mut state = PdsPersistentState::default();
    state.repo_heads.insert("did:plc:alice".to_owned(), head);
    state.repo_blocks = blocks;
    state.blobs = blobs;
    state.events.push(event);
    state.repository_retention.insert(
        "did:plc:alice".to_owned(),
        state
            .repo_heads
            .get("did:plc:alice")
            .map(|head| {
                let mut roots = RepositoryRetention::default();
                roots.retain(
                    RetentionOwner::PublishedRepository("replay".to_owned()),
                    head.reachable_blocks.iter().cloned(),
                    std::iter::empty::<String>(),
                );
                roots
            })
            .expect("head"),
    );
    PersistentStateStore::open(directory.path())
        .expect("open")
        .replace(state)
        .expect("persist");

    let reopened = PersistentStateStore::open(directory.path()).expect("restart");
    let first = neco_atproto_pds::firehose::durable_event_frames_since(&reopened.state().events, 0)
        .expect("replay after restart");
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].seq, 1);
    let disconnected = first[0].clone();
    let resumed = neco_atproto_pds::firehose::durable_event_frames_since(
        &reopened.state().events,
        disconnected.seq,
    )
    .expect("resume after disconnect");
    assert!(resumed.is_empty());
}

#[test]
fn crash_matrix_publishes_old_or_complete_new_head() {
    for crash_point in [
        CrashPoint::AfterPrepared,
        CrashPoint::AfterHeadPublished,
        CrashPoint::AfterEventAppended,
    ] {
        let directory = tempfile::tempdir().expect("temp dir");
        let mut store = RepositoryStore::open(directory.path()).expect("open");
        let (head, blocks, blobs, event) = transaction("1");
        let expected_commit = head.commit_cid.clone();
        let result = store.publish(
            format!("transaction-{crash_point:?}"),
            "did:plc:alice".to_owned(),
            None,
            head,
            blocks,
            blobs,
            BTreeMap::new(),
            event,
            Some(crash_point),
        );
        assert_eq!(result, Err(PublishFailure::CrashInjected(crash_point)));
        drop(store);
        let crashed: PdsPersistentState = serde_json::from_slice(
            &std::fs::read(directory.path().join("pds-state.json")).expect("read crashed state"),
        )
        .expect("decode crashed state");
        assert!(crashed.repository_retention["did:plc:alice"].owners().any(
            |owner| matches!(owner, RetentionOwner::PreparedRepositoryTransaction(identity) if identity.starts_with("transaction-"))
        ));
        let expected_stage = match crash_point {
            CrashPoint::AfterPrepared => neco_atproto_pds::persistent_state::JournalStage::Prepared,
            CrashPoint::AfterHeadPublished => {
                neco_atproto_pds::persistent_state::JournalStage::Published
            }
            CrashPoint::AfterEventAppended => {
                neco_atproto_pds::persistent_state::JournalStage::EventAppended
            }
        };
        assert_eq!(
            crashed.journal.as_ref().expect("journal").stage,
            expected_stage
        );

        let recovered = RepositoryStore::open(directory.path()).expect("recover");
        let persistent = recovered.persistent().expect("persistent state");
        let state = persistent.state();
        assert_eq!(
            state.repo_heads["did:plc:alice"].commit_cid,
            expected_commit
        );
        assert!(state.repo_blocks.contains_key(&expected_commit));
        assert_eq!(state.events.len(), 1);
        assert!(state.journal.is_none());
        let roots = &state.repository_retention["did:plc:alice"];
        assert!(roots
            .owners()
            .any(|owner| matches!(owner, RetentionOwner::PublishedRepository(_))));
        assert!(roots.retained_block(&expected_commit));
        assert_eq!(
            roots.block_delete_candidates([&expected_commit].into_iter()),
            Vec::<String>::new()
        );
    }
}

#[test]
fn second_head_crash_matrix_recovers_from_h1_to_complete_h2() {
    for crash_point in [
        CrashPoint::AfterPrepared,
        CrashPoint::AfterHeadPublished,
        CrashPoint::AfterEventAppended,
    ] {
        let directory = tempfile::tempdir().expect("temp dir");
        let mut block_store = MemoryBlockStore::new();
        let mut previous: Option<(neco_atproto_core::Cid, neco_atproto_repo::CommitData)> = None;
        let mut revisions = Vec::new();
        for (sequence, rkey) in [("1", "first"), ("2", "second")] {
            let (bytes, record_cid) =
                neco_atproto_server_core::dag_cbor::encode_record(&JsonValue::Obj(vec![
                    ("text".to_owned(), JsonValue::Str(rkey.to_owned())),
                    (
                        "$type".to_owned(),
                        JsonValue::Str("app.bsky.feed.post".to_owned()),
                    ),
                ]))
                .expect("record");
            block_store
                .write_block(record_cid.clone(), bytes)
                .expect("write record");
            let locator = RecordLocator::new(
                neco_atproto_core::Did::new("did:plc:alice").expect("identifier"),
                Nsid::new("app.bsky.feed.post").expect("collection"),
                RecordKey::new(rkey).expect("rkey"),
            );
            let prepared =
                MutationBatch::new(vec![RepoWrite::create(locator, record_cid, None)], None)
                    .apply(
                        &block_store,
                        &FixtureSigner,
                        previous.as_ref().map(|(cid, commit)| (cid, commit)),
                        "did:plc:alice",
                        &neco_atproto_core::Tid::next(
                            previous
                                .as_ref()
                                .map(|(cid, commit)| (cid, commit))
                                .map(|(_, commit)| commit.rev()),
                            1,
                            0,
                        )
                        .expect("revision"),
                    )
                    .expect("commit");
            let publication = prepared.into_publication();
            let commit = publication.signed_commit().clone();
            let commit_cid = publication.signed_commit_cid().clone();
            for (cid, bytes) in publication.staged_blocks() {
                block_store
                    .write_block(cid.clone(), bytes.clone())
                    .expect("publish block");
            }
            let (head, blocks) =
                materialize_repository_head(&block_store, &commit_cid).expect("head");
            let event = build_event(
                &block_store,
                &commit,
                &commit_cid,
                previous.as_ref().map(|(cid, _)| cid),
                sequence,
                "generation-1",
                1,
            );
            revisions.push((head, blocks, event));
            previous = Some((commit_cid, commit));
        }
        let mut store = RepositoryStore::open(directory.path()).expect("open");
        let (head1, blocks1, event1) = revisions.remove(0);
        let h1 = head1.commit_cid.clone();
        store
            .publish(
                "transaction-h1".to_owned(),
                "did:plc:alice".to_owned(),
                None,
                head1,
                blocks1,
                BTreeMap::new(),
                BTreeMap::new(),
                event1,
                None,
            )
            .expect("publish H1");
        let (head2, blocks2, event2) = revisions.remove(0);
        let h2 = head2.commit_cid.clone();
        assert_eq!(
            store.publish(
                "transaction-h2".to_owned(),
                "did:plc:alice".to_owned(),
                Some(h1),
                head2,
                blocks2,
                BTreeMap::new(),
                BTreeMap::new(),
                event2,
                Some(crash_point),
            ),
            Err(PublishFailure::CrashInjected(crash_point))
        );
        drop(store);
        let recovered = RepositoryStore::open(directory.path()).expect("recover");
        let state = recovered.persistent().expect("persistent");
        assert_eq!(state.state().repo_heads["did:plc:alice"].commit_cid, h2);
        assert_eq!(state.state().events.len(), 2);
        assert!(state.state().journal.is_none());
    }
}

#[test]
fn repository_retention_preserves_owned_roots() {
    let mut roots = RepositoryRetention::default();
    let owner = RetentionOwner::PreparedRepositoryTransaction("tx-1".to_owned());
    let shared_owner = RetentionOwner::PublishedRepository("owner-1".to_owned());
    roots.retain(owner.clone(), ["block-a".to_owned()], ["blob-a".to_owned()]);
    roots.retain(
        shared_owner.clone(),
        ["block-a".to_owned()],
        ["blob-a".to_owned()],
    );
    let inventory = ["block-a".to_owned(), "block-b".to_owned()];
    assert_eq!(
        roots.block_delete_candidates(inventory.iter()),
        ["block-b".to_owned()]
    );

    assert!(roots.retained_block("block-a"));
    assert!(roots.retained_blob("blob-a"));
    assert_eq!(roots.owners().count(), 2);
    assert!(matches!(
        owner,
        RetentionOwner::PreparedRepositoryTransaction(_)
    ));
    assert!(matches!(
        shared_owner,
        RetentionOwner::PublishedRepository(_)
    ));
}

#[test]
fn stale_repository_transaction_preserves_published_head_and_event() {
    let directory = tempfile::tempdir().expect("temp dir");
    let mut store = RepositoryStore::open(directory.path()).expect("open");
    let (head, blocks, blobs, event) = transaction("1");
    let published_cid = head.commit_cid.clone();
    store
        .publish(
            "transaction-1".to_owned(),
            "did:plc:alice".to_owned(),
            None,
            head,
            blocks,
            blobs,
            BTreeMap::new(),
            event,
            None,
        )
        .expect("publish first");
    let (stale_head, stale_blocks, stale_blobs, stale_event) = transaction("2");
    assert_eq!(
        store.publish(
            "transaction-stale".to_owned(),
            "did:plc:alice".to_owned(),
            None,
            stale_head,
            stale_blocks,
            stale_blobs,
            BTreeMap::new(),
            stale_event,
            None,
        ),
        Err(PublishFailure::StaleHead)
    );
    let persistent = store.persistent().expect("persistent");
    assert_eq!(
        persistent.state().repo_heads["did:plc:alice"].commit_cid,
        published_cid
    );
    assert_eq!(persistent.state().events.len(), 1);
}

#[test]
fn same_record_cid_may_be_referenced_by_two_repository_paths() {
    let mut store = MemoryBlockStore::new();
    let (record_bytes, record_cid) =
        neco_atproto_server_core::dag_cbor::encode_record(&JsonValue::Obj(vec![
            ("text".to_owned(), JsonValue::Str("shared".to_owned())),
            (
                "$type".to_owned(),
                JsonValue::Str("app.bsky.feed.post".to_owned()),
            ),
        ]))
        .expect("record");
    store
        .write_block(record_cid.clone(), record_bytes)
        .expect("write record");
    let identifier = AtIdentifier::new("did:plc:alice").expect("identifier");
    let collection = Nsid::new("app.bsky.feed.post").expect("collection");
    let writes = ["first", "second"]
        .into_iter()
        .map(|rkey| {
            RepoWrite::create(
                RecordLocator::new(
                    neco_atproto_core::Did::new(identifier.as_str()).unwrap(),
                    collection.clone(),
                    RecordKey::new(rkey).expect("rkey"),
                ),
                record_cid.clone(),
                None,
            )
        })
        .collect();
    let prepared = MutationBatch::new(writes, None)
        .apply(
            &store,
            &FixtureSigner,
            None,
            "did:plc:alice",
            &neco_atproto_core::Tid::next(None, 1, 0).expect("revision"),
        )
        .expect("commit");
    let publication = prepared.into_publication();
    let commit_cid = publication.signed_commit_cid().clone();
    for (cid, bytes) in publication.staged_blocks() {
        store
            .write_block(cid.clone(), bytes.clone())
            .expect("publish block");
    }
    let (head, blocks) =
        materialize_repository_head(&store, &commit_cid).expect("materialize closure");
    assert_eq!(
        head.reachable_blocks
            .iter()
            .filter(|cid| cid.as_str() == record_cid.as_str())
            .count(),
        1
    );
    let mut state = PdsPersistentState {
        repo_blocks: blocks,
        ..PdsPersistentState::default()
    };
    state.repo_heads.insert("did:plc:alice".to_owned(), head);
    let directory = tempfile::tempdir().expect("temp dir");
    PersistentStateStore::open(directory.path())
        .expect("open")
        .replace(state)
        .expect("shared record closure is valid");
}

#[test]
fn startup_rejects_schema_cid_head_and_journal_corruption() {
    let directory = tempfile::tempdir().expect("temp dir");
    let mut unsupported = PdsPersistentState::default();
    unsupported.schema_version += 1;
    let bytes = serde_json::to_vec(&unsupported).expect("encode");
    std::fs::write(directory.path().join("pds-state.json"), bytes).expect("write");
    assert!(matches!(
        PersistentStateStore::open(directory.path()),
        Err(PersistenceFailure::UnsupportedSchemaVersion(_))
    ));

    let directory = tempfile::tempdir().expect("temp dir");
    let (head, mut blocks, _, _) = transaction("1");
    blocks
        .get_mut(&head.commit_cid)
        .expect("block")
        .bytes
        .push(0);
    let mut invalid_cid = PdsPersistentState {
        repo_blocks: blocks,
        ..PdsPersistentState::default()
    };
    invalid_cid
        .repo_heads
        .insert("did:plc:alice".to_owned(), head);
    let bytes = serde_json::to_vec(&invalid_cid).expect("encode");
    std::fs::write(directory.path().join("pds-state.json"), bytes).expect("write");
    assert!(matches!(
        PersistentStateStore::open(directory.path()),
        Err(PersistenceFailure::CidMismatch(_))
    ));

    let directory = tempfile::tempdir().expect("temp dir");
    let (mut head, mut blocks, _, _) = transaction("1");
    let arbitrary = b"not a commit".to_vec();
    let arbitrary_cid = Cid::compute(Codec::DagCbor, &arbitrary)
        .expect("CID")
        .to_multibase(Base::Base32Lower);
    blocks.insert(
        arbitrary_cid.clone(),
        StoredBlock {
            codec: neco_atproto_pds::persistent_state::StoredBlockCodec::DagCbor,
            bytes: arbitrary,
        },
    );
    head.commit_cid = arbitrary_cid.clone();
    head.reachable_blocks = vec![arbitrary_cid];
    let mut invalid_commit = PdsPersistentState {
        repo_blocks: blocks,
        ..PdsPersistentState::default()
    };
    invalid_commit
        .repo_heads
        .insert("did:plc:alice".to_owned(), head);
    let bytes = serde_json::to_vec(&invalid_commit).expect("encode");
    std::fs::write(directory.path().join("pds-state.json"), bytes).expect("write");
    assert!(matches!(
        PersistentStateStore::open(directory.path()),
        Err(PersistenceFailure::InconsistentHead(_))
    ));

    let directory = tempfile::tempdir().expect("temp dir");
    let (mut head, mut blocks, _, _) = transaction("1");
    let unrelated =
        neco_cbor::encode_dag(&neco_cbor::CborValue::Map(Vec::new())).expect("unrelated block");
    let unrelated_cid = Cid::compute(Codec::DagCbor, &unrelated)
        .expect("CID")
        .to_multibase(Base::Base32Lower);
    blocks.insert(
        unrelated_cid.clone(),
        StoredBlock {
            codec: neco_atproto_pds::persistent_state::StoredBlockCodec::DagCbor,
            bytes: unrelated,
        },
    );
    head.reachable_blocks.push(unrelated_cid);
    let mut echoed_closure = PdsPersistentState {
        repo_blocks: blocks,
        ..PdsPersistentState::default()
    };
    echoed_closure
        .repo_heads
        .insert("did:plc:alice".to_owned(), head);
    std::fs::write(
        directory.path().join("pds-state.json"),
        serde_json::to_vec(&echoed_closure).expect("encode"),
    )
    .expect("write");
    assert!(matches!(
        PersistentStateStore::open(directory.path()),
        Err(PersistenceFailure::InconsistentHead(_))
    ));

    let directory = tempfile::tempdir().expect("temp dir");
    let (mut head, blocks, _, _) = transaction("1");
    head.reachable_blocks.push("absent-cid".to_owned());
    let mut invalid_head = PdsPersistentState {
        repo_blocks: blocks,
        ..PdsPersistentState::default()
    };
    invalid_head
        .repo_heads
        .insert("did:plc:alice".to_owned(), head);
    let bytes = serde_json::to_vec(&invalid_head).expect("encode");
    std::fs::write(directory.path().join("pds-state.json"), bytes).expect("write");
    assert!(matches!(
        PersistentStateStore::open(directory.path()),
        Err(PersistenceFailure::InconsistentHead(_))
    ));

    let directory = tempfile::tempdir().expect("temp dir");
    let (head, blocks, blobs, event) = transaction("1");
    let invalid_journal = PdsPersistentState {
        journal: Some(neco_atproto_pds::persistent_state::RepoTransactionJournal {
            identity: "transaction-1".to_owned(),
            did: "did:plc:other".to_owned(),
            old_head: None,
            new_head: head,
            blocks,
            blobs,
            notifications: BTreeMap::new(),
            event,
            stage: neco_atproto_pds::persistent_state::JournalStage::Prepared,
        }),
        ..PdsPersistentState::default()
    };
    let bytes = serde_json::to_vec(&invalid_journal).expect("encode");
    std::fs::write(directory.path().join("pds-state.json"), bytes).expect("write");
    assert!(matches!(
        PersistentStateStore::open(directory.path()),
        Err(PersistenceFailure::InconsistentJournal(_))
    ));
}

#[test]
fn durable_event_rejects_all_bound_field_mutations_and_duplicates() {
    let (_, _, _, event) = transaction("1");
    let mut base = PdsPersistentState::default();
    base.events.push(event.clone());
    let mutations = [
        (
            "/events/0/identity/provenance/payload_cid",
            serde_json::json!("mutated"),
        ),
        (
            "/events/0/generation/generation_identity",
            serde_json::json!("generation-2"),
        ),
        ("/events/0/cursor/sequence", serde_json::json!(2)),
        (
            "/events/0/sequenced_at",
            serde_json::json!("2026-10-15T10:00:01.123456Z"),
        ),
        ("/events/0/sequenced_at", serde_json::json!("invalid")),
        ("/events/0/kind", serde_json::json!("#identity")),
        (
            "/events/0/subject_revision",
            serde_json::json!("different-revision"),
        ),
        (
            "/events/0/event_witness/verifier_identity",
            serde_json::json!("different-verifier"),
        ),
        (
            "/events/0/proof/Repository/subject_identity",
            serde_json::json!("bafyreifabricated"),
        ),
        (
            "/events/0/proof/Repository/verifier_identity",
            serde_json::json!("fabricated-verifier"),
        ),
        (
            "/events/0/coverage/measurement_revision",
            serde_json::json!(2),
        ),
        (
            "/events/0/auth_scope/PublicSync/declaration_revision",
            serde_json::json!(2),
        ),
        (
            "/events/0/capability_identity",
            serde_json::json!("different-capability"),
        ),
        (
            "/events/0/ops/0/Create/path",
            serde_json::json!("app.bsky.feed.post/mutated"),
        ),
        ("/events/0/payload/0", serde_json::json!(255)),
    ];
    for (pointer, replacement) in mutations {
        let directory = tempfile::tempdir().expect("temp dir");
        let mut value = serde_json::to_value(&base).expect("serialize");
        *value.pointer_mut(pointer).expect("mutation path") = replacement;
        std::fs::write(
            directory.path().join("pds-state.json"),
            serde_json::to_vec(&value).expect("encode"),
        )
        .expect("write");
        assert!(
            PersistentStateStore::open(directory.path()).is_err(),
            "mutation must fail: {pointer}"
        );
    }

    let directory = tempfile::tempdir().expect("temp dir");
    base.events.push(event);
    std::fs::write(
        directory.path().join("pds-state.json"),
        serde_json::to_vec(&base).expect("encode"),
    )
    .expect("write");
    assert!(PersistentStateStore::open(directory.path()).is_err());
}

#[test]
fn event_log_rejects_generation_reappearance_and_cursor_regression() {
    let (_, _, _, generation_1_cursor_1) = transaction_with_generation("1", "generation-1", 1);
    let (_, _, _, generation_2_cursor_2) = transaction_with_generation("2", "generation-2", 2);
    let (_, _, _, generation_1_cursor_3) = transaction_with_generation("3", "generation-1", 1);
    let reappearing = PdsPersistentState {
        events: vec![
            generation_1_cursor_1.clone(),
            generation_2_cursor_2,
            generation_1_cursor_3,
        ],
        ..PdsPersistentState::default()
    };
    assert!(reappearing.validate().is_err());

    let (_, _, _, generation_1_cursor_2) = transaction_with_generation("2", "generation-1", 1);
    let regressing = PdsPersistentState {
        events: vec![generation_1_cursor_2, generation_1_cursor_1],
        ..PdsPersistentState::default()
    };
    assert!(regressing.validate().is_err());
}

#[test]
fn persistent_store_preserves_generation_during_replacement() {
    let directory = tempfile::tempdir().expect("temp dir");
    let mut store = PersistentStateStore::open(directory.path()).expect("open");
    let original = store.state().event_generation_identity.clone();
    let mut replacement = store.state().clone();
    replacement.event_generation_identity = "different-generation".to_owned();
    store.replace(replacement).expect("replace");
    assert_eq!(store.state().event_generation_identity, original);

    drop(store);
    let reopened = PersistentStateStore::open(directory.path()).expect("reopen");
    assert_eq!(reopened.state().event_generation_identity, original);
}

#[test]
fn startup_rejects_partial_state_writes() {
    let baseline = tempfile::tempdir().expect("temp dir");
    let (head, blocks, blobs, event) = transaction("1");
    let mut state = PdsPersistentState {
        repo_blocks: blocks,
        blobs,
        ..PdsPersistentState::default()
    };
    state.repo_heads.insert("did:plc:alice".to_owned(), head);
    state.events.push(event);
    let mut store = PersistentStateStore::open(baseline.path()).expect("open");
    store.replace(state).expect("persist baseline");
    drop(store);
    let complete = std::fs::read(baseline.path().join("pds-state.json")).expect("read state");
    assert!(
        PersistentStateStore::open(baseline.path()).is_ok(),
        "the completely written state must reopen"
    );

    for truncation in [complete.len() / 4, complete.len() / 2, complete.len() - 1] {
        let partial = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            partial.path().join("pds-state.json"),
            &complete[..truncation],
        )
        .expect("write partial");
        assert!(
            matches!(
                PersistentStateStore::open(partial.path()),
                Err(PersistenceFailure::DecodeFailure(_))
            ),
            "partial write of {truncation} bytes must be rejected"
        );
    }
}

#[test]
fn startup_accepts_semantics_preserving_reachable_order() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (mut head, blocks, _, _) = transaction("1");
    assert!(
        head.reachable_blocks.len() >= 2,
        "the closure must contain more than one block for reordering to be observable"
    );
    head.reachable_blocks.reverse();
    let mut state = PdsPersistentState {
        repo_blocks: blocks,
        ..PdsPersistentState::default()
    };
    state.repo_heads.insert("did:plc:alice".to_owned(), head);
    std::fs::write(
        directory.path().join("pds-state.json"),
        serde_json::to_vec(&state).expect("encode"),
    )
    .expect("write");
    assert!(PersistentStateStore::open(directory.path()).is_ok());
}

#[test]
fn fabricated_gc_completion_journal_observations_are_rejected() {
    let source = tempfile::tempdir().expect("source");
    let mut store = RepositoryStore::open(source.path()).expect("open");
    let (head, blocks, blobs, event) = transaction("1");
    assert_eq!(
        store.publish(
            "transaction-real".to_owned(),
            "did:plc:alice".to_owned(),
            None,
            head,
            blocks,
            blobs,
            BTreeMap::new(),
            event,
            Some(CrashPoint::AfterEventAppended),
        ),
        Err(PublishFailure::CrashInjected(
            CrashPoint::AfterEventAppended
        ))
    );
    drop(store);
    let original: serde_json::Value =
        serde_json::from_slice(&std::fs::read(source.path().join("pds-state.json")).expect("read"))
            .expect("decode");
    for (pointer, replacement) in [
        (
            "/journal/identity",
            serde_json::json!("different-transaction"),
        ),
        ("/journal/stage", serde_json::json!("Prepared")),
        (
            "/journal/new_head/revision",
            serde_json::json!("different-revision"),
        ),
        (
            "/journal/event/subject_revision",
            serde_json::json!("different-event-revision"),
        ),
    ] {
        let directory = tempfile::tempdir().expect("case");
        let mut value = original.clone();
        *value.pointer_mut(pointer).expect("pointer") = replacement;
        std::fs::write(
            directory.path().join("pds-state.json"),
            serde_json::to_vec(&value).expect("encode"),
        )
        .expect("write");
        assert!(
            PersistentStateStore::open(directory.path()).is_err(),
            "fabricated completion must fail: {pointer}"
        );
    }
}
