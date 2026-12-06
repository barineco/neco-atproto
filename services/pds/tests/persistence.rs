use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::{Arc, Mutex};

use neco_atproto_core::{AtIdentifier, Did, Nsid, RecordKey};
use neco_atproto_pds::persistent_state::{
    materialize_repository_head, DurableEvent, JournalStage, PersistenceFailure,
    PersistentStateStore, RepoHead, RepoTransactionJournal, SharedBlockStore, StoredBlock,
    StoredBlockCodec,
};
use neco_atproto_pds::repository_store::{CrashPoint, PublishFailure, RepositoryStore};
use neco_atproto_pds::retention::{RepositoryRetention, RetentionOwner};
use neco_atproto_pds::storage_ports::{
    MemoryBlobStore, MemoryEventLogStore, MemoryMetadataStore, TABLE_JOURNALS,
};
use neco_atproto_pds::{LocalPdsLaunch, LocalPdsRuntime, LocalPdsStorage};
use neco_atproto_repo::blockstore::{BlockStore, BlockStoreError, MemoryBlockStore};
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
    transaction_for_did("did:plc:alice", revision, "generation-1", 1)
}

fn transaction_for_did(
    did: &str,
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
            JsonValue::Str(format!("record-{did}-{revision}")),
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
        Did::new(did).expect("identifier"),
        Nsid::new("app.bsky.feed.post").expect("nsid"),
        RecordKey::new(format!("record{revision}")).expect("rkey"),
    );
    let prepared = MutationBatch::new(vec![RepoWrite::create(locator, record_cid, None)], None)
        .apply(
            &store,
            &FixtureSigner,
            None,
            did,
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
    let blob = format!("blob-{did}-{revision}").into_bytes();
    let blob_cid = raw_cid(&blob);
    let mut blobs = BTreeMap::new();
    blobs.insert(blob_cid, blob);
    let event = build_event(
        &store,
        did,
        &commit,
        &commit_cid,
        None,
        revision,
        generation_identity,
        first_cursor,
    );
    (head, blocks, blobs, event)
}

#[allow(clippy::too_many_arguments)]
fn build_event(
    store: &MemoryBlockStore,
    did: &str,
    commit: &CommitData,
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
        payload_cid,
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
        vec![did.to_owned()],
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

fn copy_dir(src: &std::path::Path, dst: &std::path::Path) {
    std::fs::create_dir_all(dst).expect("mkdir");
    for entry in std::fs::read_dir(src).expect("readdir") {
        let entry = entry.expect("entry");
        let target = dst.join(entry.file_name());
        if entry.file_type().expect("ft").is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).expect("copy");
        }
    }
}

#[test]
fn restart_restores_all_roots() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (head, blocks, blobs, event) = transaction("1");
    let commit_cid = head.commit_cid.clone();
    let (blob_cid, blob_bytes) = blobs.iter().next().expect("blob");
    let blob_cid = blob_cid.clone();
    let blob_bytes = blob_bytes.clone();
    let mut gc = RepositoryRetention::default();
    gc.retain(
        RetentionOwner::PublishedRepository("owner-1".to_owned()),
        [commit_cid.clone()],
        [blob_cid.clone()],
    );

    let account_did = Did::new("did:plc:alice").expect("did");
    let availability = neco_atproto_pds::account::AccountAvailability::from_wire(
        &account_did,
        "https://pds.example",
        true,
        None,
        1,
    )
    .expect("availability");
    let account_bytes = serde_json::to_vec(&serde_json::json!({
        "did": account_did.as_str(),
        "handle": "alice.test",
        "passwordHash": "hash",
        "hosted": true,
        "availability": availability,
        "lifecycle": "EmbeddedPdsActive",
        "lifecycleRevision": 1,
    }))
    .expect("account");
    let session_bytes = br#"{"did":"did:plc:alice","pairedTokenHash":"paired"}"#.to_vec();

    {
        let store = PersistentStateStore::open(directory.path()).expect("open");
        store
            .put_account("did:plc:alice", "alice.test", &account_bytes)
            .expect("account");
        store
            .put_session("session-1", &session_bytes)
            .expect("session");
        for (cid, block) in &blocks {
            store.write_block(cid, block).expect("block");
        }
        store.put_repo_head("did:plc:alice", &head).expect("head");
        store
            .put_blob(&blob_cid, &blob_bytes, Some("application/octet-stream"))
            .expect("blob");
        store.append_event(&event).expect("event");
        store
            .put_signing_key_reference("did:plc:alice", "key-1")
            .expect("key ref");
        store
            .put_did_document_receipt("did:plc:alice", b"did-receipt")
            .expect("receipt");
        store
            .put_repository_retention("did:plc:alice", &gc)
            .expect("retention");
    }

    let reopened = PersistentStateStore::open(directory.path()).expect("reopen");
    assert_eq!(
        reopened.get_account("did:plc:alice").expect("account"),
        Some(account_bytes)
    );
    assert_eq!(
        reopened.resolve_handle("alice.test").expect("handle"),
        Some("did:plc:alice".to_owned())
    );
    assert_eq!(
        reopened.get_session("session-1").expect("session"),
        Some(session_bytes)
    );
    assert_eq!(
        reopened.get_repo_head("did:plc:alice").expect("head"),
        Some(head)
    );
    assert_eq!(
        reopened.get_blob(&blob_cid).expect("blob"),
        Some(blob_bytes)
    );
    assert_eq!(reopened.all_events().expect("events"), vec![event]);
    let retention = reopened
        .get_repository_retention("did:plc:alice")
        .expect("retention")
        .expect("present");
    assert!(retention.retained_block(&commit_cid));
    assert!(retention.retained_blob(&blob_cid));
}

#[test]
fn firehose_replay_survives_disconnect_and_restart() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (head, blocks, blobs, event) = transaction("1");
    {
        let mut store = RepositoryStore::open(directory.path()).expect("open");
        store
            .publish(
                "tx-replay".to_owned(),
                "did:plc:alice".to_owned(),
                None,
                head,
                blocks,
                blobs,
                BTreeMap::new(),
                event,
                None,
            )
            .expect("publish");
    }

    let reopened = PersistentStateStore::open(directory.path()).expect("restart");
    let events = reopened.all_events().expect("events");
    let first = neco_atproto_pds::firehose::durable_event_frames_since(&events, 0)
        .expect("replay after restart");
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].seq, 1);
    let disconnected = first[0].clone();
    let resumed = neco_atproto_pds::firehose::durable_event_frames_since(&events, disconnected.seq)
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
        assert!(matches!(
            result,
            Err(PublishFailure::CrashInjected(point)) if point == crash_point
        ));
        {
            let persistent = store.persistent().expect("persistent");
            let expected_stage = match crash_point {
                CrashPoint::AfterPrepared => JournalStage::Prepared,
                CrashPoint::AfterHeadPublished => JournalStage::Published,
                CrashPoint::AfterEventAppended => JournalStage::EventAppended,
            };
            let journal = persistent
                .get_repo_journal()
                .expect("journal read")
                .expect("journal present");
            assert_eq!(journal.stage, expected_stage);
            let retention = persistent
                .get_repository_retention("did:plc:alice")
                .expect("retention read")
                .expect("retention present");
            assert!(retention.owners().any(|owner| {
                matches!(owner, RetentionOwner::PreparedRepositoryTransaction(id) if id.starts_with("transaction-"))
            }));
        }
        drop(store);

        let recovered = RepositoryStore::open(directory.path()).expect("recover");
        let persistent = recovered.persistent().expect("persistent state");
        assert_eq!(
            persistent
                .get_repo_head("did:plc:alice")
                .expect("head")
                .expect("present")
                .commit_cid,
            expected_commit
        );
        assert!(persistent
            .read_block(&expected_commit)
            .expect("block read")
            .is_some());
        assert_eq!(persistent.all_events().expect("events").len(), 1);
        assert!(persistent.get_repo_journal().expect("journal").is_none());
        let roots = persistent
            .get_repository_retention("did:plc:alice")
            .expect("retention")
            .expect("present");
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
        let mut previous: Option<(neco_atproto_core::Cid, CommitData)> = None;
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
                Did::new("did:plc:alice").expect("identifier"),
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
                            previous.as_ref().map(|(_, commit)| commit.rev()),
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
                "did:plc:alice",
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
        assert!(matches!(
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
            Err(PublishFailure::CrashInjected(point)) if point == crash_point
        ));
        drop(store);
        let recovered = RepositoryStore::open(directory.path()).expect("recover");
        let state = recovered.persistent().expect("persistent");
        assert_eq!(
            state
                .get_repo_head("did:plc:alice")
                .expect("head")
                .expect("present")
                .commit_cid,
            h2
        );
        assert_eq!(state.all_events().expect("events").len(), 2);
        assert!(state.get_repo_journal().expect("journal").is_none());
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
    assert!(matches!(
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
    ));
    let persistent = store.persistent().expect("persistent");
    assert_eq!(
        persistent
            .get_repo_head("did:plc:alice")
            .expect("head")
            .expect("present")
            .commit_cid,
        published_cid
    );
    assert_eq!(persistent.all_events().expect("events").len(), 1);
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
                    Did::new(identifier.as_str()).unwrap(),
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
    let directory = tempfile::tempdir().expect("temp dir");
    let persistent = PersistentStateStore::open(directory.path()).expect("open");
    for (cid, block) in &blocks {
        persistent.write_block(cid, block).expect("write block");
    }
    persistent
        .put_repo_head("did:plc:alice", &head)
        .expect("shared record closure is valid");
}

#[test]
fn durable_event_rejects_all_bound_field_mutations() {
    let (_, _, _, event) = transaction("1");
    let mutations = [
        (
            "/identity/provenance/payload_cid",
            serde_json::json!("mutated"),
        ),
        (
            "/generation/generation_identity",
            serde_json::json!("generation-2"),
        ),
        ("/cursor/sequence", serde_json::json!(2)),
        (
            "/sequenced_at",
            serde_json::json!("2026-10-15T10:00:01.123456Z"),
        ),
        ("/sequenced_at", serde_json::json!("invalid")),
        ("/kind", serde_json::json!("#identity")),
        ("/subject_revision", serde_json::json!("different-revision")),
        (
            "/event_witness/verifier_identity",
            serde_json::json!("different-verifier"),
        ),
        (
            "/proof/Repository/subject_identity",
            serde_json::json!("bafyreifabricated"),
        ),
        (
            "/proof/Repository/verifier_identity",
            serde_json::json!("fabricated-verifier"),
        ),
        ("/coverage/measurement_revision", serde_json::json!(2)),
        (
            "/auth_scope/PublicSync/declaration_revision",
            serde_json::json!(2),
        ),
        (
            "/capability_identity",
            serde_json::json!("different-capability"),
        ),
        (
            "/ops/0/Create/path",
            serde_json::json!("app.bsky.feed.post/mutated"),
        ),
        ("/payload/0", serde_json::json!(255)),
    ];
    for (pointer, replacement) in mutations {
        let mut value = serde_json::to_value(&event).expect("serialize");
        *value.pointer_mut(pointer).expect("mutation path") = replacement;
        let mutated: DurableEvent = serde_json::from_value(value).expect("decode");
        assert!(mutated.validate().is_err(), "mutation must fail: {pointer}");
    }
}

#[test]
fn persistent_store_preserves_generation_across_restart() {
    let directory = tempfile::tempdir().expect("temp dir");
    let original = {
        let store = PersistentStateStore::open(directory.path()).expect("open");
        store.event_generation_identity().expect("generation")
    };
    assert!(!original.is_empty());
    let reopened = PersistentStateStore::open(directory.path()).expect("reopen");
    assert_eq!(
        reopened.event_generation_identity().expect("generation"),
        original
    );
}

#[test]
fn fabricated_gc_completion_journal_observations_are_rejected() {
    let source = tempfile::tempdir().expect("source");
    let mut store = RepositoryStore::open(source.path()).expect("open");
    let (head, blocks, blobs, event) = transaction("1");
    assert!(matches!(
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
    ));
    let journal_json = {
        let persistent = store.persistent().expect("persistent");
        serde_json::to_value(
            persistent
                .get_repo_journal()
                .expect("journal")
                .expect("present"),
        )
        .expect("serialize")
    };
    drop(store);

    for (pointer, replacement) in [
        ("/identity", serde_json::json!("different-transaction")),
        ("/stage", serde_json::json!("Prepared")),
        (
            "/new_head/revision",
            serde_json::json!("different-revision"),
        ),
        (
            "/event/subject_revision",
            serde_json::json!("different-event-revision"),
        ),
    ] {
        let directory = tempfile::tempdir().expect("case");
        copy_dir(source.path(), directory.path());
        let mut value = journal_json.clone();
        *value.pointer_mut(pointer).expect("pointer") = replacement;
        let mutated: RepoTransactionJournal = serde_json::from_value(value).expect("mutated");
        {
            let raw_meta = neco_atproto_pds::redb_store::RedbMetadataStore::open(directory.path())
                .expect("open redb");
            use neco_atproto_pds::storage_ports::PdsMetadataStore;
            raw_meta
                .put_kv(
                    TABLE_JOURNALS,
                    "repo",
                    &serde_json::to_vec(&mutated).expect("encode"),
                )
                .expect("write mutated journal");
        }
        assert!(
            PersistentStateStore::open(directory.path()).is_err(),
            "fabricated completion must fail: {pointer}"
        );
    }
}

#[test]
fn legacy_json_rejection_and_structured_error_provenance_preserve_source() {
    let legacy_dir = tempfile::tempdir().expect("legacy dir");
    std::fs::write(
        legacy_dir.path().join("pds-state.json"),
        br#"{"schema_version":6}"#,
    )
    .expect("write legacy");
    let err = PersistentStateStore::open(legacy_dir.path()).unwrap_err();
    assert!(matches!(
        err,
        PersistenceFailure::UnsupportedSchemaVersion(6)
    ));

    let dir = tempfile::tempdir().expect("dir");
    let store = PersistentStateStore::open(dir.path()).expect("open");
    let cid_err = store
        .put_blob(
            "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            b"wrong",
            None,
        )
        .unwrap_err();
    assert!(matches!(cid_err, PersistenceFailure::CidMismatch { .. }));
    assert_eq!(cid_err.operation(), "put blob");
    assert_eq!(
        cid_err.subject(),
        "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );

    let bad_block_err = store
        .write_block(
            "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &StoredBlock {
                codec: StoredBlockCodec::DagCbor,
                bytes: b"bad".to_vec(),
            },
        )
        .unwrap_err();
    assert!(matches!(
        bad_block_err,
        PersistenceFailure::CidMismatch { .. }
    ));
    assert_eq!(bad_block_err.operation(), "validate block");

    let valid_blob = b"valid-blob-for-corruption-check";
    let valid_blob_cid = raw_cid(valid_blob);
    store
        .put_blob(
            &valid_blob_cid,
            valid_blob,
            Some("application/octet-stream"),
        )
        .expect("put valid blob");
    let blob_path = dir
        .path()
        .join("blobs")
        .join(&valid_blob_cid[..2])
        .join(&valid_blob_cid);
    std::fs::write(&blob_path, b"corrupted-on-disk-bytes").expect("corrupt blob file");
    let corrupt_blob_err = store.get_blob(&valid_blob_cid).unwrap_err();
    assert!(matches!(
        corrupt_blob_err,
        PersistenceFailure::CidMismatch { .. }
    ));
    assert_eq!(corrupt_blob_err.operation(), "get blob");
    assert_eq!(corrupt_blob_err.subject(), valid_blob_cid);

    let file_as_dir = tempfile::NamedTempFile::new().expect("temp file");
    let io_err = PersistentStateStore::open(file_as_dir.path()).unwrap_err();
    assert!(matches!(io_err, PersistenceFailure::Io { .. }));
    assert_eq!(io_err.operation(), "create storage directory");
    assert!(io_err.source().is_some());
}

#[test]
fn secondary_indexes_avoid_full_table_scans_for_handle_sessions_and_events() {
    let directory = tempfile::tempdir().expect("dir");
    let store = PersistentStateStore::open(directory.path()).expect("open");

    for i in 0..20usize {
        let did = format!("did:plc:indexed{i:03}");
        let handle = format!("indexed{i:03}.test");
        let account = serde_json::to_vec(&serde_json::json!({
            "did": did,
            "handle": handle,
            "passwordHash": "hash",
        }))
        .expect("account");
        store
            .put_account(&did, &handle, &account)
            .expect("put account");
        for s in 0..3usize {
            let hash = format!("tok-{i:03}-{s}");
            let session = serde_json::to_vec(&serde_json::json!({
                "did": did,
                "pairedTokenHash": format!("pair-{i:03}-{s}"),
            }))
            .expect("session");
            store.put_session(&hash, &session).expect("put session");
        }
    }

    let mut target_event_id = String::new();
    for seq in 1..=20u64 {
        let (_, _, _, event) = transaction_for_did(
            &format!("did:plc:indexed{:03}", (seq - 1) as usize),
            &seq.to_string(),
            "generation-idx",
            1,
        );
        if seq == 13 {
            target_event_id = event.identity().expect("event identity");
        }
        store.append_event(&event).expect("append event");
    }

    let before_handle = store.read_metrics();
    assert_eq!(
        store.resolve_handle("indexed013.test").expect("resolve"),
        Some("did:plc:indexed013".to_owned())
    );
    let after_handle = store.read_metrics();
    assert_eq!(after_handle.account_reads, before_handle.account_reads);
    assert_eq!(after_handle.index_reads, before_handle.index_reads + 1);

    let deleted = store
        .delete_sessions_for_did("did:plc:indexed013")
        .expect("delete sessions");
    assert_eq!(deleted, 3);
    let after_delete = store.read_metrics();
    assert_eq!(after_delete.session_reads, after_handle.session_reads);
    assert!(store.get_session("tok-013-0").expect("session").is_none());
    assert!(store
        .get_session("tok-014-0")
        .expect("other session")
        .is_some());

    let before_event_reads = store.events().event_read_count();
    let before_idx_reads = store.read_metrics().index_reads;
    let found = store
        .find_event(&target_event_id)
        .expect("find event")
        .expect("event present");
    assert_eq!(found.cursor(), 13);
    assert_eq!(store.events().event_read_count() - before_event_reads, 1);
    assert_eq!(store.read_metrics().index_reads - before_idx_reads, 1);

    let renamed_account = serde_json::to_vec(&serde_json::json!({
        "did": "did:plc:indexed013",
        "handle": "indexed013-renamed.test",
        "passwordHash": "hash",
    }))
    .expect("renamed account");
    store
        .put_account(
            "did:plc:indexed013",
            "indexed013-renamed.test",
            &renamed_account,
        )
        .expect("rename handle");
    assert_eq!(
        store
            .resolve_handle("indexed013.test")
            .expect("resolve old handle"),
        None
    );
    assert_eq!(
        store
            .resolve_handle("indexed013-renamed.test")
            .expect("resolve new handle"),
        Some("did:plc:indexed013".to_owned())
    );
    assert_eq!(
        store
            .resolve_handle("indexed012.test")
            .expect("resolve neighbor"),
        Some("did:plc:indexed012".to_owned())
    );
    assert_eq!(
        store
            .resolve_handle("indexed014.test")
            .expect("resolve neighbor"),
        Some("did:plc:indexed014".to_owned())
    );
    store
        .delete_account("did:plc:indexed014", "indexed013-renamed.test")
        .expect("delete other account with mismatched handle");
    assert_eq!(
        store
            .resolve_handle("indexed013-renamed.test")
            .expect("renamed handle preserved"),
        Some("did:plc:indexed013".to_owned())
    );
}

struct CountingBlockStore {
    inner: MemoryBlockStore,
    reads_by_cid: Arc<Mutex<BTreeMap<String, u64>>>,
}

impl BlockStore for CountingBlockStore {
    fn read_block(&self, cid: &neco_atproto_core::Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        *self
            .reads_by_cid
            .lock()
            .expect("reads lock")
            .entry(cid.as_str().to_owned())
            .or_insert(0) += 1;
        self.inner.read_block(cid)
    }

    fn write_block(
        &mut self,
        cid: neco_atproto_core::Cid,
        data: Vec<u8>,
    ) -> Result<(), BlockStoreError> {
        self.inner.write_block(cid, data)
    }
}

#[test]
fn counting_blockstore_observes_zero_reads_for_untouched_repo_on_publish() {
    let reads = Arc::new(Mutex::new(BTreeMap::<String, u64>::new()));
    let counting = CountingBlockStore {
        inner: MemoryBlockStore::new(),
        reads_by_cid: Arc::clone(&reads),
    };
    let persistent = PersistentStateStore::from_parts(
        Arc::new(MemoryMetadataStore::new()),
        Arc::new(MemoryBlobStore::new()),
        Arc::new(MemoryEventLogStore::new()),
        SharedBlockStore::new(counting),
    )
    .expect("from_parts");
    let mut repo_store = RepositoryStore::from_shared(Arc::new(Mutex::new(persistent)));

    let (untouched_head, untouched_blocks, untouched_blobs, untouched_event) =
        transaction_for_did("did:plc:untouched", "1", "generation-cnt", 1);
    let untouched_cids: BTreeSet<String> = untouched_blocks.keys().cloned().collect();
    repo_store
        .publish(
            "tx-untouched-1".to_owned(),
            "did:plc:untouched".to_owned(),
            None,
            untouched_head,
            untouched_blocks,
            untouched_blobs,
            BTreeMap::new(),
            untouched_event,
            None,
        )
        .expect("publish untouched");

    let (active_head, active_blocks, active_blobs, active_event) =
        transaction_for_did("did:plc:active", "2", "generation-cnt", 1);
    reads.lock().expect("reads lock").clear();
    repo_store
        .publish(
            "tx-active-1".to_owned(),
            "did:plc:active".to_owned(),
            None,
            active_head,
            active_blocks,
            active_blobs,
            BTreeMap::new(),
            active_event,
            None,
        )
        .expect("publish active");

    let observed = reads.lock().expect("reads lock");
    for cid in &untouched_cids {
        assert_eq!(
            observed.get(cid).copied().unwrap_or(0),
            0,
            "untouched repo block {cid} must not be read when publishing another repo"
        );
    }
}

#[test]
fn counting_blockstore_skips_unchanged_blocks_on_second_commit_in_same_repo() {
    let reads = Arc::new(Mutex::new(BTreeMap::<String, u64>::new()));
    let counting = CountingBlockStore {
        inner: MemoryBlockStore::new(),
        reads_by_cid: Arc::clone(&reads),
    };
    let persistent = PersistentStateStore::from_parts(
        Arc::new(MemoryMetadataStore::new()),
        Arc::new(MemoryBlobStore::new()),
        Arc::new(MemoryEventLogStore::new()),
        SharedBlockStore::new(counting),
    )
    .expect("from_parts");
    let mut repo_store = RepositoryStore::from_shared(Arc::new(Mutex::new(persistent)));

    let did = "did:plc:multicommit";
    let mut staging = MemoryBlockStore::new();
    let mut writes1 = Vec::new();
    let mut record1_cids = Vec::new();
    for i in 0..30usize {
        let value = JsonValue::Obj(vec![
            ("text".to_owned(), JsonValue::Str(format!("post-{i:02}"))),
            (
                "$type".to_owned(),
                JsonValue::Str("app.bsky.feed.post".to_owned()),
            ),
        ]);
        let (bytes, cid) =
            neco_atproto_server_core::dag_cbor::encode_record(&value).expect("encode record");
        staging
            .write_block(cid.clone(), bytes)
            .expect("stage record");
        record1_cids.push(cid.as_str().to_owned());
        writes1.push(RepoWrite::create(
            RecordLocator::new(
                Did::new(did).expect("did"),
                Nsid::new("app.bsky.feed.post").expect("nsid"),
                RecordKey::new(format!("rec{i:02}")).expect("rkey"),
            ),
            cid,
            None,
        ));
    }
    let tid1 = neco_atproto_core::Tid::next(None, 1, 0).expect("tid1");
    let pub1 = MutationBatch::new(writes1, None)
        .apply(&staging, &FixtureSigner, None, did, &tid1)
        .expect("apply 1")
        .into_publication();
    let commit1 = pub1.signed_commit().clone();
    let commit1_cid = pub1.signed_commit_cid().clone();
    for (cid, bytes) in pub1.staged_blocks() {
        staging
            .write_block(cid.clone(), bytes.clone())
            .expect("stage commit 1");
    }
    let (head1, blocks1) =
        materialize_repository_head(&staging, &commit1_cid).expect("materialize 1");
    let event1 = build_event(
        &staging,
        did,
        &commit1,
        &commit1_cid,
        None,
        "1",
        "generation-multi",
        1,
    );
    repo_store
        .publish(
            "tx-multi-1".to_owned(),
            did.to_owned(),
            None,
            head1,
            blocks1,
            BTreeMap::new(),
            BTreeMap::new(),
            event1,
            None,
        )
        .expect("publish 1");

    let value2 = JsonValue::Obj(vec![
        ("text".to_owned(), JsonValue::Str("post-99".to_owned())),
        (
            "$type".to_owned(),
            JsonValue::Str("app.bsky.feed.post".to_owned()),
        ),
    ]);
    let (rec2_bytes, rec2_cid) =
        neco_atproto_server_core::dag_cbor::encode_record(&value2).expect("encode record 2");
    staging
        .write_block(rec2_cid.clone(), rec2_bytes.clone())
        .expect("stage record 2");
    let tid2 = neco_atproto_core::Tid::next(Some(&tid1), 2, 0).expect("tid2");
    let pub2 = MutationBatch::new(
        vec![RepoWrite::create(
            RecordLocator::new(
                Did::new(did).expect("did"),
                Nsid::new("app.bsky.feed.post").expect("nsid"),
                RecordKey::new("rec99").expect("rkey"),
            ),
            rec2_cid.clone(),
            None,
        )],
        None,
    )
    .apply(
        &staging,
        &FixtureSigner,
        Some((&commit1_cid, &commit1)),
        did,
        &tid2,
    )
    .expect("apply 2")
    .into_publication();
    let commit2 = pub2.signed_commit().clone();
    let commit2_cid = pub2.signed_commit_cid().clone();
    assert_eq!(commit2.prev(), Some(&commit1_cid));
    let mut delta_blocks = BTreeMap::new();
    delta_blocks.insert(
        rec2_cid.as_str().to_owned(),
        StoredBlock {
            codec: StoredBlockCodec::DagCbor,
            bytes: rec2_bytes,
        },
    );
    for (cid, bytes) in pub2.staged_blocks() {
        staging
            .write_block(cid.clone(), bytes.clone())
            .expect("stage commit 2");
        delta_blocks.insert(
            cid.as_str().to_owned(),
            StoredBlock {
                codec: StoredBlockCodec::DagCbor,
                bytes: bytes.clone(),
            },
        );
    }
    let head2 = RepoHead {
        did: did.to_owned(),
        revision: commit2.rev().as_str().to_owned(),
        commit_cid: commit2_cid.as_str().to_owned(),
        reachable_blocks: Vec::new(),
    };
    let event2 = build_event(
        &staging,
        did,
        &commit2,
        &commit2_cid,
        Some(&commit1_cid),
        "2",
        "generation-multi",
        2,
    );

    reads.lock().expect("reads lock").clear();
    repo_store
        .publish_delta(
            "tx-multi-2".to_owned(),
            did.to_owned(),
            Some(commit1_cid.as_str().to_owned()),
            head2,
            delta_blocks,
            BTreeMap::new(),
            BTreeMap::new(),
            event2,
            None,
        )
        .expect("publish 2");

    let observed = reads.lock().expect("reads lock");
    for cid in &record1_cids {
        assert_eq!(
            observed.get(cid).copied().unwrap_or(0),
            0,
            "unchanged record block {cid} from commit 1 must not be read when publishing commit 2"
        );
    }
}

#[test]
fn large_blobs_over_80_mib_roundtrip_with_bounded_redb_and_sharded_layout() {
    let directory = tempfile::tempdir().expect("temp dir");
    let blob_size = 28 * 1024 * 1024;
    let blob_specs: [(u8, &str); 3] = [
        (0x11, "image/png"),
        (0x22, "image/jpeg"),
        (0x33, "application/octet-stream"),
    ];
    let mut stored_blobs = Vec::new();
    let expected_commit_1;
    let expected_commit_2;
    let expected_blocks_1;
    let expected_blocks_2;
    let event_id_1;
    let event_id_2;

    {
        let mut repo_store = RepositoryStore::open(directory.path()).expect("open");
        let (head1, blocks1, _, event1) =
            transaction_for_did("did:plc:alice", "1", "generation-large", 1);
        expected_commit_1 = head1.commit_cid.clone();
        expected_blocks_1 = blocks1.clone();
        event_id_1 = event1.identity().expect("event1 id");
        repo_store
            .publish(
                "tx-large-1".to_owned(),
                "did:plc:alice".to_owned(),
                None,
                head1,
                blocks1,
                BTreeMap::new(),
                BTreeMap::new(),
                event1,
                None,
            )
            .expect("publish 1");

        let (head2, blocks2, _, event2) =
            transaction_for_did("did:plc:bob", "2", "generation-large", 1);
        expected_commit_2 = head2.commit_cid.clone();
        expected_blocks_2 = blocks2.clone();
        event_id_2 = event2.identity().expect("event2 id");
        repo_store
            .publish(
                "tx-large-2".to_owned(),
                "did:plc:bob".to_owned(),
                None,
                head2,
                blocks2,
                BTreeMap::new(),
                BTreeMap::new(),
                event2,
                None,
            )
            .expect("publish 2");

        let persistent = repo_store.persistent().expect("persistent");
        for (seed, mime) in blob_specs {
            let data = vec![seed; blob_size];
            let cid = raw_cid(&data);
            persistent
                .put_blob(&cid, &data, Some(mime))
                .expect("put large blob");
            stored_blobs.push((cid, seed));
        }

        let stats = persistent.inspect_stats().expect("stats");
        assert!(
            !stats.table_names.is_empty(),
            "inspect_stats must report real tables from redb"
        );
        for forbidden in ["repo_blocks", "repo_records", "blobs", "events"] {
            assert!(
                !stats.table_names.iter().any(|name| name == forbidden),
                "pds-meta.redb must not contain entity table {forbidden}"
            );
        }
        assert!(
            stats.total_value_bytes < 8 * 1024 * 1024,
            "pds-meta.redb value bytes must stay bounded (< 8 MiB), got {}",
            stats.total_value_bytes
        );
    }

    assert!(!directory.path().join("pds-state.json").exists());
    let redb_path = directory.path().join("pds-meta.redb");
    assert!(redb_path.is_file());
    let redb_file_size = std::fs::metadata(&redb_path).expect("stat redb").len();
    assert!(
        redb_file_size < 8 * 1024 * 1024,
        "pds-meta.redb file size on disk must stay bounded (< 8 MiB), got {redb_file_size}"
    );
    assert!(directory
        .path()
        .join("repository-blocks")
        .join(&expected_commit_1[..2])
        .join(&expected_commit_1)
        .is_file());
    assert!(directory
        .path()
        .join("repository-blocks")
        .join(&expected_commit_2[..2])
        .join(&expected_commit_2)
        .is_file());
    assert!(directory.path().join("events").join("events.log").is_file());
    for (cid, _) in &stored_blobs {
        assert!(directory
            .path()
            .join("blobs")
            .join(&cid[..2])
            .join(cid)
            .is_file());
    }

    let reopened = PersistentStateStore::open(directory.path()).expect("reopen");
    assert_eq!(
        reopened
            .get_repo_head("did:plc:alice")
            .expect("head 1")
            .expect("present 1")
            .commit_cid,
        expected_commit_1
    );
    assert_eq!(
        reopened
            .get_repo_head("did:plc:bob")
            .expect("head 2")
            .expect("present 2")
            .commit_cid,
        expected_commit_2
    );
    for (cid, expected_block) in expected_blocks_1.iter().chain(expected_blocks_2.iter()) {
        let restored = reopened
            .read_block(cid)
            .expect("read block")
            .expect("block present");
        assert_eq!(restored, expected_block.bytes);
    }
    assert_eq!(
        reopened
            .find_event(&event_id_1)
            .expect("find event 1")
            .expect("event 1 present")
            .cursor(),
        1
    );
    assert_eq!(
        reopened
            .find_event(&event_id_2)
            .expect("find event 2")
            .expect("event 2 present")
            .cursor(),
        2
    );
    assert_eq!(reopened.all_events().expect("all events").len(), 2);
    for (cid, seed) in &stored_blobs {
        let restored = reopened
            .get_blob(cid)
            .expect("get blob")
            .expect("blob present");
        assert_eq!(restored.len(), blob_size);
        assert_eq!(restored[0], *seed);
        assert_eq!(restored[blob_size - 1], *seed);
        assert_eq!(raw_cid(&restored), *cid);
    }
}

#[test]
fn in_memory_unified_storage_supports_full_lifecycle_and_check_account_status() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let runtime = LocalPdsRuntime::start(LocalPdsLaunch {
        bind: "127.0.0.1:0".parse().expect("bind"),
        storage: LocalPdsStorage::Memory,
    })
    .expect("start memory runtime");
    let addr: std::net::SocketAddr = runtime
        .endpoint()
        .strip_prefix("http://")
        .expect("http endpoint")
        .parse()
        .expect("addr");

    let send = |method: &str,
                path: &str,
                token: Option<&str>,
                content_type: Option<&str>,
                body: &[u8]|
     -> (u16, Vec<u8>) {
        let mut stream = (0..100)
            .find_map(|_| TcpStream::connect(addr).ok())
            .expect("connect");
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        )
        .expect("req");
        if let Some(tok) = token {
            write!(stream, "Authorization: Bearer {tok}\r\n").expect("auth");
        }
        if let Some(ct) = content_type {
            write!(stream, "Content-Type: {ct}\r\n").expect("ct");
        }
        stream.write_all(b"\r\n").expect("sep");
        stream.write_all(body).expect("body");
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).expect("read");
        let split = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("headers");
        let status = std::str::from_utf8(&resp[..split])
            .expect("utf8")
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .expect("status");
        (status, resp[split + 4..].to_vec())
    };

    let (status, body) = send(
        "POST",
        "/xrpc/com.atproto.server.createAccount",
        None,
        Some("application/json"),
        br#"{"handle":"mem.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let account: serde_json::Value = serde_json::from_slice(&body).expect("account");
    let did = account["did"].as_str().expect("did");
    let access = account["accessJwt"].as_str().expect("access");

    let blob_payload = b"in-memory-blob-payload";
    let (status, blob_body) = send(
        "POST",
        "/xrpc/com.atproto.repo.uploadBlob",
        Some(access),
        Some("image/png"),
        blob_payload,
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&blob_body));
    let blob_json: serde_json::Value = serde_json::from_slice(&blob_body).expect("blob");
    let blob_cid = blob_json["blob"]["ref"]["$link"]
        .as_str()
        .expect("blob cid");

    let create_req = serde_json::to_vec(&serde_json::json!({
        "repo": did,
        "collection": "app.bsky.feed.post",
        "rkey": "mem1",
        "record": {
            "$type": "app.bsky.feed.post",
            "text": "hello memory",
            "createdAt": "2026-10-15T00:00:00Z",
            "embed": {
                "$type": "app.bsky.embed.images",
                "images": [{
                    "alt": "test",
                    "image": {
                        "$type": "blob",
                        "ref": { "$link": blob_cid },
                        "mimeType": "image/png",
                        "size": blob_payload.len(),
                    }
                }]
            }
        }
    }))
    .expect("create req");
    let (status, rec_body) = send(
        "POST",
        "/xrpc/com.atproto.repo.createRecord",
        Some(access),
        Some("application/json"),
        &create_req,
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&rec_body));

    let (status, got_blob) = send(
        "GET",
        &format!("/xrpc/com.atproto.sync.getBlob?did={did}&cid={blob_cid}"),
        None,
        None,
        &[],
    );
    assert_eq!(status, 200);
    assert_eq!(got_blob, blob_payload);

    let (status, status_body) = send(
        "GET",
        "/xrpc/com.atproto.server.checkAccountStatus",
        Some(access),
        None,
        &[],
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&status_body));
    let status_json: serde_json::Value = serde_json::from_slice(&status_body).expect("status");
    assert_eq!(status_json["activated"], serde_json::json!(true));
    assert_eq!(status_json["validDid"], serde_json::json!(true));
    assert_eq!(status_json["indexedRecords"], serde_json::json!(1));
    assert_eq!(status_json["expectedBlobs"], serde_json::json!(1));
    assert_eq!(status_json["importedBlobs"], serde_json::json!(1));
    assert_eq!(status_json["privateStateValues"], serde_json::json!(2));

    let (status, rec_get) = send(
        "GET",
        &format!(
            "/xrpc/com.atproto.repo.getRecord?repo={did}&collection=app.bsky.feed.post&rkey=mem1"
        ),
        None,
        None,
        &[],
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&rec_get));

    let update_req = serde_json::to_vec(&serde_json::json!({
        "repo": did,
        "collection": "app.bsky.feed.post",
        "rkey": "mem1",
        "record": {
            "$type": "app.bsky.feed.post",
            "text": "updated memory",
            "createdAt": "2026-10-15T00:01:00Z",
        }
    }))
    .expect("update req");
    let (status, put_body) = send(
        "POST",
        "/xrpc/com.atproto.repo.putRecord",
        Some(access),
        Some("application/json"),
        &update_req,
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&put_body));
    let (status, updated_get) = send(
        "GET",
        &format!(
            "/xrpc/com.atproto.repo.getRecord?repo={did}&collection=app.bsky.feed.post&rkey=mem1"
        ),
        None,
        None,
        &[],
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&updated_get));
    let updated_json: serde_json::Value = serde_json::from_slice(&updated_get).expect("updated");
    assert_eq!(
        updated_json["value"]["text"],
        serde_json::json!("updated memory")
    );

    let delete_req = serde_json::to_vec(&serde_json::json!({
        "repo": did,
        "collection": "app.bsky.feed.post",
        "rkey": "mem1",
    }))
    .expect("delete req");
    let (status, del_body) = send(
        "POST",
        "/xrpc/com.atproto.repo.deleteRecord",
        Some(access),
        Some("application/json"),
        &delete_req,
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&del_body));
    let (status, after_del) = send(
        "GET",
        &format!(
            "/xrpc/com.atproto.repo.getRecord?repo={did}&collection=app.bsky.feed.post&rkey=mem1"
        ),
        None,
        None,
        &[],
    );
    assert_ne!(
        status,
        200,
        "deleted record must not return 200: {}",
        String::from_utf8_lossy(&after_del)
    );

    let (status, session_body) = send(
        "GET",
        "/xrpc/com.atproto.server.getSession",
        Some(access),
        None,
        &[],
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&session_body));
    let session_json: serde_json::Value = serde_json::from_slice(&session_body).expect("session");
    assert_eq!(session_json["did"], serde_json::json!(did));

    let refresh = account["refreshJwt"].as_str().expect("refresh");
    let (status, del_session_body) = send(
        "POST",
        "/xrpc/com.atproto.server.deleteSession",
        Some(refresh),
        None,
        &[],
    );
    assert_eq!(
        status,
        200,
        "{}",
        String::from_utf8_lossy(&del_session_body)
    );
    let (status, _) = send(
        "GET",
        "/xrpc/com.atproto.server.getSession",
        Some(access),
        None,
        &[],
    );
    assert_eq!(status, 401);

    let (status, new_session_body) = send(
        "POST",
        "/xrpc/com.atproto.server.createSession",
        None,
        Some("application/json"),
        br#"{"identifier":"mem.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(
        status,
        200,
        "{}",
        String::from_utf8_lossy(&new_session_body)
    );

    {
        use neco_atproto::subscription::*;
        use neco_atproto::Client;
        let ws_endpoint = runtime.endpoint().replacen("http://", "ws://", 1);
        let request = Client::new()
            .expect("SDK client")
            .subscription_request(
                SubscriptionEndpoint::development(&ws_endpoint).expect("endpoint"),
                SubscribeReposParameters {
                    cursor: Some(SubscriptionCursor::new(0).expect("cursor")),
                    extras: vec![],
                },
            )
            .expect("subscription request");
        let SubscriptionOpen::Open(mut subscription) = request
            .open(SubscriptionControl::new(
                Default::default(),
                Some(std::time::Instant::now() + std::time::Duration::from_secs(5)),
            ))
            .expect("open firehose")
        else {
            panic!("cancelled firehose")
        };
        let mut commit_seqs = Vec::new();
        for _ in 0..7 {
            if let SubscriptionReceive::Delivery(delivery) =
                subscription.receive().expect("receive memory firehose")
            {
                if let SubscribeReposMessage::com_atproto_sync_subscribeRepos_commit(value) =
                    delivery.message
                {
                    assert_eq!(value.repo, did);
                    commit_seqs.push(delivery.sequence.expect("seq").as_i64());
                }
            }
        }
        assert!(
            commit_seqs.len() >= 4,
            "expected initial + create + update + delete commits from memory firehose, got {commit_seqs:?}"
        );
        assert!(commit_seqs.windows(2).all(|w| w[0] < w[1]));
    }

    runtime.stop_handle().request_stop().expect("stop");
    runtime.join().expect("join");
}
