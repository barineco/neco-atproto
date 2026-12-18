use std::collections::BTreeMap;
use std::error::Error;

use neco_atproto_core::{AtIdentifier, Did, Nsid, RecordKey};
use neco_atproto_pds::persistent_state::{
    materialize_repository_head, DurableEvent, PersistenceFailure, PersistentStateStore, RepoHead,
    StoredBlock,
};
use neco_atproto_pds::repository_store::PublishFailure;
use neco_atproto_pds::retention::{RepositoryRetention, RetentionOwner};
use neco_atproto_pds::storage_ports::TABLE_EVENTS;
use neco_atproto_pds::store_adapter::PdsStoreAdapter;
use neco_atproto_pds::{LocalPdsLaunch, LocalPdsRuntime, LocalPdsStorage};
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

#[test]
fn restart_restores_all_roots() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let directory = tempfile::tempdir().expect("temp dir");
    let runtime = LocalPdsRuntime::start(
        LocalPdsLaunch {
            bind: "127.0.0.1:0".parse().expect("bind"),
            storage: LocalPdsStorage::File(directory.path().to_path_buf()),
        },
        neco_atproto_pds::stderr_connection_failure_sink(),
    )
    .expect("start file runtime");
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

    let (status, account_body) = send(
        "POST",
        "/xrpc/com.atproto.server.createAccount",
        None,
        Some("application/json"),
        br#"{"handle":"alice.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&account_body));
    let account_json: serde_json::Value =
        serde_json::from_slice(&account_body).expect("account json");
    let did = account_json["did"].as_str().expect("did").to_owned();
    let access = account_json["accessJwt"]
        .as_str()
        .expect("access")
        .to_owned();

    let blob_bytes = b"restart-blob-payload".to_vec();
    let blob_cid = raw_cid(&blob_bytes);
    let (status, blob_body) = send(
        "POST",
        "/xrpc/com.atproto.repo.uploadBlob",
        Some(&access),
        Some("image/png"),
        &blob_bytes,
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&blob_body));

    let record_req = serde_json::to_vec(&serde_json::json!({
        "repo": did,
        "collection": "app.bsky.feed.post",
        "rkey": "root1",
        "record": {
            "$type": "app.bsky.feed.post",
            "text": "hello restart",
            "createdAt": "2026-10-15T00:00:00Z",
            "embed": {
                "$type": "app.bsky.embed.images",
                "images": [{
                    "alt": "test",
                    "image": {
                        "$type": "blob",
                        "ref": { "$link": blob_cid },
                        "mimeType": "image/png",
                        "size": blob_bytes.len(),
                    }
                }]
            }
        }
    }))
    .expect("create req");
    let (status, record_body) = send(
        "POST",
        "/xrpc/com.atproto.repo.createRecord",
        Some(&access),
        Some("application/json"),
        &record_req,
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&record_body));
    let record_json: serde_json::Value = serde_json::from_slice(&record_body).expect("record json");
    let record_cid = record_json["cid"].as_str().expect("record cid").to_owned();

    runtime.stop_handle().request_stop().expect("stop");
    runtime.join().expect("join");

    let reopened = PersistentStateStore::open(directory.path()).expect("reopen");
    assert!(reopened.get_account(&did).expect("account").is_some());
    assert_eq!(
        reopened.resolve_handle("alice.test").expect("handle"),
        Some(did.clone())
    );
    assert!(!reopened
        .session_hashes_for_did(&did)
        .expect("sessions")
        .is_empty());
    let head = reopened
        .get_repo_head(&did)
        .expect("head")
        .expect("head present");
    let head_cid = neco_atproto_core::Cid::new(&head.commit_cid).expect("commit cid");
    let rec_cid = neco_atproto_core::Cid::new(&record_cid).expect("record cid");
    assert!(reopened
        .blocks()
        .read_block(&head_cid)
        .expect("commit block")
        .is_some());
    assert!(reopened
        .blocks()
        .read_block(&rec_cid)
        .expect("record block")
        .is_some());
    assert_eq!(
        reopened.get_blob(&blob_cid).expect("blob"),
        Some(blob_bytes)
    );
    let events = reopened.all_events().expect("events");
    assert!(!events.is_empty());
    assert!(reopened
        .get_signing_key_reference(&did)
        .expect("key ref")
        .is_some());
    assert!(reopened
        .get_did_document_receipt(&did)
        .expect("receipt")
        .is_some());
    let retention = reopened
        .get_repository_retention(&did)
        .expect("retention")
        .expect("present");
    assert!(retention.retained_block(&head.commit_cid));
    assert!(retention.retained_block(&record_cid));
    assert!(reopened
        .metadata()
        .get_kv(neco_atproto_pds::storage_ports::TABLE_BLOB_META, &blob_cid)
        .expect("blob meta")
        .is_some());
}

#[test]
fn firehose_replay_survives_disconnect_and_restart() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (head, blocks, blobs, event) = transaction("1");
    {
        let store = PdsStoreAdapter::open(directory.path()).expect("open");
        store
            .repository()
            .publish(
                "did:plc:alice".to_owned(),
                None,
                head,
                blocks,
                blobs,
                BTreeMap::new(),
                event,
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
fn atomic_publish_persists_head_event_and_retention() {
    let directory = tempfile::tempdir().expect("temp dir");
    let store = PdsStoreAdapter::open(directory.path()).expect("open");
    let (head, blocks, blobs, event) = transaction("1");
    let expected_commit = head.commit_cid.clone();
    store
        .repository()
        .publish(
            "did:plc:alice".to_owned(),
            None,
            head,
            blocks,
            blobs,
            BTreeMap::new(),
            event,
        )
        .expect("publish");
    drop(store);

    let reopened = PdsStoreAdapter::open(directory.path()).expect("reopen");
    drop(reopened);
    let persistent = PersistentStateStore::open(directory.path()).expect("persistent state");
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

#[test]
fn second_head_publish_advances_from_h1_to_complete_h2() {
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
        let prepared = MutationBatch::new(vec![RepoWrite::create(locator, record_cid, None)], None)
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
        let (head, blocks) = materialize_repository_head(&block_store, &commit_cid).expect("head");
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
    let store = PdsStoreAdapter::open(directory.path()).expect("open");
    let (head1, blocks1, event1) = revisions.remove(0);
    let h1 = head1.commit_cid.clone();
    store
        .repository()
        .publish(
            "did:plc:alice".to_owned(),
            None,
            head1,
            blocks1,
            BTreeMap::new(),
            BTreeMap::new(),
            event1,
        )
        .expect("publish H1");
    let (head2, blocks2, event2) = revisions.remove(0);
    let h2 = head2.commit_cid.clone();
    store
        .repository()
        .publish(
            "did:plc:alice".to_owned(),
            Some(h1),
            head2,
            blocks2,
            BTreeMap::new(),
            BTreeMap::new(),
            event2,
        )
        .expect("publish H2");
    drop(store);
    let recovered = PdsStoreAdapter::open(directory.path()).expect("recover");
    drop(recovered);
    let state = PersistentStateStore::open(directory.path()).expect("persistent");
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
    let store = PdsStoreAdapter::open(directory.path()).expect("open");
    let (head, blocks, blobs, event) = transaction("1");
    let published_cid = head.commit_cid.clone();
    store
        .repository()
        .publish(
            "did:plc:alice".to_owned(),
            None,
            head,
            blocks,
            blobs,
            BTreeMap::new(),
            event,
        )
        .expect("publish first");
    let (stale_head, stale_blocks, stale_blobs, stale_event) = transaction("2");
    assert!(matches!(
        store.repository().publish(
            "did:plc:alice".to_owned(),
            None,
            stale_head,
            stale_blocks,
            stale_blobs,
            BTreeMap::new(),
            stale_event,
        ),
        Err(PublishFailure::StaleHead)
    ));
    drop(store);
    let persistent = PersistentStateStore::open(directory.path()).expect("persistent");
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
    let adapter = PdsStoreAdapter::open(directory.path()).expect("open");
    let event = build_event(
        &store,
        "did:plc:alice",
        &CommitData::decode(&blocks.get(commit_cid.as_str()).expect("commit").bytes)
            .expect("commit"),
        &commit_cid,
        None,
        "1",
        "generation-shared",
        1,
    );
    adapter
        .repository()
        .publish(
            "did:plc:alice".to_owned(),
            None,
            head,
            blocks,
            BTreeMap::new(),
            BTreeMap::new(),
            event,
        )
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
        drop(PdsStoreAdapter::open(directory.path()).expect("open"));
        PersistentStateStore::open(directory.path())
            .expect("persistent")
            .event_generation_identity()
            .expect("generation")
    };
    assert!(!original.is_empty());
    let reopened = PersistentStateStore::open(directory.path()).expect("reopen");
    assert_eq!(
        reopened.event_generation_identity().expect("generation"),
        original
    );
}

#[test]
fn legacy_json_rejection_and_structured_error_provenance_preserve_source() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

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
    let valid_blob = b"valid-blob-for-corruption-check";
    let valid_blob_cid = raw_cid(valid_blob);
    {
        let runtime = LocalPdsRuntime::start(
            LocalPdsLaunch {
                bind: "127.0.0.1:0".parse().expect("bind"),
                storage: LocalPdsStorage::File(dir.path().to_path_buf()),
            },
            neco_atproto_pds::stderr_connection_failure_sink(),
        )
        .expect("runtime");
        let addr: std::net::SocketAddr = runtime
            .endpoint()
            .strip_prefix("http://")
            .expect("http")
            .parse()
            .expect("addr");
        let send = |method: &str, path: &str, token: Option<&str>, ct: &str, body: &[u8]| {
            let mut stream = (0..100)
                .find_map(|_| TcpStream::connect(addr).ok())
                .expect("connect");
            write!(
                stream,
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n",
                body.len()
            )
            .expect("req");
            if let Some(tok) = token {
                write!(stream, "Authorization: Bearer {tok}\r\n").expect("auth");
            }
            stream.write_all(b"\r\n").expect("sep");
            stream.write_all(body).expect("body");
            let mut resp = Vec::new();
            stream.read_to_end(&mut resp).expect("read");
            let split = resp.windows(4).position(|w| w == b"\r\n\r\n").expect("hdr");
            let status = std::str::from_utf8(&resp[..split])
                .expect("utf8")
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u16>().ok())
                .expect("status");
            (status, resp[split + 4..].to_vec())
        };
        let (st, acct) = send(
            "POST",
            "/xrpc/com.atproto.server.createAccount",
            None,
            "application/json",
            br#"{"handle":"corrupt.test","password":"correct horse battery staple"}"#,
        );
        assert_eq!(st, 200);
        let acct_json: serde_json::Value = serde_json::from_slice(&acct).expect("acct");
        let access = acct_json["accessJwt"].as_str().expect("access");
        let (st, _) = send(
            "POST",
            "/xrpc/com.atproto.repo.uploadBlob",
            Some(access),
            "application/octet-stream",
            valid_blob,
        );
        assert_eq!(st, 200);
        runtime.stop_handle().request_stop().expect("stop");
        runtime.join().expect("join");
    }
    let blob_path = dir
        .path()
        .join("blobs")
        .join(&valid_blob_cid[..2])
        .join(&valid_blob_cid);
    std::fs::write(&blob_path, b"corrupted-on-disk-bytes").expect("corrupt blob file");
    let store = PersistentStateStore::open(dir.path()).expect("open");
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
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let directory = tempfile::tempdir().expect("dir");
    let runtime = LocalPdsRuntime::start(
        LocalPdsLaunch {
            bind: "127.0.0.1:0".parse().expect("bind"),
            storage: LocalPdsStorage::File(directory.path().to_path_buf()),
        },
        neco_atproto_pds::stderr_connection_failure_sink(),
    )
    .expect("start");
    let addr: std::net::SocketAddr = runtime
        .endpoint()
        .strip_prefix("http://")
        .expect("http")
        .parse()
        .expect("addr");
    let send = |method: &str, path: &str, token: Option<&str>, body: &[u8]| -> (u16, Vec<u8>) {
        let mut stream = (0..100)
            .find_map(|_| TcpStream::connect(addr).ok())
            .expect("connect");
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        )
        .expect("req");
        if let Some(tok) = token {
            write!(stream, "Authorization: Bearer {tok}\r\n").expect("auth");
        }
        stream.write_all(b"\r\n").expect("sep");
        stream.write_all(body).expect("body");
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).expect("read");
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").expect("hdr");
        let status = std::str::from_utf8(&resp[..split])
            .expect("utf8")
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .expect("status");
        (status, resp[split + 4..].to_vec())
    };

    let mut did_by_index = Vec::new();
    for i in 0..5usize {
        let handle = format!("indexed{i:03}.test");
        let body = serde_json::to_vec(&serde_json::json!({
            "handle": handle,
            "password": "correct horse battery staple",
        }))
        .expect("req");
        let (st, resp) = send(
            "POST",
            "/xrpc/com.atproto.server.createAccount",
            None,
            &body,
        );
        assert_eq!(st, 200, "{}", String::from_utf8_lossy(&resp));
        let json: serde_json::Value = serde_json::from_slice(&resp).expect("json");
        did_by_index.push((
            json["did"].as_str().expect("did").to_owned(),
            json["refreshJwt"].as_str().expect("refresh").to_owned(),
        ));
    }
    let (st, _) = send(
        "POST",
        "/xrpc/com.atproto.server.deleteSession",
        Some(&did_by_index[3].1),
        b"",
    );
    assert_eq!(st, 200);
    runtime.stop_handle().request_stop().expect("stop");
    runtime.join().expect("join");

    let store = PersistentStateStore::open(directory.path()).expect("open");
    let before_handle = store.read_metrics();
    assert_eq!(
        store.resolve_handle("indexed003.test").expect("resolve"),
        Some(did_by_index[3].0.clone())
    );
    let after_handle = store.read_metrics();
    assert_eq!(after_handle.account_reads, before_handle.account_reads);
    assert_eq!(after_handle.index_reads, before_handle.index_reads + 1);
    assert!(store
        .session_hashes_for_did(&did_by_index[3].0)
        .expect("deleted sessions")
        .is_empty());
    assert!(!store
        .session_hashes_for_did(&did_by_index[4].0)
        .expect("other sessions")
        .is_empty());

    let target_event = store
        .get_event_by_seq(7)
        .expect("get seq 7")
        .expect("seq 7 present");
    let target_event_id = target_event.identity().expect("event identity");
    let before_event_reads = store.metadata().event_read_count();
    let before_idx_reads = store.read_metrics().index_reads;
    let found = store
        .find_event(&target_event_id)
        .expect("find event")
        .expect("event present");
    assert_eq!(found.cursor(), 7);
    assert_eq!(store.metadata().event_read_count() - before_event_reads, 1);
    assert_eq!(store.read_metrics().index_reads - before_idx_reads, 1);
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
        let repo_store = PdsStoreAdapter::open(directory.path()).expect("open");
        let (head1, blocks1, _, event1) =
            transaction_for_did("did:plc:alice", "1", "generation-large", 1);
        expected_commit_1 = head1.commit_cid.clone();
        expected_blocks_1 = blocks1.clone();
        event_id_1 = event1.identity().expect("event1 id");
        let mut blobs_1 = BTreeMap::new();
        for (seed, _mime) in blob_specs {
            let data = vec![seed; blob_size];
            let cid = raw_cid(&data);
            stored_blobs.push((cid.clone(), seed));
            blobs_1.insert(cid, data);
        }
        repo_store
            .repository()
            .publish(
                "did:plc:alice".to_owned(),
                None,
                head1,
                blocks1,
                blobs_1,
                BTreeMap::new(),
                event1,
            )
            .expect("publish 1");

        let (head2, blocks2, _, event2) =
            transaction_for_did("did:plc:bob", "2", "generation-large", 1);
        expected_commit_2 = head2.commit_cid.clone();
        expected_blocks_2 = blocks2.clone();
        event_id_2 = event2.identity().expect("event2 id");
        repo_store
            .repository()
            .publish(
                "did:plc:bob".to_owned(),
                None,
                head2,
                blocks2,
                BTreeMap::new(),
                BTreeMap::new(),
                event2,
            )
            .expect("publish 2");

        drop(repo_store);
        let persistent_stats = PersistentStateStore::open(directory.path()).expect("persistent");
        let stats = persistent_stats.inspect_stats().expect("stats");
        assert!(
            !stats.table_names.is_empty(),
            "inspect_stats must report real tables from redb"
        );
        for forbidden in ["repo_blocks", "repo_records", "blobs"] {
            assert!(
                !stats.table_names.iter().any(|name| name == forbidden),
                "pds-meta.redb must not contain entity table {forbidden}"
            );
        }
        assert!(
            stats.table_names.iter().any(|name| name == TABLE_EVENTS),
            "pds-meta.redb must contain TABLE_EVENTS"
        );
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
    assert!(!directory.path().join("events").join("events.log").exists());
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

    let runtime = LocalPdsRuntime::start(
        LocalPdsLaunch {
            bind: "127.0.0.1:0".parse().expect("bind"),
            storage: LocalPdsStorage::Memory,
        },
        neco_atproto_pds::stderr_connection_failure_sink(),
    )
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

#[derive(Clone, Default)]
struct MigrationTestPlcDirectory {
    states: std::sync::Arc<
        std::sync::Mutex<BTreeMap<String, neco_atproto_identity::plc::VerifiedPlcState>>,
    >,
}

impl neco_atproto_pds::plc_directory::PlcDirectoryPort for MigrationTestPlcDirectory {
    fn submit_operation(
        &self,
        did: &Did,
        operation: &neco_atproto_identity::plc::SignedPlcOperation,
    ) -> Result<String, neco_atproto_identity::failure::IdentityFailure> {
        let mut guard = self.states.lock().expect("plc lock");
        let next = match guard.get(did.as_str()) {
            None => neco_atproto_identity::plc::VerifiedPlcState::from_genesis(operation)?,
            Some(current) => current.apply(operation)?,
        };
        let head = next.cid().as_str().to_owned();
        guard.insert(did.as_str().to_owned(), next);
        Ok(head)
    }

    fn current_state(
        &self,
        did: &Did,
    ) -> Result<
        neco_atproto_identity::plc::VerifiedPlcState,
        neco_atproto_identity::failure::IdentityFailure,
    > {
        self.states
            .lock()
            .expect("plc lock")
            .get(did.as_str())
            .cloned()
            .ok_or_else(|| {
                neco_atproto_identity::failure::IdentityFailure::new(
                    neco_atproto_identity::failure::IdentityFailureKind::DidNotFound,
                    "current_state",
                    did.as_str(),
                    "test-plc",
                    "DID not found",
                )
            })
    }

    fn audit_cids(
        &self,
        did: &Did,
    ) -> Result<Vec<String>, neco_atproto_identity::failure::IdentityFailure> {
        Ok(self
            .states
            .lock()
            .expect("plc lock")
            .get(did.as_str())
            .map(|state| {
                let order = state.directory_assumption().operation_order();
                if order.is_empty() {
                    vec![state.cid().as_str().to_owned()]
                } else {
                    order.iter().map(|cid| cid.as_str().to_owned()).collect()
                }
            })
            .unwrap_or_default())
    }
}

impl neco_atproto_identity::resolver::IdentityTransport for MigrationTestPlcDirectory {
    fn resolve_handle(
        &mut self,
        handle: &neco_atproto_core::Handle,
    ) -> Result<
        neco_atproto_identity::resolver::ResolutionObservation,
        neco_atproto_identity::failure::IdentityFailure,
    > {
        Err(neco_atproto_identity::failure::IdentityFailure::new(
            neco_atproto_identity::failure::IdentityFailureKind::HandleNotFound,
            "resolve_handle",
            handle.as_str(),
            "test-plc",
            "unused",
        ))
    }

    fn resolve_did(
        &mut self,
        did: &Did,
    ) -> Result<
        neco_atproto_identity::resolver::ResolutionObservation,
        neco_atproto_identity::failure::IdentityFailure,
    > {
        let state =
            <Self as neco_atproto_pds::plc_directory::PlcDirectoryPort>::current_state(self, did)?;
        let doc = state.document()?;
        let bytes = necoherence::semantic_codegen_runtime::encode_json(doc.raw())
            .expect("encode doc")
            .into_bytes();
        Ok(neco_atproto_identity::resolver::ResolutionObservation::new(
            "resolve_did",
            "test-plc",
            bytes,
            neco_atproto_identity::types::SourceKind::Plc,
        ))
    }
}

struct StaticRepositoryKeyPort {
    expected_did: Did,
    key: neco_atproto_pds::api::PdsSigningKey,
}

impl neco_atproto_pds::signing::RepositoryKeyPort for StaticRepositoryKeyPort {
    fn prepare_key(
        &self,
    ) -> Result<
        neco_atproto_pds::signing::PreparedRepositoryKey,
        neco_atproto_pds::signing::RepositorySigningFailure,
    > {
        let parsed = neco_atproto_identity::did_key::parse_did_key(self.key.did_key())
            .map_err(neco_atproto_pds::signing::RepositorySigningFailure::Identity)?;
        let pubkey = neco_atproto_pds::signing::RepositoryPublicKey::new(
            parsed.algorithm(),
            parsed.compressed_public_key(),
        )
        .map_err(neco_atproto_pds::signing::RepositorySigningFailure::Identity)?;
        neco_atproto_pds::signing::PreparedRepositoryKey::from_port("static-prep", pubkey)
    }

    fn bind_prepared_key(
        &self,
        prepared: &neco_atproto_pds::signing::PreparedRepositoryKey,
        did: &Did,
    ) -> Result<
        neco_atproto_pds::signing::BoundRepositoryKey,
        neco_atproto_pds::signing::RepositorySigningFailure,
    > {
        let pubkey = prepared.public_key().clone();
        let key_identity = pubkey
            .identity()
            .map_err(neco_atproto_pds::signing::RepositorySigningFailure::Hash)?;
        Ok(neco_atproto_pds::signing::BoundRepositoryKey {
            did: did.clone(),
            key_identity,
            public_key: pubkey,
        })
    }

    fn discard_prepared_key(
        &self,
        _prepared: &neco_atproto_pds::signing::PreparedRepositoryKey,
    ) -> Result<(), neco_atproto_pds::signing::RepositorySigningFailure> {
        Ok(())
    }

    fn unbind_key(
        &self,
        _did: &Did,
        _key_identity: &str,
    ) -> Result<(), neco_atproto_pds::signing::RepositorySigningFailure> {
        Ok(())
    }

    fn public_key(
        &self,
        did: &Did,
    ) -> Result<
        neco_atproto_pds::signing::RepositoryPublicKey,
        neco_atproto_pds::signing::RepositorySigningFailure,
    > {
        if did != &self.expected_did {
            return Err(neco_atproto_pds::signing::RepositorySigningFailure::key_unavailable());
        }
        let parsed = neco_atproto_identity::did_key::parse_did_key(self.key.did_key())
            .map_err(neco_atproto_pds::signing::RepositorySigningFailure::Identity)?;
        neco_atproto_pds::signing::RepositoryPublicKey::new(
            parsed.algorithm(),
            parsed.compressed_public_key(),
        )
        .map_err(neco_atproto_pds::signing::RepositorySigningFailure::Identity)
    }

    fn sign(
        &self,
        did: &Did,
        unsigned_commit: &neco_atproto_repo::commit_sign::VerifiedUnsignedCommit,
    ) -> Result<[u8; 64], neco_atproto_pds::signing::RepositorySigningFailure> {
        if did != &self.expected_did {
            return Err(neco_atproto_pds::signing::RepositorySigningFailure::key_unavailable());
        }
        self.key.sign(unsigned_commit).map_err(
            neco_atproto_pds::signing::RepositorySigningFailure::invalid_signature_with_source,
        )
    }
}

fn seed_account_durable_event(did: &Did, seq: u64, sequenced_at: &str) -> DurableEvent {
    let payload = neco_atproto_sync::encode_account_event(seq, did, sequenced_at, true, None)
        .expect("encode account event");
    let payload_cid = raw_cid(&payload);
    let gen_id = "gen-legacy-migration-1".to_owned();
    let namespace = PdsEventNamespace::new(
        "did:web:pds.test".to_owned(),
        "https://pds.test".to_owned(),
        "com.atproto.sync.subscribeRepos".to_owned(),
    )
    .expect("namespace");
    let provenance = PdsEventProvenance::new(
        gen_id.clone(),
        seq,
        payload_cid,
        "#account".to_owned(),
        seq.to_string(),
    )
    .expect("provenance");
    let identity = PdsEventIdentity::new(namespace.clone(), provenance);
    let generation = PdsSourceGeneration::new(
        "source-legacy".to_owned(),
        gen_id.clone(),
        "obs-legacy".to_owned(),
        1,
    )
    .expect("generation");
    let cursor = PdsEventCursor::new(namespace, gen_id.clone(), seq).expect("cursor");
    let auth_scope = PdsEventAuthScope::PublicSync {
        capability_identity: "cap-legacy".to_owned(),
        declaration_revision: 1,
    };
    let coverage = PdsEventCoverage::new(
        "source-legacy".to_owned(),
        gen_id,
        vec![did.as_str().to_owned()],
        vec!["#account".to_owned()],
        auth_scope.clone(),
        3600,
        seq,
    )
    .expect("coverage");
    let (receipt, witness) =
        neco_atproto_sync::verify_account_event(&identity, did.as_str(), seq, &payload)
            .expect("verify account event");
    DurableEvent::new_account(
        identity,
        generation,
        cursor,
        sequenced_at.to_owned(),
        seq.to_string(),
        payload,
        receipt,
        witness,
        coverage,
        auth_scope,
        "cap-legacy".to_owned(),
    )
    .expect("durable account event")
}

#[test]
fn legacy_account_gains_indexed_at_from_first_event() {
    use neco_atproto_pds::plc_directory::PlcDirectoryPort;
    use neco_atproto_pds::storage_ports::{
        TABLE_ACCOUNTS, TABLE_DID_DOC_RECEIPTS, TABLE_EVENT_IDENTITY_INDEX, TABLE_HANDLE_INDEX,
        TABLE_SIGNING_KEY_REFS,
    };
    use redb::{Database, TableDefinition};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};

    let dir = tempfile::tempdir().expect("tempdir");
    drop(PdsStoreAdapter::open(dir.path()).expect("init store"));

    let rotation = neco_atproto_pds::api::PdsSigningKey::from_bytes([0x31; 32]).expect("rot key");
    let repo_key = neco_atproto_pds::api::PdsSigningKey::from_bytes([0x32; 32]).expect("repo key");
    let handle = neco_atproto_core::Handle::new("legacy.test").expect("handle");
    let operation = neco_atproto_identity::plc::PlcOperationBuilder::new()
        .rotation_key(rotation.did_key())
        .verification_method("atproto", repo_key.did_key())
        .handle(&handle)
        .pds_endpoint("https://pds.test")
        .build_genesis()
        .expect("unsigned genesis")
        .sign_genesis(&rotation)
        .expect("signed genesis");
    let genesis_did = operation.genesis_did().expect("genesis did");

    let mut fixture: serde_json::Value =
        serde_json::from_str(include_str!("legacy/account-v7.json"))
            .expect("decode account-v7.json");
    assert_eq!(
        fixture["did"].as_str(),
        Some(genesis_did.as_str()),
        "account-v7.json DID must match deterministic genesis DID {}",
        genesis_did.as_str()
    );
    fixture
        .as_object_mut()
        .expect("account object")
        .remove("indexedAt");
    let legacy_bytes = serde_json::to_vec(&fixture).expect("encode legacy account");

    let plc = MigrationTestPlcDirectory::default();
    plc.submit_operation(genesis_did, &operation)
        .expect("submit genesis");
    let doc = plc
        .current_state(genesis_did)
        .expect("plc state")
        .document()
        .expect("plc doc");
    let doc_bytes = necoherence::semantic_codegen_runtime::encode_json(doc.raw())
        .expect("encode doc")
        .into_bytes();
    let doc_cid = raw_cid(&doc_bytes);
    let parsed_repo =
        neco_atproto_identity::did_key::parse_did_key(repo_key.did_key()).expect("parse did key");
    let repo_pubkey = neco_atproto_pds::signing::RepositoryPublicKey::new(
        parsed_repo.algorithm(),
        parsed_repo.compressed_public_key(),
    )
    .expect("repo pubkey");
    let key_identity = repo_pubkey.identity().expect("key identity");
    let authority_receipt = serde_json::to_vec(&serde_json::json!({
        "did": genesis_did.as_str(),
        "keyIdentity": key_identity,
        "didKey": repo_key.did_key(),
        "documentRevision": doc_cid,
        "documentCid": doc_cid,
        "accountObservationRevision": 1,
        "lifecycleRevision": 1,
    }))
    .expect("encode authority receipt");

    let e1 = seed_account_durable_event(genesis_did, 1, "2026-05-01T00:00:00Z");
    let e2 = seed_account_durable_event(genesis_did, 2, "2026-05-02T00:00:00Z");
    let e1_id = e1.identity().expect("e1 id");
    let e2_id = e2.identity().expect("e2 id");
    let e1_bytes = serde_json::to_vec(&e1).expect("encode e1");
    let e2_bytes = serde_json::to_vec(&e2).expect("encode e2");

    {
        let db = Database::open(dir.path().join("pds-meta.redb")).expect("open redb");
        let wtx = db.begin_write().expect("begin write");
        {
            let kv = |name: &'static str| TableDefinition::<'_, &str, &[u8]>::new(name);
            let mut accounts = wtx.open_table(kv(TABLE_ACCOUNTS)).expect("accounts");
            accounts
                .insert(genesis_did.as_str(), legacy_bytes.as_slice())
                .expect("put account");
            let mut handles = wtx.open_table(kv(TABLE_HANDLE_INDEX)).expect("handles");
            handles
                .insert("legacy.test", genesis_did.as_str().as_bytes())
                .expect("put handle");
            let mut key_refs = wtx
                .open_table(kv(TABLE_SIGNING_KEY_REFS))
                .expect("key refs");
            key_refs
                .insert(genesis_did.as_str(), key_identity.as_bytes())
                .expect("put key ref");
            let mut receipts = wtx
                .open_table(kv(TABLE_DID_DOC_RECEIPTS))
                .expect("did receipts");
            receipts
                .insert(genesis_did.as_str(), authority_receipt.as_slice())
                .expect("put receipt");
            let events_def: TableDefinition<'_, u64, &[u8]> = TableDefinition::new(TABLE_EVENTS);
            let mut events_tbl = wtx.open_table(events_def).expect("events");
            events_tbl
                .insert(1u64, e1_bytes.as_slice())
                .expect("put e1");
            events_tbl
                .insert(2u64, e2_bytes.as_slice())
                .expect("put e2");
            let mut event_idx = wtx
                .open_table(kv(TABLE_EVENT_IDENTITY_INDEX))
                .expect("event idx");
            event_idx
                .insert(e1_id.as_str(), 1u64.to_le_bytes().as_slice())
                .expect("idx 1");
            event_idx
                .insert(e2_id.as_str(), 2u64.to_le_bytes().as_slice())
                .expect("idx 2");
        }
        wtx.commit().expect("commit");
    }

    let app = neco_atproto_pds::PdsBuilder::new(Did::new("did:web:localhost").expect("server did"))
        .jwt_secret([0x24; 32])
        .pds_endpoint("https://pds.test")
        .data_dir(dir.path())
        .admin_password("admin-pw")
        .plc_signer(Arc::new(
            neco_atproto_pds::api::PdsSigningKey::from_bytes([0x33; 32]).expect("plc signer"),
        ))
        .repository_key_port(Arc::new(StaticRepositoryKeyPort {
            expected_did: genesis_did.clone(),
            key: repo_key,
        }))
        .plc_directory(Arc::new(plc.clone()))
        .identity_resolver(Arc::new(Mutex::new(
            neco_atproto_identity::resolver::ResolvingIdentity::new(
                plc,
                neco_atproto_identity::resolver::ResolutionEnvironment::Development,
            ),
        )))
        .build_file()
        .expect("boot migrated file PDS");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_clone = stop.clone();
    let handle_thread = std::thread::spawn(move || {
        let _ = app.serve_listener_until_stopped(
            listener,
            stop_clone,
            neco_atproto_pds::stderr_connection_failure_sink(),
        );
    });

    let basic = format!("Basic {}", neco_base64::encode(b"admin:admin-pw"));
    let mut stream = TcpStream::connect(addr).expect("connect");
    write!(
        stream,
        "GET /xrpc/com.atproto.admin.getAccountInfo?did={} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: {basic}\r\nConnection: close\r\n\r\n",
        genesis_did.as_str()
    )
    .expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read");
    stop.store(true, std::sync::atomic::Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = handle_thread.join();

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http headers");
    let body: serde_json::Value = serde_json::from_slice(&raw[split + 4..]).expect("json body");
    assert_eq!(body["indexedAt"], "2026-05-01T00:00:00Z");
    assert_eq!(body["handle"], "legacy.test");
    assert_eq!(body["active"], true);
    assert_eq!(body["status"], "active");

    let db = Database::open(dir.path().join("pds-meta.redb")).expect("reopen redb");
    let rtx = db.begin_read().expect("begin read");
    let accounts_tbl = rtx
        .open_table(TableDefinition::<'_, &str, &[u8]>::new(TABLE_ACCOUNTS))
        .expect("accounts");
    let stored: serde_json::Value = serde_json::from_slice(
        accounts_tbl
            .get(genesis_did.as_str())
            .expect("get")
            .expect("exists")
            .value(),
    )
    .expect("stored json");
    assert!(stored.get("stateDeclaration").is_some());
    assert!(stored.get("availability").is_none());
    assert!(stored.get("lifecycle").is_none());
    assert!(stored.get("lifecycleRevision").is_none());
}

#[test]
fn migration_aborts_with_dids_and_writes_nothing_on_failure() {
    use neco_atproto_pds::storage_ports::TABLE_ACCOUNTS;
    use redb::{Database, TableDefinition};
    use std::sync::{Arc, Mutex};

    let dir = tempfile::tempdir().expect("tempdir");
    drop(PdsStoreAdapter::open(dir.path()).expect("init store"));

    let valid_bytes = include_bytes!("legacy/account-v7.json").to_vec();
    let valid_json: serde_json::Value =
        serde_json::from_slice(&valid_bytes).expect("parse account-v7.json");
    let valid_did = valid_json["did"].as_str().expect("valid did").to_owned();

    let desync_did = Did::new("did:plc:faildesync0000000000000000").expect("desync did");
    let desync_avail = neco_atproto_pds::account::AccountAvailability::from_wire(
        &desync_did,
        "https://pds.test",
        false,
        Some("desynchronized"),
        1,
    )
    .expect("desync avail");
    let desync_bytes = serde_json::to_vec(&serde_json::json!({
        "did": desync_did.as_str(),
        "handle": "desync.test",
        "passwordHash": "hash",
        "indexedAt": "2026-06-01T00:00:00Z",
        "hosted": true,
        "availability": desync_avail,
        "lifecycle": "EmbeddedPdsInactive",
        "lifecycleRevision": 1,
    }))
    .expect("desync bytes");

    let missing_rev_did = Did::new("did:plc:failnorev00000000000000000").expect("norev did");
    let missing_rev_avail = neco_atproto_pds::account::AccountAvailability::from_wire(
        &missing_rev_did,
        "https://pds.test",
        true,
        None,
        1,
    )
    .expect("norev avail");
    let missing_rev_bytes = serde_json::to_vec(&serde_json::json!({
        "did": missing_rev_did.as_str(),
        "handle": "norev.test",
        "passwordHash": "hash",
        "indexedAt": "2026-06-01T00:00:00Z",
        "hosted": true,
        "availability": missing_rev_avail,
        "lifecycle": "EmbeddedPdsActive",
    }))
    .expect("missing rev bytes");

    let missing_receipt_did =
        Did::new("did:plc:failnoreceipt0000000000000").expect("noreceipt did");
    let missing_receipt_avail = neco_atproto_pds::account::AccountAvailability::from_wire(
        &missing_receipt_did,
        "https://pds.test",
        false,
        Some("takendown"),
        2,
    )
    .expect("noreceipt avail");
    let missing_receipt_bytes = serde_json::to_vec(&serde_json::json!({
        "did": missing_receipt_did.as_str(),
        "handle": "noreceipt.test",
        "passwordHash": "hash",
        "indexedAt": "2026-06-01T00:00:00Z",
        "hosted": true,
        "availability": missing_receipt_avail,
        "lifecycle": "EmbeddedPdsInactive",
        "lifecycleRevision": 2,
    }))
    .expect("missing receipt bytes");

    {
        let db = Database::open(dir.path().join("pds-meta.redb")).expect("open redb");
        let wtx = db.begin_write().expect("begin write");
        {
            let mut tbl = wtx
                .open_table(TableDefinition::<'_, &str, &[u8]>::new(TABLE_ACCOUNTS))
                .expect("accounts");
            tbl.insert(valid_did.as_str(), valid_bytes.as_slice())
                .expect("put valid");
            tbl.insert(desync_did.as_str(), desync_bytes.as_slice())
                .expect("put desync");
            tbl.insert(missing_rev_did.as_str(), missing_rev_bytes.as_slice())
                .expect("put missing rev");
            tbl.insert(
                missing_receipt_did.as_str(),
                missing_receipt_bytes.as_slice(),
            )
            .expect("put missing receipt");
        }
        wtx.commit().expect("commit");
    }

    let plc = MigrationTestPlcDirectory::default();
    let err = neco_atproto_pds::PdsBuilder::new(Did::new("did:web:localhost").expect("server did"))
        .jwt_secret([0x24; 32])
        .pds_endpoint("https://pds.test")
        .data_dir(dir.path())
        .plc_signer(Arc::new(
            neco_atproto_pds::api::PdsSigningKey::from_bytes([0x33; 32]).expect("plc signer"),
        ))
        .repository_key_port(Arc::new(
            neco_atproto_pds::signing::FileRepositoryKeyPort::open(
                dir.path().join("repository-keys"),
            )
            .expect("key port"),
        ))
        .plc_directory(Arc::new(plc.clone()))
        .identity_resolver(Arc::new(Mutex::new(
            neco_atproto_identity::resolver::ResolvingIdentity::new(
                plc,
                neco_atproto_identity::resolver::ResolutionEnvironment::Development,
            ),
        )))
        .build_file()
        .err()
        .expect("startup migration must fail when any account fails");

    let msg = err.to_string();
    assert!(!msg.contains(&valid_did), "valid DID must not fail: {msg}");
    assert!(
        msg.contains(desync_did.as_str()),
        "missing desync DID: {msg}"
    );
    assert!(
        msg.contains(missing_rev_did.as_str()),
        "missing lifecycleRevision DID: {msg}"
    );
    assert!(
        msg.contains(missing_receipt_did.as_str()),
        "missing receipt DID: {msg}"
    );

    let db = Database::open(dir.path().join("pds-meta.redb")).expect("reopen redb");
    let rtx = db.begin_read().expect("begin read");
    let tbl = rtx
        .open_table(TableDefinition::<'_, &str, &[u8]>::new(TABLE_ACCOUNTS))
        .expect("accounts");
    assert_eq!(
        tbl.get(valid_did.as_str())
            .expect("get")
            .expect("valid exists")
            .value(),
        valid_bytes.as_slice(),
        "valid account must remain untouched when migration aborts"
    );
}

#[test]
fn migration_marks_legacy_invite_uses_consumed() {
    use neco_atproto_pds::storage_ports::TABLE_INVITE_CODES;
    use redb::{Database, TableDefinition};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};

    let dir = tempfile::tempdir().expect("tempdir");
    drop(PdsStoreAdapter::open(dir.path()).expect("init store"));

    let legacy_invite_bytes = include_bytes!("legacy/invite-v7.json").to_vec();
    let legacy_invite: serde_json::Value =
        serde_json::from_slice(&legacy_invite_bytes).expect("parse invite-v7.json");
    let code = legacy_invite["code"].as_str().expect("code").to_owned();
    let expected_used_by = legacy_invite["uses"][0]["usedBy"]
        .as_str()
        .expect("usedBy")
        .to_owned();
    let expected_used_at = legacy_invite["uses"][0]["usedAt"]
        .as_str()
        .expect("usedAt")
        .to_owned();
    assert!(legacy_invite["uses"][0].get("state").is_none());

    {
        let db = Database::open(dir.path().join("pds-meta.redb")).expect("open redb");
        let wtx = db.begin_write().expect("begin write");
        {
            let mut tbl = wtx
                .open_table(TableDefinition::<'_, &str, &[u8]>::new(TABLE_INVITE_CODES))
                .expect("invite table");
            tbl.insert(code.as_str(), legacy_invite_bytes.as_slice())
                .expect("put legacy invite");
            tbl.insert("pds-corrupt-invite", b"not-json".as_slice())
                .expect("put corrupt invite");
        }
        wtx.commit().expect("commit");
    }

    let plc = MigrationTestPlcDirectory::default();
    let err = neco_atproto_pds::PdsBuilder::new(Did::new("did:web:localhost").expect("server did"))
        .jwt_secret([0x24; 32])
        .pds_endpoint("https://pds.test")
        .data_dir(dir.path())
        .plc_signer(Arc::new(
            neco_atproto_pds::api::PdsSigningKey::from_bytes([0x33; 32]).expect("plc signer"),
        ))
        .repository_key_port(Arc::new(
            neco_atproto_pds::signing::FileRepositoryKeyPort::open(
                dir.path().join("repository-keys"),
            )
            .expect("key port"),
        ))
        .plc_directory(Arc::new(plc.clone()))
        .identity_resolver(Arc::new(Mutex::new(
            neco_atproto_identity::resolver::ResolvingIdentity::new(
                plc.clone(),
                neco_atproto_identity::resolver::ResolutionEnvironment::Development,
            ),
        )))
        .build_file()
        .err()
        .expect("corrupt invite must abort startup migration");
    assert!(
        err.to_string().contains("pds-corrupt-invite"),
        "error must mention failing invite code: {err}"
    );

    {
        let db = Database::open(dir.path().join("pds-meta.redb")).expect("open redb");
        let rtx = db.begin_read().expect("begin read");
        let tbl = rtx
            .open_table(TableDefinition::<'_, &str, &[u8]>::new(TABLE_INVITE_CODES))
            .expect("invite table");
        assert_eq!(
            tbl.get(code.as_str())
                .expect("get")
                .expect("legacy invite intact")
                .value(),
            legacy_invite_bytes.as_slice()
        );
    }

    {
        let db = Database::open(dir.path().join("pds-meta.redb")).expect("open redb");
        let wtx = db.begin_write().expect("begin write");
        {
            let mut tbl = wtx
                .open_table(TableDefinition::<'_, &str, &[u8]>::new(TABLE_INVITE_CODES))
                .expect("invite table");
            tbl.remove("pds-corrupt-invite").expect("remove corrupt");
        }
        wtx.commit().expect("commit");
    }

    let app = neco_atproto_pds::PdsBuilder::new(Did::new("did:web:localhost").expect("server did"))
        .jwt_secret([0x24; 32])
        .pds_endpoint("https://pds.test")
        .data_dir(dir.path())
        .admin_password("admin-pw")
        .plc_signer(Arc::new(
            neco_atproto_pds::api::PdsSigningKey::from_bytes([0x33; 32]).expect("plc signer"),
        ))
        .repository_key_port(Arc::new(
            neco_atproto_pds::signing::FileRepositoryKeyPort::open(
                dir.path().join("repository-keys"),
            )
            .expect("key port"),
        ))
        .plc_directory(Arc::new(plc.clone()))
        .identity_resolver(Arc::new(Mutex::new(
            neco_atproto_identity::resolver::ResolvingIdentity::new(
                plc,
                neco_atproto_identity::resolver::ResolutionEnvironment::Development,
            ),
        )))
        .build_file()
        .expect("boot after removing corrupt invite");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_clone = stop.clone();
    let handle_thread = std::thread::spawn(move || {
        let _ = app.serve_listener_until_stopped(
            listener,
            stop_clone,
            neco_atproto_pds::stderr_connection_failure_sink(),
        );
    });
    let basic = format!("Basic {}", neco_base64::encode(b"admin:admin-pw"));
    let mut stream = TcpStream::connect(addr).expect("connect");
    write!(
        stream,
        "GET /xrpc/neco.pds.admin.listInviteCodes HTTP/1.1\r\nHost: {addr}\r\nAuthorization: {basic}\r\nConnection: close\r\n\r\n"
    )
    .expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read");
    stop.store(true, std::sync::atomic::Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = handle_thread.join();

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http headers");
    let body: serde_json::Value = serde_json::from_slice(&raw[split + 4..]).expect("json body");
    let codes = body["codes"].as_array().expect("codes");
    assert_eq!(codes.len(), 1);
    assert_eq!(codes[0]["code"], code);
    assert_eq!(codes[0]["available"], 1);
    let uses = codes[0]["uses"].as_array().expect("uses");
    assert_eq!(uses.len(), 1);
    assert_eq!(uses[0]["usedBy"], expected_used_by);
    assert_eq!(uses[0]["usedAt"], expected_used_at);
    assert_eq!(uses[0]["state"], "consumed");
}
