#![allow(clippy::result_large_err)]

use neco_atproto_core::{Cid, Nsid, RecordKey, Tid};
use neco_atproto_datum::{
    DatumCommitHook, DatumError, Freshness, IndexQuery, IndexSchema, IndexStore, MstIndexStore,
};
use neco_atproto_repo::blockstore::MemoryBlockStore;
use neco_atproto_repo::record::RecordLocator;
use neco_atproto_repo::{
    CommitEvent, CommitManager, RecordCas, RepoWrite, SecpCommitSigner, ValidateMode,
};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
struct Schema {
    version: &'static str,
    fail: Arc<AtomicBool>,
}
impl IndexSchema for Schema {
    fn index_name(&self) -> &str {
        "bytes"
    }
    fn collection(&self) -> &str {
        "app.bsky.feed.post"
    }
    fn version(&self) -> &str {
        self.version
    }
    fn extract_keys(&self, _: &str, bytes: &[u8]) -> Result<Vec<Vec<u8>>, DatumError> {
        if self.fail.load(Ordering::SeqCst) {
            Err(DatumError::InvalidArgument(
                "injected extraction failure".into(),
            ))
        } else {
            Ok(vec![bytes.to_vec()])
        }
    }
    fn extract_hash_keys(&self, _: &str, bytes: &[u8]) -> Result<Vec<Vec<u8>>, DatumError> {
        Ok(vec![bytes.to_vec()])
    }
}
fn record(seed: &str) -> (Cid, Vec<u8>) {
    let mut bytes = b"\xa2\x64text".to_vec();
    bytes.push(0x60 | seed.len() as u8);
    bytes.extend_from_slice(seed.as_bytes());
    bytes.extend_from_slice(b"\x65$type\x72app.bsky.feed.post");
    let cid = Cid::new(
        neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &bytes)
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower),
    )
    .unwrap();
    (cid, bytes)
}
fn locator() -> RecordLocator {
    RecordLocator::new(
        neco_atproto_core::Did::new("did:plc:alice123").unwrap(),
        Nsid::new("app.bsky.feed.post").unwrap(),
        RecordKey::new("a").unwrap(),
    )
}
fn history() -> (MemoryBlockStore, CommitEvent, CommitEvent) {
    let signer = SecpCommitSigner::new(neco_secp::SecretKey::from_bytes([7; 32]).unwrap());
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);
    let first = record("first");
    let candidate = manager
        .apply_batch_with_record_blocks(
            vec![RepoWrite::put(
                locator(),
                first.0.clone(),
                RecordCas::Absent,
                None,
            )],
            None,
            ValidateMode::Disabled,
            None,
            &signer,
            std::slice::from_ref(&first),
            &Tid::next(None, 1, 0).unwrap(),
        )
        .unwrap();
    let old = manager.publish(candidate, None).unwrap();
    let second = record("second");
    let candidate = manager
        .apply_batch_with_record_blocks(
            vec![RepoWrite::update(
                locator(),
                second.0.clone(),
                RecordCas::Exact(first.0),
                None,
            )],
            None,
            ValidateMode::Disabled,
            None,
            &signer,
            &[second],
            &Tid::next(Some(old.sealed().revision()), 2, 0).unwrap(),
        )
        .unwrap();
    let new = manager.publish(candidate, None).unwrap();
    (
        manager.store().clone(),
        old.event().clone(),
        new.event().clone(),
    )
}
fn query() -> IndexQuery {
    IndexQuery {
        repo: "did:plc:alice123".into(),
        index_name: "bytes".into(),
        prefix: None,
        cursor: None,
        limit: 100,
        reverse: false,
    }
}
#[test]
fn incremental_rebuild_replay_and_failure_preserve_one_source_snapshot() {
    let (blocks, old, new) = history();
    let fail = Arc::new(AtomicBool::new(false));
    let schema = || {
        vec![Box::new(Schema {
            version: "1",
            fail: fail.clone(),
        }) as Box<dyn IndexSchema>]
    };
    let mut hook = DatumCommitHook::new(MstIndexStore::new(), schema());
    hook.project("did:plc:alice123", &old, &blocks).unwrap();
    let root = hook.store().root().cloned();
    let source = hook
        .store()
        .indexed_revision("did:plc:alice123")
        .unwrap()
        .unwrap();
    fail.store(true, Ordering::SeqCst);
    assert!(hook.project("did:plc:alice123", &new, &blocks).is_err());
    assert_eq!(hook.store().root().cloned(), root);
    assert_eq!(
        hook.store().indexed_revision("did:plc:alice123").unwrap(),
        Some(source.clone())
    );
    fail.store(false, Ordering::SeqCst);
    hook.project("did:plc:alice123", &new, &blocks).unwrap();
    let mut rebuilt = DatumCommitHook::new(MstIndexStore::new(), schema());
    rebuilt.rebuild("did:plc:alice123", &new, &blocks).unwrap();
    assert_eq!(hook.store().root(), rebuilt.store().root());
    assert_eq!(
        hook.store().indexed_revision("did:plc:alice123").unwrap(),
        rebuilt
            .store()
            .indexed_revision("did:plc:alice123")
            .unwrap()
    );
    let current = hook.store().root().cloned();
    hook.project("did:plc:alice123", &new, &blocks).unwrap();
    assert_eq!(hook.store().root().cloned(), current);
    assert!(hook.project("did:plc:alice123", &old, &blocks).is_err());
    let observed = hook
        .store()
        .query_indexed(&query(), Some(&new.commit_cid))
        .unwrap();
    assert!(matches!(observed.freshness, Freshness::Current));
    assert_eq!(observed.source.commit(), &new.commit_cid);
    assert_eq!(observed.entries.len(), 1);
    assert_eq!(
        hook.store()
            .record_source("did:plc:alice123", "app.bsky.feed.post", "a"),
        Some(&match &new.ops[0] {
            neco_atproto_repo::RepoOp::Update { cid, .. } => cid.clone(),
            _ => panic!("update"),
        })
    );
}

#[test]
fn wrong_base_incomplete_operations_and_foreign_did_preserve_indexed_revision() {
    let (blocks, old, new) = history();
    let mut hook = DatumCommitHook::new(
        MstIndexStore::new(),
        vec![Box::new(Schema {
            version: "1",
            fail: Arc::new(AtomicBool::new(false)),
        })],
    );
    hook.project("did:plc:alice123", &old, &blocks).unwrap();
    let prior = hook.store().indexed_revision("did:plc:alice123").unwrap();
    let root = hook.store().root().cloned();
    let mut wrong = new.clone();
    wrong.prev = None;
    assert!(hook.project("did:plc:alice123", &wrong, &blocks).is_err());
    let mut incomplete = new.clone();
    incomplete.ops.clear();
    assert!(hook
        .project("did:plc:alice123", &incomplete, &blocks)
        .is_err());
    assert!(hook.project("did:plc:bob", &new, &blocks).is_err());
    assert_eq!(
        hook.store().indexed_revision("did:plc:alice123").unwrap(),
        prior
    );
    assert_eq!(hook.store().root().cloned(), root);
}

#[derive(Clone)]
struct FaultStore {
    inner: MstIndexStore,
    failure: Arc<std::sync::Mutex<Option<&'static str>>>,
}
impl FaultStore {
    fn check(&self, operation: &'static str) -> Result<(), DatumError> {
        if *self.failure.lock().unwrap() == Some(operation) {
            Err(DatumError::BlockStoreCause(Box::new(
                neco_atproto_repo::blockstore::BlockStoreError::Io(operation.to_owned()),
            )))
        } else {
            Ok(())
        }
    }
}
impl neco_atproto_datum::RecordStore for FaultStore {
    fn put_record(
        &mut self,
        repo: &str,
        collection: &str,
        rkey: &str,
        bytes: &[u8],
    ) -> Result<(), DatumError> {
        self.check("put_record")?;
        self.inner.put_record(repo, collection, rkey, bytes)
    }
    fn get_record(
        &self,
        repo: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<Vec<u8>>, DatumError> {
        self.check("get_record")?;
        self.inner.get_record(repo, collection, rkey)
    }
    fn delete_record(
        &mut self,
        repo: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<(), DatumError> {
        self.check("delete_record")?;
        self.inner.delete_record(repo, collection, rkey)
    }
}
impl IndexStore for FaultStore {
    fn candidate(&self) -> Result<Self, DatumError> {
        self.check("candidate")?;
        Ok(Self {
            inner: self.inner.candidate()?,
            failure: self.failure.clone(),
        })
    }
    fn replace_candidate(
        &mut self,
        candidate: Self,
        repo: &str,
        expected: Option<&neco_atproto_datum::IndexedRevision>,
    ) -> Result<(), DatumError> {
        self.check("exchange")?;
        self.inner
            .replace_candidate(candidate.inner, repo, expected)
    }
    fn clear_repository_projection(&mut self, repo: &str) -> Result<(), DatumError> {
        self.check("clear_repository_projection")?;
        self.inner.clear_repository_projection(repo)
    }
    fn indexed_revision(
        &self,
        repo: &str,
    ) -> Result<Option<neco_atproto_datum::IndexedRevision>, DatumError> {
        self.check("indexed_revision")?;
        self.inner.indexed_revision(repo)
    }
    fn set_indexed_revision(
        &mut self,
        revision: neco_atproto_datum::IndexedRevision,
    ) -> Result<(), DatumError> {
        self.check("set_indexed_revision")?;
        self.inner.set_indexed_revision(revision)
    }
    fn set_record_source(
        &mut self,
        repo: &str,
        collection: &str,
        rkey: &str,
        cid: Cid,
    ) -> Result<(), DatumError> {
        self.check("set_record_source")?;
        self.inner.set_record_source(repo, collection, rkey, cid)
    }
    fn delete_record_source(
        &mut self,
        repo: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<(), DatumError> {
        self.check("delete_record_source")?;
        self.inner.delete_record_source(repo, collection, rkey)
    }
    fn insert(
        &mut self,
        repo: &str,
        index: &str,
        key: &[u8],
        rkey: &str,
    ) -> Result<(), DatumError> {
        self.check("insert")?;
        self.inner.insert(repo, index, key, rkey)
    }
    fn delete(&mut self, repo: &str, index: &str, rkey: &str) -> Result<(), DatumError> {
        self.check("delete")?;
        self.inner.delete(repo, index, rkey)
    }
    fn clear(&mut self, repo: &str, index: &str) -> Result<(), DatumError> {
        self.check("clear")?;
        self.inner.clear(repo, index)
    }
    fn query(&self, query: &IndexQuery) -> Result<Vec<neco_atproto_datum::IndexEntry>, DatumError> {
        self.check("query")?;
        self.inner.query(query)
    }
    fn hash_insert(
        &mut self,
        repo: &str,
        index: &str,
        key: &[u8],
        rkey: &str,
    ) -> Result<(), DatumError> {
        self.check("hash_insert")?;
        self.inner.hash_insert(repo, index, key, rkey)
    }
    fn hash_get(&self, repo: &str, index: &str, key: &[u8]) -> Result<Vec<String>, DatumError> {
        self.check("hash_get")?;
        self.inner.hash_get(repo, index, key)
    }
    fn hash_delete(
        &mut self,
        repo: &str,
        index: &str,
        key: &[u8],
        rkey: &str,
    ) -> Result<(), DatumError> {
        self.check("hash_delete")?;
        self.inner.hash_delete(repo, index, key, rkey)
    }
}

#[test]
fn every_store_stage_failure_preserves_prior_atomic_projection() {
    let (blocks, old, new) = history();
    for operation in [
        "candidate",
        "delete",
        "hash_delete",
        "delete_record",
        "delete_record_source",
        "put_record",
        "set_record_source",
        "insert",
        "hash_insert",
        "set_indexed_revision",
        "exchange",
    ] {
        let failure = Arc::new(std::sync::Mutex::new(None));
        let store = FaultStore {
            inner: MstIndexStore::new(),
            failure: failure.clone(),
        };
        let mut hook = DatumCommitHook::new(
            store,
            vec![Box::new(Schema {
                version: "1",
                fail: Arc::new(AtomicBool::new(false)),
            })],
        );
        hook.project("did:plc:alice123", &old, &blocks).unwrap();
        let root = hook.store().inner.root().cloned();
        let revision = hook.store().indexed_revision("did:plc:alice123").unwrap();
        *failure.lock().unwrap() = Some(operation);
        assert!(
            hook.project("did:plc:alice123", &new, &blocks).is_err(),
            "stage {operation}"
        );
        *failure.lock().unwrap() = None;
        assert_eq!(
            hook.store().inner.root().cloned(),
            root,
            "stage {operation}"
        );
        assert_eq!(
            hook.store().indexed_revision("did:plc:alice123").unwrap(),
            revision,
            "stage {operation}"
        );
    }
}
#[test]
fn schema_change_requires_rebuild_and_query_reports_source_freshness() {
    let (blocks, old, new) = history();
    let mut hook = DatumCommitHook::new(
        MstIndexStore::new(),
        vec![Box::new(Schema {
            version: "1",
            fail: Arc::new(AtomicBool::new(false)),
        })],
    );
    hook.project("did:plc:alice123", &old, &blocks).unwrap();
    let mut changed = DatumCommitHook::new(
        hook.store().clone(),
        vec![Box::new(Schema {
            version: "2",
            fail: Arc::new(AtomicBool::new(false)),
        })],
    );
    assert!(changed.project("did:plc:alice123", &new, &blocks).is_err());
    assert_eq!(
        changed
            .store()
            .indexed_revision("did:plc:alice123")
            .unwrap(),
        hook.store().indexed_revision("did:plc:alice123").unwrap()
    );
    changed.rebuild("did:plc:alice123", &new, &blocks).unwrap();
    let result = changed
        .store()
        .query_indexed(&query(), Some(&old.commit_cid))
        .unwrap();
    assert_eq!(result.schema.version(), "2");
    assert_eq!(result.source.commit(), &new.commit_cid);
    assert!(matches!(result.freshness,Freshness::Stale{requested}if requested==old.commit_cid));
}

#[test]
fn same_did_unowned_binary_namespace_rows_survive_projection_clearing_and_rebuild() {
    use neco_atproto_datum::RecordStore;
    let (blocks, old, new) = history();
    let schemas = || {
        vec![Box::new(Schema {
            version: "1",
            fail: Arc::new(AtomicBool::new(false)),
        }) as Box<dyn IndexSchema>]
    };
    let mut base = MstIndexStore::new();
    base.put_record("did:plc:alice123", "storage/session", "key\0", &[0, 255, 0])
        .unwrap();
    let mut incremental = DatumCommitHook::new(base.clone(), schemas());
    incremental
        .project("did:plc:alice123", &old, &blocks)
        .unwrap();
    let mut cleared = incremental.store().clone();
    cleared
        .clear_repository_projection("did:plc:alice123")
        .unwrap();
    assert_eq!(
        cleared
            .get_record("did:plc:alice123", "storage/session", "key\0")
            .unwrap(),
        Some(vec![0, 255, 0])
    );
    assert!(cleared
        .get_record("did:plc:alice123", "app.bsky.feed.post", "a")
        .unwrap()
        .is_none());
    assert!(cleared
        .record_source("did:plc:alice123", "app.bsky.feed.post", "a")
        .is_none());
    assert!(cleared.query(&query()).unwrap().is_empty());
    incremental
        .project("did:plc:alice123", &new, &blocks)
        .unwrap();
    let mut rebuilt = DatumCommitHook::new(base, schemas());
    rebuilt.rebuild("did:plc:alice123", &new, &blocks).unwrap();
    assert_eq!(incremental.store().root(), rebuilt.store().root());
    let mut rebuilt_existing = DatumCommitHook::new(incremental.store().clone(), schemas());
    rebuilt_existing
        .rebuild("did:plc:alice123", &new, &blocks)
        .unwrap();
    assert_eq!(incremental.store().root(), rebuilt_existing.store().root());
    for store in [
        incremental.store(),
        rebuilt.store(),
        rebuilt_existing.store(),
    ] {
        assert_eq!(
            store
                .get_record("did:plc:alice123", "storage/session", "key\0")
                .unwrap(),
            Some(vec![0, 255, 0])
        );
    }
}

#[test]
fn source_and_indexed_revision_mutations_conflict_with_shared_candidates() {
    use neco_atproto_datum::{SharedIndexStore, SnapshotCondition};
    use std::sync::Mutex;
    let (blocks, old, _) = history();
    let mut bootstrap = DatumCommitHook::new(
        MstIndexStore::new(),
        vec![Box::new(Schema {
            version: "1",
            fail: Arc::new(AtomicBool::new(false)),
        })],
    );
    let revision = bootstrap
        .project("did:plc:alice123", &old, &blocks)
        .unwrap();
    for indexed_revision in [false, true] {
        let mut current = SharedIndexStore(Arc::new(Mutex::new(MstIndexStore::new())));
        let candidate = current.candidate().unwrap();
        let mut other = SharedIndexStore(current.0.clone());
        if indexed_revision {
            other.set_indexed_revision(revision.clone()).unwrap();
        } else {
            other
                .set_record_source(
                    "did:plc:bob",
                    "app.test.record",
                    "a",
                    old.commit.data().clone(),
                )
                .unwrap();
        }
        assert!(matches!(
            current.replace_candidate(candidate, "did:plc:alice", None),
            Err(DatumError::Snapshot(
                SnapshotCondition::ConcurrentMutation { .. }
            ))
        ));
        if indexed_revision {
            assert_eq!(
                current.indexed_revision("did:plc:alice123").unwrap(),
                Some(revision.clone())
            );
        } else {
            assert_eq!(
                current
                    .0
                    .lock()
                    .unwrap()
                    .record_source("did:plc:bob", "app.test.record", "a"),
                Some(old.commit.data())
            );
        }
    }
}
