use crate::error::DatumError;
use crate::schema::IndexSchema;
use crate::snapshot::{IndexedRevision, SchemaIdentity, SnapshotCondition};
use crate::store::IndexStore;
use neco_atproto_core::Cid;
use neco_atproto_repo::blockstore::{BlockStore, CandidateBlockStore};
use neco_atproto_repo::commit_manager::{CommitEvent, CommitHook, HookFailure, RepoOp};
use neco_atproto_repo::mst::MstWalker;

pub struct DatumCommitHook<S: IndexStore> {
    store: S,
    schemas: Vec<Box<dyn IndexSchema>>,
}
struct DatumCandidate<S: IndexStore> {
    store: S,
}
impl<S: IndexStore> DatumCommitHook<S> {
    pub fn new(store: S, schemas: Vec<Box<dyn IndexSchema>>) -> Self {
        Self { store, schemas }
    }
    pub fn store(&self) -> &S {
        &self.store
    }
    fn identities(&self) -> Vec<SchemaIdentity> {
        let mut ids = self
            .schemas
            .iter()
            .map(|schema| schema.identity())
            .collect::<Vec<_>>();
        ids.sort();
        ids
    }
    fn source(&self, repo: &str, event: &CommitEvent) -> Result<IndexedRevision, DatumError> {
        if event.commit.did().as_str() != repo {
            return Err(DatumError::Snapshot(SnapshotCondition::DidMismatch));
        }
        if event.prev.as_ref() != event.commit.prev() {
            return Err(DatumError::Snapshot(SnapshotCondition::DiffMismatch));
        }
        let bytes = event
            .commit
            .signed_bytes()
            .map_err(|cause| DatumError::CommitEncode(Box::new(cause)))?;
        neco_atproto_repo::cid_bridge::verify_block(&event.commit_cid, &bytes)
            .map_err(DatumError::CidBridge)?;
        Ok(IndexedRevision::new(
            event.commit.did().clone(),
            event.commit_cid.clone(),
            event.commit.rev().clone(),
            event.commit.data().clone(),
            self.identities(),
        ))
    }
    fn read(blocks: &dyn BlockStore, cid: &Cid) -> Result<Vec<u8>, DatumError> {
        blocks
            .read_block(cid)
            .map_err(DatumError::block_store_cause)?
            .ok_or_else(|| DatumError::MissingBlock(cid.clone()))
    }
    fn index_record(
        &self,
        store: &mut S,
        repo: &str,
        path: &str,
        cid: &Cid,
        bytes: &[u8],
    ) -> Result<(), DatumError> {
        let (collection, rkey) = parse_path(path)
            .ok_or_else(|| DatumError::InvalidArgument(format!("invalid indexed path {path}")))?;
        store.put_record(repo, collection, rkey, bytes)?;
        store.set_record_source(repo, collection, rkey, cid.clone())?;
        for schema in &self.schemas {
            if schema.collection() != collection {
                continue;
            }
            for key in schema
                .extract_keys(rkey, bytes)
                .map_err(|cause| DatumError::Schema {
                    operation: "extract index keys",
                    identity: schema.identity(),
                    path: path.to_owned(),
                    cid: cid.clone(),
                    cause: Box::new(cause),
                })?
            {
                store.insert(repo, schema.index_name(), &key, rkey)?;
            }
            for key in
                schema
                    .extract_hash_keys(rkey, bytes)
                    .map_err(|cause| DatumError::Schema {
                        operation: "extract hash keys",
                        identity: schema.identity(),
                        path: path.to_owned(),
                        cid: cid.clone(),
                        cause: Box::new(cause),
                    })?
            {
                store.hash_insert(repo, schema.index_name(), &key, rkey)?;
            }
        }
        Ok(())
    }
    fn remove_record(
        &self,
        store: &mut S,
        repo: &str,
        path: &str,
        cid: &Cid,
        bytes: &[u8],
    ) -> Result<(), DatumError> {
        let (collection, rkey) = parse_path(path)
            .ok_or_else(|| DatumError::InvalidArgument(format!("invalid indexed path {path}")))?;
        for schema in &self.schemas {
            if schema.collection() != collection {
                continue;
            }
            store.delete(repo, schema.index_name(), rkey)?;
            for key in
                schema
                    .extract_hash_keys(rkey, bytes)
                    .map_err(|cause| DatumError::Schema {
                        operation: "extract hash keys",
                        identity: schema.identity(),
                        path: path.to_owned(),
                        cid: cid.clone(),
                        cause: Box::new(cause),
                    })?
            {
                store.hash_delete(repo, schema.index_name(), &key, rkey)?;
            }
        }
        store.delete_record(repo, collection, rkey)?;
        store.delete_record_source(repo, collection, rkey)?;
        Ok(())
    }
    pub fn project(
        &mut self,
        repo: &str,
        event: &CommitEvent,
        blocks: &dyn BlockStore,
    ) -> Result<IndexedRevision, DatumError> {
        let source = self.source(repo, event)?;
        let previous = self.store.indexed_revision(repo)?;
        if let Some(previous) = previous.as_ref() {
            if previous.schemas() != source.schemas() {
                return Err(DatumError::Snapshot(SnapshotCondition::SchemaMismatch));
            }
            if source.revision() == previous.revision() {
                if source == *previous {
                    return Ok(previous.clone());
                }
                return Err(DatumError::Snapshot(SnapshotCondition::ConflictingReplay {
                    indexed: previous.commit().clone(),
                    supplied: source.commit().clone(),
                }));
            }
            if source.revision().as_str() < previous.revision().as_str() {
                return Err(DatumError::Snapshot(SnapshotCondition::OutOfOrder {
                    indexed: previous.revision().clone(),
                    supplied: source.revision().clone(),
                }));
            }
            if event.prev.as_ref() != Some(previous.commit()) {
                return Err(DatumError::Snapshot(SnapshotCondition::BaseMismatch {
                    indexed: previous.commit().clone(),
                    supplied: event.prev.clone(),
                }));
            }
        } else if event.prev.is_some() {
            return Err(DatumError::Snapshot(SnapshotCondition::MissingSource));
        }
        let final_records = MstWalker::new(blocks, &neco_atproto_repo::DagCborMstDecoder)
            .verified_map(event.commit.data())
            .map_err(DatumError::Mst)?;
        let mut prior_records = final_records.clone();
        let mut paths = std::collections::BTreeSet::new();
        for operation in &event.ops {
            let (path, current, prior) = match operation {
                RepoOp::Create { path, cid } => (path, Some(cid), None),
                RepoOp::Update {
                    path,
                    cid,
                    prev_cid,
                } => (path, Some(cid), Some(prev_cid)),
                RepoOp::Delete { path, prev_cid } => (path, None, Some(prev_cid)),
            };
            if !paths.insert(path.clone()) || final_records.get(path) != current {
                return Err(DatumError::Snapshot(SnapshotCondition::DiffMismatch));
            }
            match prior {
                Some(cid) => {
                    prior_records.insert(path.clone(), cid.clone());
                }
                None => {
                    prior_records.remove(path);
                }
            }
        }
        if let Some(previous) = previous.as_ref() {
            let base = neco_atproto_repo::blockstore::MemoryBlockStore::new();
            let mut context = CandidateBlockStore::new(&base);
            let restored = neco_atproto_repo::MstWriter::new(&mut context)
                .build_map(&prior_records)
                .map_err(DatumError::Mst)?;
            if &restored != previous.data() {
                return Err(DatumError::Snapshot(SnapshotCondition::DiffMismatch));
            }
        } else if !prior_records.is_empty() {
            return Err(DatumError::Snapshot(SnapshotCondition::DiffMismatch));
        }
        let mut candidate = DatumCandidate {
            store: self.store.candidate()?,
        };
        for operation in &event.ops {
            match operation {
                RepoOp::Create { path, cid } => {
                    let bytes = Self::read(blocks, cid)?;
                    self.index_record(&mut candidate.store, repo, path, cid, &bytes)?;
                }
                RepoOp::Update {
                    path,
                    cid,
                    prev_cid,
                } => {
                    let old = Self::read(blocks, prev_cid)?;
                    self.remove_record(&mut candidate.store, repo, path, prev_cid, &old)?;
                    let bytes = Self::read(blocks, cid)?;
                    self.index_record(&mut candidate.store, repo, path, cid, &bytes)?;
                }
                RepoOp::Delete { path, prev_cid } => {
                    let old = Self::read(blocks, prev_cid)?;
                    self.remove_record(&mut candidate.store, repo, path, prev_cid, &old)?;
                }
            }
        }
        candidate.store.set_indexed_revision(source.clone())?;
        self.store
            .replace_candidate(candidate.store, repo, previous.as_ref())?;
        Ok(source)
    }
    pub fn rebuild(
        &mut self,
        repo: &str,
        event: &CommitEvent,
        blocks: &dyn BlockStore,
    ) -> Result<IndexedRevision, DatumError> {
        let source = self.source(repo, event)?;
        let previous = self.store.indexed_revision(repo)?;
        if let Some(previous) = previous.as_ref() {
            if previous.revision().as_str() > source.revision().as_str() {
                return Err(DatumError::Snapshot(SnapshotCondition::OutOfOrder {
                    indexed: previous.revision().clone(),
                    supplied: source.revision().clone(),
                }));
            }
        }
        let records = MstWalker::new(blocks, &neco_atproto_repo::DagCborMstDecoder)
            .verified_map(event.commit.data())
            .map_err(DatumError::Mst)?;
        let mut candidate = DatumCandidate {
            store: self.store.candidate()?,
        };
        candidate.store.clear_repository_projection(repo)?;
        let existing = records.clone();
        for (path, cid) in existing {
            let bytes = Self::read(blocks, &cid)?;
            self.index_record(&mut candidate.store, repo, &path, &cid, &bytes)?;
        }
        candidate.store.set_indexed_revision(source.clone())?;
        self.store
            .replace_candidate(candidate.store, repo, previous.as_ref())?;
        Ok(source)
    }
}
fn parse_path(path: &str) -> Option<(&str, &str)> {
    let (collection, rkey) = path.split_once('/')?;
    if rkey.contains('/') {
        None
    } else {
        Some((collection, rkey))
    }
}
impl<S: IndexStore> CommitHook for DatumCommitHook<S> {
    fn identity(&self) -> &str {
        "datum-index"
    }
    fn on_commit(
        &mut self,
        repo: &str,
        event: &CommitEvent,
        blocks: &dyn BlockStore,
    ) -> Result<(), HookFailure> {
        self.project(repo, event, blocks)
            .map(|_| ())
            .map_err(|cause| {
                HookFailure::new(
                    "atomic datum projection",
                    repo,
                    &event.commit_cid,
                    None,
                    cause,
                )
            })
    }
}
