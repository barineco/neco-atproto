//! Repo-core mutation contracts and compare-and-swap checks.

use crate::blockstore::{BlockStore, CandidateBlockStore};
use crate::cid_bridge::{compute_cid, CidBridgeError};
use crate::commit_data::{CommitData, CommitInitError};
use crate::commit_sign::{sign_commit, CommitSignError, CommitSigner};
use crate::dag_cbor_mst::DagCborMstDecoder;
use crate::mst::{MstError, MstWalker};
use crate::mst_write::MstWriter;
use crate::record::RecordLocator;
use neco_atproto_core::{Cid, Tid};
use neco_cid::Base;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyWriteAction {
    Create,
    Update,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MutationError {
    MissingRecordCid,
    MissingRecordBlock(Cid),
    RecordBlockCidMismatch(Cid),
    CidComputeFailed(CidBridgeError),
    RecordAlreadyExists,
    RecordMissing,
    MstFailed(MstError),
    SignFailed(CommitSignError),
    CommitInitFailed(CommitInitError),
    RevisionNotIncreasing {
        previous: Tid,
        proposed: Tid,
    },
    EmptyBatch,
    PublishFailed,
    ForeignRepository {
        expected: String,
        actual: String,
    },
    Store {
        operation: &'static str,
        cid: Cid,
        cause: Box<crate::blockstore::BlockStoreError>,
    },
    InvalidRepositoryPath(crate::record::RepositoryPathError),
    RecordAdmission {
        path: crate::record::RepositoryPath,
        cause: Box<crate::record::RecordAdmissionError>,
    },
    UnknownRecordSchema(String),
    RecordValidationRejected {
        collection: String,
        reason: crate::commit_manager::RecordSchemaFailure,
    },
    InvalidSwap {
        expected: RecordCas,
        actual: Option<Cid>,
    },
    InvalidSwapCommit {
        expected: Option<Cid>,
        actual: Option<Cid>,
    },
}

impl std::fmt::Display for MutationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingRecordCid => f.write_str("record CID is required"),
            Self::MissingRecordBlock(cid) => write!(f, "record block is absent: {}", cid.as_str()),
            Self::RecordBlockCidMismatch(cid) => {
                write!(f, "record block CID differs: {}", cid.as_str())
            }
            Self::CidComputeFailed(cause) => write!(f, "CID computation failed: {cause}"),
            Self::RecordAlreadyExists => f.write_str("record already exists"),
            Self::RecordMissing => f.write_str("record is absent"),
            Self::MstFailed(cause) => write!(f, "MST mutation failed: {cause}"),
            Self::SignFailed(cause) => write!(f, "commit signing failed: {cause}"),
            Self::CommitInitFailed(cause) => write!(f, "commit initialization failed: {cause}"),
            Self::RevisionNotIncreasing { previous, proposed } => write!(
                f,
                "revision must increase: {} -> {}",
                previous.as_str(),
                proposed.as_str()
            ),
            Self::EmptyBatch => f.write_str("writes must contain a mutation"),
            Self::PublishFailed => f.write_str("repository publication failed"),
            Self::ForeignRepository { expected, actual } => write!(
                f,
                "repository differs: expected {expected}, actual {actual}"
            ),
            Self::Store {
                operation,
                cid,
                cause,
            } => write!(f, "{operation} failed for {}: {cause}", cid.as_str()),
            Self::InvalidRepositoryPath(cause) => write!(f, "repository path is invalid: {cause}"),
            Self::RecordAdmission { path, cause } => {
                write!(f, "record admission failed for {}: {cause}", path.as_str())
            }
            Self::UnknownRecordSchema(collection) => {
                write!(f, "record schema is unknown: {collection}")
            }
            Self::RecordValidationRejected { collection, reason } => {
                write!(f, "record validation failed for {collection}: {reason}")
            }
            Self::InvalidSwap { .. } => f.write_str("record swap differs from stored record"),
            Self::InvalidSwapCommit { .. } => {
                f.write_str("commit swap differs from repository head")
            }
        }
    }
}

impl std::error::Error for MutationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CidComputeFailed(cause) => Some(cause),
            Self::MstFailed(cause) => Some(cause),
            Self::SignFailed(cause) => Some(cause),
            Self::CommitInitFailed(cause) => Some(cause),
            Self::Store { cause, .. } => Some(cause.as_ref()),
            Self::InvalidRepositoryPath(cause) => Some(cause),
            Self::RecordAdmission { cause, .. } => Some(cause.as_ref()),
            Self::RecordValidationRejected { reason, .. } => Some(reason),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedRepositoryMutation {
    staged_blocks: Vec<(Cid, Vec<u8>)>,
    signed_commit: CommitData,
    signed_commit_cid: Cid,
    base_head: Option<Cid>,
    final_diff: Vec<crate::mst_diff::MstDiffEntry>,
}

impl PreparedRepositoryMutation {
    pub fn final_diff(&self) -> &[crate::mst_diff::MstDiffEntry] {
        &self.final_diff
    }
    pub fn signed_commit(&self) -> &CommitData {
        &self.signed_commit
    }
    pub fn signed_commit_cid(&self) -> &Cid {
        &self.signed_commit_cid
    }
    pub fn base_head(&self) -> Option<&Cid> {
        self.base_head.as_ref()
    }
    pub fn into_publication(self) -> RepositoryMutationPublication {
        RepositoryMutationPublication {
            staged_blocks: self.staged_blocks,
            signed_commit: self.signed_commit,
            signed_commit_cid: self.signed_commit_cid,
            base_head: self.base_head,
            final_diff: self.final_diff,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RepositoryMutationPublication {
    staged_blocks: Vec<(Cid, Vec<u8>)>,
    signed_commit: CommitData,
    signed_commit_cid: Cid,
    base_head: Option<Cid>,
    final_diff: Vec<crate::mst_diff::MstDiffEntry>,
}

impl RepositoryMutationPublication {
    pub fn final_diff(&self) -> &[crate::mst_diff::MstDiffEntry] {
        &self.final_diff
    }
    pub fn staged_blocks(&self) -> &[(Cid, Vec<u8>)] {
        &self.staged_blocks
    }

    pub fn signed_commit(&self) -> &CommitData {
        &self.signed_commit
    }

    pub fn signed_commit_cid(&self) -> &Cid {
        &self.signed_commit_cid
    }

    pub fn base_head(&self) -> Option<&Cid> {
        self.base_head.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordCas {
    Any,
    Absent,
    Exact(Cid),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoWrite {
    Create {
        locator: RecordLocator,
        record_cid: Cid,
        swap_commit: Option<Cid>,
    },
    Update {
        locator: RecordLocator,
        record_cid: Cid,
        swap_record: RecordCas,
        swap_commit: Option<Cid>,
    },
    Put {
        locator: RecordLocator,
        record_cid: Cid,
        swap_record: RecordCas,
        swap_commit: Option<Cid>,
    },
    Delete {
        locator: RecordLocator,
        swap_record: RecordCas,
        swap_commit: Option<Cid>,
    },
}

impl RepoWrite {
    pub fn create(locator: RecordLocator, record_cid: Cid, swap_commit: Option<Cid>) -> Self {
        Self::Create {
            locator,
            record_cid,
            swap_commit,
        }
    }

    pub fn update(
        locator: RecordLocator,
        record_cid: Cid,
        swap_record: RecordCas,
        swap_commit: Option<Cid>,
    ) -> Self {
        Self::Update {
            locator,
            record_cid,
            swap_record,
            swap_commit,
        }
    }

    pub fn put(
        locator: RecordLocator,
        record_cid: Cid,
        swap_record: RecordCas,
        swap_commit: Option<Cid>,
    ) -> Self {
        Self::Put {
            locator,
            record_cid,
            swap_record,
            swap_commit,
        }
    }

    pub fn delete(
        locator: RecordLocator,
        swap_record: RecordCas,
        swap_commit: Option<Cid>,
    ) -> Self {
        Self::Delete {
            locator,
            swap_record,
            swap_commit,
        }
    }

    pub fn from_apply_write(
        action: ApplyWriteAction,
        locator: RecordLocator,
        record_cid: Option<Cid>,
        swap_record: RecordCas,
        swap_commit: Option<Cid>,
    ) -> Result<Self, MutationError> {
        match action {
            ApplyWriteAction::Create => record_cid
                .map(|cid| Self::create(locator, cid, swap_commit))
                .ok_or(MutationError::MissingRecordCid),
            ApplyWriteAction::Update => record_cid
                .map(|cid| Self::update(locator, cid, swap_record, swap_commit))
                .ok_or(MutationError::MissingRecordCid),
            ApplyWriteAction::Delete => Ok(Self::delete(locator, swap_record, swap_commit)),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Create { .. } => "create",
            Self::Update { .. } => "update",
            Self::Put { .. } => "put",
            Self::Delete { .. } => "delete",
        }
    }

    pub fn locator(&self) -> &RecordLocator {
        match self {
            Self::Create { locator, .. }
            | Self::Update { locator, .. }
            | Self::Put { locator, .. }
            | Self::Delete { locator, .. } => locator,
        }
    }

    fn mst_key(&self) -> String {
        self.locator().path().as_str().to_owned()
    }

    pub fn validate_preconditions(
        &self,
        current_record: Option<&Cid>,
        current_commit: Option<&Cid>,
    ) -> Result<(), MutationError> {
        match self {
            Self::Create { swap_commit, .. } => {
                validate_swap_commit(swap_commit.as_ref(), current_commit)?;
                if current_record.is_some() {
                    return Err(MutationError::RecordAlreadyExists);
                }
                Ok(())
            }
            Self::Update {
                swap_record,
                swap_commit,
                ..
            } => {
                validate_swap_commit(swap_commit.as_ref(), current_commit)?;
                if current_record.is_none() {
                    return Err(MutationError::RecordMissing);
                }
                validate_swap_record(swap_record, current_record)
            }
            Self::Put {
                swap_record,
                swap_commit,
                ..
            }
            | Self::Delete {
                swap_record,
                swap_commit,
                ..
            } => {
                validate_swap_commit(swap_commit.as_ref(), current_commit)?;
                validate_swap_record(swap_record, current_record)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationBatch {
    writes: Vec<RepoWrite>,
    swap_commit: Option<Cid>,
}

impl MutationBatch {
    pub fn new(writes: Vec<RepoWrite>, swap_commit: Option<Cid>) -> Self {
        Self {
            writes,
            swap_commit,
        }
    }

    pub fn writes(&self) -> &[RepoWrite] {
        &self.writes
    }

    pub fn swap_commit(&self) -> Option<&Cid> {
        self.swap_commit.as_ref()
    }

    pub fn apply<S: BlockStore>(
        &self,
        store: &S,
        signer: &dyn CommitSigner,
        current_commit: Option<(&Cid, &CommitData)>,
        did: &str,
        revision: &Tid,
    ) -> Result<PreparedRepositoryMutation, MutationError> {
        self.apply_with_record_blocks(store, signer, current_commit, did, &[], revision)
    }

    pub fn apply_with_record_blocks<S: BlockStore>(
        &self,
        store: &S,
        signer: &dyn CommitSigner,
        current_commit: Option<(&Cid, &CommitData)>,
        did: &str,
        record_blocks: &[(Cid, Vec<u8>)],
        revision: &Tid,
    ) -> Result<PreparedRepositoryMutation, MutationError> {
        if self.writes.is_empty() && current_commit.is_some() {
            return Err(MutationError::EmptyBatch);
        }
        let current_commit_cid = current_commit.map(|(cid, _)| cid);
        validate_swap_commit(self.swap_commit(), current_commit_cid)?;
        neco_atproto_core::Did::new(did)
            .map_err(|cause| MutationError::CommitInitFailed(CommitInitError::InvalidDid(cause)))?;
        if let Some((_, base)) = current_commit {
            if base.did().as_str() != did {
                return Err(MutationError::ForeignRepository {
                    expected: did.to_owned(),
                    actual: base.did().as_str().to_owned(),
                });
            }
            if revision.as_str() <= base.rev().as_str() {
                return Err(MutationError::RevisionNotIncreasing {
                    previous: base.rev().clone(),
                    proposed: revision.clone(),
                });
            }
        }

        let mut candidate = CandidateBlockStore::new(store);
        for (cid, bytes) in record_blocks {
            let parsed = neco_cid::Cid::from_multibase(cid.as_str())
                .map_err(|_| MutationError::RecordBlockCidMismatch(cid.clone()))?;
            let actual = compute_cid(parsed.codec(), bytes)
                .map_err(MutationError::CidComputeFailed)?
                .to_multibase(Base::Base32Lower);
            if actual != cid.as_str() {
                return Err(MutationError::RecordBlockCidMismatch(cid.clone()));
            }
            candidate
                .write_block(cid.clone(), bytes.clone())
                .map_err(|_| MutationError::PublishFailed)?;
        }

        let mut records = match current_commit {
            Some((_, commit)) => {
                MstWalker::new(&candidate, &DagCborMstDecoder).verified_map(commit.data())?
            }
            None => std::collections::BTreeMap::new(),
        };
        for path in records.keys() {
            crate::record::RepositoryPath::parse(path)
                .map_err(MutationError::InvalidRepositoryPath)?;
        }
        let previous_records = records.clone();
        for write in &self.writes {
            if write.locator().repo().as_str() != did {
                return Err(MutationError::ForeignRepository {
                    expected: did.to_owned(),
                    actual: write.locator().repo().as_str().to_owned(),
                });
            }
            if let RepoWrite::Create { record_cid, .. }
            | RepoWrite::Update { record_cid, .. }
            | RepoWrite::Put { record_cid, .. } = write
            {
                let bytes = candidate
                    .read_block(record_cid)
                    .map_err(|cause| MutationError::Store {
                        operation: "prepare record read",
                        cid: record_cid.clone(),
                        cause: Box::new(cause),
                    })?
                    .ok_or_else(|| MutationError::MissingRecordBlock(record_cid.clone()))?;
                crate::record::admit_record(record_cid, &bytes).map_err(|cause| {
                    MutationError::RecordAdmission {
                        path: write.locator().path(),
                        cause: Box::new(cause),
                    }
                })?;
            }
            let key = write.mst_key();
            let current_record = records.get(&key).cloned();
            write.validate_preconditions(current_record.as_ref(), current_commit_cid)?;

            match write {
                RepoWrite::Create { record_cid, .. }
                | RepoWrite::Update { record_cid, .. }
                | RepoWrite::Put { record_cid, .. } => {
                    records.insert(key, record_cid.clone());
                }
                RepoWrite::Delete { .. } => {
                    records.remove(&key);
                }
            }
        }

        let new_root = MstWriter::new(&mut candidate).build_map(&records)?;
        let final_diff = crate::mst_diff::diff_maps(previous_records, records);
        let commit = CommitData::new(
            did.to_owned(),
            revision.as_str().to_owned(),
            new_root,
            current_commit_cid.cloned(),
        )
        .map_err(MutationError::CommitInitFailed)?;

        let signed = sign_commit(signer, &commit, &mut candidate)?;
        let (signed_commit, signed_commit_cid) = signed;
        Ok(PreparedRepositoryMutation {
            staged_blocks: candidate.into_staged(),
            signed_commit,
            signed_commit_cid,
            base_head: current_commit_cid.cloned(),
            final_diff,
        })
    }
}

impl From<MstError> for MutationError {
    fn from(value: MstError) -> Self {
        Self::MstFailed(value)
    }
}

impl From<CommitSignError> for MutationError {
    fn from(value: CommitSignError) -> Self {
        Self::SignFailed(value)
    }
}

fn validate_swap_record(expected: &RecordCas, actual: Option<&Cid>) -> Result<(), MutationError> {
    let matches = match expected {
        RecordCas::Any => true,
        RecordCas::Absent => actual.is_none(),
        RecordCas::Exact(cid) => actual == Some(cid),
    };
    if matches {
        return Ok(());
    }
    Err(MutationError::InvalidSwap {
        expected: expected.clone(),
        actual: actual.cloned(),
    })
}

fn validate_swap_commit(expected: Option<&Cid>, actual: Option<&Cid>) -> Result<(), MutationError> {
    if expected == actual || expected.is_none() {
        return Ok(());
    }

    Err(MutationError::InvalidSwapCommit {
        expected: expected.cloned(),
        actual: actual.cloned(),
    })
}

#[cfg(test)]
mod tests {
    use super::{MutationBatch, MutationError, RepoWrite};
    use crate::blockstore::{BlockStore, MemoryBlockStore};
    use crate::commit_data::CommitData;
    use crate::commit_sign::SecpCommitSigner;
    use crate::commit_verify::{verify_commit_signature, SigningKey};
    use crate::dag_cbor_mst::DagCborMstDecoder;
    use crate::mst::{MstNodeDecoder, MstWalker};
    use crate::mst_write::MstWriter;
    use crate::record::RecordLocator;
    use neco_atproto_core::{Cid, Nsid, RecordKey};

    fn cid_for_record(seed: &[u8]) -> Cid {
        Cid::new(
            neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &record_bytes(seed))
                .unwrap()
                .to_multibase(neco_cid::Base::Base32Lower),
        )
        .unwrap()
    }

    fn locator(collection: &str, record_key: &str) -> RecordLocator {
        RecordLocator::new(
            neco_atproto_core::Did::new("did:plc:alice123").expect("repo"),
            Nsid::new(collection).expect("collection"),
            RecordKey::new(record_key).expect("record key"),
        )
    }

    fn mst_key(locator: &RecordLocator) -> String {
        format!(
            "{}/{}",
            locator.collection().as_str(),
            locator.record_key().as_str()
        )
    }

    fn publish(
        store: &mut MemoryBlockStore,
        prepared: super::PreparedRepositoryMutation,
    ) -> (CommitData, Cid) {
        let publication = prepared.into_publication();
        for (cid, bytes) in publication.staged_blocks() {
            store
                .write_block(cid.clone(), bytes.clone())
                .expect("publish block");
        }
        (
            publication.signed_commit().clone(),
            publication.signed_commit_cid().clone(),
        )
    }

    #[test]
    fn apply_batches_create_delete_and_put_and_signs_commit() {
        let secret = neco_secp::SecretKey::from_bytes([11; 32]).expect("secret");
        let signer = SecpCommitSigner::new(secret);
        let public = signer.public_key().expect("public");
        let did = "did:plc:alice123";
        let post_1 = locator("app.bsky.feed.post", "3k7c4o5j7z2");
        let post_2 = locator("app.bsky.feed.post", "3k7c4o5j7z3");
        let post_3 = locator("app.bsky.feed.post", "3k7c4o5j7z4");
        let mut store = MemoryBlockStore::new();
        for bytes in [
            b"created-post-1".as_slice(),
            b"created-post-2".as_slice(),
            b"created-post-3".as_slice(),
            b"updated-post-3".as_slice(),
        ] {
            store
                .write_block(cid_for_record(bytes), record_bytes(bytes))
                .expect("store record");
        }
        let batch = MutationBatch::new(
            vec![
                RepoWrite::create(post_1.clone(), cid_for_record(b"created-post-1"), None),
                RepoWrite::create(post_2.clone(), cid_for_record(b"created-post-2"), None),
                RepoWrite::create(post_3.clone(), cid_for_record(b"created-post-3"), None),
                RepoWrite::delete(post_2.clone(), crate::mutation::RecordCas::Any, None),
                RepoWrite::put(
                    post_3.clone(),
                    cid_for_record(b"updated-post-3"),
                    crate::mutation::RecordCas::Any,
                    None,
                ),
            ],
            None,
        );

        let prepared = batch
            .apply(
                &store,
                &signer,
                None,
                did,
                &neco_atproto_core::Tid::next(None, 1, 0).unwrap(),
            )
            .expect("apply");
        let (next_commit, next_commit_cid) = publish(&mut store, prepared);

        assert_eq!(next_commit.did().as_str(), did);
        assert_eq!(next_commit.prev(), None);
        verify_commit_signature(&next_commit, &SigningKey::K256(public)).expect("verify");

        let stored_commit = store
            .read_block(&next_commit_cid)
            .expect("read commit")
            .expect("stored commit");
        let decoded_commit = CommitData::decode(&stored_commit).expect("decode commit");
        assert_eq!(decoded_commit, next_commit);

        let walker = MstWalker::new(&store, &DagCborMstDecoder);
        assert_eq!(
            walker
                .find(next_commit.data(), &mst_key(&post_1))
                .expect("find post 1"),
            Some(cid_for_record(b"created-post-1"))
        );
        assert_eq!(
            walker
                .find(next_commit.data(), &mst_key(&post_2))
                .expect("find post 2"),
            None
        );
        assert_eq!(
            walker
                .find(next_commit.data(), &mst_key(&post_3))
                .expect("find post 3"),
            Some(cid_for_record(b"updated-post-3"))
        );

        let root_bytes = store
            .read_block(next_commit.data())
            .expect("read root")
            .expect("stored root");
        DagCborMstDecoder
            .decode_node(&root_bytes)
            .expect("decode root");
    }

    #[test]
    fn apply_rejects_batch_swap_commit_mismatch() {
        let secret = neco_secp::SecretKey::from_bytes([12; 32]).expect("secret");
        let signer = SecpCommitSigner::new(secret);
        let did = "did:plc:alice123";
        let post = locator("app.bsky.feed.post", "3k7c4o5j7z5");
        let (store, initial_commit, initial_commit_cid) = {
            let mut store = MemoryBlockStore::new();
            let root = {
                let mut writer = MstWriter::new(&mut store);
                writer
                    .insert(None, &mst_key(&post), cid_for_record(b"initial-post"))
                    .expect("insert")
            };
            let commit = CommitData::new(did.into(), "3k7c4o5j7z2ac".into(), root, None)
                .expect("valid commit");
            let (commit, commit_cid) =
                crate::commit_sign::sign_commit(&signer, &commit, &mut store).expect("sign");
            (store, commit, commit_cid)
        };
        let mismatched = cid_for_record(b"mismatched-commit");
        let batch = MutationBatch::new(
            vec![RepoWrite::delete(
                post,
                crate::mutation::RecordCas::Any,
                None,
            )],
            Some(mismatched.clone()),
        );

        let error = batch
            .apply(
                &store,
                &signer,
                Some((&initial_commit_cid, &initial_commit)),
                did,
                &neco_atproto_core::Tid::next(Some(initial_commit.rev()), 2, 0).unwrap(),
            )
            .expect_err("swap commit mismatch");

        assert_eq!(
            error,
            MutationError::InvalidSwapCommit {
                expected: Some(mismatched),
                actual: Some(initial_commit_cid),
            }
        );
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

    #[test]
    fn adoption_retains_signed_commit_encoding_cause() {
        let root = Cid::new(
            neco_cid::Cid::compute(neco_cid::Codec::DagCbor, b"root")
                .unwrap()
                .to_multibase(neco_cid::Base::Base32Lower),
        )
        .unwrap();
        let cid = Cid::new(
            neco_cid::Cid::compute(neco_cid::Codec::DagCbor, b"commit")
                .unwrap()
                .to_multibase(neco_cid::Base::Base32Lower),
        )
        .unwrap();
        let commit = CommitData::new(
            "did:plc:alice".into(),
            neco_atproto_core::Tid::next(None, 1, 0)
                .unwrap()
                .as_str()
                .into(),
            root,
            None,
        )
        .unwrap()
        .with_sig(vec![1; 63]);
        let publication = super::PreparedRepositoryMutation {
            staged_blocks: Vec::new(),
            signed_commit: commit,
            signed_commit_cid: cid,
            base_head: None,
            final_diff: Vec::new(),
        }
        .into_publication();
        let mut manager = crate::CommitManager::new(MemoryBlockStore::new(), "did:plc:alice", None);
        assert!(matches!(
            manager.adopt_published(&publication),
            Err(MutationError::SignFailed(crate::CommitSignError::Encode(
                crate::CommitEncodeError::SignatureLength(63)
            )))
        ));
        assert!(manager.head().is_none());
    }
}
