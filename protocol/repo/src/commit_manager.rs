use crate::blockstore::BlockStore;
use crate::commit_data::{encode_signed_commit, CommitData};
use crate::commit_sign::CommitSigner;
use crate::dag_cbor_mst::DagCborMstDecoder;
use crate::mst::MstWalker;
use crate::mutation::{
    MutationBatch, MutationError, PreparedRepositoryMutation, RepoWrite,
    RepositoryMutationPublication,
};
use neco_atproto_core::{Cid, Tid};
use neco_cid::Base;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoOp {
    Create {
        path: String,
        cid: Cid,
    },
    Update {
        path: String,
        prev_cid: Cid,
        cid: Cid,
    },
    Delete {
        path: String,
        prev_cid: Cid,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordValidationStatus {
    Valid,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidateMode {
    Unset,
    Required,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordSchemaIdentity {
    id: String,
    version: String,
}

impl RecordSchemaIdentity {
    pub fn new(id: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            version: version.into(),
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn version(&self) -> &str {
        &self.version
    }
}

#[derive(Debug, Clone)]
pub struct RecordSchemaFailure {
    message: String,
    cause: Option<std::sync::Arc<dyn std::error::Error + Send + Sync>>,
}

impl RecordSchemaFailure {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            cause: None,
        }
    }

    pub fn with_source(mut self, cause: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.cause = Some(std::sync::Arc::new(cause));
        self
    }
}

impl PartialEq for RecordSchemaFailure {
    fn eq(&self, other: &Self) -> bool {
        self.message == other.message
            && match (&self.cause, &other.cause) {
                (None, None) => true,
                (Some(left), Some(right)) => std::sync::Arc::ptr_eq(left, right),
                _ => false,
            }
    }
}

impl Eq for RecordSchemaFailure {}

impl std::fmt::Display for RecordSchemaFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RecordSchemaFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause.as_deref().map(|cause| cause as _)
    }
}

pub trait RecordSchemaValidator {
    fn identity(&self) -> &str;
    fn schema_for(&self, collection: &str) -> Option<RecordSchemaIdentity>;
    fn validate(
        &self,
        schema: &RecordSchemaIdentity,
        record: &[u8],
    ) -> Result<(), RecordSchemaFailure>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifiedRecordValidation {
    record_cid: Cid,
    collection: String,
    schema: Option<RecordSchemaIdentity>,
    validator_identity: String,
    status: RecordValidationStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordValidationReceipt(VerifiedRecordValidation);

impl RecordValidationReceipt {
    pub fn record_cid(&self) -> &Cid {
        &self.0.record_cid
    }

    pub fn collection(&self) -> &str {
        &self.0.collection
    }

    pub fn schema(&self) -> Option<&RecordSchemaIdentity> {
        self.0.schema.as_ref()
    }

    pub fn validator_identity(&self) -> &str {
        &self.0.validator_identity
    }

    pub fn status(&self) -> RecordValidationStatus {
        self.0.status
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoWriteResult {
    Create {
        uri: String,
        cid: Cid,
        validation: RecordValidationStatus,
    },
    Update {
        uri: String,
        cid: Cid,
        validation: RecordValidationStatus,
    },
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRepositoryMutationCandidate {
    event: CommitEvent,
    results: Vec<RepoWriteResult>,
    prepared: PreparedRepositoryMutation,
    validation_receipts: Vec<RecordValidationReceipt>,
    base_head_identity: RepositoryHeadIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryHeadIdentity {
    did: String,
    commit_cid: Option<Cid>,
    revision: Option<String>,
}

impl RepositoryHeadIdentity {
    pub fn did(&self) -> &str {
        &self.did
    }

    pub fn commit_cid(&self) -> Option<&Cid> {
        self.commit_cid.as_ref()
    }

    pub fn revision(&self) -> Option<&str> {
        self.revision.as_deref()
    }
}

impl VerifiedRepositoryMutationCandidate {
    pub fn event(&self) -> &CommitEvent {
        &self.event
    }
    pub fn results(&self) -> &[RepoWriteResult] {
        &self.results
    }
    pub fn base_head(&self) -> Option<&Cid> {
        self.prepared.base_head()
    }
    pub fn signed_commit(&self) -> &CommitData {
        self.prepared.signed_commit()
    }
    pub fn signed_commit_cid(&self) -> &Cid {
        self.prepared.signed_commit_cid()
    }
    pub fn validation_receipts(&self) -> &[RecordValidationReceipt] {
        &self.validation_receipts
    }
    pub fn base_head_identity(&self) -> &RepositoryHeadIdentity {
        &self.base_head_identity
    }
    pub fn into_publication(self) -> RepositoryMutationPublication {
        self.prepared.into_publication()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitEvent {
    pub commit_cid: Cid,
    pub prev: Option<Cid>,
    pub commit: CommitData,
    pub ops: Vec<RepoOp>,
}

/// コミット完了後に呼ばれるフック。
///
/// `CommitManager` の結果を projector や firehose へ接続するためのインターフェース。
pub trait CommitHook: Send + Sync {
    fn identity(&self) -> &str;
    fn on_commit(
        &mut self,
        repo: &str,
        event: &CommitEvent,
        store: &dyn BlockStore,
    ) -> Result<(), HookFailure>;
    fn outcomes(
        &mut self,
        repo: &str,
        event: &CommitEvent,
        store: &dyn BlockStore,
    ) -> Vec<HookOutcome> {
        let identity = self.identity().to_owned();
        vec![HookOutcome {
            identity,
            result: self.on_commit(repo, event, store),
        }]
    }
}

/// 複数の `CommitHook` を順序保持で束ねる合成フック。
#[derive(Default)]
pub struct CompositeCommitHook {
    hooks: Vec<Box<dyn CommitHook>>,
}

impl CompositeCommitHook {
    pub fn new() -> Self {
        Self { hooks: Vec::new() }
    }

    /// hook を末尾に追加する。`on_commit` 時の呼び出し順は登録順。
    pub fn push(&mut self, hook: Box<dyn CommitHook>) {
        self.hooks.push(hook);
    }

    /// 現在登録されている hook 数。
    pub fn len(&self) -> usize {
        self.hooks.len()
    }

    /// hook が 1 つも無いか。
    pub fn is_empty(&self) -> bool {
        self.hooks.is_empty()
    }
}

impl CommitHook for CompositeCommitHook {
    fn identity(&self) -> &str {
        "composite"
    }
    fn outcomes(
        &mut self,
        repo: &str,
        event: &CommitEvent,
        store: &dyn BlockStore,
    ) -> Vec<HookOutcome> {
        self.hooks
            .iter_mut()
            .flat_map(|hook| hook.outcomes(repo, event, store))
            .collect()
    }
    fn on_commit(
        &mut self,
        repo: &str,
        event: &CommitEvent,
        store: &dyn BlockStore,
    ) -> Result<(), HookFailure> {
        let outcomes = self.outcomes(repo, event, store);
        if outcomes.iter().any(|outcome| outcome.result.is_err()) {
            Err(HookFailure::new(
                "composite hooks",
                repo,
                &event.commit_cid,
                None,
                CompositeHookFailure(outcomes),
            ))
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone)]
pub struct CommitManager<S: BlockStore> {
    store: S,
    did: String,
    head: Option<(Cid, CommitData)>,
}

impl<S: BlockStore> CommitManager<S> {
    pub fn new(store: S, did: impl Into<String>, head: Option<(Cid, CommitData)>) -> Self {
        Self {
            store,
            did: did.into(),
            head,
        }
    }

    pub fn apply(
        &mut self,
        writes: Vec<RepoWrite>,
        signer: &dyn CommitSigner,
        revision: &Tid,
    ) -> Result<VerifiedRepositoryMutationCandidate, MutationError> {
        self.apply_batch(writes, None, ValidateMode::Disabled, None, signer, revision)
    }

    pub fn apply_batch(
        &mut self,
        writes: Vec<RepoWrite>,
        swap_commit: Option<Cid>,
        validate_mode: ValidateMode,
        validator: Option<&dyn RecordSchemaValidator>,
        signer: &dyn CommitSigner,
        revision: &Tid,
    ) -> Result<VerifiedRepositoryMutationCandidate, MutationError> {
        self.apply_batch_with_record_blocks(
            writes,
            swap_commit,
            validate_mode,
            validator,
            signer,
            &[],
            revision,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_batch_with_record_blocks(
        &mut self,
        writes: Vec<RepoWrite>,
        swap_commit: Option<Cid>,
        validate_mode: ValidateMode,
        validator: Option<&dyn RecordSchemaValidator>,
        signer: &dyn CommitSigner,
        record_blocks: &[(Cid, Vec<u8>)],
        revision: &Tid,
    ) -> Result<VerifiedRepositoryMutationCandidate, MutationError> {
        let actual_head = self.head.as_ref().map(|(cid, _)| cid);
        if swap_commit
            .as_ref()
            .is_some_and(|expected| Some(expected) != actual_head)
        {
            return Err(MutationError::InvalidSwapCommit {
                expected: swap_commit,
                actual: actual_head.cloned(),
            });
        }
        let verified_validation = verify_record_validations(
            &self.store,
            &writes,
            record_blocks,
            validate_mode,
            validator,
        )?;
        let mut previous_records = Vec::with_capacity(writes.len());
        let mut batch_records: BTreeMap<String, Option<Cid>> = BTreeMap::new();
        for write in &writes {
            let key = repo_write_key(write);
            let prev_cid = match batch_records.get(&key) {
                Some(value) => value.clone(),
                None => lookup_record(
                    &self.store,
                    self.head.as_ref().map(|(cid, commit)| (cid, commit)),
                    &key,
                )?,
            };
            let next_cid = match write {
                RepoWrite::Create { record_cid, .. }
                | RepoWrite::Update { record_cid, .. }
                | RepoWrite::Put { record_cid, .. } => Some(record_cid.clone()),
                RepoWrite::Delete { .. } => None,
            };
            previous_records.push((key.clone(), prev_cid, next_cid.clone()));
            batch_records.insert(key, next_cid);
        }

        let prepared = MutationBatch::new(writes.clone(), swap_commit).apply_with_record_blocks(
            &self.store,
            signer,
            self.head.as_ref().map(|(cid, commit)| (cid, commit)),
            &self.did,
            record_blocks,
            revision,
        )?;
        let commit = prepared.signed_commit().clone();
        let commit_cid = prepared.signed_commit_cid().clone();
        let mut validation = verified_validation.iter();

        let ops = prepared
            .final_diff()
            .iter()
            .filter_map(|entry| match (&entry.old_cid, &entry.new_cid) {
                (None, Some(cid)) => Some(RepoOp::Create {
                    path: entry.path.clone(),
                    cid: cid.clone(),
                }),
                (Some(prev_cid), Some(cid)) => Some(RepoOp::Update {
                    path: entry.path.clone(),
                    prev_cid: prev_cid.clone(),
                    cid: cid.clone(),
                }),
                (Some(prev_cid), None) => Some(RepoOp::Delete {
                    path: entry.path.clone(),
                    prev_cid: prev_cid.clone(),
                }),
                (None, None) => None,
            })
            .collect();
        let mut results = Vec::with_capacity(previous_records.len());
        for (path, prev_cid, next_cid) in previous_records {
            match (prev_cid, next_cid) {
                (None, Some(cid)) => {
                    let receipt = next_receipt(&mut validation)?;
                    results.push(RepoWriteResult::Create {
                        uri: format!("at://{}/{}", self.did, path),
                        cid: cid.clone(),
                        validation: receipt.status,
                    });
                }
                (Some(_), Some(cid)) => {
                    let receipt = next_receipt(&mut validation)?;
                    results.push(RepoWriteResult::Update {
                        uri: format!("at://{}/{}", self.did, path),
                        cid: cid.clone(),
                        validation: receipt.status,
                    });
                }
                (Some(_), None) => {
                    results.push(RepoWriteResult::Delete);
                }
                (None, None) => results.push(RepoWriteResult::Delete),
            }
        }

        let prev = commit.prev().cloned();
        let base_head_identity = RepositoryHeadIdentity {
            did: self.did.clone(),
            commit_cid: self.head.as_ref().map(|(cid, _)| cid.clone()),
            revision: self
                .head
                .as_ref()
                .map(|(_, commit)| commit.rev().as_str().to_owned()),
        };
        Ok(VerifiedRepositoryMutationCandidate {
            event: CommitEvent {
                commit_cid,
                prev,
                commit,
                ops,
            },
            results,
            prepared,
            validation_receipts: verified_validation
                .into_iter()
                .map(RecordValidationReceipt)
                .collect(),
            base_head_identity,
        })
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    pub fn head(&self) -> Option<(&Cid, &CommitData)> {
        self.head.as_ref().map(|(cid, commit)| (cid, commit))
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    pub fn adopt_published(
        &mut self,
        publication: &RepositoryMutationPublication,
    ) -> Result<SealedCommitIdentity, MutationError> {
        let actual = self.head.as_ref().map(|(cid, _)| cid);
        if publication.base_head() != actual {
            return Err(MutationError::InvalidSwapCommit {
                expected: publication.base_head().cloned(),
                actual: actual.cloned(),
            });
        }
        if let Some((cid, commit)) = self.head.as_ref() {
            let expected = encode_signed_commit(commit).map_err(|cause| {
                MutationError::SignFailed(crate::commit_sign::CommitSignError::Encode(cause))
            })?;
            let stored = self
                .store
                .read_block(cid)
                .map_err(|cause| MutationError::Store {
                    operation: "adopt base commit read",
                    cid: cid.clone(),
                    cause: Box::new(cause),
                })?
                .ok_or(MutationError::PublishFailed {
                    condition: "missing base commit block",
                    source: None,
                })?;
            if stored != expected {
                return Err(MutationError::PublishFailed {
                    condition: "base commit mismatch",
                    source: None,
                });
            }
        }
        if publication.signed_commit().did().as_str() != self.did
            || publication.signed_commit().prev() != publication.base_head()
        {
            return Err(MutationError::PublishFailed {
                condition: "signed commit identity mismatch",
                source: None,
            });
        }
        let signed_bytes = encode_signed_commit(publication.signed_commit()).map_err(|cause| {
            MutationError::SignFailed(crate::commit_sign::CommitSignError::Encode(cause))
        })?;
        verify_publication_block(
            publication.signed_commit_cid(),
            &signed_bytes,
            publication.staged_blocks(),
        )?;
        for (cid, bytes) in publication.staged_blocks() {
            verify_content_address(cid, bytes)?;
            let stored = self
                .store
                .read_block(cid)
                .map_err(|cause| MutationError::Store {
                    operation: "adopt staged block read",
                    cid: cid.clone(),
                    cause: Box::new(cause),
                })?
                .ok_or(MutationError::PublishFailed {
                    condition: "missing staged block",
                    source: None,
                })?;
            if stored != *bytes {
                return Err(MutationError::PublishFailed {
                    condition: "staged block mismatch",
                    source: None,
                });
            }
        }
        let records = MstWalker::new(&self.store, &DagCborMstDecoder)
            .verified_map(publication.signed_commit().data())
            .map_err(MutationError::MstFailed)?;
        for cid in records.values() {
            let bytes = self
                .store
                .read_block(cid)
                .map_err(|cause| MutationError::Store {
                    operation: "adopt closure record read",
                    cid: cid.clone(),
                    cause: Box::new(cause),
                })?
                .ok_or_else(|| MutationError::MissingRecordBlock(cid.clone()))?;
            crate::cid_bridge::verify_block(cid, &bytes).map_err(|cause| {
                MutationError::MstFailed(crate::mst::MstError::InvalidCid(cause))
            })?;
        }
        self.head = Some((
            publication.signed_commit_cid().clone(),
            publication.signed_commit().clone(),
        ));
        Ok(SealedCommitIdentity {
            did: publication.signed_commit().did().clone(),
            cid: publication.signed_commit_cid().clone(),
            revision: publication.signed_commit().rev().clone(),
            data: publication.signed_commit().data().clone(),
        })
    }
}

fn verify_publication_block(
    signed_commit_cid: &Cid,
    signed_bytes: &[u8],
    staged_blocks: &[(Cid, Vec<u8>)],
) -> Result<(), MutationError> {
    let Some((_, staged_bytes)) = staged_blocks
        .iter()
        .find(|(cid, _)| cid == signed_commit_cid)
    else {
        return Err(MutationError::PublishFailed {
            condition: "missing staged commit block",
            source: None,
        });
    };
    if staged_bytes != signed_bytes {
        return Err(MutationError::PublishFailed {
            condition: "staged commit block mismatch",
            source: None,
        });
    }
    verify_content_address(signed_commit_cid, signed_bytes)
}

fn verify_content_address(cid: &Cid, bytes: &[u8]) -> Result<(), MutationError> {
    let parsed = neco_cid::Cid::from_multibase(cid.as_str()).map_err(|cause| {
        MutationError::PublishFailed {
            condition: "invalid content-addressed CID",
            source: Some(Box::new(cause)),
        }
    })?;
    let actual = crate::cid_bridge::compute_cid(parsed.codec(), bytes)
        .map_err(MutationError::CidComputeFailed)?
        .to_multibase(Base::Base32Lower);
    if actual != cid.as_str() {
        return Err(MutationError::PublishFailed {
            condition: "content address mismatch",
            source: None,
        });
    }
    Ok(())
}

fn lookup_record<S: BlockStore>(
    store: &S,
    head: Option<(&Cid, &CommitData)>,
    key: &str,
) -> Result<Option<Cid>, MutationError> {
    let Some((_, commit)) = head else {
        return Ok(None);
    };

    let walker = MstWalker::new(store, &DagCborMstDecoder);
    walker
        .find(commit.data(), key)
        .map_err(MutationError::MstFailed)
}

fn next_receipt<'a>(
    validation: &mut core::slice::Iter<'a, VerifiedRecordValidation>,
) -> Result<&'a VerifiedRecordValidation, MutationError> {
    validation.next().ok_or(MutationError::PublishFailed {
        condition: "write validation receipt",
        source: None,
    })
}

fn verify_record_validations<S: BlockStore>(
    store: &S,
    writes: &[RepoWrite],
    record_blocks: &[(Cid, Vec<u8>)],
    mode: ValidateMode,
    validator: Option<&dyn RecordSchemaValidator>,
) -> Result<Vec<VerifiedRecordValidation>, MutationError> {
    let mut verified = Vec::new();
    for write in writes {
        let record_cid = match write {
            RepoWrite::Create { record_cid, .. }
            | RepoWrite::Update { record_cid, .. }
            | RepoWrite::Put { record_cid, .. } => record_cid,
            RepoWrite::Delete { .. } => continue,
        };
        let collection = write.locator().collection().as_str().to_owned();
        let record = match record_blocks.iter().find(|(cid, _)| cid == record_cid) {
            Some((_, bytes)) => bytes.clone(),
            None => store
                .read_block(record_cid)
                .map_err(|cause| MutationError::Store {
                    operation: "validate record read",
                    cid: record_cid.clone(),
                    cause: Box::new(cause),
                })?
                .ok_or_else(|| MutationError::MissingRecordBlock(record_cid.clone()))?,
        };
        crate::record::admit_record(record_cid, &record).map_err(|cause| {
            MutationError::RecordAdmission {
                path: write.locator().path(),
                cause: Box::new(cause),
            }
        })?;
        if mode == ValidateMode::Disabled {
            verified.push(VerifiedRecordValidation {
                record_cid: record_cid.clone(),
                collection,
                schema: None,
                validator_identity: "disabled".to_owned(),
                status: RecordValidationStatus::Unknown,
            });
            continue;
        }

        let (registry, schema) =
            match validator.map(|registry| (registry, registry.schema_for(&collection))) {
                Some((registry, Some(schema))) => (registry, schema),
                other => {
                    if mode == ValidateMode::Required {
                        return Err(MutationError::UnknownRecordSchema(collection));
                    }
                    let validator_identity = match other {
                        Some((registry, None)) => registry.identity().to_owned(),
                        _ => "unconfigured".to_owned(),
                    };
                    verified.push(VerifiedRecordValidation {
                        record_cid: record_cid.clone(),
                        collection,
                        schema: None,
                        validator_identity,
                        status: RecordValidationStatus::Unknown,
                    });
                    continue;
                }
            };
        registry.validate(&schema, &record).map_err(|reason| {
            MutationError::RecordValidationRejected {
                collection: collection.clone(),
                reason,
            }
        })?;
        verified.push(VerifiedRecordValidation {
            record_cid: record_cid.clone(),
            collection,
            schema: Some(schema),
            validator_identity: registry.identity().to_owned(),
            status: RecordValidationStatus::Valid,
        });
    }
    Ok(verified)
}

fn repo_write_key(write: &RepoWrite) -> String {
    write.locator().path().as_str().to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedCommitIdentity {
    did: neco_atproto_core::Did,
    cid: Cid,
    revision: Tid,
    data: Cid,
}
impl SealedCommitIdentity {
    pub fn did(&self) -> &neco_atproto_core::Did {
        &self.did
    }
    pub fn cid(&self) -> &Cid {
        &self.cid
    }
    pub fn revision(&self) -> &Tid {
        &self.revision
    }
    pub fn data(&self) -> &Cid {
        &self.data
    }
}

#[derive(Debug)]
pub struct HookFailure {
    operation: &'static str,
    repo: String,
    commit_cid: Cid,
    path: Option<String>,
    cause: Box<dyn std::error::Error + Send + Sync>,
}
impl HookFailure {
    pub fn new<E: std::error::Error + Send + Sync + 'static>(
        operation: &'static str,
        repo: &str,
        commit_cid: &Cid,
        path: Option<&str>,
        cause: E,
    ) -> Self {
        Self {
            operation,
            repo: repo.to_owned(),
            commit_cid: commit_cid.clone(),
            path: path.map(str::to_owned),
            cause: Box::new(cause),
        }
    }
    pub fn operation(&self) -> &'static str {
        self.operation
    }
    pub fn repo(&self) -> &str {
        &self.repo
    }
    pub fn commit_cid(&self) -> &Cid {
        &self.commit_cid
    }
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }
    pub fn cause(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
        self.cause.as_ref()
    }
}
impl std::fmt::Display for HookFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} {} {:?}: {}",
            self.operation,
            self.repo,
            self.commit_cid.as_str(),
            self.path,
            self.cause
        )
    }
}
impl std::error::Error for HookFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause.as_ref())
    }
}

#[derive(Debug)]
pub struct HookOutcome {
    identity: String,
    result: Result<(), HookFailure>,
}
impl HookOutcome {
    pub fn identity(&self) -> &str {
        &self.identity
    }
    pub fn result(&self) -> Result<(), &HookFailure> {
        self.result.as_ref().map(|_| ())
    }
}

#[derive(Debug)]
pub struct CompositeHookFailure(pub Vec<HookOutcome>);
impl std::fmt::Display for CompositeHookFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "composite hook failures: {:?}", self.0)
    }
}
impl std::error::Error for CompositeHookFailure {}

#[derive(Debug)]
pub struct RepositoryPublicationOutcome {
    sealed: SealedCommitIdentity,
    event: CommitEvent,
    results: Vec<RepoWriteResult>,
    hooks: Vec<HookOutcome>,
}
impl RepositoryPublicationOutcome {
    pub fn sealed(&self) -> &SealedCommitIdentity {
        &self.sealed
    }
    pub fn event(&self) -> &CommitEvent {
        &self.event
    }
    pub fn results(&self) -> &[RepoWriteResult] {
        &self.results
    }
    pub fn hooks(&self) -> &[HookOutcome] {
        &self.hooks
    }
    pub fn into_parts(
        self,
    ) -> (
        SealedCommitIdentity,
        CommitEvent,
        Vec<RepoWriteResult>,
        Vec<HookOutcome>,
    ) {
        (self.sealed, self.event, self.results, self.hooks)
    }
}

impl<S: BlockStore> CommitManager<S> {
    pub fn publish(
        &mut self,
        candidate: VerifiedRepositoryMutationCandidate,
        hook: Option<&mut dyn CommitHook>,
    ) -> Result<RepositoryPublicationOutcome, MutationError> {
        let event = candidate.event.clone();
        let results = candidate.results.clone();
        let publication = candidate.into_publication();
        for (cid, bytes) in publication.staged_blocks() {
            self.store
                .write_block(cid.clone(), bytes.clone())
                .map_err(|cause| MutationError::Store {
                    operation: "publish staged block",
                    cid: cid.clone(),
                    cause: Box::new(cause),
                })?;
        }
        let sealed = self.adopt_published(&publication)?;
        let hooks = match hook {
            Some(hook) => hook.outcomes(&self.did, &event, &self.store),
            None => Vec::new(),
        };
        Ok(RepositoryPublicationOutcome {
            sealed,
            event,
            results,
            hooks,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::next_receipt;
    use crate::mutation::MutationError;
    use std::error::Error;

    #[test]
    fn commit_receipt_failure_names_condition() {
        let empty = [];
        let mut iter = empty.iter();
        let err = next_receipt(&mut iter).expect_err("empty receipts must fail");
        assert!(err.source().is_none());
        assert!(matches!(
            err,
            MutationError::PublishFailed {
                condition: "write validation receipt",
                source: None,
            }
        ));
    }
}
