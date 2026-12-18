//! PDS application state。commit 管理と署名をまとめ、
//! record 書き込みの窓口を提供する。

use crate::context::ServerFailure;
use std::any::{Any, TypeId};

use crate::context::{
    ApplyWritesInput, ApplyWritesOutput, CreateAccountOpOutput, CreateAccountParams,
    CreateRecordOutput, PdsContext, PdsContextError, RecordProofOutcome,
    RepositoryOperationFailure, SessionIdentifier, SessionPair, SyncGetRecordInput,
    UploadBlobOutput,
};
use neco_atproto_core::{AtIdentifier, Cid, Did, Handle, Nsid, RecordKey, Tid};
use neco_atproto_repo::blockstore::BlockStore;
use neco_atproto_repo::commit_manager::{
    CommitHook, CommitManager, RecordSchemaValidator, ValidateMode,
};
use neco_atproto_repo::commit_sign::CommitSigner;
use neco_atproto_repo::mst::MstWalker;
use neco_atproto_repo::mutation::{MutationError, RepoWrite};
use neco_atproto_repo::record::RecordLocator;
use neco_atproto_repo::DagCborMstDecoder;
use necoherence::exact_json::JsonValue;

use crate::dag_cbor::{decode_record, encode_record};

pub struct PdsState<S: BlockStore> {
    commit_manager: CommitManager<S>,
    signer: Box<dyn CommitSigner + Send + Sync>,
    commit_hook: Option<Box<dyn CommitHook>>,
}

impl<S: BlockStore> PdsState<S> {
    pub fn new(
        commit_manager: CommitManager<S>,
        signer: Box<dyn CommitSigner + Send + Sync>,
    ) -> Self {
        Self {
            commit_manager,
            signer,
            commit_hook: None,
        }
    }

    /// `CommitHook` を設定して返す builder パターン。
    pub fn with_commit_hook(mut self, hook: Box<dyn CommitHook>) -> Self {
        self.commit_hook = Some(hook);
        self
    }

    /// `CommitHook` を差し替える。
    pub fn set_commit_hook(&mut self, hook: Box<dyn CommitHook>) {
        self.commit_hook = Some(hook);
    }

    pub fn next_tid(&self) -> Result<Tid, MutationError> {
        let previous = self.commit_manager.head().map(|(_, commit)| commit.rev());
        let observed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|cause| MutationError::PublishFailed {
                condition: "system time before Unix epoch",
                source: Some(Box::new(cause)),
            })?;
        let micros =
            u64::try_from(observed.as_micros()).map_err(|cause| MutationError::PublishFailed {
                condition: "revision timestamp overflow",
                source: Some(Box::new(cause)),
            })?;
        Tid::next(previous, micros, 0).map_err(|error| {
            MutationError::CommitInitFailed(neco_atproto_repo::CommitInitError::InvalidRev(error))
        })
    }

    /// Applies one verified repository mutation candidate and publishes its blocks and head.
    pub fn apply_writes_batch(
        &mut self,
        writes: Vec<RepoWrite>,
        swap_commit: Option<Cid>,
        validate_mode: ValidateMode,
        validator: Option<&dyn RecordSchemaValidator>,
        record_blocks: &[(Cid, Vec<u8>)],
    ) -> Result<neco_atproto_repo::commit_manager::RepositoryPublicationOutcome, MutationError>
    {
        let revision = self.next_tid()?;
        let candidate = self.commit_manager.apply_batch_with_record_blocks(
            writes,
            swap_commit,
            validate_mode,
            validator,
            self.signer.as_ref(),
            record_blocks,
            &revision,
        )?;
        match self.commit_hook.as_mut() {
            Some(hook) => self.commit_manager.publish(candidate, Some(hook.as_mut())),
            None => self.commit_manager.publish(candidate, None),
        }
    }

    pub fn commit_manager(&self) -> &CommitManager<S> {
        &self.commit_manager
    }

    pub fn commit_manager_mut(&mut self) -> &mut CommitManager<S> {
        &mut self.commit_manager
    }

    pub fn restore_commit_manager(&mut self, snapshot: CommitManager<S>) {
        self.commit_manager = snapshot;
    }
}

pub fn mutation_err_to_pds(error: MutationError) -> PdsContextError {
    let (invalid_request, condition, subject) = match &error {
        MutationError::RecordMissing => return PdsContextError::NotFound,
        MutationError::RecordAlreadyExists => (true, "record already exists", None),
        MutationError::MissingRecordCid => (true, "record CID is required", None),
        MutationError::RecordBlockCidMismatch(cid) => {
            (true, "record block CID differs", Some(cid.as_str()))
        }
        MutationError::EmptyBatch => (true, "writes must contain a mutation", None),
        MutationError::ForeignRepository { actual, .. } => (
            true,
            "repository differs from authorized repository",
            Some(actual.as_str()),
        ),
        MutationError::InvalidRepositoryPath(cause) => (
            true,
            "repository path is invalid",
            Some(cause.input.as_str()),
        ),
        MutationError::RecordAdmission { path, .. } => {
            (true, "record admission failed", Some(path.as_str()))
        }
        MutationError::UnknownRecordSchema(collection) => {
            (true, "record schema is unknown", Some(collection.as_str()))
        }
        MutationError::RecordValidationRejected { collection, .. } => {
            (true, "record validation failed", Some(collection.as_str()))
        }
        MutationError::InvalidSwap { .. } => (true, "record swap differs", None),
        MutationError::InvalidSwapCommit { .. } => (true, "commit swap differs", None),
        MutationError::MissingRecordBlock(_) => (false, "record block is absent", None),
        MutationError::CidComputeFailed(_) => (false, "CID computation failed", None),
        MutationError::MstFailed(_) => (false, "MST mutation failed", None),
        MutationError::SignFailed(_) => (false, "repository signing failed", None),
        MutationError::CommitInitFailed(_) => (false, "commit initialization failed", None),
        MutationError::RevisionNotIncreasing { .. } => {
            (false, "repository revision must increase", None)
        }
        MutationError::PublishFailed { .. } => (false, "repository publication failed", None),
        MutationError::Store { .. } => (false, "repository storage failed", None),
    };
    let mut failure = ServerFailure::new("mutation_err_to_pds", condition);
    if let Some(subject) = subject {
        failure = failure.with_subject(subject);
    }
    let failure = failure.with_source(error);
    if invalid_request {
        PdsContextError::InvalidRequest(failure)
    } else {
        PdsContextError::Internal(failure)
    }
}

impl<S> PdsContext for PdsState<S>
where
    S: BlockStore + Send + Sync + 'static,
{
    fn apply_writes_typed(
        &mut self,
        _input: ApplyWritesInput,
    ) -> Result<ApplyWritesOutput, RepositoryOperationFailure> {
        Err(RepositoryOperationFailure::StorageFailed)
    }

    fn sync_get_record_typed(
        &self,
        _input: &SyncGetRecordInput,
    ) -> Result<(Vec<u8>, RecordProofOutcome), RepositoryOperationFailure> {
        Err(RepositoryOperationFailure::RepoNotFound)
    }

    fn create_record(
        &mut self,
        repo: &Did,
        collection: &str,
        rkey: Option<&str>,
        record: &JsonValue,
        validate_mode: ValidateMode,
        validator: Option<&dyn RecordSchemaValidator>,
    ) -> Result<CreateRecordOutput, PdsContextError> {
        let at_id = AtIdentifier::new(repo.as_str()).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("create_record", "invalid DID")
                    .with_subject(repo.as_str())
                    .with_source(cause),
            )
        })?;
        let nsid = Nsid::new(collection).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("create_record", "invalid collection NSID")
                    .with_subject(collection.to_string())
                    .with_source(cause),
            )
        })?;
        let rkey_parsed = match rkey {
            Some(k) => RecordKey::new(k).map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("create_record", "invalid record key")
                        .with_subject(k.to_string())
                        .with_source(cause),
                )
            })?,
            None => RecordKey::new(self.next_tid().map_err(mutation_err_to_pds)?.as_str())
                .map_err(|cause| {
                    PdsContextError::Internal(
                        ServerFailure::new("create_record", "failed to generate TID")
                            .with_source(cause),
                    )
                })?,
        };

        let (bytes, cid) = encode_record(record).map_err(|e| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("create_record", "DAG-CBOR encode failed").with_source(e),
            )
        })?;

        let locator = RecordLocator::new(
            neco_atproto_core::Did::new(at_id.as_str()).map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("create_record", "repository DID is invalid")
                        .with_subject(cause.input())
                        .with_source(cause),
                )
            })?,
            nsid,
            rkey_parsed,
        );
        let write = RepoWrite::create(locator.clone(), cid.clone(), None);
        self.apply_writes_batch(
            vec![write],
            None,
            validate_mode,
            validator,
            &[(cid.clone(), bytes)],
        )
        .map_err(mutation_err_to_pds)?;

        Ok(CreateRecordOutput {
            uri: locator.at_uri().as_str().to_owned(),
            cid,
        })
    }

    fn get_record(
        &self,
        _repo: &Did,
        collection: &str,
        rkey: &str,
    ) -> Result<JsonValue, PdsContextError> {
        let nsid = Nsid::new(collection).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("get_record", "invalid collection NSID")
                    .with_subject(collection.to_string())
                    .with_source(cause),
            )
        })?;
        let rkey_parsed = RecordKey::new(rkey).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("get_record", "invalid record key")
                    .with_subject(rkey.to_string())
                    .with_source(cause),
            )
        })?;

        let (_, commit) = self
            .commit_manager()
            .head()
            .ok_or(PdsContextError::NotFound)?;

        let mst_key = format!("{}/{}", nsid.as_str(), rkey_parsed.as_str());
        let walker = MstWalker::new(self.commit_manager().store(), &DagCborMstDecoder);
        let record_cid = walker
            .find(commit.data(), &mst_key)
            .map_err(|e| {
                PdsContextError::Internal(
                    ServerFailure::new("get_record", "MST traversal failed").with_source(e),
                )
            })?
            .ok_or(PdsContextError::NotFound)?;

        let bytes = self
            .commit_manager()
            .store()
            .read_block(&record_cid)
            .map_err(|e| {
                PdsContextError::Internal(
                    ServerFailure::new("get_record", "failed to read record block").with_source(e),
                )
            })?
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new(
                    "get_record",
                    "record block missing from store",
                ))
            })?;

        let value = decode_record(&bytes).map_err(|e| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("get_record", "DAG-CBOR decode failed").with_source(e),
            )
        })?;

        Ok(JsonValue::Obj(vec![
            ("cid".into(), JsonValue::Str(record_cid.as_str().to_owned())),
            ("value".into(), value),
        ]))
    }

    fn put_record(
        &mut self,
        repo: &Did,
        collection: &str,
        rkey: &str,
        record: &JsonValue,
        validate_mode: ValidateMode,
        validator: Option<&dyn RecordSchemaValidator>,
    ) -> Result<CreateRecordOutput, PdsContextError> {
        let at_id = AtIdentifier::new(repo.as_str()).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("put_record", "invalid DID")
                    .with_subject(repo.as_str())
                    .with_source(cause),
            )
        })?;
        let nsid = Nsid::new(collection).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("put_record", "invalid collection NSID")
                    .with_subject(collection.to_string())
                    .with_source(cause),
            )
        })?;
        let rkey_parsed = RecordKey::new(rkey).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("put_record", "invalid record key")
                    .with_subject(rkey.to_string())
                    .with_source(cause),
            )
        })?;

        let (bytes, cid) = encode_record(record).map_err(|e| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("put_record", "DAG-CBOR encode failed").with_source(e),
            )
        })?;

        let locator = RecordLocator::new(
            neco_atproto_core::Did::new(at_id.as_str()).map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("put_record", "repository DID is invalid")
                        .with_subject(cause.input())
                        .with_source(cause),
                )
            })?,
            nsid,
            rkey_parsed,
        );
        let write = RepoWrite::put(
            locator.clone(),
            cid.clone(),
            neco_atproto_repo::mutation::RecordCas::Any,
            None,
        );
        self.apply_writes_batch(
            vec![write],
            None,
            validate_mode,
            validator,
            &[(cid.clone(), bytes)],
        )
        .map_err(mutation_err_to_pds)?;

        Ok(CreateRecordOutput {
            uri: locator.at_uri().as_str().to_owned(),
            cid,
        })
    }

    fn delete_record(
        &mut self,
        repo: &Did,
        collection: &str,
        rkey: &str,
    ) -> Result<(), PdsContextError> {
        let at_id = AtIdentifier::new(repo.as_str()).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("delete_record", "invalid DID")
                    .with_subject(repo.as_str())
                    .with_source(cause),
            )
        })?;
        let nsid = Nsid::new(collection).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("delete_record", "invalid collection NSID")
                    .with_subject(collection.to_string())
                    .with_source(cause),
            )
        })?;
        let rkey_parsed = RecordKey::new(rkey).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("delete_record", "invalid record key")
                    .with_subject(rkey.to_string())
                    .with_source(cause),
            )
        })?;

        let locator = RecordLocator::new(
            neco_atproto_core::Did::new(at_id.as_str()).map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("delete_record", "repository DID is invalid")
                        .with_subject(cause.input())
                        .with_source(cause),
                )
            })?,
            nsid,
            rkey_parsed,
        );
        let write = RepoWrite::delete(locator, neco_atproto_repo::mutation::RecordCas::Any, None);
        self.apply_writes_batch(vec![write], None, ValidateMode::Unset, None, &[])
            .map_err(mutation_err_to_pds)?;

        Ok(())
    }

    fn list_records(
        &self,
        _repo: &Did,
        collection: &str,
        limit: Option<usize>,
        cursor: Option<&str>,
        reverse: bool,
    ) -> Result<JsonValue, PdsContextError> {
        const DEFAULT_LIMIT: usize = 50;
        const MAX_LIMIT: usize = 100;

        let nsid = Nsid::new(collection).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("list_records", "invalid collection NSID")
                    .with_subject(collection.to_string())
                    .with_source(cause),
            )
        })?;

        let effective_limit = limit.map(|l| l.min(MAX_LIMIT)).unwrap_or(DEFAULT_LIMIT);

        let (_, commit) = self
            .commit_manager()
            .head()
            .ok_or(PdsContextError::NotFound)?;

        let prefix = format!("{}/", nsid.as_str());
        let cursor_key = cursor.map(|rk| format!("{}{}", prefix, rk));

        let walker = MstWalker::new(self.commit_manager().store(), &DagCborMstDecoder);
        let mut entries = walker
            .list_by_prefix(
                commit.data(),
                &prefix,
                cursor_key.as_deref(),
                Some(effective_limit + 1),
            )
            .map_err(|e| {
                PdsContextError::Internal(
                    ServerFailure::new("list_records", "MST prefix scan failed").with_source(e),
                )
            })?;

        if reverse {
            entries.reverse();
        }

        let has_more = entries.len() > effective_limit;
        if has_more {
            entries.truncate(effective_limit);
        }

        let did = self.commit_manager().did();
        let mut records = Vec::with_capacity(entries.len());
        let mut next_cursor: Option<String> = None;

        for (key, cid) in &entries {
            let rkey_part = key.strip_prefix(&prefix).unwrap_or(key.as_str());

            let bytes = self
                .commit_manager()
                .store()
                .read_block(cid)
                .map_err(|e| {
                    PdsContextError::Internal(
                        ServerFailure::new("list_records", "failed to read record block")
                            .with_source(e),
                    )
                })?
                .ok_or_else(|| {
                    PdsContextError::Internal(ServerFailure::new(
                        "list_records",
                        "record block missing from store",
                    ))
                })?;

            let value = decode_record(&bytes).map_err(|e| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("list_records", "DAG-CBOR decode failed").with_source(e),
                )
            })?;

            records.push(JsonValue::Obj(vec![
                (
                    "uri".into(),
                    JsonValue::Str(format!("at://{}/{}/{}", did, nsid.as_str(), rkey_part)),
                ),
                ("cid".into(), JsonValue::Str(cid.as_str().to_owned())),
                ("value".into(), value),
            ]));

            next_cursor = Some(rkey_part.to_owned());
        }

        let mut result_fields = vec![("records".into(), JsonValue::Arr(records))];
        if has_more {
            if let Some(cur) = next_cursor {
                result_fields.push(("cursor".into(), JsonValue::Str(cur)));
            }
        }

        Ok(JsonValue::Obj(result_fields))
    }

    fn upload_blob_typed(
        &mut self,
        _data: &[u8],
        _mime: &str,
    ) -> Result<UploadBlobOutput, PdsContextError> {
        Err(PdsContextError::Unavailable(ServerFailure::new(
            "upload_blob_typed",
            "upload_blob is not available in PdsState",
        )))
    }

    fn get_blob_typed(&self, _cid: &Cid) -> Result<Vec<u8>, PdsContextError> {
        Err(PdsContextError::Unavailable(ServerFailure::new(
            "get_blob_typed",
            "get_blob is not available in PdsState",
        )))
    }

    fn resolve_handle_typed(&self, _handle: &Handle) -> Result<Did, PdsContextError> {
        Err(PdsContextError::Unavailable(ServerFailure::new(
            "resolve_handle_typed",
            "resolve_handle is not available in PdsState",
        )))
    }

    fn create_account_op(
        &mut self,
        _params: CreateAccountParams<'_>,
    ) -> Result<CreateAccountOpOutput, PdsContextError> {
        Err(PdsContextError::Unavailable(ServerFailure::new(
            "create_account_op",
            "create_account_op is not available in PdsState",
        )))
    }

    fn issue_session_pair_typed(
        &mut self,
        _identifier: SessionIdentifier<'_>,
    ) -> Result<SessionPair, PdsContextError> {
        Err(PdsContextError::Unavailable(ServerFailure::new(
            "issue_session_pair_typed",
            "issue_session_pair is not available in PdsState",
        )))
    }

    fn refresh_session_pair(
        &mut self,
        _refresh_token: &str,
    ) -> Result<SessionPair, PdsContextError> {
        Err(PdsContextError::Unavailable(ServerFailure::new(
            "refresh_session_pair",
            "refresh_session_pair is not available in PdsState",
        )))
    }

    fn delete_session(&mut self, _refresh_token: &str) -> Result<(), PdsContextError> {
        Err(PdsContextError::Unavailable(ServerFailure::new(
            "delete_session",
            "delete_session is not available in PdsState",
        )))
    }

    fn get_session(&self, _access_token: &str) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Unavailable(ServerFailure::new(
            "get_session",
            "get_session is not available in PdsState",
        )))
    }

    fn describe_server(&self, _input: &JsonValue) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Unavailable(ServerFailure::new(
            "describe_server",
            "describe_server is not available in PdsState",
        )))
    }

    fn describe_repo_typed(&self, _repo: &str) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Unavailable(ServerFailure::new(
            "describe_repo_typed",
            "describe_repo is not available in PdsState",
        )))
    }

    fn get_repo_typed(&self, _did: &Did) -> Result<Vec<u8>, PdsContextError> {
        Err(PdsContextError::Unavailable(ServerFailure::new(
            "get_repo_typed",
            "get_repo is not available in PdsState",
        )))
    }

    fn verify_invite_code(&self, _code: Option<&str>) -> Result<(), PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "verify_invite_code",
            "invite code verification is not configured",
        )))
    }

    fn extension(&self, _type_id: TypeId) -> Option<&(dyn Any + Send + Sync)> {
        None
    }

    fn extension_mut(&mut self, _type_id: TypeId) -> Option<&mut (dyn Any + Send + Sync)> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dag_cbor::encode_record;
    use neco_atproto_core::{AtIdentifier, Nsid, RecordKey};
    use neco_atproto_repo::blockstore::MemoryBlockStore;
    use neco_atproto_repo::commit_manager::CompositeCommitHook;
    use neco_atproto_repo::commit_manager::RepoOp;
    use neco_atproto_repo::commit_sign::CommitSigner;
    use neco_atproto_repo::mutation::RepoWrite;
    use neco_atproto_repo::record::RecordLocator;
    use neco_atproto_repo::CommitEvent;
    use std::sync::{Arc, Mutex};

    struct FakeSigner;

    impl CommitSigner for FakeSigner {
        fn sign(
            &self,
            _unsigned_commit: &neco_atproto_repo::VerifiedUnsignedCommit,
        ) -> Result<[u8; 64], neco_atproto_repo::commit_sign::CommitSignError> {
            Ok([0xDE; 64])
        }

        fn sign_prehash(
            &self,
            _prehash: [u8; 32],
        ) -> Result<[u8; 64], neco_atproto_repo::commit_sign::CommitSignError> {
            Ok([0xDE; 64])
        }
    }

    /// on_commit の呼び出しを記録する MockHook。
    #[derive(Default)]
    struct MockHookInner {
        events: Vec<(String, Vec<RepoOp>)>,
    }

    struct MockHook {
        inner: Arc<Mutex<MockHookInner>>,
    }

    impl MockHook {
        fn new() -> (Self, Arc<Mutex<MockHookInner>>) {
            let inner = Arc::new(Mutex::new(MockHookInner::default()));
            (
                Self {
                    inner: inner.clone(),
                },
                inner,
            )
        }
    }

    impl CommitHook for MockHook {
        fn identity(&self) -> &str {
            "mock"
        }
        fn on_commit(
            &mut self,
            repo: &str,
            event: &CommitEvent,
            _store: &dyn BlockStore,
        ) -> Result<(), neco_atproto_repo::commit_manager::HookFailure> {
            let mut inner = self.inner.lock().unwrap();
            inner.events.push((repo.to_string(), event.ops.clone()));
            Ok(())
        }
    }

    fn make_state(hook: MockHook) -> PdsState<MemoryBlockStore> {
        let store = MemoryBlockStore::new();
        let cm = CommitManager::new(store, "did:plc:test", None);
        PdsState::new(cm, Box::new(FakeSigner)).with_commit_hook(Box::new(hook))
    }

    /// `$type` を持つ最小レコードを DAG-CBOR で保存し、CID を返す。
    fn write_empty_record(state: &mut PdsState<MemoryBlockStore>) -> neco_atproto_core::Cid {
        let (bytes, cid) = encode_record(&necoherence::exact_json::JsonValue::Obj(vec![(
            "$type".into(),
            necoherence::exact_json::JsonValue::Str("app.bsky.feed.post".into()),
        )]))
        .unwrap();
        state
            .commit_manager_mut()
            .store_mut()
            .write_block(cid.clone(), bytes)
            .unwrap();
        cid
    }

    fn at_id() -> AtIdentifier {
        AtIdentifier::new("did:plc:test").unwrap()
    }

    #[test]
    fn commit_hook_receives_create_event() {
        let (hook, records) = MockHook::new();
        let mut state = make_state(hook);
        let cid = write_empty_record(&mut state);

        let locator = RecordLocator::new(
            neco_atproto_core::Did::new(at_id().as_str()).unwrap(),
            Nsid::new("app.bsky.feed.post").unwrap(),
            RecordKey::new("abc123").unwrap(),
        );
        let write = RepoWrite::create(locator, cid, None);
        state
            .apply_writes_batch(vec![write], None, ValidateMode::Disabled, None, &[])
            .unwrap();

        let inner = records.lock().unwrap();
        assert_eq!(inner.events.len(), 1);
        assert_eq!(inner.events[0].0, "did:plc:test");
        assert_eq!(inner.events[0].1.len(), 1);
        assert!(matches!(
            &inner.events[0].1[0],
            RepoOp::Create { path, .. } if path == "app.bsky.feed.post/abc123"
        ));
    }

    #[test]
    fn commit_hook_receives_delete_event() {
        let (hook, records) = MockHook::new();
        let mut state = make_state(hook);
        let cid = write_empty_record(&mut state);

        let locator = RecordLocator::new(
            neco_atproto_core::Did::new(at_id().as_str()).unwrap(),
            Nsid::new("app.bsky.feed.post").unwrap(),
            RecordKey::new("del1").unwrap(),
        );

        let write = RepoWrite::create(locator.clone(), cid, None);
        state
            .apply_writes_batch(vec![write], None, ValidateMode::Disabled, None, &[])
            .unwrap();

        let write = RepoWrite::delete(locator, neco_atproto_repo::mutation::RecordCas::Any, None);
        state
            .apply_writes_batch(vec![write], None, ValidateMode::Disabled, None, &[])
            .unwrap();

        let inner = records.lock().unwrap();
        assert_eq!(inner.events.len(), 2);
        assert!(matches!(
            &inner.events[1].1[0],
            RepoOp::Delete { path, .. } if path == "app.bsky.feed.post/del1"
        ));
    }

    /// CompositeCommitHook が登録順を保ったまま全 hook に転送する。
    #[test]
    fn composite_hook_calls_all_in_registration_order() {
        let order: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));

        struct OrderedHook {
            label: &'static str,
            order: Arc<Mutex<Vec<&'static str>>>,
        }
        impl CommitHook for OrderedHook {
            fn identity(&self) -> &str {
                self.label
            }
            fn on_commit(
                &mut self,
                _repo: &str,
                _event: &CommitEvent,
                _store: &dyn BlockStore,
            ) -> Result<(), neco_atproto_repo::commit_manager::HookFailure> {
                self.order.lock().unwrap().push(self.label);
                Ok(())
            }
        }

        let mut composite = CompositeCommitHook::new();
        composite.push(Box::new(OrderedHook {
            label: "datum",
            order: order.clone(),
        }));
        composite.push(Box::new(OrderedHook {
            label: "subscribe_repos",
            order: order.clone(),
        }));
        composite.push(Box::new(OrderedHook {
            label: "lexicon_plugin",
            order: order.clone(),
        }));
        assert_eq!(composite.len(), 3);

        let store = MemoryBlockStore::new();
        let cm = CommitManager::new(store, "did:plc:test", None);
        let mut state =
            PdsState::new(cm, Box::new(FakeSigner)).with_commit_hook(Box::new(composite));

        let cid = write_empty_record(&mut state);
        let locator = RecordLocator::new(
            neco_atproto_core::Did::new(at_id().as_str()).unwrap(),
            Nsid::new("app.bsky.feed.post").unwrap(),
            RecordKey::new("ord1").unwrap(),
        );
        state
            .apply_writes_batch(
                vec![RepoWrite::create(locator, cid, None)],
                None,
                ValidateMode::Disabled,
                None,
                &[],
            )
            .unwrap();

        let recorded = order.lock().unwrap();
        assert_eq!(
            *recorded,
            vec!["datum", "subscribe_repos", "lexicon_plugin"],
            "hooks must fire in registration order"
        );
    }

    #[test]
    fn composite_hook_with_zero_hooks_is_noop() {
        let composite = CompositeCommitHook::new();
        assert!(composite.is_empty());
        assert_eq!(composite.len(), 0);
        let store = MemoryBlockStore::new();
        let cm = CommitManager::new(store, "did:plc:test", None);
        let mut state =
            PdsState::new(cm, Box::new(FakeSigner)).with_commit_hook(Box::new(composite));
        let cid = write_empty_record(&mut state);
        let locator = RecordLocator::new(
            neco_atproto_core::Did::new(at_id().as_str()).unwrap(),
            Nsid::new("app.bsky.feed.post").unwrap(),
            RecordKey::new("empty1").unwrap(),
        );
        let event = state
            .apply_writes_batch(
                vec![RepoWrite::create(locator, cid, None)],
                None,
                ValidateMode::Disabled,
                None,
                &[],
            )
            .unwrap();
        assert_eq!(event.event().ops.len(), 1);
    }

    #[test]
    fn no_hook_still_works() {
        let store = MemoryBlockStore::new();
        let cm = CommitManager::new(store, "did:plc:test", None);
        let mut state = PdsState::new(cm, Box::new(FakeSigner));

        let (bytes, cid) = encode_record(&necoherence::exact_json::JsonValue::Obj(vec![(
            "$type".into(),
            necoherence::exact_json::JsonValue::Str("app.bsky.feed.post".into()),
        )]))
        .unwrap();
        state
            .commit_manager_mut()
            .store_mut()
            .write_block(cid.clone(), bytes)
            .unwrap();

        let locator = RecordLocator::new(
            neco_atproto_core::Did::new(at_id().as_str()).unwrap(),
            Nsid::new("app.bsky.feed.post").unwrap(),
            RecordKey::new("nohook1").unwrap(),
        );
        let write = RepoWrite::create(locator, cid, None);
        let event = state
            .apply_writes_batch(vec![write], None, ValidateMode::Disabled, None, &[])
            .unwrap();
        assert_eq!(event.event().ops.len(), 1);
    }

    #[test]
    fn pds_state_invite_verification_fails_closed() {
        let store = MemoryBlockStore::new();
        let cm = CommitManager::new(store, "did:plc:test", None);
        let state = PdsState::new(cm, Box::new(FakeSigner));
        let err = state
            .verify_invite_code(Some("code-1"))
            .expect_err("PdsState verify_invite_code must fail closed");
        assert!(matches!(err, PdsContextError::Internal(_)));
    }
}
