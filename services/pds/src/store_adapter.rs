use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::persistent_state::{
    reject_symlink_dir, PersistenceFailure, PersistentStateStore, SharedBlockStore,
};
use crate::redb_store::RedbMetadataStore;
use crate::repository_store::RepositoryStore;
#[cfg(test)]
use crate::storage_ports::{BlobWrite, PdsMetadataWrite};
use crate::write_transaction::{
    Decision, Operation, Outcome, TransactionFailure, TransactionTarget, TransactionView,
};

#[derive(Clone)]
pub struct PdsStoreAdapter {
    persistent: Arc<Mutex<PersistentStateStore>>,
    repo_blocks_dir: Option<PathBuf>,
    #[cfg(test)]
    pub(crate) fail_next_event_commit: Arc<std::sync::atomic::AtomicBool>,
}

impl PdsStoreAdapter {
    pub fn new() -> Result<Self, PersistenceFailure> {
        Ok(Self {
            persistent: Arc::new(Mutex::new(PersistentStateStore::in_memory()?)),
            repo_blocks_dir: None,
            #[cfg(test)]
            fail_next_event_commit: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    pub fn open(directory: impl AsRef<Path>) -> Result<Self, PersistenceFailure> {
        let directory = directory.as_ref();
        fs::create_dir_all(directory).map_err(|err| {
            PersistenceFailure::io_with_source(
                "create storage directory",
                directory.display().to_string(),
                err,
            )
        })?;
        reject_symlink_dir(directory)?;
        let redb = Arc::new(
            RedbMetadataStore::open_for_migration(directory)
                .map_err(PersistenceFailure::from_storage)?,
        );
        let persistent = PersistentStateStore::open_from_redb(directory, redb)?;
        let blobs_read = Arc::clone(persistent.blobs_read());
        let adapter = Self {
            persistent: Arc::new(Mutex::new(persistent)),
            repo_blocks_dir: Some(directory.join("repository-blocks")),
            #[cfg(test)]
            fail_next_event_commit: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        let _ = crate::migration::migrate_adapter(
            &adapter,
            &directory.join("events"),
            crate::migration::MIGRATION_CHUNK_LEN,
            crate::migration::StopAt::None,
        )
        .map_err(crate::migration::into_persistence_failure)?;
        let _ = adapter
            .transact(
                Operation::EventGeneration,
                TransactionTarget::StoreMeta,
                |view| crate::write_transaction::decide_event_generation(view, directory),
            )
            .map_err(transaction_failure_to_persistence)?;
        crate::migration::complete_legacy_journals(&adapter, blobs_read.as_ref())
            .map_err(crate::migration::into_persistence_failure)?;
        Ok(adapter)
    }

    #[cfg(test)]
    pub(crate) fn from_parts(
        metadata: Arc<dyn PdsMetadataWrite>,
        blobs: Arc<dyn BlobWrite>,
        blocks: SharedBlockStore,
    ) -> Result<Self, PersistenceFailure> {
        let persistent = PersistentStateStore::from_parts(metadata, blobs, blocks)?;
        Ok(Self {
            persistent: Arc::new(Mutex::new(persistent)),
            repo_blocks_dir: None,
            #[cfg(test)]
            fail_next_event_commit: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    pub fn repository(&self) -> RepositoryStore<'_> {
        RepositoryStore::new(self)
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub(crate) fn persistent_clone(&self) -> Result<PersistentStateStore, PersistenceFailure> {
        Ok(self.lock()?.clone())
    }

    pub(crate) fn blobs_read(
        &self,
    ) -> Result<Arc<dyn crate::storage_ports::BlobRead>, PersistenceFailure> {
        Ok(Arc::clone(self.lock()?.blobs_read()))
    }

    pub(crate) fn put_blob_file(&self, cid: &str, data: &[u8]) -> Result<(), PersistenceFailure> {
        self.put_blob(cid, data)
    }

    pub fn repository_blocks_directory(&self) -> Option<&Path> {
        self.repo_blocks_dir.as_deref()
    }

    pub(crate) fn shared_blocks(&self) -> Result<SharedBlockStore, PersistenceFailure> {
        Ok(self.lock()?.shared_blocks().clone())
    }

    pub(crate) fn metadata_store(
        &self,
    ) -> Result<Arc<dyn crate::storage_ports::PdsMetadataRead>, PersistenceFailure> {
        Ok(Arc::clone(self.lock()?.metadata()))
    }

    pub(crate) fn write_blocks(
        &self,
        blocks: &std::collections::BTreeMap<String, crate::persistent_state::StoredBlock>,
    ) -> Result<(), PersistenceFailure> {
        let persistent = self.lock()?;
        for (cid, block) in blocks {
            persistent.write_block(cid, block)?;
        }
        Ok(())
    }

    pub(crate) fn pending_plc_genesis(
        &self,
        handle: &str,
    ) -> Result<Option<crate::persistent_state::PendingPlcGenesis>, PersistenceFailure> {
        self.lock()?.get_pending_plc_genesis(handle)
    }

    pub(crate) fn all_pending_plc_geneses(
        &self,
    ) -> Result<Vec<crate::persistent_state::PendingPlcGenesis>, PersistenceFailure> {
        self.lock()?.all_pending_plc_geneses()
    }

    pub fn get_account_by_did(&self, did: &str) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        self.lock()?.get_account(did)
    }

    pub fn all_accounts(&self) -> Result<Vec<Vec<u8>>, PersistenceFailure> {
        Ok(self
            .lock()?
            .all_accounts()?
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect())
    }

    pub fn resolve_handle(&self, handle: &str) -> Result<Vec<String>, PersistenceFailure> {
        Ok(self.lock()?.resolve_handle(handle)?.into_iter().collect())
    }

    pub fn get_session(&self, token_hash: &str) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        self.lock()?.get_session(token_hash)
    }

    pub(crate) fn put_blob(&self, cid: &str, data: &[u8]) -> Result<(), PersistenceFailure> {
        self.lock()?.put_blob(cid, data)
    }

    pub(crate) fn put_blob_with_mime(
        &self,
        cid: &str,
        data: &[u8],
        mime: &str,
    ) -> Result<(), PersistenceFailure> {
        self.put_blob_file(cid, data)?;
        let parsed_cid = neco_atproto_core::Cid::new(cid)
            .map_err(|err| PersistenceFailure::decode_with_source("parse blob cid", cid, err))?;
        let intent = crate::write_transaction::session::BlobRegistrationIntent {
            cid: cid.to_owned(),
            mime: mime.to_owned(),
            size: u64::try_from(data.len())
                .map_err(|err| PersistenceFailure::io_with_source("convert blob size", cid, err))?,
        };
        let _ = self
            .transact(
                Operation::BlobRegistration,
                TransactionTarget::Blob(parsed_cid),
                |view| crate::write_transaction::session::decide_blob_registration(view, &intent),
            )
            .map_err(transaction_failure_to_persistence)?;
        Ok(())
    }

    pub fn get_blob(&self, cid: &str) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        self.lock()?.get_blob(cid)
    }

    pub fn has_blob(&self, cid: &str) -> Result<bool, PersistenceFailure> {
        self.lock()?.has_blob(cid)
    }

    #[cfg(test)]
    pub(crate) fn delete_blob(&self, cid: &str) -> Result<(), PersistenceFailure> {
        self.lock()?.delete_blob(cid)
    }

    pub(crate) fn read<T>(
        &self,
        f: impl FnOnce(&TransactionView<'_>) -> T,
    ) -> Result<T, PersistenceFailure> {
        let persistent = self.lock()?;
        let view = TransactionView::new(
            persistent.metadata_read().as_ref(),
            persistent.block_reader(),
        );
        Ok(f(&view))
    }

    pub(crate) fn transact<A, R, F>(
        &self,
        operation: Operation,
        target: TransactionTarget,
        decide: F,
    ) -> Result<Outcome<A, R>, TransactionFailure>
    where
        F: FnOnce(&TransactionView<'_>) -> Result<Decision<A, R>, PersistenceFailure>,
    {
        let persistent = self.lock().map_err(|source| TransactionFailure::Read {
            operation,
            target: target.clone(),
            source,
        })?;
        let view = TransactionView::new(
            persistent.metadata_read().as_ref(),
            persistent.block_reader(),
        );
        let decision = decide(&view).map_err(|source| TransactionFailure::Read {
            operation,
            target: target.clone(),
            source,
        })?;
        crate::core::pause_at(crate::core::PausePoint::ConfirmationDecided);
        let seq_range = decision.writes.event_seq_range();
        #[cfg(test)]
        if let Some(ref seq_range) = seq_range {
            if self
                .fail_next_event_commit
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(TransactionFailure::CommitEvents {
                    operation,
                    target,
                    seq_range: seq_range.clone(),
                    source: PersistenceFailure::storage(crate::storage_ports::StorageError::new(
                        "apply_batch",
                        crate::storage_ports::TABLE_EVENTS,
                        crate::storage_ports::StorageErrorKind::Database,
                        "injected TABLE_EVENTS commit failure",
                    )),
                });
            }
        }
        if operation == Operation::AccountCreation && !decision.writes.is_empty() {
            crate::core::crash_account_creation_at("before_commit");
        }
        if let Err(err) = persistent
            .metadata_write()
            .apply_batch(decision.writes.ops())
        {
            let source = PersistenceFailure::storage(err);
            return Err(match seq_range {
                Some(seq_range) => TransactionFailure::CommitEvents {
                    operation,
                    target,
                    seq_range,
                    source,
                },
                None => TransactionFailure::Commit {
                    operation,
                    target,
                    source,
                },
            });
        }
        if operation == Operation::AccountCreation && !decision.writes.is_empty() {
            crate::core::crash_account_creation_at("EventStored");
            crate::core::crash_account_creation_at("after_commit");
        }
        Ok(decision.outcome)
    }

    fn lock(&self) -> Result<MutexGuard<'_, PersistentStateStore>, PersistenceFailure> {
        match self.persistent.lock() {
            Ok(guard) => Ok(guard),
            Err(poisoned) => {
                drop(poisoned);
                Err(PersistenceFailure::io(
                    "lock persistent state",
                    "store_adapter",
                    "pds persistent store mutex poisoned",
                ))
            }
        }
    }
}

pub(crate) fn transaction_failure_to_persistence(err: TransactionFailure) -> PersistenceFailure {
    match err {
        TransactionFailure::Read { source, .. }
        | TransactionFailure::Commit { source, .. }
        | TransactionFailure::CommitEvents { source, .. } => source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_plc_stage_rejects_rollback_and_bound_identity_mismatch() {
        use crate::persistent_state::{PendingPlcGenesis, PlcGenesisStage};
        use crate::write_transaction::{
            decide_advance_pending_plc_genesis, decide_put_pending_plc_genesis,
            AdvancePendingPlcGenesisIntent,
        };
        use neco_atproto_identity::plc::PlcOperationBuilder;

        let directory = tempfile::tempdir().expect("data directory");
        let adapter = PdsStoreAdapter::open(directory.path()).expect("adapter");
        let handle = neco_atproto_core::Handle::new("alice.test").expect("handle");
        let rotation = crate::api::PdsSigningKey::from_bytes([0x31; 32]).expect("rotation key");
        let repository = crate::api::PdsSigningKey::from_bytes([0x32; 32]).expect("repository key");
        let repository_did_key = repository.did_key().to_owned();
        let operation = PlcOperationBuilder::new()
            .rotation_key(rotation.did_key())
            .verification_method("atproto", &repository_did_key)
            .handle(&handle)
            .pds_endpoint("https://pds.test")
            .build_genesis()
            .expect("unsigned genesis")
            .sign_genesis(&rotation)
            .expect("PLC genesis");
        let did = operation
            .genesis_did()
            .expect("genesis DID")
            .as_str()
            .to_owned();
        let sig = match operation.raw() {
            necoherence::exact_json::JsonValue::Obj(members) => members
                .iter()
                .find(|(key, _)| key == "sig")
                .and_then(|(_, value)| match value {
                    necoherence::exact_json::JsonValue::Str(text) => Some(text.as_str()),
                    _ => None,
                }),
            _ => None,
        }
        .expect("signature")
        .to_owned();
        let intent_id =
            crate::persistent_state::compute_plc_genesis_intent_id(&operation).expect("intent id");
        let intent = PendingPlcGenesis {
            did,
            handle: "alice.test".to_owned(),
            pds_endpoint: "https://pds.test".to_owned(),
            rotation_did_key: rotation.did_key().to_owned(),
            preparation_identity: "prepared-key".to_owned(),
            repository_did_key: repository_did_key.clone(),
            signature: sig,
            stage: PlcGenesisStage::Prepared,
            bound_key_identity: None,
            email: None,
            password_hash: "hash".to_owned(),
            invite_code: None,
            intent_id,
        };
        adapter
            .transact(
                Operation::PlcGenesis,
                TransactionTarget::Handle(handle.clone()),
                |view| decide_put_pending_plc_genesis(view, &intent),
            )
            .expect("prepared stage");
        let advance = |stage: PlcGenesisStage, bound_key_identity: Option<String>| {
            adapter.transact(
                Operation::PlcGenesis,
                TransactionTarget::Handle(handle.clone()),
                |view| {
                    decide_advance_pending_plc_genesis(
                        view,
                        &AdvancePendingPlcGenesisIntent {
                            handle: "alice.test".to_owned(),
                            stage,
                            bound_key_identity,
                        },
                    )
                },
            )
        };
        advance(PlcGenesisStage::Submitted, None).expect("submitted stage");
        assert!(advance(PlcGenesisStage::Prepared, None).is_err());
        assert!(advance(PlcGenesisStage::KeyBound, None).is_err());
        assert!(advance(PlcGenesisStage::KeyBound, Some("wrong-key".to_owned())).is_err());
        assert_eq!(
            adapter
                .pending_plc_genesis("alice.test")
                .expect("pending read")
                .expect("pending intent")
                .stage,
            PlcGenesisStage::Submitted
        );
        advance(PlcGenesisStage::Observed, None).expect("observed stage");
        let key_identity =
            crate::signing::RepositoryPublicKey::from_did_key_for_state(&repository_did_key)
                .expect("repository public key")
                .identity()
                .expect("identity");
        advance(PlcGenesisStage::KeyBound, Some(key_identity)).expect("bound stage");
    }

    #[test]
    fn pending_plc_genesis_stage_transitions_follow_the_table() {
        use crate::persistent_state::{PendingPlcGenesis, PlcGenesisStage};
        use crate::write_transaction::{
            decide_advance_pending_plc_genesis, decide_put_pending_plc_genesis,
            AdvancePendingPlcGenesisIntent,
        };
        use neco_atproto_identity::plc::PlcOperationBuilder;

        let directory = tempfile::tempdir().expect("data directory");
        let adapter = PdsStoreAdapter::open(directory.path()).expect("adapter");
        let handle = neco_atproto_core::Handle::new("stages.test").expect("handle");
        let rotation = crate::api::PdsSigningKey::from_bytes([0x35; 32]).expect("rotation key");
        let repository = crate::api::PdsSigningKey::from_bytes([0x36; 32]).expect("repository key");
        let repository_did_key = repository.did_key().to_owned();
        let operation = PlcOperationBuilder::new()
            .rotation_key(rotation.did_key())
            .verification_method("atproto", &repository_did_key)
            .handle(&handle)
            .pds_endpoint("https://pds.test")
            .build_genesis()
            .expect("unsigned genesis")
            .sign_genesis(&rotation)
            .expect("PLC genesis");
        let did = operation
            .genesis_did()
            .expect("genesis DID")
            .as_str()
            .to_owned();
        let sig = match operation.raw() {
            necoherence::exact_json::JsonValue::Obj(members) => members
                .iter()
                .find(|(key, _)| key == "sig")
                .and_then(|(_, value)| match value {
                    necoherence::exact_json::JsonValue::Str(text) => Some(text.as_str()),
                    _ => None,
                }),
            _ => None,
        }
        .expect("signature")
        .to_owned();
        let intent_id =
            crate::persistent_state::compute_plc_genesis_intent_id(&operation).expect("intent id");
        let key_identity =
            crate::signing::RepositoryPublicKey::from_did_key_for_state(&repository_did_key)
                .expect("repository public key")
                .identity()
                .expect("identity");
        let intent = PendingPlcGenesis {
            did,
            handle: "stages.test".to_owned(),
            pds_endpoint: "https://pds.test".to_owned(),
            rotation_did_key: rotation.did_key().to_owned(),
            preparation_identity: "prepared-stages".to_owned(),
            repository_did_key,
            signature: sig,
            stage: PlcGenesisStage::Prepared,
            bound_key_identity: None,
            email: Some("stages@example.test".to_owned()),
            password_hash: "hash".to_owned(),
            invite_code: Some("pds-test".to_owned()),
            intent_id,
        };
        adapter
            .transact(
                Operation::PlcGenesis,
                TransactionTarget::Handle(handle.clone()),
                |view| decide_put_pending_plc_genesis(view, &intent),
            )
            .expect("put Prepared");

        let advance = |stage: PlcGenesisStage, bound: Option<String>| {
            adapter.transact(
                Operation::PlcGenesis,
                TransactionTarget::Handle(handle.clone()),
                |view| {
                    decide_advance_pending_plc_genesis(
                        view,
                        &AdvancePendingPlcGenesisIntent {
                            handle: "stages.test".to_owned(),
                            stage,
                            bound_key_identity: bound,
                        },
                    )
                },
            )
        };

        assert!(advance(PlcGenesisStage::Observed, None).is_err());
        assert!(advance(PlcGenesisStage::KeyBound, Some(key_identity.clone())).is_err());
        advance(PlcGenesisStage::Prepared, None).expect("Prepared -> Prepared");
        advance(PlcGenesisStage::Submitted, None).expect("Prepared -> Submitted");

        assert!(advance(PlcGenesisStage::Prepared, None).is_err());
        assert!(advance(PlcGenesisStage::KeyBound, Some(key_identity.clone())).is_err());
        advance(PlcGenesisStage::Submitted, None).expect("Submitted -> Submitted");
        advance(PlcGenesisStage::Observed, None).expect("Submitted -> Observed");

        assert!(advance(PlcGenesisStage::Prepared, None).is_err());
        assert!(advance(PlcGenesisStage::Submitted, None).is_err());
        assert!(advance(PlcGenesisStage::KeyBound, None).is_err());
        assert!(advance(PlcGenesisStage::KeyBound, Some("wrong".to_owned())).is_err());
        advance(PlcGenesisStage::Observed, None).expect("Observed -> Observed");
        advance(PlcGenesisStage::KeyBound, Some(key_identity.clone()))
            .expect("Observed -> KeyBound");

        assert!(advance(PlcGenesisStage::Prepared, None).is_err());
        assert!(advance(PlcGenesisStage::Submitted, None).is_err());
        assert!(advance(PlcGenesisStage::Observed, None).is_err());
        assert!(advance(PlcGenesisStage::KeyBound, None).is_err());
        advance(PlcGenesisStage::KeyBound, Some(key_identity)).expect("KeyBound -> KeyBound");
    }

    #[test]
    fn session_pair_transact_and_delete_for_did() {
        let a = PdsStoreAdapter::new().expect("in-memory PDS store adapter");
        let did = neco_atproto_core::Did::new("did:plc:alice").expect("did");
        let intent = crate::write_transaction::session::SessionPairIntent {
            first_hash: "h1".to_owned(),
            first_bytes: br#"{"did":"did:plc:alice","pairedTokenHash":"h2"}"#.to_vec(),
            second_hash: "h2".to_owned(),
            second_bytes: br#"{"did":"did:plc:alice","pairedTokenHash":"h1"}"#.to_vec(),
        };
        a.transact(
            Operation::SessionCreation,
            TransactionTarget::Account(did.clone()),
            |view| crate::write_transaction::session::decide_session_creation(view, &intent),
        )
        .unwrap();
        assert_eq!(
            a.get_session("h1").unwrap().as_deref(),
            Some(br#"{"did":"did:plc:alice","pairedTokenHash":"h2"}"#.as_ref())
        );
        a.transact(
            Operation::SessionDeletion,
            TransactionTarget::Account(did),
            |view| {
                crate::write_transaction::session::decide_session_deletion(view, "did:plc:alice")
            },
        )
        .unwrap();
        assert!(a.get_session("h1").unwrap().is_none());
        assert!(a.get_session("h2").unwrap().is_none());
    }

    #[test]
    fn blob_crud() {
        let a = PdsStoreAdapter::new().expect("in-memory PDS store adapter");
        let data = b"bytes";
        let cid = neco_cid::Cid::compute(neco_cid::Codec::Raw, data)
            .unwrap()
            .to_multibase(neco_cid::Base::Base32Lower);
        a.put_blob_with_mime(&cid, data, "application/octet-stream")
            .unwrap();
        assert_eq!(a.get_blob(&cid).unwrap().as_deref(), Some(data.as_ref()));
        a.delete_blob(&cid).unwrap();
        assert!(a.get_blob(&cid).unwrap().is_none());
    }

    #[test]
    fn file_adapter_reopens_accounts_sessions_and_blobs() {
        let directory = tempfile::tempdir().unwrap();
        let blob = b"blob";
        let blob_cid = neco_cid::Cid::compute(neco_cid::Codec::Raw, blob)
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower);
        {
            let adapter = PdsStoreAdapter::open(directory.path()).unwrap();
            let did = neco_atproto_core::Did::new("did:plc:alice").unwrap();
            let declaration = crate::account_lifecycle::AccountDeclaration::initial(
                did.clone(),
                "https://pds.example",
            )
            .unwrap();
            let account = serde_json::to_vec(&serde_json::json!({
                "did": did.as_str(),
                "handle": "alice.test",
                "passwordHash": "hash",
                "indexedAt": "2026-07-17T00:00:00Z",
                "hosted": true,
                "stateDeclaration": declaration,
            }))
            .unwrap();
            adapter
                .lock()
                .unwrap()
                .metadata_write()
                .put_account_with_handle("did:plc:alice", "alice.test", &account)
                .unwrap();
            let session_intent = crate::write_transaction::session::SessionPairIntent {
                first_hash: "session".to_owned(),
                first_bytes: br#"{"did":"did:plc:alice","pairedTokenHash":"paired"}"#.to_vec(),
                second_hash: "paired".to_owned(),
                second_bytes: br#"{"did":"did:plc:alice","pairedTokenHash":"session"}"#.to_vec(),
            };
            adapter
                .transact(
                    Operation::SessionCreation,
                    TransactionTarget::Account(did),
                    |view| {
                        crate::write_transaction::session::decide_session_creation(
                            view,
                            &session_intent,
                        )
                    },
                )
                .unwrap();
            adapter
                .put_blob_with_mime(&blob_cid, blob, "application/octet-stream")
                .unwrap();
        }

        let reopened = PdsStoreAdapter::open(directory.path()).unwrap();
        let reopened_account = reopened
            .get_account_by_did("did:plc:alice")
            .unwrap()
            .expect("account");
        let reopened_value: serde_json::Value =
            serde_json::from_slice(&reopened_account).expect("account json");
        assert_eq!(
            reopened_value
                .get("did")
                .and_then(serde_json::Value::as_str),
            Some("did:plc:alice")
        );
        assert!(reopened_value.get("stateDeclaration").is_some());
        assert_eq!(
            reopened.get_session("session").unwrap().as_deref(),
            Some(br#"{"did":"did:plc:alice","pairedTokenHash":"paired"}"#.as_slice())
        );
        assert_eq!(
            reopened.get_blob(&blob_cid).unwrap().as_deref(),
            Some(blob.as_slice())
        );
    }
}
