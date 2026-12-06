use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::persistent_state::{
    PendingPlcGenesis, PersistenceFailure, PersistentStateStore, PlcGenesisStage, SharedBlockStore,
};
use crate::repository_store::RepositoryStore;
use crate::storage_ports::{
    MetadataBatchOp, TABLE_ACCOUNTS, TABLE_DID_DOC_RECEIPTS, TABLE_PENDING_PLC_GENESES,
    TABLE_REPO_HEADS, TABLE_REPO_RETENTION, TABLE_SIGNING_KEY_REFS,
};

#[derive(Clone)]
pub struct PdsStoreAdapter {
    persistent: Arc<Mutex<PersistentStateStore>>,
    repo_blocks_dir: Option<PathBuf>,
}

impl PdsStoreAdapter {
    pub fn new() -> Self {
        Self {
            persistent: Arc::new(Mutex::new(PersistentStateStore::in_memory())),
            repo_blocks_dir: None,
        }
    }

    pub fn open(directory: impl AsRef<Path>) -> Result<Self, PersistenceFailure> {
        let directory = directory.as_ref();
        let persistent = PersistentStateStore::open(directory)?;
        Ok(Self {
            persistent: Arc::new(Mutex::new(persistent)),
            repo_blocks_dir: Some(directory.join("repository-blocks")),
        })
    }

    pub fn from_shared(persistent: Arc<Mutex<PersistentStateStore>>) -> Self {
        let repo_blocks_dir = persistent
            .lock()
            .ok()
            .and_then(|guard| guard.repository_blocks_directory());
        Self {
            persistent,
            repo_blocks_dir,
        }
    }

    pub fn repository_store(&self) -> RepositoryStore {
        RepositoryStore::from_shared(Arc::clone(&self.persistent))
    }

    pub fn repository_blocks_directory(&self) -> Option<&Path> {
        self.repo_blocks_dir.as_deref()
    }

    pub fn shared_blocks(&self) -> Result<SharedBlockStore, PersistenceFailure> {
        Ok(self.lock()?.blocks().clone())
    }

    pub fn metadata_store(
        &self,
    ) -> Result<Arc<dyn crate::storage_ports::PdsMetadataStore>, PersistenceFailure> {
        Ok(Arc::clone(self.lock()?.metadata()))
    }

    pub fn put_account(
        &self,
        did: &str,
        handle: &str,
        value: &[u8],
    ) -> Result<(), PersistenceFailure> {
        self.lock()?.put_account(did, handle, value)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn put_account_with_authority(
        &self,
        did: &str,
        handle: &str,
        value: &[u8],
        key_identity: &str,
        authority_receipt: &[u8],
        repository: &crate::account_creation::CreatedRepository,
        invite_code_required: bool,
        invite_code: Option<&str>,
        consumed_at: &str,
    ) -> Result<(), neco_atproto_server_core::context::PdsContextError> {
        use neco_atproto_server_core::context::{PdsContextError, ServerFailure};
        let storage_err = |error: PersistenceFailure| {
            PdsContextError::Internal(
                ServerFailure::new("account persistence failed").with_source(error),
            )
        };
        let persistent = self.lock().map_err(storage_err)?;
        let invite_op = crate::admin::prepare_invite_code_consumption(
            persistent.metadata().as_ref(),
            invite_code_required,
            invite_code,
            did,
            consumed_at,
        )?;
        for (cid, block) in &repository.blocks {
            persistent.write_block(cid, block).map_err(storage_err)?;
        }
        for event in &repository.events {
            persistent.append_event(event).map_err(storage_err)?;
        }
        let mut retention = persistent
            .get_repository_retention(did)
            .map_err(storage_err)?
            .unwrap_or_default();
        retention.retain(
            crate::retention::RetentionOwner::PublishedRepository(did.to_owned()),
            repository.blocks.keys().cloned(),
            std::iter::empty(),
        );
        let head_bytes = serde_json::to_vec(&repository.head)
            .map_err(|err| PersistenceFailure::decode_with_source("encode repo head", did, err))
            .map_err(storage_err)?;
        let retention_bytes = serde_json::to_vec(&retention)
            .map_err(|err| {
                PersistenceFailure::decode_with_source("encode repository retention", did, err)
            })
            .map_err(storage_err)?;
        let mut ops = vec![
            MetadataBatchOp::Put {
                table: TABLE_ACCOUNTS,
                key: did.to_owned(),
                value: value.to_vec(),
            },
            MetadataBatchOp::PutHandleIndex {
                handle: handle.to_owned(),
                did: did.to_owned(),
            },
            MetadataBatchOp::Put {
                table: TABLE_SIGNING_KEY_REFS,
                key: did.to_owned(),
                value: key_identity.as_bytes().to_vec(),
            },
            MetadataBatchOp::Put {
                table: TABLE_DID_DOC_RECEIPTS,
                key: did.to_owned(),
                value: authority_receipt.to_vec(),
            },
            MetadataBatchOp::Put {
                table: TABLE_REPO_HEADS,
                key: did.to_owned(),
                value: head_bytes,
            },
            MetadataBatchOp::Put {
                table: TABLE_REPO_RETENTION,
                key: did.to_owned(),
                value: retention_bytes,
            },
        ];
        if let Some(op) = invite_op {
            ops.push(op);
        }
        for pending in persistent.all_pending_plc_geneses().map_err(storage_err)? {
            if pending.did == did {
                ops.push(MetadataBatchOp::Delete {
                    table: TABLE_PENDING_PLC_GENESES,
                    key: pending.handle,
                });
            }
        }
        persistent
            .metadata()
            .apply_batch(&ops)
            .map_err(|err| storage_err(PersistenceFailure::from(err)))?;
        Ok(())
    }

    pub(crate) fn put_pending_plc_genesis(
        &self,
        intent: PendingPlcGenesis,
    ) -> Result<(), PersistenceFailure> {
        self.lock()?.put_pending_plc_genesis(&intent)
    }

    pub(crate) fn pending_plc_genesis(
        &self,
        handle: &str,
    ) -> Result<Option<PendingPlcGenesis>, PersistenceFailure> {
        self.lock()?.get_pending_plc_genesis(handle)
    }

    pub(crate) fn all_pending_plc_geneses(
        &self,
    ) -> Result<Vec<PendingPlcGenesis>, PersistenceFailure> {
        self.lock()?.all_pending_plc_geneses()
    }

    pub(crate) fn advance_pending_plc_genesis(
        &self,
        handle: &str,
        stage: PlcGenesisStage,
        bound_key_identity: Option<String>,
    ) -> Result<(), PersistenceFailure> {
        let persistent = self.lock()?;
        let mut current = persistent.get_pending_plc_genesis(handle)?.ok_or_else(|| {
            PersistenceFailure::decode(
                "advance pending plc genesis",
                handle,
                "pending PLC genesis is absent",
            )
        })?;
        let allowed = matches!(
            (&current.stage, &stage),
            (PlcGenesisStage::Prepared, PlcGenesisStage::Prepared)
                | (PlcGenesisStage::Prepared, PlcGenesisStage::Submitted)
                | (PlcGenesisStage::Prepared, PlcGenesisStage::Observed)
                | (PlcGenesisStage::Submitted, PlcGenesisStage::Submitted)
                | (PlcGenesisStage::Submitted, PlcGenesisStage::Observed)
                | (PlcGenesisStage::Observed, PlcGenesisStage::Observed)
                | (PlcGenesisStage::Observed, PlcGenesisStage::KeyBound)
                | (PlcGenesisStage::KeyBound, PlcGenesisStage::KeyBound)
        );
        if !allowed || (stage == PlcGenesisStage::KeyBound) != bound_key_identity.is_some() {
            return Err(PersistenceFailure::decode(
                "advance pending plc genesis",
                handle,
                "pending PLC genesis transition is invalid",
            ));
        }
        current.stage = stage;
        current.bound_key_identity = bound_key_identity;
        persistent.put_pending_plc_genesis(&current)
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

    pub fn delete_account(&self, did: &str, handle: &str) -> Result<(), PersistenceFailure> {
        self.lock()?.delete_account(did, handle)
    }

    pub fn put_session(&self, token_hash: &str, value: &[u8]) -> Result<(), PersistenceFailure> {
        self.lock()?.put_session(token_hash, value)
    }

    pub fn put_session_pair(
        &self,
        first_hash: &str,
        first: &[u8],
        second_hash: &str,
        second: &[u8],
    ) -> Result<(), PersistenceFailure> {
        self.lock()?
            .put_session_pair(first_hash, first, second_hash, second)
    }

    pub fn get_session(&self, token_hash: &str) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        self.lock()?.get_session(token_hash)
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<(), PersistenceFailure> {
        self.lock()?.delete_session(token_hash)
    }

    pub fn delete_sessions_for_did(&self, did: &str) -> Result<(), PersistenceFailure> {
        self.lock()?.delete_sessions_for_did(did)?;
        Ok(())
    }

    pub fn put_blob(&self, cid: &str, data: &[u8]) -> Result<(), PersistenceFailure> {
        self.lock()?.put_blob(cid, data, None)
    }

    pub fn put_blob_with_mime(
        &self,
        cid: &str,
        data: &[u8],
        mime: &str,
    ) -> Result<(), PersistenceFailure> {
        self.lock()?.put_blob(cid, data, Some(mime))
    }

    pub fn get_blob(&self, cid: &str) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        self.lock()?.get_blob(cid)
    }

    pub fn has_blob(&self, cid: &str) -> Result<bool, PersistenceFailure> {
        self.lock()?.has_blob(cid)
    }

    pub fn delete_blob(&self, cid: &str) -> Result<(), PersistenceFailure> {
        self.lock()?.delete_blob(cid)
    }

    fn lock(&self) -> Result<MutexGuard<'_, PersistentStateStore>, PersistenceFailure> {
        self.persistent.lock().map_err(|_| {
            PersistenceFailure::io(
                "lock persistent state",
                "store_adapter",
                "pds persistent store mutex poisoned",
            )
        })
    }
}

impl Default for PdsStoreAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_plc_stage_rejects_rollback_and_bound_identity_mismatch() {
        use neco_atproto_identity::plc::PlcOperationBuilder;

        let directory = tempfile::tempdir().expect("data directory");
        let adapter = PdsStoreAdapter::open(directory.path()).expect("adapter");
        let rotation = crate::api::PdsSigningKey::from_bytes([0x31; 32]).expect("rotation key");
        let repository = crate::api::PdsSigningKey::from_bytes([0x32; 32]).expect("repository key");
        let repository_did_key = repository.did_key().to_owned();
        let operation = PlcOperationBuilder::new()
            .rotation_key(rotation.did_key())
            .verification_method("atproto", &repository_did_key)
            .handle(&neco_atproto_core::Handle::new("alice.test").expect("handle"))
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
        let sig = operation.raw()["sig"]
            .as_str()
            .expect("signature")
            .to_owned();
        adapter
            .put_pending_plc_genesis(PendingPlcGenesis {
                did,
                handle: "alice.test".to_owned(),
                pds_endpoint: "https://pds.test".to_owned(),
                rotation_did_key: rotation.did_key().to_owned(),
                preparation_identity: "prepared-key".to_owned(),
                repository_did_key: repository_did_key.clone(),
                signature: sig,
                stage: PlcGenesisStage::Prepared,
                bound_key_identity: None,
            })
            .expect("prepared stage");
        adapter
            .advance_pending_plc_genesis("alice.test", PlcGenesisStage::Submitted, None)
            .expect("submitted stage");
        assert!(adapter
            .advance_pending_plc_genesis("alice.test", PlcGenesisStage::Prepared, None)
            .is_err());
        assert!(adapter
            .advance_pending_plc_genesis("alice.test", PlcGenesisStage::KeyBound, None)
            .is_err());
        assert!(adapter
            .advance_pending_plc_genesis(
                "alice.test",
                PlcGenesisStage::KeyBound,
                Some("wrong-key".to_owned()),
            )
            .is_err());
        assert_eq!(
            adapter
                .pending_plc_genesis("alice.test")
                .expect("pending read")
                .expect("pending intent")
                .stage,
            PlcGenesisStage::Submitted
        );
        adapter
            .advance_pending_plc_genesis("alice.test", PlcGenesisStage::Observed, None)
            .expect("observed stage");
        let key_identity =
            crate::signing::RepositoryPublicKey::from_did_key_for_state(&repository_did_key)
                .expect("repository public key")
                .identity()
                .expect("identity");
        adapter
            .advance_pending_plc_genesis(
                "alice.test",
                PlcGenesisStage::KeyBound,
                Some(key_identity),
            )
            .expect("bound stage");
    }

    #[test]
    fn account_put_get_and_handle_lookup() {
        let a = PdsStoreAdapter::new();
        a.put_account("did:plc:alice", "alice.test", b"record")
            .unwrap();
        assert_eq!(
            a.get_account_by_did("did:plc:alice").unwrap().as_deref(),
            Some(b"record".as_ref())
        );
        assert_eq!(a.resolve_handle("alice.test").unwrap(), ["did:plc:alice"]);
        assert!(a.resolve_handle("nobody").unwrap().is_empty());
    }

    #[test]
    fn account_delete_clears_index() {
        let a = PdsStoreAdapter::new();
        a.put_account("did:plc:bob", "bob.test", b"r").unwrap();
        a.delete_account("did:plc:bob", "bob.test").unwrap();
        assert!(a.get_account_by_did("did:plc:bob").unwrap().is_none());
        assert!(a.resolve_handle("bob.test").unwrap().is_empty());
    }

    #[test]
    fn session_crud() {
        let a = PdsStoreAdapter::new();
        a.put_session("h1", br#"{"did":"did:plc:alice","pairedTokenHash":"p"}"#)
            .unwrap();
        assert_eq!(
            a.get_session("h1").unwrap().as_deref(),
            Some(br#"{"did":"did:plc:alice","pairedTokenHash":"p"}"#.as_ref())
        );
        a.delete_session("h1").unwrap();
        assert!(a.get_session("h1").unwrap().is_none());
    }

    #[test]
    fn blob_crud() {
        let a = PdsStoreAdapter::new();
        let data = b"bytes";
        let cid = neco_cid::Cid::compute(neco_cid::Codec::Raw, data)
            .unwrap()
            .to_multibase(neco_cid::Base::Base32Lower);
        a.put_blob(&cid, data).unwrap();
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
            let availability = crate::account::AccountAvailability::from_wire(
                &did,
                "https://pds.example",
                true,
                None,
                1,
            )
            .unwrap();
            let account = serde_json::to_vec(&serde_json::json!({
                "did": did.as_str(),
                "handle": "alice.test",
                "passwordHash": "hash",
                "hosted": true,
                "availability": availability,
                "lifecycle": "EmbeddedPdsActive",
                "lifecycleRevision": 1,
            }))
            .unwrap();
            adapter
                .put_account("did:plc:alice", "alice.test", &account)
                .unwrap();
            adapter
                .put_session(
                    "session",
                    br#"{"did":"did:plc:alice","pairedTokenHash":"paired"}"#,
                )
                .unwrap();
            adapter.put_blob(&blob_cid, blob).unwrap();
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
        assert!(reopened_value.get("availability").is_some());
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
