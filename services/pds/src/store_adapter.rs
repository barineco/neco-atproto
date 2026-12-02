//! datum crate を利用する薄い record/index adapter。
//! account / auth / blob は `RecordStore` 経由で管理する。
//! repo は座標指定で保存する。

use neco_atproto_server_core::json::JsonValueExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::persistent_state::PersistentStateStore;
use crate::repository_store::RepositoryStore;
use neco_atproto_datum::{DatumError, MstIndexStore, RecordStore};

const COL_ACCOUNT: &str = "pds.account";
const COL_SESSION: &str = "pds.session";
const COL_BLOB: &str = "pds.blob";
const IDX_HANDLE: &str = "pds.handle";

/// 4 つの domain 用に `MstIndexStore` を bind する。
/// 単一の `MstIndexStore` を全 domain で共有し、collection 文字列で名前空間を分離する。
#[derive(Clone)]
pub struct PdsStoreAdapter {
    inner: Arc<Mutex<MstIndexStore>>,
    persistent: Option<Arc<Mutex<PersistentStateStore>>>,
    repo_blocks_dir: Option<PathBuf>,
}

impl PdsStoreAdapter {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(MstIndexStore::new())),
            persistent: None,
            repo_blocks_dir: None,
        }
    }

    pub fn from_shared(inner: Arc<Mutex<MstIndexStore>>) -> Self {
        Self {
            inner,
            persistent: None,
            repo_blocks_dir: None,
        }
    }

    pub fn open(
        directory: impl AsRef<Path>,
    ) -> Result<Self, crate::persistent_state::PersistenceFailure> {
        let directory = directory.as_ref();
        let persistent = PersistentStateStore::open(directory)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(MstIndexStore::new())),
            persistent: Some(Arc::new(Mutex::new(persistent))),
            repo_blocks_dir: Some(directory.join("repository-blocks")),
        })
    }

    pub fn repository_store(&self) -> Option<RepositoryStore> {
        self.persistent
            .as_ref()
            .map(|state| RepositoryStore::from_shared(Arc::clone(state)))
    }

    pub fn repository_blocks_directory(&self) -> Option<&Path> {
        self.repo_blocks_dir.as_deref()
    }

    pub fn shared(&self) -> Arc<Mutex<MstIndexStore>> {
        Arc::clone(&self.inner)
    }

    /// account record を保存し、handle 逆引き index も更新する。
    pub fn put_account(&self, did: &str, handle: &str, value: &[u8]) -> Result<(), DatumError> {
        self.update_persistent(|state| {
            state.accounts.insert(did.to_owned(), value.to_vec());
        })?;
        if self.persistent.is_some() {
            return Ok(());
        }
        let mut s = self.lock()?;
        s.put_record("_pds", COL_ACCOUNT, did, value)?;
        s.hash_insert("_pds", IDX_HANDLE, handle.as_bytes(), did)
    }

    pub(crate) fn put_account_with_authority(
        &self,
        did: &str,
        handle: &str,
        value: &[u8],
        key_identity: &str,
        authority_receipt: &[u8],
        repository: &crate::account_creation::CreatedRepository,
    ) -> Result<(), DatumError> {
        self.update_persistent(|state| {
            state.accounts.insert(did.to_owned(), value.to_vec());
            state
                .signing_key_references
                .insert(did.to_owned(), key_identity.to_owned());
            state
                .did_document_receipts
                .insert(did.to_owned(), authority_receipt.to_vec());
            state
                .pending_plc_geneses
                .retain(|_, intent| intent.did != did);
            state
                .repo_heads
                .insert(did.to_owned(), repository.head.clone());
            state.repo_blocks.extend(repository.blocks.clone());
            state.events.extend(repository.events.clone());
            state
                .repository_retention
                .entry(did.to_owned())
                .or_default()
                .retain(
                    crate::retention::RetentionOwner::PublishedRepository(did.to_owned()),
                    repository.blocks.keys().cloned(),
                    std::iter::empty(),
                );
        })?;
        if self.persistent.is_some() {
            return Ok(());
        }
        let mut store = self.lock()?;
        store.put_record("_pds", COL_ACCOUNT, did, value)?;
        store.hash_insert("_pds", IDX_HANDLE, handle.as_bytes(), did)
    }

    pub(crate) fn put_pending_plc_genesis(
        &self,
        intent: crate::persistent_state::PendingPlcGenesis,
    ) -> Result<(), DatumError> {
        self.update_persistent(|state| {
            state
                .pending_plc_geneses
                .insert(intent.handle.clone(), intent);
        })
    }

    pub(crate) fn pending_plc_genesis(
        &self,
        handle: &str,
    ) -> Result<Option<crate::persistent_state::PendingPlcGenesis>, DatumError> {
        Ok(self
            .read_persistent(|state| state.pending_plc_geneses.get(handle).cloned())?
            .flatten())
    }

    pub(crate) fn all_pending_plc_geneses(
        &self,
    ) -> Result<Vec<crate::persistent_state::PendingPlcGenesis>, DatumError> {
        Ok(self
            .read_persistent(|state| state.pending_plc_geneses.values().cloned().collect())?
            .unwrap_or_default())
    }

    pub(crate) fn advance_pending_plc_genesis(
        &self,
        handle: &str,
        stage: crate::persistent_state::PlcGenesisStage,
        bound_key_identity: Option<String>,
    ) -> Result<(), DatumError> {
        if self.persistent.is_none() {
            return Ok(());
        }
        let current = self
            .pending_plc_genesis(handle)?
            .ok_or_else(|| DatumError::BlockStore("pending PLC genesis is absent".to_owned()))?;
        use crate::persistent_state::PlcGenesisStage;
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
            return Err(DatumError::BlockStore(
                "pending PLC genesis transition is invalid".to_owned(),
            ));
        }
        self.update_persistent(|state| {
            if let Some(intent) = state.pending_plc_geneses.get_mut(handle) {
                intent.stage = stage;
                intent.bound_key_identity = bound_key_identity;
            }
        })
    }

    /// DID から account record を取得する。無ければ `Ok(None)`。
    pub fn get_account_by_did(&self, did: &str) -> Result<Option<Vec<u8>>, DatumError> {
        if let Some(value) = self
            .read_persistent(|state| state.accounts.get(did).cloned())?
            .flatten()
        {
            return Ok(Some(value));
        }
        self.lock()?.get_record("_pds", COL_ACCOUNT, did)
    }

    pub fn all_accounts(&self) -> Result<Vec<Vec<u8>>, DatumError> {
        Ok(self
            .read_persistent(|state| state.accounts.values().cloned().collect())?
            .unwrap_or_default())
    }

    /// handle から DID を逆引きする。1:1 前提で、空なら not found。
    pub fn resolve_handle(&self, handle: &str) -> Result<Vec<String>, DatumError> {
        if let Some(matches) = self.read_persistent(|state| {
            state
                .accounts
                .iter()
                .filter_map(|(did, bytes)| {
                    crate::contracts::parse_exact_json_bytes(bytes)
                        .ok()
                        .and_then(|value| {
                            (value
                                .get("handle")
                                .and_then(necoherence::exact_json::JsonValue::as_str)
                                == Some(handle))
                            .then(|| did.clone())
                        })
                })
                .collect()
        })? {
            return Ok(matches);
        }
        self.lock()?.hash_get("_pds", IDX_HANDLE, handle.as_bytes())
    }

    /// account record と handle index を削除する。
    pub fn delete_account(&self, did: &str, handle: &str) -> Result<(), DatumError> {
        self.update_persistent(|state| {
            state.accounts.remove(did);
        })?;
        if self.persistent.is_some() {
            return Ok(());
        }
        let mut s = self.lock()?;
        s.delete_record("_pds", COL_ACCOUNT, did)?;
        s.hash_delete("_pds", IDX_HANDLE, handle.as_bytes(), did)
    }

    pub fn put_session(&self, token_hash: &str, value: &[u8]) -> Result<(), DatumError> {
        self.update_persistent(|state| {
            state.sessions.insert(token_hash.to_owned(), value.to_vec());
        })?;
        if self.persistent.is_some() {
            return Ok(());
        }
        self.lock()?
            .put_record("_pds", COL_SESSION, token_hash, value)
    }

    pub fn put_session_pair(
        &self,
        first_hash: &str,
        first: &[u8],
        second_hash: &str,
        second: &[u8],
    ) -> Result<(), DatumError> {
        if self.persistent.is_some() {
            return self.update_persistent(|state| {
                state.sessions.insert(first_hash.to_owned(), first.to_vec());
                state
                    .sessions
                    .insert(second_hash.to_owned(), second.to_vec());
            });
        }
        self.put_session(first_hash, first)?;
        self.put_session(second_hash, second)
    }

    pub fn get_session(&self, token_hash: &str) -> Result<Option<Vec<u8>>, DatumError> {
        if let Some(value) =
            self.read_persistent(|state| state.sessions.get(token_hash).cloned())?
        {
            return Ok(value);
        }
        self.lock()?.get_record("_pds", COL_SESSION, token_hash)
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<(), DatumError> {
        self.update_persistent(|state| {
            state.sessions.remove(token_hash);
        })?;
        if self.persistent.is_some() {
            return Ok(());
        }
        self.lock()?.delete_record("_pds", COL_SESSION, token_hash)
    }

    pub fn delete_sessions_for_did(&self, did: &str) -> Result<(), DatumError> {
        self.update_persistent(|state| {
            state.sessions.retain(|_, bytes| {
                crate::contracts::parse_exact_json_bytes(bytes)
                    .ok()
                    .and_then(|value| {
                        value
                            .get("did")
                            .and_then(necoherence::exact_json::JsonValue::as_str)
                            .map(str::to_owned)
                    })
                    .is_none_or(|stored_did| stored_did != did)
            });
        })
    }

    pub fn put_blob(&self, cid: &str, data: &[u8]) -> Result<(), DatumError> {
        self.update_persistent(|state| {
            state.blobs.insert(cid.to_owned(), data.to_vec());
        })?;
        if self.persistent.is_some() {
            return Ok(());
        }
        self.lock()?.put_record("_pds", COL_BLOB, cid, data)
    }

    pub fn get_blob(&self, cid: &str) -> Result<Option<Vec<u8>>, DatumError> {
        if let Some(value) = self
            .read_persistent(|state| state.blobs.get(cid).cloned())?
            .flatten()
        {
            return Ok(Some(value));
        }
        self.lock()?.get_record("_pds", COL_BLOB, cid)
    }

    pub fn delete_blob(&self, cid: &str) -> Result<(), DatumError> {
        self.update_persistent(|state| {
            state.blobs.remove(cid);
        })?;
        if self.persistent.is_some() {
            return Ok(());
        }
        self.lock()?.delete_record("_pds", COL_BLOB, cid)
    }

    pub fn put_repo_record(
        &self,
        repo: &str,
        collection: &str,
        rkey: &str,
        value: &[u8],
    ) -> Result<(), DatumError> {
        let key = repo_record_key(repo, collection, rkey);
        self.update_persistent(|state| {
            state.repo_records.insert(key, value.to_vec());
        })?;
        if self.persistent.is_some() {
            return Ok(());
        }
        self.lock()?.put_record(repo, collection, rkey, value)
    }

    pub fn get_repo_record(
        &self,
        repo: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<Vec<u8>>, DatumError> {
        let key = repo_record_key(repo, collection, rkey);
        if let Some(value) = self
            .read_persistent(|state| state.repo_records.get(&key).cloned())?
            .flatten()
        {
            return Ok(Some(value));
        }
        self.lock()?.get_record(repo, collection, rkey)
    }

    pub fn delete_repo_record(
        &self,
        repo: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<(), DatumError> {
        let key = repo_record_key(repo, collection, rkey);
        self.update_persistent(|state| {
            state.repo_records.remove(&key);
        })?;
        if self.persistent.is_some() {
            return Ok(());
        }
        self.lock()?.delete_record(repo, collection, rkey)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, MstIndexStore>, DatumError> {
        self.inner
            .lock()
            .map_err(|_| DatumError::Poisoned("pds store adapter mutex poisoned".to_owned()))
    }

    fn update_persistent(
        &self,
        update: impl FnOnce(&mut crate::persistent_state::PdsPersistentState),
    ) -> Result<(), DatumError> {
        let Some(persistent) = &self.persistent else {
            return Ok(());
        };
        let mut persistent = persistent
            .lock()
            .map_err(|_| DatumError::Poisoned("pds persistent store mutex poisoned".to_owned()))?;
        let mut next = persistent.state().clone();
        update(&mut next);
        persistent
            .replace(next)
            .map_err(|error| DatumError::BlockStore(error.to_string()))
    }

    fn read_persistent<T>(
        &self,
        read: impl FnOnce(&crate::persistent_state::PdsPersistentState) -> T,
    ) -> Result<Option<T>, DatumError> {
        let Some(persistent) = &self.persistent else {
            return Ok(None);
        };
        let persistent = persistent
            .lock()
            .map_err(|_| DatumError::Poisoned("pds persistent store mutex poisoned".to_owned()))?;
        Ok(Some(read(persistent.state())))
    }
}

fn repo_record_key(repo: &str, collection: &str, rkey: &str) -> String {
    format!("{}\u{1f}{}\u{1f}{}", repo, collection, rkey)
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
            .put_pending_plc_genesis(crate::persistent_state::PendingPlcGenesis {
                did,
                handle: "alice.test".to_owned(),
                pds_endpoint: "https://pds.test".to_owned(),
                rotation_did_key: rotation.did_key().to_owned(),
                preparation_identity: "prepared-key".to_owned(),
                repository_did_key: repository_did_key.clone(),
                signature: sig,
                stage: crate::persistent_state::PlcGenesisStage::Prepared,
                bound_key_identity: None,
            })
            .expect("prepared stage");
        adapter
            .advance_pending_plc_genesis(
                "alice.test",
                crate::persistent_state::PlcGenesisStage::Submitted,
                None,
            )
            .expect("submitted stage");
        assert!(adapter
            .advance_pending_plc_genesis(
                "alice.test",
                crate::persistent_state::PlcGenesisStage::Prepared,
                None,
            )
            .is_err());
        assert!(adapter
            .advance_pending_plc_genesis(
                "alice.test",
                crate::persistent_state::PlcGenesisStage::KeyBound,
                None,
            )
            .is_err());
        assert!(adapter
            .advance_pending_plc_genesis(
                "alice.test",
                crate::persistent_state::PlcGenesisStage::KeyBound,
                Some("wrong-key".to_owned()),
            )
            .is_err());
        assert_eq!(
            adapter
                .pending_plc_genesis("alice.test")
                .expect("pending read")
                .expect("pending intent")
                .stage,
            crate::persistent_state::PlcGenesisStage::Submitted
        );
        adapter
            .advance_pending_plc_genesis(
                "alice.test",
                crate::persistent_state::PlcGenesisStage::Observed,
                None,
            )
            .expect("observed stage");
        let key_identity =
            crate::signing::RepositoryPublicKey::from_did_key_for_state(&repository_did_key)
                .expect("repository public key")
                .identity()
                .expect("identity");
        adapter
            .advance_pending_plc_genesis(
                "alice.test",
                crate::persistent_state::PlcGenesisStage::KeyBound,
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
        a.put_session("h1", b"data").unwrap();
        assert_eq!(
            a.get_session("h1").unwrap().as_deref(),
            Some(b"data".as_ref())
        );
        a.delete_session("h1").unwrap();
        assert!(a.get_session("h1").unwrap().is_none());
    }

    #[test]
    fn blob_crud() {
        let a = PdsStoreAdapter::new();
        a.put_blob("bafyxyz", b"bytes").unwrap();
        assert_eq!(
            a.get_blob("bafyxyz").unwrap().as_deref(),
            Some(b"bytes".as_ref())
        );
        a.delete_blob("bafyxyz").unwrap();
        assert!(a.get_blob("bafyxyz").unwrap().is_none());
    }

    #[test]
    fn repo_record_crud() {
        let a = PdsStoreAdapter::new();
        a.put_repo_record("did:plc:carol", "app.bsky.feed.post", "rk1", b"post")
            .unwrap();
        assert_eq!(
            a.get_repo_record("did:plc:carol", "app.bsky.feed.post", "rk1")
                .unwrap()
                .as_deref(),
            Some(b"post".as_ref())
        );
        a.delete_repo_record("did:plc:carol", "app.bsky.feed.post", "rk1")
            .unwrap();
        assert!(a
            .get_repo_record("did:plc:carol", "app.bsky.feed.post", "rk1")
            .unwrap()
            .is_none());
    }

    #[test]
    fn file_adapter_reopens_accounts_sessions_blobs_and_repo_records() {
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
            adapter
                .put_repo_record("did:plc:alice", "app.bsky.feed.post", "one", b"record")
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
        assert!(reopened_value.get("availability").is_some());
        assert_eq!(
            reopened.get_session("session").unwrap().as_deref(),
            Some(br#"{"did":"did:plc:alice","pairedTokenHash":"paired"}"#.as_slice())
        );
        assert_eq!(
            reopened.get_blob(&blob_cid).unwrap().as_deref(),
            Some(blob.as_slice())
        );
        assert_eq!(
            reopened
                .get_repo_record("did:plc:alice", "app.bsky.feed.post", "one")
                .unwrap()
                .as_deref(),
            Some(b"record".as_slice())
        );
    }
}
