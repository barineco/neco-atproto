use neco_atproto_server_core::json::JsonValueExt;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

pub const PDS_STORAGE_SCHEMA_VERSION: u32 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageErrorKind {
    Io,
    Database,
    Decode,
    CidMismatch,
    UnsupportedSchemaVersion(u32),
    Conflict,
}

#[derive(Debug)]
pub struct StorageError {
    pub operation: &'static str,
    pub subject: String,
    pub kind: StorageErrorKind,
    pub detail: String,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl StorageError {
    pub fn new(
        operation: &'static str,
        subject: impl Into<String>,
        kind: StorageErrorKind,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            operation,
            subject: subject.into(),
            kind,
            detail: detail.into(),
            source: None,
        }
    }

    pub fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    pub fn take_source(&mut self) -> Option<Box<dyn std::error::Error + Send + Sync + 'static>> {
        self.source.take()
    }

    pub fn unsupported_schema(
        operation: &'static str,
        subject: impl Into<String>,
        found: u32,
    ) -> Self {
        Self::new(
            operation,
            subject,
            StorageErrorKind::UnsupportedSchemaVersion(found),
            format!("unsupported PDS storage schema version {found}; expected {PDS_STORAGE_SCHEMA_VERSION}"),
        )
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PDS storage {} failed for {}: {}",
            self.operation, self.subject, self.detail
        )
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobMeta {
    pub cid: String,
    pub mime: String,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StorageReadMetrics {
    pub account_reads: u64,
    pub session_reads: u64,
    pub index_reads: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataTableStats {
    pub table_names: Vec<String>,
    pub total_value_bytes: u64,
}

pub trait BlobStore: Send + Sync {
    fn put_blob(&self, cid: &str, data: &[u8]) -> Result<(), StorageError>;
    fn get_blob(&self, cid: &str) -> Result<Option<Vec<u8>>, StorageError>;
    fn has_blob(&self, cid: &str) -> Result<bool, StorageError>;
    fn delete_blob(&self, cid: &str) -> Result<(), StorageError>;
}

pub trait EventLogStore: Send + Sync {
    fn append_event(
        &self,
        seq: u64,
        event_identity: &str,
        event_bytes: &[u8],
    ) -> Result<(), StorageError>;
    fn get_event_by_seq(&self, seq: u64) -> Result<Option<Vec<u8>>, StorageError>;
    fn list_events_since(&self, after_seq: u64, limit: usize)
        -> Result<Vec<Vec<u8>>, StorageError>;
    fn all_events(&self) -> Result<Vec<Vec<u8>>, StorageError>;
    fn last_seq(&self) -> Result<u64, StorageError>;
    fn event_read_count(&self) -> u64;
}

pub const TABLE_META: &str = "meta";
pub const TABLE_ACCOUNTS: &str = "accounts";
pub const TABLE_HANDLE_INDEX: &str = "idx_handle_to_did";
pub const TABLE_SESSIONS: &str = "sessions";
pub const TABLE_DID_SESSIONS_INDEX: &str = "idx_did_to_sessions";
pub const TABLE_ACCOUNT_PREFERENCES: &str = "account_preferences";
pub const TABLE_REPO_HEADS: &str = "repo_heads";
pub const TABLE_BLOB_META: &str = "blob_meta";
pub const TABLE_NOTIFICATIONS: &str = "notifications";
pub const TABLE_INACTIVE_IMPORT_CANDIDATES: &str = "inactive_import_candidates";
pub const TABLE_MISSING_BLOB_SNAPSHOTS: &str = "missing_blob_inventory_snapshots";
pub const TABLE_SIGNING_KEY_REFS: &str = "signing_key_references";
pub const TABLE_DID_DOC_RECEIPTS: &str = "did_document_receipts";
pub const TABLE_PENDING_PLC_GENESES: &str = "pending_plc_geneses";
pub const TABLE_PENDING_PLC_UPDATES: &str = "pending_plc_updates";
pub const TABLE_REPO_RETENTION: &str = "repository_retention";
pub const TABLE_JOURNALS: &str = "journals";
pub const TABLE_ACCOUNT_TRANSITION_RECEIPTS: &str = "account_transition_receipts";
pub const TABLE_ACCOUNT_DELETION_TOKENS: &str = "account_deletion_tokens";
pub const TABLE_PLC_OPERATION_TOKENS: &str = "plc_operation_tokens";
pub const TABLE_ACTIVATION_EVENT_RECEIPTS: &str = "activation_event_receipts";
pub const TABLE_HOSTING_ACTION_RECEIPTS: &str = "hosting_action_receipts";
pub const TABLE_EVENT_IDENTITY_INDEX: &str = "idx_event_identity_to_seq";
pub const TABLE_OAUTH_PAR_REQUESTS: &str = "oauth_par_requests";
pub const TABLE_OAUTH_AUTH_CODES: &str = "oauth_auth_codes";
pub const TABLE_OAUTH_TOKENS: &str = "oauth_tokens";
pub const TABLE_OAUTH_DPOP_NONCES: &str = "oauth_dpop_nonces";
pub const TABLE_OAUTH_DPOP_JTIS: &str = "oauth_dpop_jtis";
pub const TABLE_INVITE_CODES: &str = "invite_codes";

pub trait PdsMetadataStore: Send + Sync {
    fn schema_version(&self) -> Result<u32, StorageError>;
    fn event_generation_identity(&self) -> Result<String, StorageError>;
    fn set_event_generation_identity(&self, identity: &str) -> Result<(), StorageError>;

    fn get_kv(&self, table: &'static str, key: &str) -> Result<Option<Vec<u8>>, StorageError>;
    fn put_kv(&self, table: &'static str, key: &str, value: &[u8]) -> Result<(), StorageError>;
    fn delete_kv(&self, table: &'static str, key: &str) -> Result<(), StorageError>;
    fn list_kv(&self, table: &'static str) -> Result<Vec<(String, Vec<u8>)>, StorageError>;

    fn put_account_with_handle(
        &self,
        did: &str,
        handle: &str,
        account_bytes: &[u8],
    ) -> Result<(), StorageError>;
    fn resolve_handle(&self, handle: &str) -> Result<Option<String>, StorageError>;
    fn delete_account_with_handle(&self, did: &str, handle: &str) -> Result<(), StorageError>;

    fn put_session_for_did(
        &self,
        did: &str,
        token_hash: &str,
        session_bytes: &[u8],
    ) -> Result<(), StorageError>;
    fn delete_session(&self, token_hash: &str) -> Result<(), StorageError>;
    fn delete_sessions_for_did(&self, did: &str) -> Result<usize, StorageError>;
    fn list_session_hashes_for_did(&self, did: &str) -> Result<Vec<String>, StorageError>;

    fn put_event_identity_index(&self, identity: &str, seq: u64) -> Result<(), StorageError>;
    fn lookup_event_seq_by_identity(&self, identity: &str) -> Result<Option<u64>, StorageError>;

    fn apply_batch(&self, ops: &[MetadataBatchOp]) -> Result<(), StorageError>;

    fn read_metrics(&self) -> StorageReadMetrics;
    fn inspect_stats(&self) -> Result<MetadataTableStats, StorageError>;
}

#[derive(Debug, Clone)]
pub enum MetadataBatchOp {
    Put {
        table: &'static str,
        key: String,
        value: Vec<u8>,
    },
    Delete {
        table: &'static str,
        key: String,
    },
    PutHandleIndex {
        handle: String,
        did: String,
    },
    DeleteHandleIndex {
        handle: String,
        did: String,
    },
    PutSessionIndex {
        did: String,
        token_hash: String,
    },
    DeleteSessionIndex {
        did: String,
        token_hash: String,
    },
    PutEventIdentityIndex {
        identity: String,
        seq: u64,
    },
}

#[derive(Debug, Default)]
pub struct MemoryBlobStore {
    blobs: RwLock<BTreeMap<String, Vec<u8>>>,
}

impl MemoryBlobStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl BlobStore for MemoryBlobStore {
    fn put_blob(&self, cid: &str, data: &[u8]) -> Result<(), StorageError> {
        let computed =
            crate::content_hash::cid_multibase(neco_cid::Codec::Raw, data).map_err(|err| {
                StorageError::new(
                    "compute blob cid",
                    cid,
                    StorageErrorKind::CidMismatch,
                    err.to_string(),
                )
                .with_source(err)
            })?;
        if computed != cid {
            return Err(StorageError::new(
                "put blob",
                cid,
                StorageErrorKind::CidMismatch,
                format!("computed CID {computed} differs from expected {cid}"),
            ));
        }
        let mut guard = self.blobs.write().map_err(|_| {
            StorageError::new(
                "put blob",
                cid,
                StorageErrorKind::Conflict,
                "memory blob lock poisoned",
            )
        })?;
        guard.insert(cid.to_owned(), data.to_vec());
        Ok(())
    }

    fn get_blob(&self, cid: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let guard = self.blobs.read().map_err(|_| {
            StorageError::new(
                "get blob",
                cid,
                StorageErrorKind::Conflict,
                "memory blob lock poisoned",
            )
        })?;
        Ok(guard.get(cid).cloned())
    }

    fn has_blob(&self, cid: &str) -> Result<bool, StorageError> {
        let guard = self.blobs.read().map_err(|_| {
            StorageError::new(
                "has blob",
                cid,
                StorageErrorKind::Conflict,
                "memory blob lock poisoned",
            )
        })?;
        Ok(guard.contains_key(cid))
    }

    fn delete_blob(&self, cid: &str) -> Result<(), StorageError> {
        let mut guard = self.blobs.write().map_err(|_| {
            StorageError::new(
                "delete blob",
                cid,
                StorageErrorKind::Conflict,
                "memory blob lock poisoned",
            )
        })?;
        guard.remove(cid);
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct MemoryEventLogStore {
    events: RwLock<BTreeMap<u64, Vec<u8>>>,
    reads: AtomicU64,
}

impl MemoryEventLogStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl EventLogStore for MemoryEventLogStore {
    fn append_event(
        &self,
        seq: u64,
        _event_identity: &str,
        event_bytes: &[u8],
    ) -> Result<(), StorageError> {
        let mut events = self.events.write().map_err(|_| {
            StorageError::new(
                "append event",
                seq.to_string(),
                StorageErrorKind::Conflict,
                "event log lock poisoned",
            )
        })?;
        events.insert(seq, event_bytes.to_vec());
        Ok(())
    }

    fn get_event_by_seq(&self, seq: u64) -> Result<Option<Vec<u8>>, StorageError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let events = self.events.read().map_err(|_| {
            StorageError::new(
                "get event",
                seq.to_string(),
                StorageErrorKind::Conflict,
                "event log lock poisoned",
            )
        })?;
        Ok(events.get(&seq).cloned())
    }

    fn list_events_since(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>, StorageError> {
        let events = self.events.read().map_err(|_| {
            StorageError::new(
                "list events",
                after_seq.to_string(),
                StorageErrorKind::Conflict,
                "event log lock poisoned",
            )
        })?;
        let mut out = Vec::new();
        for (&seq, bytes) in events.range((after_seq.saturating_add(1))..) {
            let _ = seq;
            self.reads.fetch_add(1, Ordering::Relaxed);
            out.push(bytes.clone());
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    fn all_events(&self) -> Result<Vec<Vec<u8>>, StorageError> {
        let events = self.events.read().map_err(|_| {
            StorageError::new(
                "all events",
                "*",
                StorageErrorKind::Conflict,
                "event log lock poisoned",
            )
        })?;
        self.reads.fetch_add(events.len() as u64, Ordering::Relaxed);
        Ok(events.values().cloned().collect())
    }

    fn last_seq(&self) -> Result<u64, StorageError> {
        let events = self.events.read().map_err(|_| {
            StorageError::new(
                "last seq",
                "*",
                StorageErrorKind::Conflict,
                "event log lock poisoned",
            )
        })?;
        Ok(events.keys().next_back().copied().unwrap_or(0))
    }

    fn event_read_count(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Default)]
struct MemoryMetaInner {
    tables: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    did_sessions: BTreeMap<String, BTreeSet<String>>,
    session_to_did: BTreeMap<String, String>,
    event_identity_to_seq: BTreeMap<String, u64>,
    generation_identity: String,
}

#[derive(Debug)]
pub struct MemoryMetadataStore {
    inner: RwLock<MemoryMetaInner>,
    account_reads: AtomicU64,
    session_reads: AtomicU64,
    index_reads: AtomicU64,
}

impl Default for MemoryMetadataStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryMetadataStore {
    pub fn new() -> Self {
        Self::with_generation(String::new())
    }

    pub fn with_generation(generation_identity: String) -> Self {
        Self {
            inner: RwLock::new(MemoryMetaInner {
                generation_identity,
                ..MemoryMetaInner::default()
            }),
            account_reads: AtomicU64::new(0),
            session_reads: AtomicU64::new(0),
            index_reads: AtomicU64::new(0),
        }
    }

    fn record_table_read(&self, table: &str, count: u64) {
        match table {
            TABLE_ACCOUNTS => {
                self.account_reads.fetch_add(count, Ordering::Relaxed);
            }
            TABLE_SESSIONS => {
                self.session_reads.fetch_add(count, Ordering::Relaxed);
            }
            TABLE_HANDLE_INDEX | TABLE_DID_SESSIONS_INDEX | TABLE_EVENT_IDENTITY_INDEX => {
                self.index_reads.fetch_add(count, Ordering::Relaxed);
            }
            _ => {}
        }
    }
}

impl PdsMetadataStore for MemoryMetadataStore {
    fn schema_version(&self) -> Result<u32, StorageError> {
        Ok(PDS_STORAGE_SCHEMA_VERSION)
    }

    fn event_generation_identity(&self) -> Result<String, StorageError> {
        let guard = self.inner.read().map_err(|_| {
            StorageError::new(
                "read generation",
                TABLE_META,
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        Ok(guard.generation_identity.clone())
    }

    fn set_event_generation_identity(&self, identity: &str) -> Result<(), StorageError> {
        let mut guard = self.inner.write().map_err(|_| {
            StorageError::new(
                "write generation",
                TABLE_META,
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        guard.generation_identity = identity.to_owned();
        Ok(())
    }

    fn get_kv(&self, table: &'static str, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        self.record_table_read(table, 1);
        let guard = self.inner.read().map_err(|_| {
            StorageError::new(
                "get kv",
                table,
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        Ok(guard.tables.get(table).and_then(|t| t.get(key)).cloned())
    }

    fn put_kv(&self, table: &'static str, key: &str, value: &[u8]) -> Result<(), StorageError> {
        let mut guard = self.inner.write().map_err(|_| {
            StorageError::new(
                "put kv",
                table,
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        guard
            .tables
            .entry(table.to_owned())
            .or_default()
            .insert(key.to_owned(), value.to_vec());
        Ok(())
    }

    fn delete_kv(&self, table: &'static str, key: &str) -> Result<(), StorageError> {
        let mut guard = self.inner.write().map_err(|_| {
            StorageError::new(
                "delete kv",
                table,
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        if let Some(t) = guard.tables.get_mut(table) {
            t.remove(key);
        }
        Ok(())
    }

    fn list_kv(&self, table: &'static str) -> Result<Vec<(String, Vec<u8>)>, StorageError> {
        let guard = self.inner.read().map_err(|_| {
            StorageError::new(
                "list kv",
                table,
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        let items: Vec<(String, Vec<u8>)> = guard
            .tables
            .get(table)
            .map(|t| t.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        self.record_table_read(table, items.len() as u64);
        Ok(items)
    }

    fn put_account_with_handle(
        &self,
        did: &str,
        handle: &str,
        account_bytes: &[u8],
    ) -> Result<(), StorageError> {
        let mut guard = self.inner.write().map_err(|_| {
            StorageError::new(
                "put account",
                did,
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        if let Some(old_bytes) = guard
            .tables
            .get(TABLE_ACCOUNTS)
            .and_then(|t| t.get(did))
            .cloned()
        {
            if let Ok(parsed) = crate::contracts::parse_exact_json_bytes(&old_bytes) {
                if let Some(old_handle) = parsed
                    .get("handle")
                    .and_then(necoherence::exact_json::JsonValue::as_str)
                {
                    if old_handle != handle {
                        if let Some(idx) = guard.tables.get_mut(TABLE_HANDLE_INDEX) {
                            if idx.get(old_handle).map(Vec::as_slice) == Some(did.as_bytes()) {
                                idx.remove(old_handle);
                            }
                        }
                    }
                }
            }
        }
        guard
            .tables
            .entry(TABLE_ACCOUNTS.to_owned())
            .or_default()
            .insert(did.to_owned(), account_bytes.to_vec());
        guard
            .tables
            .entry(TABLE_HANDLE_INDEX.to_owned())
            .or_default()
            .insert(handle.to_owned(), did.as_bytes().to_vec());
        Ok(())
    }

    fn resolve_handle(&self, handle: &str) -> Result<Option<String>, StorageError> {
        self.index_reads.fetch_add(1, Ordering::Relaxed);
        let guard = self.inner.read().map_err(|_| {
            StorageError::new(
                "resolve handle",
                handle,
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        let Some(bytes) = guard
            .tables
            .get(TABLE_HANDLE_INDEX)
            .and_then(|t| t.get(handle))
        else {
            return Ok(None);
        };
        let did = String::from_utf8(bytes.clone()).map_err(|err| {
            StorageError::new(
                "resolve handle",
                handle,
                StorageErrorKind::Decode,
                err.to_string(),
            )
            .with_source(err)
        })?;
        Ok(Some(did))
    }

    fn delete_account_with_handle(&self, did: &str, handle: &str) -> Result<(), StorageError> {
        let mut guard = self.inner.write().map_err(|_| {
            StorageError::new(
                "delete account",
                did,
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        if let Some(t) = guard.tables.get_mut(TABLE_ACCOUNTS) {
            t.remove(did);
        }
        if let Some(idx) = guard.tables.get_mut(TABLE_HANDLE_INDEX) {
            if idx.get(handle).map(Vec::as_slice) == Some(did.as_bytes()) {
                idx.remove(handle);
            }
        }
        Ok(())
    }

    fn put_session_for_did(
        &self,
        did: &str,
        token_hash: &str,
        session_bytes: &[u8],
    ) -> Result<(), StorageError> {
        let mut guard = self.inner.write().map_err(|_| {
            StorageError::new(
                "put session",
                token_hash,
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        guard
            .tables
            .entry(TABLE_SESSIONS.to_owned())
            .or_default()
            .insert(token_hash.to_owned(), session_bytes.to_vec());
        guard
            .did_sessions
            .entry(did.to_owned())
            .or_default()
            .insert(token_hash.to_owned());
        guard
            .session_to_did
            .insert(token_hash.to_owned(), did.to_owned());
        Ok(())
    }

    fn delete_session(&self, token_hash: &str) -> Result<(), StorageError> {
        let mut guard = self.inner.write().map_err(|_| {
            StorageError::new(
                "delete session",
                token_hash,
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        if let Some(t) = guard.tables.get_mut(TABLE_SESSIONS) {
            t.remove(token_hash);
        }
        if let Some(did) = guard.session_to_did.remove(token_hash) {
            if let Some(set) = guard.did_sessions.get_mut(&did) {
                set.remove(token_hash);
            }
        }
        Ok(())
    }

    fn delete_sessions_for_did(&self, did: &str) -> Result<usize, StorageError> {
        self.index_reads.fetch_add(1, Ordering::Relaxed);
        let mut guard = self.inner.write().map_err(|_| {
            StorageError::new(
                "delete sessions for did",
                did,
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        let Some(hashes) = guard.did_sessions.remove(did) else {
            return Ok(0);
        };
        let count = hashes.len();
        for hash in &hashes {
            guard.session_to_did.remove(hash);
            if let Some(t) = guard.tables.get_mut(TABLE_SESSIONS) {
                t.remove(hash);
            }
        }
        Ok(count)
    }

    fn list_session_hashes_for_did(&self, did: &str) -> Result<Vec<String>, StorageError> {
        self.index_reads.fetch_add(1, Ordering::Relaxed);
        let guard = self.inner.read().map_err(|_| {
            StorageError::new(
                "list sessions for did",
                did,
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        Ok(guard
            .did_sessions
            .get(did)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default())
    }

    fn put_event_identity_index(&self, identity: &str, seq: u64) -> Result<(), StorageError> {
        let mut guard = self.inner.write().map_err(|_| {
            StorageError::new(
                "put event index",
                identity,
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        guard.event_identity_to_seq.insert(identity.to_owned(), seq);
        Ok(())
    }

    fn lookup_event_seq_by_identity(&self, identity: &str) -> Result<Option<u64>, StorageError> {
        self.index_reads.fetch_add(1, Ordering::Relaxed);
        let guard = self.inner.read().map_err(|_| {
            StorageError::new(
                "lookup event index",
                identity,
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        Ok(guard.event_identity_to_seq.get(identity).copied())
    }

    fn apply_batch(&self, ops: &[MetadataBatchOp]) -> Result<(), StorageError> {
        let mut guard = self.inner.write().map_err(|_| {
            StorageError::new(
                "apply batch",
                "batch",
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        for op in ops {
            match op {
                MetadataBatchOp::Put { table, key, value } => {
                    guard
                        .tables
                        .entry((*table).to_owned())
                        .or_default()
                        .insert(key.clone(), value.clone());
                }
                MetadataBatchOp::Delete { table, key } => {
                    if let Some(t) = guard.tables.get_mut(*table) {
                        t.remove(key);
                    }
                }
                MetadataBatchOp::PutHandleIndex { handle, did } => {
                    guard
                        .tables
                        .entry(TABLE_HANDLE_INDEX.to_owned())
                        .or_default()
                        .insert(handle.clone(), did.as_bytes().to_vec());
                }
                MetadataBatchOp::DeleteHandleIndex { handle, did } => {
                    if let Some(t) = guard.tables.get_mut(TABLE_HANDLE_INDEX) {
                        if t.get(handle).map(Vec::as_slice) == Some(did.as_bytes()) {
                            t.remove(handle);
                        }
                    }
                }
                MetadataBatchOp::PutSessionIndex { did, token_hash } => {
                    guard
                        .did_sessions
                        .entry(did.clone())
                        .or_default()
                        .insert(token_hash.clone());
                    guard.session_to_did.insert(token_hash.clone(), did.clone());
                }
                MetadataBatchOp::DeleteSessionIndex { did, token_hash } => {
                    if let Some(set) = guard.did_sessions.get_mut(did) {
                        set.remove(token_hash);
                    }
                    guard.session_to_did.remove(token_hash);
                }
                MetadataBatchOp::PutEventIdentityIndex { identity, seq } => {
                    guard.event_identity_to_seq.insert(identity.clone(), *seq);
                }
            }
        }
        Ok(())
    }

    fn read_metrics(&self) -> StorageReadMetrics {
        StorageReadMetrics {
            account_reads: self.account_reads.load(Ordering::Relaxed),
            session_reads: self.session_reads.load(Ordering::Relaxed),
            index_reads: self.index_reads.load(Ordering::Relaxed),
        }
    }

    fn inspect_stats(&self) -> Result<MetadataTableStats, StorageError> {
        let guard = self.inner.read().map_err(|_| {
            StorageError::new(
                "inspect stats",
                "*",
                StorageErrorKind::Conflict,
                "metadata lock poisoned",
            )
        })?;
        let mut table_names = Vec::new();
        let mut total_value_bytes = 0u64;
        for (name, table) in &guard.tables {
            table_names.push(name.clone());
            for v in table.values() {
                total_value_bytes = total_value_bytes.saturating_add(v.len() as u64);
            }
        }
        Ok(MetadataTableStats {
            table_names,
            total_value_bytes,
        })
    }
}

pub struct PdsStorageBundle {
    pub metadata: Arc<dyn PdsMetadataStore>,
    pub blobs: Arc<dyn BlobStore>,
    pub events: Arc<dyn EventLogStore>,
}

impl PdsStorageBundle {
    pub fn in_memory() -> Self {
        Self {
            metadata: Arc::new(MemoryMetadataStore::new()),
            blobs: Arc::new(MemoryBlobStore::new()),
            events: Arc::new(MemoryEventLogStore::new()),
        }
    }
}
