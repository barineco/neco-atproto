use neco_atproto_server_core::json::JsonValueExt;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

fn lock_read<'a, T>(
    lock: &'a RwLock<T>,
    operation: &'static str,
    subject: impl Into<String>,
    detail: &'static str,
) -> Result<std::sync::RwLockReadGuard<'a, T>, StorageError> {
    match lock.read() {
        Ok(guard) => Ok(guard),
        Err(poisoned) => {
            drop(poisoned);
            Err(StorageError::new(
                operation,
                subject,
                StorageErrorKind::Conflict,
                detail,
            ))
        }
    }
}

fn lock_write<'a, T>(
    lock: &'a RwLock<T>,
    operation: &'static str,
    subject: impl Into<String>,
    detail: &'static str,
) -> Result<std::sync::RwLockWriteGuard<'a, T>, StorageError> {
    match lock.write() {
        Ok(guard) => Ok(guard),
        Err(poisoned) => {
            drop(poisoned);
            Err(StorageError::new(
                operation,
                subject,
                StorageErrorKind::Conflict,
                detail,
            ))
        }
    }
}

pub const PDS_STORAGE_SCHEMA_VERSION: u32 = 8;
pub(crate) const KEY_STORAGE_STATE: &str = "storage_state";
pub(crate) const KEY_SCHEMA_VERSION: &str = "schema_version";
pub(crate) const KEY_EVENT_GENERATION_IDENTITY: &str = "event_generation_identity";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReport {
    pub imported: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageState {
    Legacy7 {
        after_seq: Option<u64>,
        report: MigrationReport,
    },
    Current8 {
        migrated: Option<MigrationReport>,
    },
}

impl StorageState {
    pub const fn schema_version(&self) -> u32 {
        match self {
            Self::Legacy7 { .. } => 7,
            Self::Current8 { .. } => 8,
        }
    }
}

pub trait BlobRead: Send + Sync {
    fn get_blob(&self, cid: &str) -> Result<Option<Vec<u8>>, StorageError>;
    fn has_blob(&self, cid: &str) -> Result<bool, StorageError>;
}

pub(crate) trait BlobWrite: BlobRead {
    fn put_blob(&self, cid: &str, data: &[u8]) -> Result<(), StorageError>;
    #[allow(dead_code)]
    fn delete_blob(&self, cid: &str) -> Result<(), StorageError>;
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
pub const TABLE_PLC_GENESIS_REJECTIONS: &str = "plc_genesis_rejections";
pub const TABLE_PENDING_PLC_UPDATES: &str = "pending_plc_updates";
pub const TABLE_REPO_RETENTION: &str = "repository_retention";
pub const TABLE_JOURNALS: &str = "journals";
pub const TABLE_ACCOUNT_TRANSITION_RECEIPTS: &str = "account_transition_receipts";
pub const TABLE_ACCOUNT_DELETION_TOKENS: &str = "account_deletion_tokens";
pub const TABLE_PLC_OPERATION_TOKENS: &str = "plc_operation_tokens";
pub const TABLE_ACTIVATION_EVENT_RECEIPTS: &str = "activation_event_receipts";
pub const TABLE_HOSTING_ACTION_RECEIPTS: &str = "hosting_action_receipts";
pub const TABLE_EVENTS: &str = "events";
pub const TABLE_EVENT_IDENTITY_INDEX: &str = "idx_event_identity_to_seq";
pub const TABLE_OAUTH_PAR_REQUESTS: &str = "oauth_par_requests";
pub const TABLE_OAUTH_AUTH_CODES: &str = "oauth_auth_codes";
pub const TABLE_OAUTH_TOKENS: &str = "oauth_tokens";
pub const TABLE_OAUTH_DPOP_NONCES: &str = "oauth_dpop_nonces";
pub const TABLE_OAUTH_DPOP_JTIS: &str = "oauth_dpop_jtis";
pub const TABLE_INVITE_CODES: &str = "invite_codes";

pub trait PdsMetadataRead: Send + Sync {
    fn schema_version(&self) -> Result<u32, StorageError>;
    fn event_generation_identity(&self) -> Result<String, StorageError>;
    fn get_kv(&self, table: &'static str, key: &str) -> Result<Option<Vec<u8>>, StorageError>;
    fn list_kv(&self, table: &'static str) -> Result<Vec<(String, Vec<u8>)>, StorageError>;
    fn resolve_handle(&self, handle: &str) -> Result<Option<String>, StorageError>;
    fn list_session_hashes_for_did(&self, did: &str) -> Result<Vec<String>, StorageError>;
    fn lookup_event_seq_by_identity(&self, identity: &str) -> Result<Option<u64>, StorageError>;
    fn read_metrics(&self) -> StorageReadMetrics;
    fn inspect_stats(&self) -> Result<MetadataTableStats, StorageError>;
    fn get_event_by_seq(
        &self,
        seq: u64,
    ) -> Result<Option<crate::persistent_state::DurableEvent>, StorageError>;
    fn find_event(
        &self,
        identity: &str,
    ) -> Result<Option<crate::persistent_state::DurableEvent>, StorageError>;
    fn list_events_since(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<crate::persistent_state::DurableEvent>, StorageError>;
    fn all_events(&self) -> Result<Vec<crate::persistent_state::DurableEvent>, StorageError>;
    fn last_seq(&self) -> Result<u64, StorageError>;
    fn event_read_count(&self) -> u64;
}

#[allow(dead_code)]
pub(crate) trait PdsMetadataWrite: PdsMetadataRead {
    fn set_event_generation_identity(&self, identity: &str) -> Result<(), StorageError>;
    fn put_kv(&self, table: &'static str, key: &str, value: &[u8]) -> Result<(), StorageError>;
    fn delete_kv(&self, table: &'static str, key: &str) -> Result<(), StorageError>;
    fn put_account_with_handle(
        &self,
        did: &str,
        handle: &str,
        account_bytes: &[u8],
    ) -> Result<(), StorageError>;
    fn delete_account_with_handle(&self, did: &str, handle: &str) -> Result<(), StorageError>;
    fn put_session_for_did(
        &self,
        did: &str,
        token_hash: &str,
        session_bytes: &[u8],
    ) -> Result<(), StorageError>;
    fn delete_session(&self, token_hash: &str) -> Result<(), StorageError>;
    fn delete_sessions_for_did(&self, did: &str) -> Result<usize, StorageError>;
    fn put_event_identity_index(&self, identity: &str, seq: u64) -> Result<(), StorageError>;
    fn apply_batch(&self, ops: &[MetadataBatchOp]) -> Result<(), StorageError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MetadataBatchOp {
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
    AppendEvent {
        seq: u64,
        identity: String,
        bytes: Vec<u8>,
    },
    ImportEvent {
        seq: u64,
        identity: String,
        bytes: Vec<u8>,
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

impl BlobRead for MemoryBlobStore {
    fn get_blob(&self, cid: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let guard = lock_read(&self.blobs, "get blob", cid, "memory blob lock poisoned")?;
        Ok(guard.get(cid).cloned())
    }

    fn has_blob(&self, cid: &str) -> Result<bool, StorageError> {
        let guard = lock_read(&self.blobs, "has blob", cid, "memory blob lock poisoned")?;
        Ok(guard.contains_key(cid))
    }
}

impl BlobWrite for MemoryBlobStore {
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
        let mut guard = lock_write(&self.blobs, "put blob", cid, "memory blob lock poisoned")?;
        guard.insert(cid.to_owned(), data.to_vec());
        Ok(())
    }

    fn delete_blob(&self, cid: &str) -> Result<(), StorageError> {
        let mut guard = lock_write(&self.blobs, "delete blob", cid, "memory blob lock poisoned")?;
        guard.remove(cid);
        Ok(())
    }
}

#[derive(Debug, Default)]
struct MemoryMetaInner {
    tables: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    did_sessions: BTreeMap<String, BTreeSet<String>>,
    session_to_did: BTreeMap<String, String>,
    event_identity_to_seq: BTreeMap<String, u64>,
    events: BTreeMap<u64, Vec<u8>>,
    generation_identity: String,
}

#[derive(Debug)]
pub struct MemoryMetadataStore {
    inner: RwLock<MemoryMetaInner>,
    account_reads: AtomicU64,
    session_reads: AtomicU64,
    index_reads: AtomicU64,
    event_reads: AtomicU64,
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
        let mut tables = BTreeMap::new();
        if let Ok(encoded) = serde_json::to_vec(&StorageState::Current8 { migrated: None }) {
            let mut meta = BTreeMap::new();
            meta.insert(KEY_STORAGE_STATE.to_owned(), encoded);
            tables.insert(TABLE_META.to_owned(), meta);
        }
        Self {
            inner: RwLock::new(MemoryMetaInner {
                tables,
                generation_identity,
                ..MemoryMetaInner::default()
            }),
            account_reads: AtomicU64::new(0),
            session_reads: AtomicU64::new(0),
            index_reads: AtomicU64::new(0),
            event_reads: AtomicU64::new(0),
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

impl PdsMetadataRead for MemoryMetadataStore {
    fn schema_version(&self) -> Result<u32, StorageError> {
        let guard = lock_read(
            &self.inner,
            "read schema version",
            TABLE_META,
            "metadata lock poisoned",
        )?;
        match guard
            .tables
            .get(TABLE_META)
            .and_then(|meta| meta.get(KEY_STORAGE_STATE))
        {
            Some(bytes) => {
                let state: StorageState = serde_json::from_slice(bytes).map_err(|err| {
                    StorageError::new(
                        "decode storage state",
                        KEY_STORAGE_STATE,
                        StorageErrorKind::Decode,
                        err.to_string(),
                    )
                    .with_source(err)
                })?;
                Ok(state.schema_version())
            }
            None => Ok(PDS_STORAGE_SCHEMA_VERSION),
        }
    }

    fn event_generation_identity(&self) -> Result<String, StorageError> {
        let guard = lock_read(
            &self.inner,
            "read generation",
            TABLE_META,
            "metadata lock poisoned",
        )?;
        Ok(guard.generation_identity.clone())
    }

    fn get_kv(&self, table: &'static str, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        self.record_table_read(table, 1);
        let guard = lock_read(&self.inner, "get kv", table, "metadata lock poisoned")?;
        Ok(guard.tables.get(table).and_then(|t| t.get(key)).cloned())
    }

    fn list_kv(&self, table: &'static str) -> Result<Vec<(String, Vec<u8>)>, StorageError> {
        let guard = lock_read(&self.inner, "list kv", table, "metadata lock poisoned")?;
        let items: Vec<(String, Vec<u8>)> = guard
            .tables
            .get(table)
            .map(|t| t.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        self.record_table_read(table, items.len() as u64);
        Ok(items)
    }

    fn resolve_handle(&self, handle: &str) -> Result<Option<String>, StorageError> {
        self.index_reads.fetch_add(1, Ordering::Relaxed);
        let guard = lock_read(
            &self.inner,
            "resolve handle",
            handle,
            "metadata lock poisoned",
        )?;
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

    fn list_session_hashes_for_did(&self, did: &str) -> Result<Vec<String>, StorageError> {
        self.index_reads.fetch_add(1, Ordering::Relaxed);
        let guard = lock_read(
            &self.inner,
            "list sessions for did",
            did,
            "metadata lock poisoned",
        )?;
        Ok(guard
            .did_sessions
            .get(did)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default())
    }

    fn lookup_event_seq_by_identity(&self, identity: &str) -> Result<Option<u64>, StorageError> {
        self.index_reads.fetch_add(1, Ordering::Relaxed);
        let guard = lock_read(
            &self.inner,
            "lookup event index",
            identity,
            "metadata lock poisoned",
        )?;
        Ok(guard.event_identity_to_seq.get(identity).copied())
    }

    fn read_metrics(&self) -> StorageReadMetrics {
        StorageReadMetrics {
            account_reads: self.account_reads.load(Ordering::Relaxed),
            session_reads: self.session_reads.load(Ordering::Relaxed),
            index_reads: self.index_reads.load(Ordering::Relaxed),
        }
    }

    fn inspect_stats(&self) -> Result<MetadataTableStats, StorageError> {
        let guard = lock_read(&self.inner, "inspect stats", "*", "metadata lock poisoned")?;
        let mut table_names = Vec::new();
        let mut total_value_bytes = 0u64;
        for (name, table) in &guard.tables {
            table_names.push(name.clone());
            for v in table.values() {
                total_value_bytes = total_value_bytes.saturating_add(v.len() as u64);
            }
        }
        if !guard.events.is_empty() {
            table_names.push(TABLE_EVENTS.to_owned());
            for v in guard.events.values() {
                total_value_bytes = total_value_bytes.saturating_add(v.len() as u64);
            }
        }
        Ok(MetadataTableStats {
            table_names,
            total_value_bytes,
        })
    }

    fn get_event_by_seq(
        &self,
        seq: u64,
    ) -> Result<Option<crate::persistent_state::DurableEvent>, StorageError> {
        self.event_reads.fetch_add(1, Ordering::Relaxed);
        let raw = {
            let guard = lock_read(
                &self.inner,
                "get event",
                seq.to_string(),
                "metadata lock poisoned",
            )?;
            guard.events.get(&seq).cloned()
        };
        match raw {
            Some(bytes) => crate::event_codec::decode_event(&bytes).map(Some),
            None => Ok(None),
        }
    }

    fn find_event(
        &self,
        identity: &str,
    ) -> Result<Option<crate::persistent_state::DurableEvent>, StorageError> {
        let Some(seq) = PdsMetadataRead::lookup_event_seq_by_identity(self, identity)? else {
            return Ok(None);
        };
        self.get_event_by_seq(seq)
    }

    fn list_events_since(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<crate::persistent_state::DurableEvent>, StorageError> {
        if limit == 0 || after_seq == u64::MAX {
            return Ok(Vec::new());
        }
        let raw = {
            let guard = lock_read(
                &self.inner,
                "list events",
                after_seq.to_string(),
                "metadata lock poisoned",
            )?;
            let mut items = Vec::new();
            for (_seq, bytes) in guard.events.range((after_seq + 1)..) {
                items.push(bytes.clone());
                if items.len() >= limit {
                    break;
                }
            }
            items
        };
        let mut out = Vec::with_capacity(raw.len());
        for bytes in raw {
            self.event_reads.fetch_add(1, Ordering::Relaxed);
            out.push(crate::event_codec::decode_event(&bytes)?);
        }
        Ok(out)
    }

    fn all_events(&self) -> Result<Vec<crate::persistent_state::DurableEvent>, StorageError> {
        let raw: Vec<Vec<u8>> = {
            let guard = lock_read(&self.inner, "all events", "*", "metadata lock poisoned")?;
            guard.events.values().cloned().collect()
        };
        let mut out = Vec::with_capacity(raw.len());
        for bytes in raw {
            self.event_reads.fetch_add(1, Ordering::Relaxed);
            out.push(crate::event_codec::decode_event(&bytes)?);
        }
        Ok(out)
    }

    fn last_seq(&self) -> Result<u64, StorageError> {
        let guard = lock_read(&self.inner, "last seq", "*", "metadata lock poisoned")?;
        Ok(guard.events.keys().next_back().copied().unwrap_or(0))
    }

    fn event_read_count(&self) -> u64 {
        self.event_reads.load(Ordering::Relaxed)
    }
}

impl PdsMetadataWrite for MemoryMetadataStore {
    fn set_event_generation_identity(&self, identity: &str) -> Result<(), StorageError> {
        let mut guard = lock_write(
            &self.inner,
            "write generation",
            TABLE_META,
            "metadata lock poisoned",
        )?;
        guard.generation_identity = identity.to_owned();
        Ok(())
    }

    fn put_kv(&self, table: &'static str, key: &str, value: &[u8]) -> Result<(), StorageError> {
        let mut guard = lock_write(&self.inner, "put kv", table, "metadata lock poisoned")?;
        guard
            .tables
            .entry(table.to_owned())
            .or_default()
            .insert(key.to_owned(), value.to_vec());
        Ok(())
    }

    fn delete_kv(&self, table: &'static str, key: &str) -> Result<(), StorageError> {
        let mut guard = lock_write(&self.inner, "delete kv", table, "metadata lock poisoned")?;
        if let Some(t) = guard.tables.get_mut(table) {
            t.remove(key);
        }
        Ok(())
    }

    fn put_account_with_handle(
        &self,
        did: &str,
        handle: &str,
        account_bytes: &[u8],
    ) -> Result<(), StorageError> {
        let mut guard = lock_write(&self.inner, "put account", did, "metadata lock poisoned")?;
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

    fn delete_account_with_handle(&self, did: &str, handle: &str) -> Result<(), StorageError> {
        let mut guard = lock_write(&self.inner, "delete account", did, "metadata lock poisoned")?;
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
        let mut guard = lock_write(
            &self.inner,
            "put session",
            token_hash,
            "metadata lock poisoned",
        )?;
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
        let mut guard = lock_write(
            &self.inner,
            "delete session",
            token_hash,
            "metadata lock poisoned",
        )?;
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
        let mut guard = lock_write(
            &self.inner,
            "delete sessions for did",
            did,
            "metadata lock poisoned",
        )?;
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

    fn put_event_identity_index(&self, identity: &str, seq: u64) -> Result<(), StorageError> {
        let mut guard = lock_write(
            &self.inner,
            "put event index",
            identity,
            "metadata lock poisoned",
        )?;
        guard.event_identity_to_seq.insert(identity.to_owned(), seq);
        Ok(())
    }

    fn apply_batch(&self, ops: &[MetadataBatchOp]) -> Result<(), StorageError> {
        let mut guard = lock_write(
            &self.inner,
            "apply batch",
            "batch",
            "metadata lock poisoned",
        )?;
        let mut staged_append_seqs = BTreeSet::new();
        for op in ops {
            if let MetadataBatchOp::AppendEvent { seq, .. } = op {
                if guard.events.contains_key(seq) || !staged_append_seqs.insert(*seq) {
                    return Err(StorageError::new(
                        "append event",
                        seq.to_string(),
                        StorageErrorKind::Conflict,
                        format!("event seq {seq} already exists"),
                    ));
                }
            }
        }
        for op in ops {
            match op {
                MetadataBatchOp::Put { table, key, value } => {
                    if *table == TABLE_META && key == KEY_EVENT_GENERATION_IDENTITY {
                        if let Ok(identity) = std::str::from_utf8(value) {
                            guard.generation_identity = identity.to_owned();
                        }
                    }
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
                MetadataBatchOp::AppendEvent {
                    seq,
                    identity: _,
                    bytes,
                }
                | MetadataBatchOp::ImportEvent {
                    seq,
                    identity: _,
                    bytes,
                } => {
                    guard.events.insert(*seq, bytes.clone());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistent_state::DurableEvent;
    use neco_atproto_core::Did;
    use neco_atproto_sync::{
        encode_account_event, verify_account_event, PdsEventAuthScope, PdsEventCoverage,
        PdsEventCursor, PdsEventIdentity, PdsEventNamespace, PdsEventProvenance,
        PdsSourceGeneration,
    };

    fn sample_event(seq: u64) -> DurableEvent {
        let did = Did::new("did:plc:alice").expect("did");
        let payload =
            encode_account_event(seq, &did, "2026-10-15T10:00:00Z", true, None).expect("payload");
        let payload_cid =
            crate::content_hash::cid_multibase(neco_cid::Codec::Raw, &payload).expect("cid");
        let gen_id = "gen-mem".to_owned();
        let namespace = PdsEventNamespace::new(
            "did:web:pds.example".to_owned(),
            "https://pds.example".to_owned(),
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
        let generation =
            PdsSourceGeneration::new("source-1".to_owned(), gen_id.clone(), "obs-1".to_owned(), 1)
                .expect("generation");
        let cursor = PdsEventCursor::new(namespace, gen_id.clone(), seq).expect("cursor");
        let auth_scope = PdsEventAuthScope::PublicSync {
            capability_identity: "cap-1".to_owned(),
            declaration_revision: 1,
        };
        let coverage = PdsEventCoverage::new(
            "source-1".to_owned(),
            gen_id,
            vec![did.as_str().to_owned()],
            vec!["#account".to_owned()],
            auth_scope.clone(),
            100,
            seq,
        )
        .expect("coverage");
        let (receipt, witness) =
            verify_account_event(&identity, did.as_str(), seq, &payload).expect("verify");
        DurableEvent::new_account(
            identity,
            generation,
            cursor,
            "2026-10-15T10:00:00Z".to_owned(),
            seq.to_string(),
            payload,
            receipt,
            witness,
            coverage,
            auth_scope,
            "cap-1".to_owned(),
        )
        .expect("durable event")
    }

    #[test]
    fn memory_metadata_store_events_and_append_atomicity() {
        let store = MemoryMetadataStore::new();
        assert_eq!(PdsMetadataRead::schema_version(&store).expect("version"), 8);
        let e1 = sample_event(1);
        let e1_id = e1.identity().expect("e1 id");
        let e1_bytes = crate::event_codec::encode_event(&e1).expect("encode");

        PdsMetadataWrite::apply_batch(
            &store,
            &[
                MetadataBatchOp::AppendEvent {
                    seq: 1,
                    identity: e1_id.clone(),
                    bytes: e1_bytes.clone(),
                },
                MetadataBatchOp::PutEventIdentityIndex {
                    identity: e1_id.clone(),
                    seq: 1,
                },
            ],
        )
        .expect("append");
        assert_eq!(PdsMetadataRead::last_seq(&store).expect("last_seq"), 1);
        assert_eq!(
            PdsMetadataRead::find_event(&store, &e1_id).expect("find"),
            Some(e1.clone())
        );

        let conflict = PdsMetadataWrite::apply_batch(
            &store,
            &[
                MetadataBatchOp::Put {
                    table: TABLE_META,
                    key: "atomic_canary".to_owned(),
                    value: b"nope".to_vec(),
                },
                MetadataBatchOp::AppendEvent {
                    seq: 1,
                    identity: e1_id.clone(),
                    bytes: e1_bytes.clone(),
                },
            ],
        )
        .expect_err("duplicate AppendEvent must fail");
        assert_eq!(conflict.kind, StorageErrorKind::Conflict);
        assert!(PdsMetadataRead::get_kv(&store, TABLE_META, "atomic_canary")
            .expect("canary")
            .is_none());

        PdsMetadataWrite::apply_batch(
            &store,
            &[MetadataBatchOp::ImportEvent {
                seq: 1,
                identity: e1_id,
                bytes: e1_bytes,
            }],
        )
        .expect("ImportEvent overwrites");

        PdsMetadataWrite::put_account_with_handle(
            &store,
            "did:plc:alice",
            "alice.test",
            br#"{"did":"did:plc:alice","handle":"alice.test"}"#,
        )
        .expect("put account");
        assert_eq!(
            PdsMetadataRead::resolve_handle(&store, "alice.test").expect("resolve"),
            Some("did:plc:alice".to_owned())
        );
        PdsMetadataWrite::delete_account_with_handle(&store, "did:plc:alice", "alice.test")
            .expect("delete account");
        assert_eq!(
            PdsMetadataRead::resolve_handle(&store, "alice.test").expect("resolve after delete"),
            None
        );
    }
}
