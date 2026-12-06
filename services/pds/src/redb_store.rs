use neco_atproto_server_core::json::JsonValueExt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use redb::{Database, ReadableTable, TableDefinition, TableHandle};

use crate::storage_ports::{
    MetadataBatchOp, MetadataTableStats, PdsMetadataStore, StorageError, StorageErrorKind,
    StorageReadMetrics, PDS_STORAGE_SCHEMA_VERSION, TABLE_ACCOUNTS, TABLE_ACCOUNT_DELETION_TOKENS,
    TABLE_ACCOUNT_PREFERENCES, TABLE_ACCOUNT_TRANSITION_RECEIPTS, TABLE_ACTIVATION_EVENT_RECEIPTS,
    TABLE_BLOB_META, TABLE_DID_DOC_RECEIPTS, TABLE_DID_SESSIONS_INDEX, TABLE_EVENT_IDENTITY_INDEX,
    TABLE_HANDLE_INDEX, TABLE_HOSTING_ACTION_RECEIPTS, TABLE_INACTIVE_IMPORT_CANDIDATES,
    TABLE_INVITE_CODES, TABLE_JOURNALS, TABLE_META, TABLE_MISSING_BLOB_SNAPSHOTS,
    TABLE_NOTIFICATIONS, TABLE_OAUTH_AUTH_CODES, TABLE_OAUTH_DPOP_JTIS, TABLE_OAUTH_DPOP_NONCES,
    TABLE_OAUTH_PAR_REQUESTS, TABLE_OAUTH_TOKENS, TABLE_PENDING_PLC_GENESES,
    TABLE_PENDING_PLC_UPDATES, TABLE_PLC_OPERATION_TOKENS, TABLE_REPO_HEADS, TABLE_REPO_RETENTION,
    TABLE_SESSIONS, TABLE_SIGNING_KEY_REFS,
};

const KEY_SCHEMA_VERSION: &str = "schema_version";
const KEY_EVENT_GENERATION_IDENTITY: &str = "event_generation_identity";
const TABLE_SESSION_TO_DID: &str = "idx_session_to_did";

const ALL_KV_TABLES: &[&str] = &[
    TABLE_META,
    TABLE_ACCOUNTS,
    TABLE_HANDLE_INDEX,
    TABLE_SESSIONS,
    TABLE_DID_SESSIONS_INDEX,
    TABLE_SESSION_TO_DID,
    TABLE_ACCOUNT_PREFERENCES,
    TABLE_REPO_HEADS,
    TABLE_BLOB_META,
    TABLE_NOTIFICATIONS,
    TABLE_INACTIVE_IMPORT_CANDIDATES,
    TABLE_MISSING_BLOB_SNAPSHOTS,
    TABLE_SIGNING_KEY_REFS,
    TABLE_DID_DOC_RECEIPTS,
    TABLE_PENDING_PLC_GENESES,
    TABLE_PENDING_PLC_UPDATES,
    TABLE_REPO_RETENTION,
    TABLE_JOURNALS,
    TABLE_ACCOUNT_TRANSITION_RECEIPTS,
    TABLE_ACCOUNT_DELETION_TOKENS,
    TABLE_PLC_OPERATION_TOKENS,
    TABLE_ACTIVATION_EVENT_RECEIPTS,
    TABLE_HOSTING_ACTION_RECEIPTS,
    TABLE_EVENT_IDENTITY_INDEX,
    TABLE_OAUTH_PAR_REQUESTS,
    TABLE_OAUTH_AUTH_CODES,
    TABLE_OAUTH_TOKENS,
    TABLE_OAUTH_DPOP_NONCES,
    TABLE_OAUTH_DPOP_JTIS,
    TABLE_INVITE_CODES,
];

fn kv_table(name: &'static str) -> TableDefinition<'static, &'static str, &'static [u8]> {
    TableDefinition::new(name)
}

fn db_err(
    operation: &'static str,
    subject: impl Into<String>,
    err: impl std::error::Error + Send + Sync + 'static,
) -> StorageError {
    StorageError::new(
        operation,
        subject,
        StorageErrorKind::Database,
        err.to_string(),
    )
    .with_source(err)
}

#[derive(Debug)]
pub struct RedbMetadataStore {
    db: Database,
    path: PathBuf,
    account_reads: AtomicU64,
    session_reads: AtomicU64,
    index_reads: AtomicU64,
}

impl RedbMetadataStore {
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, StorageError> {
        let dir = directory.as_ref();
        fs::create_dir_all(dir).map_err(|err| {
            StorageError::new(
                "create metadata directory",
                dir.display().to_string(),
                StorageErrorKind::Io,
                err.to_string(),
            )
            .with_source(err)
        })?;
        let db_path = dir.join("pds-meta.redb");
        let legacy_json = dir.join("pds-state.json");
        if legacy_json.exists() && !db_path.exists() {
            let found = fs::read(&legacy_json)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                .and_then(|v| v.get("schema_version").and_then(|n| n.as_u64()))
                .map(|n| n as u32)
                .unwrap_or(6);
            return Err(StorageError::unsupported_schema(
                "open metadata store",
                legacy_json.display().to_string(),
                found,
            ));
        }

        let db = Database::create(&db_path)
            .map_err(|err| db_err("open redb database", db_path.display().to_string(), err))?;
        let store = Self {
            db,
            path: db_path,
            account_reads: AtomicU64::new(0),
            session_reads: AtomicU64::new(0),
            index_reads: AtomicU64::new(0),
        };
        store.initialize_schema()?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn initialize_schema(&self) -> Result<(), StorageError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|err| db_err("begin schema write", "pds-meta.redb", err))?;
        for &table_name in ALL_KV_TABLES {
            let _ = write_txn
                .open_table(kv_table(table_name))
                .map_err(|err| db_err("open table", table_name, err))?;
        }
        {
            let mut meta = write_txn
                .open_table(kv_table(TABLE_META))
                .map_err(|err| db_err("open meta table", TABLE_META, err))?;
            let existing = meta
                .get(KEY_SCHEMA_VERSION)
                .map_err(|err| db_err("read schema version", KEY_SCHEMA_VERSION, err))?
                .map(|g| g.value().to_vec());
            match existing {
                None => {
                    meta.insert(
                        KEY_SCHEMA_VERSION,
                        PDS_STORAGE_SCHEMA_VERSION.to_le_bytes().as_slice(),
                    )
                    .map_err(|err| db_err("write schema version", KEY_SCHEMA_VERSION, err))?;
                }
                Some(bytes) => {
                    let arr: [u8; 4] = bytes.as_slice().try_into().map_err(|_| {
                        StorageError::new(
                            "read schema version",
                            KEY_SCHEMA_VERSION,
                            StorageErrorKind::Decode,
                            "invalid schema version length",
                        )
                    })?;
                    let found = u32::from_le_bytes(arr);
                    if found != PDS_STORAGE_SCHEMA_VERSION {
                        return Err(StorageError::unsupported_schema(
                            "verify schema version",
                            self.path.display().to_string(),
                            found,
                        ));
                    }
                }
            }
        }
        write_txn
            .commit()
            .map_err(|err| db_err("commit schema init", "pds-meta.redb", err))?;
        Ok(())
    }

    fn record_read(&self, table: &str, count: u64) {
        match table {
            TABLE_ACCOUNTS => {
                self.account_reads.fetch_add(count, Ordering::Relaxed);
            }
            TABLE_SESSIONS => {
                self.session_reads.fetch_add(count, Ordering::Relaxed);
            }
            TABLE_HANDLE_INDEX
            | TABLE_DID_SESSIONS_INDEX
            | TABLE_SESSION_TO_DID
            | TABLE_EVENT_IDENTITY_INDEX => {
                self.index_reads.fetch_add(count, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    fn composite_did_session_key(did: &str, token_hash: &str) -> String {
        format!("{did}\u{1f}{token_hash}")
    }
}

impl PdsMetadataStore for RedbMetadataStore {
    fn schema_version(&self) -> Result<u32, StorageError> {
        let bytes = self
            .get_kv(TABLE_META, KEY_SCHEMA_VERSION)?
            .ok_or_else(|| {
                StorageError::new(
                    "read schema version",
                    KEY_SCHEMA_VERSION,
                    StorageErrorKind::Decode,
                    "schema version is absent",
                )
            })?;
        let arr: [u8; 4] = bytes.as_slice().try_into().map_err(|_| {
            StorageError::new(
                "read schema version",
                KEY_SCHEMA_VERSION,
                StorageErrorKind::Decode,
                "invalid schema version length",
            )
        })?;
        Ok(u32::from_le_bytes(arr))
    }

    fn event_generation_identity(&self) -> Result<String, StorageError> {
        match self.get_kv(TABLE_META, KEY_EVENT_GENERATION_IDENTITY)? {
            Some(bytes) => String::from_utf8(bytes).map_err(|err| {
                StorageError::new(
                    "decode event generation identity",
                    KEY_EVENT_GENERATION_IDENTITY,
                    StorageErrorKind::Decode,
                    err.to_string(),
                )
                .with_source(err)
            }),
            None => Ok(String::new()),
        }
    }

    fn set_event_generation_identity(&self, identity: &str) -> Result<(), StorageError> {
        self.put_kv(
            TABLE_META,
            KEY_EVENT_GENERATION_IDENTITY,
            identity.as_bytes(),
        )
    }

    fn get_kv(&self, table: &'static str, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        self.record_read(table, 1);
        let read_txn = self
            .db
            .begin_read()
            .map_err(|err| db_err("begin read", table, err))?;
        let t = read_txn
            .open_table(kv_table(table))
            .map_err(|err| db_err("open table", table, err))?;
        let value = t
            .get(key)
            .map_err(|err| db_err("get key", key, err))?
            .map(|g| g.value().to_vec());
        Ok(value)
    }

    fn put_kv(&self, table: &'static str, key: &str, value: &[u8]) -> Result<(), StorageError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|err| db_err("begin write", table, err))?;
        {
            let mut t = write_txn
                .open_table(kv_table(table))
                .map_err(|err| db_err("open table", table, err))?;
            t.insert(key, value)
                .map_err(|err| db_err("insert key", key, err))?;
        }
        write_txn
            .commit()
            .map_err(|err| db_err("commit write", table, err))?;
        Ok(())
    }

    fn delete_kv(&self, table: &'static str, key: &str) -> Result<(), StorageError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|err| db_err("begin write", table, err))?;
        {
            let mut t = write_txn
                .open_table(kv_table(table))
                .map_err(|err| db_err("open table", table, err))?;
            t.remove(key)
                .map_err(|err| db_err("remove key", key, err))?;
        }
        write_txn
            .commit()
            .map_err(|err| db_err("commit delete", table, err))?;
        Ok(())
    }

    fn list_kv(&self, table: &'static str) -> Result<Vec<(String, Vec<u8>)>, StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|err| db_err("begin read", table, err))?;
        let t = read_txn
            .open_table(kv_table(table))
            .map_err(|err| db_err("open table", table, err))?;
        let mut out = Vec::new();
        for item in t.iter().map_err(|err| db_err("iter table", table, err))? {
            let (k, v) = item.map_err(|err| db_err("read entry", table, err))?;
            out.push((k.value().to_owned(), v.value().to_vec()));
        }
        self.record_read(table, out.len() as u64);
        Ok(out)
    }

    fn put_account_with_handle(
        &self,
        did: &str,
        handle: &str,
        account_bytes: &[u8],
    ) -> Result<(), StorageError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|err| db_err("begin account write", did, err))?;
        {
            let mut accounts = write_txn
                .open_table(kv_table(TABLE_ACCOUNTS))
                .map_err(|err| db_err("open accounts", TABLE_ACCOUNTS, err))?;
            let mut handles = write_txn
                .open_table(kv_table(TABLE_HANDLE_INDEX))
                .map_err(|err| db_err("open handle index", TABLE_HANDLE_INDEX, err))?;
            let old_bytes = accounts
                .get(did)
                .map_err(|err| db_err("get old account", did, err))?
                .map(|g| g.value().to_vec());
            if let Some(old_bytes) = old_bytes {
                if let Ok(parsed) = crate::contracts::parse_exact_json_bytes(&old_bytes) {
                    if let Some(old_handle) = parsed
                        .get("handle")
                        .and_then(necoherence::exact_json::JsonValue::as_str)
                    {
                        if old_handle != handle {
                            let matches_did = handles
                                .get(old_handle)
                                .map_err(|err| db_err("read old handle", old_handle, err))?
                                .is_some_and(|g| g.value() == did.as_bytes());
                            if matches_did {
                                handles
                                    .remove(old_handle)
                                    .map_err(|err| db_err("remove old handle", old_handle, err))?;
                            }
                        }
                    }
                }
            }
            accounts
                .insert(did, account_bytes)
                .map_err(|err| db_err("insert account", did, err))?;
            handles
                .insert(handle, did.as_bytes())
                .map_err(|err| db_err("insert handle index", handle, err))?;
        }
        write_txn
            .commit()
            .map_err(|err| db_err("commit account write", did, err))?;
        Ok(())
    }

    fn resolve_handle(&self, handle: &str) -> Result<Option<String>, StorageError> {
        let Some(bytes) = self.get_kv(TABLE_HANDLE_INDEX, handle)? else {
            return Ok(None);
        };
        let did = String::from_utf8(bytes).map_err(|err| {
            StorageError::new(
                "decode handle did",
                handle,
                StorageErrorKind::Decode,
                err.to_string(),
            )
            .with_source(err)
        })?;
        Ok(Some(did))
    }

    fn delete_account_with_handle(&self, did: &str, handle: &str) -> Result<(), StorageError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|err| db_err("begin account delete", did, err))?;
        {
            let mut accounts = write_txn
                .open_table(kv_table(TABLE_ACCOUNTS))
                .map_err(|err| db_err("open accounts", TABLE_ACCOUNTS, err))?;
            let mut handles = write_txn
                .open_table(kv_table(TABLE_HANDLE_INDEX))
                .map_err(|err| db_err("open handle index", TABLE_HANDLE_INDEX, err))?;
            accounts
                .remove(did)
                .map_err(|err| db_err("remove account", did, err))?;
            let matches_did = handles
                .get(handle)
                .map_err(|err| db_err("read handle index", handle, err))?
                .is_some_and(|g| g.value() == did.as_bytes());
            if matches_did {
                handles
                    .remove(handle)
                    .map_err(|err| db_err("remove handle index", handle, err))?;
            }
        }
        write_txn
            .commit()
            .map_err(|err| db_err("commit account delete", did, err))?;
        Ok(())
    }

    fn put_session_for_did(
        &self,
        did: &str,
        token_hash: &str,
        session_bytes: &[u8],
    ) -> Result<(), StorageError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|err| db_err("begin session write", token_hash, err))?;
        {
            let mut sessions = write_txn
                .open_table(kv_table(TABLE_SESSIONS))
                .map_err(|err| db_err("open sessions", TABLE_SESSIONS, err))?;
            let mut did_idx = write_txn
                .open_table(kv_table(TABLE_DID_SESSIONS_INDEX))
                .map_err(|err| db_err("open did session index", TABLE_DID_SESSIONS_INDEX, err))?;
            let mut rev_idx = write_txn
                .open_table(kv_table(TABLE_SESSION_TO_DID))
                .map_err(|err| db_err("open session rev index", TABLE_SESSION_TO_DID, err))?;
            sessions
                .insert(token_hash, session_bytes)
                .map_err(|err| db_err("insert session", token_hash, err))?;
            let composite = Self::composite_did_session_key(did, token_hash);
            did_idx
                .insert(composite.as_str(), &[] as &[u8])
                .map_err(|err| db_err("insert did session index", &composite, err))?;
            rev_idx
                .insert(token_hash, did.as_bytes())
                .map_err(|err| db_err("insert session rev index", token_hash, err))?;
        }
        write_txn
            .commit()
            .map_err(|err| db_err("commit session write", token_hash, err))?;
        Ok(())
    }

    fn delete_session(&self, token_hash: &str) -> Result<(), StorageError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|err| db_err("begin session delete", token_hash, err))?;
        {
            let mut sessions = write_txn
                .open_table(kv_table(TABLE_SESSIONS))
                .map_err(|err| db_err("open sessions", TABLE_SESSIONS, err))?;
            let mut did_idx = write_txn
                .open_table(kv_table(TABLE_DID_SESSIONS_INDEX))
                .map_err(|err| db_err("open did session index", TABLE_DID_SESSIONS_INDEX, err))?;
            let mut rev_idx = write_txn
                .open_table(kv_table(TABLE_SESSION_TO_DID))
                .map_err(|err| db_err("open session rev index", TABLE_SESSION_TO_DID, err))?;
            sessions
                .remove(token_hash)
                .map_err(|err| db_err("remove session", token_hash, err))?;
            let did_bytes = rev_idx
                .remove(token_hash)
                .map_err(|err| db_err("remove session rev index", token_hash, err))?
                .map(|g| g.value().to_vec());
            if let Some(bytes) = did_bytes {
                if let Ok(did) = String::from_utf8(bytes) {
                    let composite = Self::composite_did_session_key(&did, token_hash);
                    did_idx
                        .remove(composite.as_str())
                        .map_err(|err| db_err("remove did session index", &composite, err))?;
                }
            }
        }
        write_txn
            .commit()
            .map_err(|err| db_err("commit session delete", token_hash, err))?;
        Ok(())
    }

    fn delete_sessions_for_did(&self, did: &str) -> Result<usize, StorageError> {
        self.index_reads.fetch_add(1, Ordering::Relaxed);
        let prefix = format!("{did}\u{1f}");
        let end = format!("{did}\u{20}");
        let write_txn = self
            .db
            .begin_write()
            .map_err(|err| db_err("begin delete sessions for did", did, err))?;
        let deleted;
        {
            let mut sessions = write_txn
                .open_table(kv_table(TABLE_SESSIONS))
                .map_err(|err| db_err("open sessions", TABLE_SESSIONS, err))?;
            let mut did_idx = write_txn
                .open_table(kv_table(TABLE_DID_SESSIONS_INDEX))
                .map_err(|err| db_err("open did session index", TABLE_DID_SESSIONS_INDEX, err))?;
            let mut rev_idx = write_txn
                .open_table(kv_table(TABLE_SESSION_TO_DID))
                .map_err(|err| db_err("open session rev index", TABLE_SESSION_TO_DID, err))?;
            let mut keys = Vec::new();
            for item in did_idx
                .range(prefix.as_str()..end.as_str())
                .map_err(|err| db_err("range did session index", did, err))?
            {
                let (k, _) = item.map_err(|err| db_err("read did session entry", did, err))?;
                keys.push(k.value().to_owned());
            }
            deleted = keys.len();
            for composite in keys {
                did_idx
                    .remove(composite.as_str())
                    .map_err(|err| db_err("remove did session entry", &composite, err))?;
                if let Some(token_hash) = composite.strip_prefix(&prefix) {
                    sessions
                        .remove(token_hash)
                        .map_err(|err| db_err("remove session", token_hash, err))?;
                    rev_idx
                        .remove(token_hash)
                        .map_err(|err| db_err("remove session rev", token_hash, err))?;
                }
            }
        }
        write_txn
            .commit()
            .map_err(|err| db_err("commit delete sessions for did", did, err))?;
        Ok(deleted)
    }

    fn list_session_hashes_for_did(&self, did: &str) -> Result<Vec<String>, StorageError> {
        self.index_reads.fetch_add(1, Ordering::Relaxed);
        let prefix = format!("{did}\u{1f}");
        let end = format!("{did}\u{20}");
        let read_txn = self
            .db
            .begin_read()
            .map_err(|err| db_err("begin list sessions for did", did, err))?;
        let did_idx = read_txn
            .open_table(kv_table(TABLE_DID_SESSIONS_INDEX))
            .map_err(|err| db_err("open did session index", TABLE_DID_SESSIONS_INDEX, err))?;
        let mut hashes = Vec::new();
        for item in did_idx
            .range(prefix.as_str()..end.as_str())
            .map_err(|err| db_err("range did session index", did, err))?
        {
            let (k, _) = item.map_err(|err| db_err("read did session entry", did, err))?;
            if let Some(hash) = k.value().strip_prefix(&prefix) {
                hashes.push(hash.to_owned());
            }
        }
        Ok(hashes)
    }

    fn put_event_identity_index(&self, identity: &str, seq: u64) -> Result<(), StorageError> {
        self.put_kv(TABLE_EVENT_IDENTITY_INDEX, identity, &seq.to_le_bytes())
    }

    fn lookup_event_seq_by_identity(&self, identity: &str) -> Result<Option<u64>, StorageError> {
        let Some(bytes) = self.get_kv(TABLE_EVENT_IDENTITY_INDEX, identity)? else {
            return Ok(None);
        };
        let arr: [u8; 8] = bytes.as_slice().try_into().map_err(|_| {
            StorageError::new(
                "decode event seq",
                identity,
                StorageErrorKind::Decode,
                "invalid seq length",
            )
        })?;
        Ok(Some(u64::from_le_bytes(arr)))
    }

    fn apply_batch(&self, ops: &[MetadataBatchOp]) -> Result<(), StorageError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|err| db_err("begin batch write", "batch", err))?;
        for op in ops {
            match op {
                MetadataBatchOp::Put { table, key, value } => {
                    let mut t = write_txn
                        .open_table(kv_table(table))
                        .map_err(|err| db_err("open table", *table, err))?;
                    t.insert(key.as_str(), value.as_slice())
                        .map_err(|err| db_err("batch put", key, err))?;
                }
                MetadataBatchOp::Delete { table, key } => {
                    let mut t = write_txn
                        .open_table(kv_table(table))
                        .map_err(|err| db_err("open table", *table, err))?;
                    t.remove(key.as_str())
                        .map_err(|err| db_err("batch delete", key, err))?;
                }
                MetadataBatchOp::PutHandleIndex { handle, did } => {
                    let mut t = write_txn
                        .open_table(kv_table(TABLE_HANDLE_INDEX))
                        .map_err(|err| db_err("open handle index", TABLE_HANDLE_INDEX, err))?;
                    t.insert(handle.as_str(), did.as_bytes())
                        .map_err(|err| db_err("batch put handle", handle, err))?;
                }
                MetadataBatchOp::DeleteHandleIndex { handle, did } => {
                    let mut t = write_txn
                        .open_table(kv_table(TABLE_HANDLE_INDEX))
                        .map_err(|err| db_err("open handle index", TABLE_HANDLE_INDEX, err))?;
                    let matches_did = t
                        .get(handle.as_str())
                        .map_err(|err| db_err("read handle index", handle, err))?
                        .is_some_and(|g| g.value() == did.as_bytes());
                    if matches_did {
                        t.remove(handle.as_str())
                            .map_err(|err| db_err("batch delete handle", handle, err))?;
                    }
                }
                MetadataBatchOp::PutSessionIndex { did, token_hash } => {
                    let mut did_idx = write_txn
                        .open_table(kv_table(TABLE_DID_SESSIONS_INDEX))
                        .map_err(|err| {
                            db_err("open did session index", TABLE_DID_SESSIONS_INDEX, err)
                        })?;
                    let mut rev_idx = write_txn
                        .open_table(kv_table(TABLE_SESSION_TO_DID))
                        .map_err(|err| {
                            db_err("open session rev index", TABLE_SESSION_TO_DID, err)
                        })?;
                    let composite = Self::composite_did_session_key(did, token_hash);
                    did_idx
                        .insert(composite.as_str(), &[] as &[u8])
                        .map_err(|err| db_err("batch put did session", &composite, err))?;
                    rev_idx
                        .insert(token_hash.as_str(), did.as_bytes())
                        .map_err(|err| db_err("batch put session rev", token_hash, err))?;
                }
                MetadataBatchOp::DeleteSessionIndex { did, token_hash } => {
                    let mut did_idx = write_txn
                        .open_table(kv_table(TABLE_DID_SESSIONS_INDEX))
                        .map_err(|err| {
                            db_err("open did session index", TABLE_DID_SESSIONS_INDEX, err)
                        })?;
                    let mut rev_idx = write_txn
                        .open_table(kv_table(TABLE_SESSION_TO_DID))
                        .map_err(|err| {
                            db_err("open session rev index", TABLE_SESSION_TO_DID, err)
                        })?;
                    let composite = Self::composite_did_session_key(did, token_hash);
                    did_idx
                        .remove(composite.as_str())
                        .map_err(|err| db_err("batch delete did session", &composite, err))?;
                    rev_idx
                        .remove(token_hash.as_str())
                        .map_err(|err| db_err("batch delete session rev", token_hash, err))?;
                }
                MetadataBatchOp::PutEventIdentityIndex { identity, seq } => {
                    let mut t = write_txn
                        .open_table(kv_table(TABLE_EVENT_IDENTITY_INDEX))
                        .map_err(|err| {
                            db_err("open event index", TABLE_EVENT_IDENTITY_INDEX, err)
                        })?;
                    t.insert(identity.as_str(), seq.to_le_bytes().as_slice())
                        .map_err(|err| db_err("batch put event index", identity, err))?;
                }
            }
        }
        write_txn
            .commit()
            .map_err(|err| db_err("commit batch write", "batch", err))?;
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
        let read_txn = self
            .db
            .begin_read()
            .map_err(|err| db_err("begin inspect read", "pds-meta.redb", err))?;
        let mut table_names = Vec::new();
        let mut total_value_bytes = 0u64;
        for handle in read_txn
            .list_tables()
            .map_err(|err| db_err("list tables", "pds-meta.redb", err))?
        {
            let name = handle.name().to_owned();
            table_names.push(name.clone());
            let def: TableDefinition<'_, &str, &[u8]> = TableDefinition::new(&name);
            let t = read_txn
                .open_table(def)
                .map_err(|err| db_err("open table", &name, err))?;
            for item in t.iter().map_err(|err| db_err("iter table", &name, err))? {
                let (_, v) = item.map_err(|err| db_err("read entry", &name, err))?;
                total_value_bytes = total_value_bytes.saturating_add(v.value().len() as u64);
            }
        }
        Ok(MetadataTableStats {
            table_names,
            total_value_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn redb_store_rejects_legacy_pds_state_json_directory() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("pds-state.json"),
            br#"{"schema_version":6}"#,
        )
        .unwrap();
        let err = RedbMetadataStore::open(dir.path()).unwrap_err();
        assert_eq!(err.kind, StorageErrorKind::UnsupportedSchemaVersion(6));
    }

    #[test]
    fn redb_store_indexes_handle_sessions_and_events_without_full_scan() {
        let dir = tempdir().unwrap();
        let store = RedbMetadataStore::open(dir.path()).unwrap();
        for i in 0..25 {
            let did = format!("did:plc:user{i:03}");
            let handle = format!("user{i:03}.test");
            let account = format!(r#"{{"did":"{did}","handle":"{handle}"}}"#);
            store
                .put_account_with_handle(&did, &handle, account.as_bytes())
                .unwrap();
            for s in 0..3 {
                let hash = format!("tok-{i:03}-{s}");
                store
                    .put_session_for_did(&did, &hash, br#"{"did":"x"}"#)
                    .unwrap();
            }
        }
        let before = store.read_metrics();
        assert_eq!(
            store.resolve_handle("user017.test").unwrap(),
            Some("did:plc:user017".to_owned())
        );
        let after_handle = store.read_metrics();
        assert_eq!(after_handle.account_reads, before.account_reads);
        assert_eq!(after_handle.index_reads, before.index_reads + 1);

        let deleted = store.delete_sessions_for_did("did:plc:user017").unwrap();
        assert_eq!(deleted, 3);
        let after_sessions = store.read_metrics();
        assert_eq!(after_sessions.session_reads, after_handle.session_reads);
        assert!(store.get_kv(TABLE_SESSIONS, "tok-017-0").unwrap().is_none());
        assert!(store.get_kv(TABLE_SESSIONS, "tok-018-0").unwrap().is_some());

        store.put_event_identity_index("evt-42", 42).unwrap();
        assert_eq!(
            store.lookup_event_seq_by_identity("evt-42").unwrap(),
            Some(42)
        );
    }
}
