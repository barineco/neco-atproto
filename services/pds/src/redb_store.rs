#![cfg_attr(not(any(test, feature = "test-fixtures")), allow(dead_code))]

use neco_atproto_server_core::json::JsonValueExt;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use redb::{Database, ReadableTable, TableDefinition, TableHandle};

use crate::persistent_state::DurableEvent;
use crate::storage_ports::{
    MetadataBatchOp, MetadataTableStats, MigrationReport, PdsMetadataRead, PdsMetadataWrite,
    StorageError, StorageErrorKind, StorageReadMetrics, StorageState,
    KEY_EVENT_GENERATION_IDENTITY, KEY_SCHEMA_VERSION, KEY_STORAGE_STATE,
    PDS_STORAGE_SCHEMA_VERSION, TABLE_ACCOUNTS, TABLE_ACCOUNT_DELETION_TOKENS,
    TABLE_ACCOUNT_PREFERENCES, TABLE_ACCOUNT_TRANSITION_RECEIPTS, TABLE_ACTIVATION_EVENT_RECEIPTS,
    TABLE_BLOB_META, TABLE_DID_DOC_RECEIPTS, TABLE_DID_SESSIONS_INDEX, TABLE_EVENTS,
    TABLE_EVENT_IDENTITY_INDEX, TABLE_HANDLE_INDEX, TABLE_HOSTING_ACTION_RECEIPTS,
    TABLE_INACTIVE_IMPORT_CANDIDATES, TABLE_INVITE_CODES, TABLE_JOURNALS, TABLE_META,
    TABLE_MISSING_BLOB_SNAPSHOTS, TABLE_NOTIFICATIONS, TABLE_OAUTH_AUTH_CODES,
    TABLE_OAUTH_DPOP_JTIS, TABLE_OAUTH_DPOP_NONCES, TABLE_OAUTH_PAR_REQUESTS, TABLE_OAUTH_TOKENS,
    TABLE_PENDING_PLC_GENESES, TABLE_PENDING_PLC_UPDATES, TABLE_PLC_GENESIS_REJECTIONS,
    TABLE_PLC_OPERATION_TOKENS, TABLE_REPO_HEADS, TABLE_REPO_RETENTION, TABLE_SESSIONS,
    TABLE_SIGNING_KEY_REFS,
};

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
    TABLE_PLC_GENESIS_REJECTIONS,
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

fn events_table() -> TableDefinition<'static, u64, &'static [u8]> {
    TableDefinition::new(TABLE_EVENTS)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenMode {
    Strict8,
    AllowLegacy7,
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
    event_reads: AtomicU64,
}

impl RedbMetadataStore {
    pub(crate) fn open(directory: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open_with_mode(directory.as_ref(), OpenMode::Strict8)
    }

    pub(crate) fn open_for_migration(directory: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open_with_mode(directory.as_ref(), OpenMode::AllowLegacy7)
    }

    fn open_with_mode(dir: &Path, mode: OpenMode) -> Result<Self, StorageError> {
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
            event_reads: AtomicU64::new(0),
        };
        store.initialize_schema(mode)?;
        Ok(store)
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(test)]
    pub(crate) fn storage_state(&self) -> Result<StorageState, StorageError> {
        let Some(bytes) = self.get_kv(TABLE_META, KEY_STORAGE_STATE)? else {
            return Err(StorageError::new(
                "read storage state",
                KEY_STORAGE_STATE,
                StorageErrorKind::Decode,
                "storage state is absent",
            ));
        };
        serde_json::from_slice(&bytes).map_err(|err| {
            StorageError::new(
                "decode storage state",
                KEY_STORAGE_STATE,
                StorageErrorKind::Decode,
                err.to_string(),
            )
            .with_source(err)
        })
    }

    fn initialize_schema(&self, mode: OpenMode) -> Result<(), StorageError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|err| db_err("begin schema write", "pds-meta.redb", err))?;
        for &table_name in ALL_KV_TABLES {
            let _ = write_txn
                .open_table(kv_table(table_name))
                .map_err(|err| db_err("open table", table_name, err))?;
        }
        let _ = write_txn
            .open_table(events_table())
            .map_err(|err| db_err("open events table", TABLE_EVENTS, err))?;
        {
            let mut meta = write_txn
                .open_table(kv_table(TABLE_META))
                .map_err(|err| db_err("open meta table", TABLE_META, err))?;
            let existing_state = meta
                .get(KEY_STORAGE_STATE)
                .map_err(|err| db_err("read storage state", KEY_STORAGE_STATE, err))?
                .map(|g| g.value().to_vec());
            match existing_state {
                Some(bytes) => {
                    let state: StorageState = serde_json::from_slice(&bytes).map_err(|err| {
                        StorageError::new(
                            "decode storage state",
                            KEY_STORAGE_STATE,
                            StorageErrorKind::Decode,
                            err.to_string(),
                        )
                        .with_source(err)
                    })?;
                    match (&state, mode) {
                        (StorageState::Current8 { .. }, _)
                        | (StorageState::Legacy7 { .. }, OpenMode::AllowLegacy7) => {}
                        (StorageState::Legacy7 { .. }, OpenMode::Strict8) => {
                            return Err(StorageError::unsupported_schema(
                                "verify schema version",
                                self.path.display().to_string(),
                                state.schema_version(),
                            ));
                        }
                    }
                }
                None => {
                    let existing_version = meta
                        .get(KEY_SCHEMA_VERSION)
                        .map_err(|err| db_err("read schema version", KEY_SCHEMA_VERSION, err))?
                        .map(|g| g.value().to_vec());
                    let initial_state = match existing_version {
                        None => StorageState::Current8 { migrated: None },
                        Some(bytes) => {
                            let arr: [u8; 4] = bytes.as_slice().try_into().map_err(|err| {
                                StorageError::new(
                                    "read schema version",
                                    KEY_SCHEMA_VERSION,
                                    StorageErrorKind::Decode,
                                    "invalid schema version length",
                                )
                                .with_source(err)
                            })?;
                            let found = u32::from_le_bytes(arr);
                            match (found, mode) {
                                (7, OpenMode::AllowLegacy7) => StorageState::Legacy7 {
                                    after_seq: None,
                                    report: MigrationReport { imported: 0 },
                                },
                                (v, _) if v == PDS_STORAGE_SCHEMA_VERSION => {
                                    StorageState::Current8 { migrated: None }
                                }
                                _ => {
                                    return Err(StorageError::unsupported_schema(
                                        "verify schema version",
                                        self.path.display().to_string(),
                                        found,
                                    ));
                                }
                            }
                        }
                    };
                    let encoded = serde_json::to_vec(&initial_state).map_err(|err| {
                        StorageError::new(
                            "encode storage state",
                            KEY_STORAGE_STATE,
                            StorageErrorKind::Decode,
                            err.to_string(),
                        )
                        .with_source(err)
                    })?;
                    meta.insert(KEY_STORAGE_STATE, encoded.as_slice())
                        .map_err(|err| db_err("write storage state", KEY_STORAGE_STATE, err))?;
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

impl PdsMetadataRead for RedbMetadataStore {
    fn schema_version(&self) -> Result<u32, StorageError> {
        if let Some(bytes) = self.get_kv(TABLE_META, KEY_STORAGE_STATE)? {
            let state: StorageState = serde_json::from_slice(&bytes).map_err(|err| {
                StorageError::new(
                    "decode storage state",
                    KEY_STORAGE_STATE,
                    StorageErrorKind::Decode,
                    err.to_string(),
                )
                .with_source(err)
            })?;
            return Ok(state.schema_version());
        }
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
        let arr: [u8; 4] = bytes.as_slice().try_into().map_err(|err| {
            StorageError::new(
                "read schema version",
                KEY_SCHEMA_VERSION,
                StorageErrorKind::Decode,
                "invalid schema version length",
            )
            .with_source(err)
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

    fn lookup_event_seq_by_identity(&self, identity: &str) -> Result<Option<u64>, StorageError> {
        let Some(bytes) = self.get_kv(TABLE_EVENT_IDENTITY_INDEX, identity)? else {
            return Ok(None);
        };
        let arr: [u8; 8] = bytes.as_slice().try_into().map_err(|err| {
            StorageError::new(
                "decode event seq",
                identity,
                StorageErrorKind::Decode,
                "invalid seq length",
            )
            .with_source(err)
        })?;
        Ok(Some(u64::from_le_bytes(arr)))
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
            if name == TABLE_EVENTS {
                let t = read_txn
                    .open_table(events_table())
                    .map_err(|err| db_err("open table", &name, err))?;
                for item in t.iter().map_err(|err| db_err("iter table", &name, err))? {
                    let (_, v) = item.map_err(|err| db_err("read entry", &name, err))?;
                    total_value_bytes = total_value_bytes.saturating_add(v.value().len() as u64);
                }
            } else {
                let def: TableDefinition<'_, &str, &[u8]> = TableDefinition::new(&name);
                let t = read_txn
                    .open_table(def)
                    .map_err(|err| db_err("open table", &name, err))?;
                for item in t.iter().map_err(|err| db_err("iter table", &name, err))? {
                    let (_, v) = item.map_err(|err| db_err("read entry", &name, err))?;
                    total_value_bytes = total_value_bytes.saturating_add(v.value().len() as u64);
                }
            }
        }
        Ok(MetadataTableStats {
            table_names,
            total_value_bytes,
        })
    }

    fn get_event_by_seq(&self, seq: u64) -> Result<Option<DurableEvent>, StorageError> {
        self.event_reads.fetch_add(1, Ordering::Relaxed);
        let read_txn = self
            .db
            .begin_read()
            .map_err(|err| db_err("begin get event", TABLE_EVENTS, err))?;
        let t = read_txn
            .open_table(events_table())
            .map_err(|err| db_err("open events table", TABLE_EVENTS, err))?;
        let Some(guard) = t
            .get(seq)
            .map_err(|err| db_err("get event", seq.to_string(), err))?
        else {
            return Ok(None);
        };
        crate::event_codec::decode_event(guard.value()).map(Some)
    }

    fn find_event(&self, identity: &str) -> Result<Option<DurableEvent>, StorageError> {
        let Some(seq) = self.lookup_event_seq_by_identity(identity)? else {
            return Ok(None);
        };
        self.get_event_by_seq(seq)
    }

    fn list_events_since(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<DurableEvent>, StorageError> {
        if limit == 0 || after_seq == u64::MAX {
            return Ok(Vec::new());
        }
        let read_txn = self
            .db
            .begin_read()
            .map_err(|err| db_err("begin list events", TABLE_EVENTS, err))?;
        let t = read_txn
            .open_table(events_table())
            .map_err(|err| db_err("open events table", TABLE_EVENTS, err))?;
        let mut out = Vec::new();
        for item in t
            .range((after_seq + 1)..)
            .map_err(|err| db_err("range events", after_seq.to_string(), err))?
        {
            let (_seq, v) = item.map_err(|err| db_err("read event entry", TABLE_EVENTS, err))?;
            self.event_reads.fetch_add(1, Ordering::Relaxed);
            out.push(crate::event_codec::decode_event(v.value())?);
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    fn all_events(&self) -> Result<Vec<DurableEvent>, StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|err| db_err("begin all events", TABLE_EVENTS, err))?;
        let t = read_txn
            .open_table(events_table())
            .map_err(|err| db_err("open events table", TABLE_EVENTS, err))?;
        let mut out = Vec::new();
        for item in t
            .iter()
            .map_err(|err| db_err("iter events", TABLE_EVENTS, err))?
        {
            let (_seq, v) = item.map_err(|err| db_err("read event entry", TABLE_EVENTS, err))?;
            self.event_reads.fetch_add(1, Ordering::Relaxed);
            out.push(crate::event_codec::decode_event(v.value())?);
        }
        Ok(out)
    }

    fn last_seq(&self) -> Result<u64, StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|err| db_err("begin last seq", TABLE_EVENTS, err))?;
        let t = read_txn
            .open_table(events_table())
            .map_err(|err| db_err("open events table", TABLE_EVENTS, err))?;
        let last = t
            .last()
            .map_err(|err| db_err("read last event", TABLE_EVENTS, err))?;
        match last {
            Some((k, _)) => Ok(k.value()),
            None => Ok(0),
        }
    }

    fn event_read_count(&self) -> u64 {
        self.event_reads.load(Ordering::Relaxed)
    }
}

impl PdsMetadataWrite for RedbMetadataStore {
    fn set_event_generation_identity(&self, identity: &str) -> Result<(), StorageError> {
        self.put_kv(
            TABLE_META,
            KEY_EVENT_GENERATION_IDENTITY,
            identity.as_bytes(),
        )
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
                let did = String::from_utf8(bytes).map_err(|err| {
                    StorageError::new(
                        "delete_session",
                        token_hash,
                        StorageErrorKind::Decode,
                        err.to_string(),
                    )
                    .with_source(err)
                })?;
                let composite = Self::composite_did_session_key(&did, token_hash);
                did_idx
                    .remove(composite.as_str())
                    .map_err(|err| db_err("remove did session index", &composite, err))?;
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

    fn put_event_identity_index(&self, identity: &str, seq: u64) -> Result<(), StorageError> {
        self.put_kv(TABLE_EVENT_IDENTITY_INDEX, identity, &seq.to_le_bytes())
    }

    fn apply_batch(&self, ops: &[MetadataBatchOp]) -> Result<(), StorageError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|err| db_err("begin batch write", "batch", err))?;
        let mut staged_append_seqs = BTreeSet::new();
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
                MetadataBatchOp::AppendEvent {
                    seq,
                    identity: _,
                    bytes,
                } => {
                    if !staged_append_seqs.insert(*seq) {
                        return Err(StorageError::new(
                            "append event",
                            seq.to_string(),
                            StorageErrorKind::Conflict,
                            format!("duplicate event seq {seq} in batch"),
                        ));
                    }
                    let mut t = write_txn
                        .open_table(events_table())
                        .map_err(|err| db_err("open events table", TABLE_EVENTS, err))?;
                    if t.get(*seq)
                        .map_err(|err| db_err("read existing event", seq.to_string(), err))?
                        .is_some()
                    {
                        return Err(StorageError::new(
                            "append event",
                            seq.to_string(),
                            StorageErrorKind::Conflict,
                            format!("event seq {seq} already exists"),
                        ));
                    }
                    t.insert(*seq, bytes.as_slice())
                        .map_err(|err| db_err("batch append event", seq.to_string(), err))?;
                }
                MetadataBatchOp::ImportEvent {
                    seq,
                    identity: _,
                    bytes,
                } => {
                    let mut t = write_txn
                        .open_table(events_table())
                        .map_err(|err| db_err("open events table", TABLE_EVENTS, err))?;
                    t.insert(*seq, bytes.as_slice())
                        .map_err(|err| db_err("batch import event", seq.to_string(), err))?;
                }
            }
        }
        write_txn
            .commit()
            .map_err(|err| db_err("commit batch write", "batch", err))?;
        Ok(())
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

    #[test]
    fn redb_did_session_utf8_failure_keeps_utf8_source() {
        use std::error::Error;
        let dir = tempdir().unwrap();
        let store = RedbMetadataStore::open(dir.path()).unwrap();
        let write_txn = store.db.begin_write().unwrap();
        {
            let mut rev_idx = write_txn
                .open_table(kv_table(TABLE_SESSION_TO_DID))
                .unwrap();
            rev_idx
                .insert("tok-bad", [0xffu8, 0xfeu8].as_slice())
                .unwrap();
        }
        write_txn.commit().unwrap();
        let err = store
            .delete_session("tok-bad")
            .expect_err("invalid UTF-8 in TABLE_SESSION_TO_DID must fail");
        assert_eq!(err.kind, StorageErrorKind::Decode);
        assert!(err
            .source()
            .and_then(|source| source.downcast_ref::<std::string::FromUtf8Error>())
            .is_some());
    }

    fn sample_event(seq: u64) -> DurableEvent {
        use neco_atproto_core::Did;
        use neco_atproto_sync::{
            encode_account_event, verify_account_event, PdsEventAuthScope, PdsEventCoverage,
            PdsEventCursor, PdsEventIdentity, PdsEventNamespace, PdsEventProvenance,
            PdsSourceGeneration,
        };
        let did = Did::new("did:plc:alice").expect("did");
        let payload =
            encode_account_event(seq, &did, "2026-10-15T10:00:00Z", true, None).expect("payload");
        let payload_cid =
            crate::content_hash::cid_multibase(neco_cid::Codec::Raw, &payload).expect("cid");
        let gen_id = "gen-redb".to_owned();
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
    fn redb_store_events_append_rejects_overwrite_and_reads_typed_events() {
        let dir = tempdir().expect("tempdir");
        let store = RedbMetadataStore::open(dir.path()).expect("open");
        assert_eq!(store.schema_version().expect("version"), 8);
        assert_eq!(
            store.storage_state().expect("state"),
            StorageState::Current8 { migrated: None }
        );
        assert_eq!(store.last_seq().expect("empty last_seq"), 0);

        let e1 = sample_event(1);
        let e1_id = e1.identity().expect("e1 id");
        let e1_bytes = crate::event_codec::encode_event(&e1).expect("encode e1");
        let e2 = sample_event(2);
        let e2_id = e2.identity().expect("e2 id");
        let e2_bytes = crate::event_codec::encode_event(&e2).expect("encode e2");

        store
            .apply_batch(&[
                MetadataBatchOp::AppendEvent {
                    seq: 1,
                    identity: e1_id.clone(),
                    bytes: e1_bytes,
                },
                MetadataBatchOp::PutEventIdentityIndex {
                    identity: e1_id.clone(),
                    seq: 1,
                },
                MetadataBatchOp::AppendEvent {
                    seq: 2,
                    identity: e2_id.clone(),
                    bytes: e2_bytes,
                },
                MetadataBatchOp::PutEventIdentityIndex {
                    identity: e2_id.clone(),
                    seq: 2,
                },
            ])
            .expect("append batch");

        assert_eq!(store.last_seq().expect("last_seq"), 2);
        assert_eq!(store.get_event_by_seq(1).expect("get 1"), Some(e1.clone()));
        assert_eq!(store.find_event(&e2_id).expect("find 2"), Some(e2.clone()));
        assert_eq!(
            store.list_events_since(1, 10).expect("since 1"),
            vec![e2.clone()]
        );
        assert_eq!(
            store.all_events().expect("all"),
            vec![e1.clone(), e2.clone()]
        );
        assert!(store.event_read_count() > 0);

        let stats = store.inspect_stats().expect("inspect stats");
        assert!(stats.table_names.iter().any(|name| name == TABLE_EVENTS));

        let e1_replacement = sample_event(1);
        let conflict = store
            .apply_batch(&[
                MetadataBatchOp::Put {
                    table: TABLE_META,
                    key: "atomic_canary".to_owned(),
                    value: b"must-not-commit".to_vec(),
                },
                MetadataBatchOp::AppendEvent {
                    seq: 1,
                    identity: e1_id.clone(),
                    bytes: crate::event_codec::encode_event(&e1_replacement).expect("encode"),
                },
            ])
            .expect_err("duplicate AppendEvent seq must fail");
        assert_eq!(conflict.kind, StorageErrorKind::Conflict);
        assert!(store
            .get_kv(TABLE_META, "atomic_canary")
            .expect("read canary")
            .is_none());

        store
            .apply_batch(&[MetadataBatchOp::ImportEvent {
                seq: 1,
                identity: e1_id,
                bytes: crate::event_codec::encode_event(&e1).expect("encode"),
            }])
            .expect("ImportEvent overwrites existing seq");
    }

    #[test]
    fn redb_store_schema_admission_and_open_for_migration() {
        let v7_dir = tempdir().expect("v7 dir");
        {
            let db_path = v7_dir.path().join("pds-meta.redb");
            let db = Database::create(&db_path).expect("create v7 db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut meta = write_txn.open_table(kv_table(TABLE_META)).expect("meta");
                meta.insert(KEY_SCHEMA_VERSION, 7u32.to_le_bytes().as_slice())
                    .expect("insert v7");
            }
            write_txn.commit().expect("commit v7");
        }

        let err = RedbMetadataStore::open(v7_dir.path()).expect_err("open must reject v7");
        assert_eq!(err.kind, StorageErrorKind::UnsupportedSchemaVersion(7));

        let migrated = RedbMetadataStore::open_for_migration(v7_dir.path())
            .expect("open_for_migration must admit v7");
        assert_eq!(migrated.schema_version().expect("version"), 7);
        assert_eq!(
            migrated.storage_state().expect("state"),
            StorageState::Legacy7 {
                after_seq: None,
                report: MigrationReport { imported: 0 }
            }
        );
        drop(migrated);

        let still_v7 =
            RedbMetadataStore::open(v7_dir.path()).expect_err("open must still reject Legacy7");
        assert_eq!(still_v7.kind, StorageErrorKind::UnsupportedSchemaVersion(7));

        let v6_dir = tempdir().expect("v6 dir");
        {
            let db_path = v6_dir.path().join("pds-meta.redb");
            let db = Database::create(&db_path).expect("create v6 db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut meta = write_txn.open_table(kv_table(TABLE_META)).expect("meta");
                meta.insert(KEY_SCHEMA_VERSION, 6u32.to_le_bytes().as_slice())
                    .expect("insert v6");
            }
            write_txn.commit().expect("commit v6");
        }
        assert_eq!(
            RedbMetadataStore::open(v6_dir.path())
                .expect_err("open rejects v6")
                .kind,
            StorageErrorKind::UnsupportedSchemaVersion(6)
        );
        assert_eq!(
            RedbMetadataStore::open_for_migration(v6_dir.path())
                .expect_err("open_for_migration rejects v6")
                .kind,
            StorageErrorKind::UnsupportedSchemaVersion(6)
        );
    }
}
