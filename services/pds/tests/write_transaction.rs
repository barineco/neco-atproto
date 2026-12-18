// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto_pds::persistent_state::{PersistenceFailure, PersistentStateStore, RepoHead};
use neco_atproto_pds::storage_ports::{
    MigrationReport, StorageError, StorageState, TABLE_ACCOUNTS, TABLE_ACCOUNT_DELETION_TOKENS,
    TABLE_ACCOUNT_TRANSITION_RECEIPTS, TABLE_ACTIVATION_EVENT_RECEIPTS, TABLE_DID_DOC_RECEIPTS,
    TABLE_JOURNALS, TABLE_META, TABLE_NOTIFICATIONS, TABLE_OAUTH_AUTH_CODES,
    TABLE_OAUTH_PAR_REQUESTS, TABLE_OAUTH_TOKENS, TABLE_REPO_HEADS, TABLE_REPO_RETENTION,
    TABLE_SESSIONS,
};
use neco_atproto_pds::store_adapter::PdsStoreAdapter;
use redb::{Database, TableDefinition};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

const META_KEY_STORAGE_STATE: &str = "storage_state";
const META_KEY_SCHEMA_VERSION: &str = "schema_version";

fn legacy_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/legacy")
        .join(name)
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create target directory");
    for entry in fs::read_dir(src).expect("read source directory") {
        let entry = entry.expect("dir entry");
        let target = dst.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("copy file");
        }
    }
}

struct LegacyRawRecord {
    seq: u64,
    id_bytes: Vec<u8>,
    payload: Vec<u8>,
}

fn parse_legacy_log(bytes: &[u8]) -> Vec<LegacyRawRecord> {
    let mut offset = 0usize;
    let mut out = Vec::new();
    while offset < bytes.len() {
        let header = &bytes[offset..offset + 16];
        let seq = u64::from_le_bytes(header[0..8].try_into().expect("seq"));
        let id_len = u32::from_le_bytes(header[8..12].try_into().expect("id_len")) as usize;
        let payload_len =
            u32::from_le_bytes(header[12..16].try_into().expect("payload_len")) as usize;
        let id_start = offset + 16;
        let payload_start = id_start + id_len;
        let next = payload_start + payload_len;
        out.push(LegacyRawRecord {
            seq,
            id_bytes: bytes[id_start..payload_start].to_vec(),
            payload: bytes[payload_start..next].to_vec(),
        });
        offset = next;
    }
    out
}

fn encode_legacy_log(records: &[LegacyRawRecord]) -> Vec<u8> {
    let mut out = Vec::new();
    for rec in records {
        out.extend_from_slice(&rec.seq.to_le_bytes());
        out.extend_from_slice(&(rec.id_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&(rec.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&rec.id_bytes);
        out.extend_from_slice(&rec.payload);
    }
    out
}

fn prepare_redb_meta_version(dir: &Path, version: u32, storage_state: Option<&StorageState>) {
    let adapter = PdsStoreAdapter::open(dir).expect("seed initial redb layout");
    drop(adapter);
    let db = Database::open(dir.join("pds-meta.redb")).expect("open redb");
    let meta_table: TableDefinition<'_, &str, &[u8]> = TableDefinition::new(TABLE_META);
    let txn = db.begin_write().expect("begin write");
    {
        let mut table = txn.open_table(meta_table).expect("open meta table");
        table
            .insert(META_KEY_SCHEMA_VERSION, version.to_le_bytes().as_slice())
            .expect("insert version");
        match storage_state {
            Some(state) => {
                let encoded = serde_json::to_vec(state).expect("encode storage_state");
                table
                    .insert(META_KEY_STORAGE_STATE, encoded.as_slice())
                    .expect("insert storage_state");
            }
            None => {
                table
                    .remove(META_KEY_STORAGE_STATE)
                    .expect("remove storage_state");
            }
        }
    }
    txn.commit().expect("commit meta version");
}

fn open_persistent_after_adapter(dir: &Path) -> PersistentStateStore {
    drop(PdsStoreAdapter::open(dir).expect("open adapter"));
    PersistentStateStore::open(dir).expect("open persistent store")
}

fn find_storage_error_in_chain(err: &dyn Error) -> Option<&StorageError> {
    let mut cur = err.source();
    while let Some(source) = cur {
        if let Some(storage) = source.downcast_ref::<StorageError>() {
            return Some(storage);
        }
        cur = source.source();
    }
    None
}

#[test]
fn judging_is_independent() {
    let persistent = PersistentStateStore::in_memory().expect("in memory persistent store");
    let meta_before = persistent.metadata();
    assert_eq!(meta_before.schema_version().expect("version"), 8);
    assert_eq!(meta_before.last_seq().expect("last seq"), 0);
    assert!(meta_before.all_events().expect("events").is_empty());

    let sample_dir = tempfile::tempdir().expect("sample dir");
    copy_dir_recursive(
        &legacy_dir("journal_repo_event_appended"),
        sample_dir.path(),
    );
    let sample_persistent = open_persistent_after_adapter(sample_dir.path());
    let sample_event = sample_persistent
        .metadata()
        .all_events()
        .expect("events")
        .into_iter()
        .next()
        .expect("at least one event");

    let adapter_dir = tempfile::tempdir().expect("adapter dir");
    let adapter = PdsStoreAdapter::open(adapter_dir.path()).expect("file adapter");
    let head = RepoHead {
        did: "did:plc:judge".to_owned(),
        revision: "3jui7kd54zh2y".to_owned(),
        commit_cid: "bafyreigbtj4x7ip5legnfznufuopl4jaazrekfq2lak3hqdx22546l2k5q".to_owned(),
        reachable_blocks: Vec::new(),
    };
    let err = adapter
        .repository()
        .publish(
            "not-a-valid-did".to_owned(),
            None,
            head,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            sample_event,
        )
        .expect_err("invalid did fails");
    let cause = err
        .source()
        .expect("PublishFailure exposes PersistenceFailure source");
    assert!(cause.downcast_ref::<PersistenceFailure>().is_some());
    drop(adapter);
    assert_eq!(
        PersistentStateStore::open(adapter_dir.path())
            .expect("persistent")
            .metadata()
            .last_seq()
            .expect("seq"),
        0
    );

    let meta_after = persistent.metadata();
    assert_eq!(meta_after.schema_version().expect("version"), 8);
    assert_eq!(meta_after.last_seq().expect("last seq"), 0);
}

#[test]
fn migrated_event_reads() {
    let dir = tempfile::tempdir().expect("tempdir");
    let raw_bytes = fs::read(legacy_dir("events_v7/events.log")).expect("read events_v7");
    let raw_records = parse_legacy_log(&raw_bytes);
    assert!(!raw_records.is_empty());

    let mut by_seq = BTreeMap::new();
    for rec in raw_records {
        by_seq.insert(
            rec.seq,
            String::from_utf8(rec.id_bytes).expect("utf8 identity"),
        );
    }

    fs::create_dir_all(dir.path().join("events")).expect("create events dir");
    fs::write(dir.path().join("events/events.log"), &raw_bytes).expect("write events.log");
    prepare_redb_meta_version(dir.path(), 7, None);

    let persistent = open_persistent_after_adapter(dir.path());
    let meta = persistent.metadata();
    assert_eq!(meta.schema_version().expect("schema version"), 8);
    assert_eq!(meta.all_events().expect("all events").len(), by_seq.len());

    let mut latest_by_identity = BTreeMap::new();
    for (seq, identity) in &by_seq {
        let by_seq_ev = meta
            .get_event_by_seq(*seq)
            .expect("get_event_by_seq")
            .expect("event present by seq");
        assert_eq!(by_seq_ev.cursor(), *seq);
        assert_eq!(by_seq_ev.identity().expect("identity"), *identity);
        latest_by_identity.insert(identity.clone(), *seq);
    }

    for (identity, expected_seq) in latest_by_identity {
        let by_id_ev = meta
            .find_event(&identity)
            .expect("find_event")
            .expect("event present by identity");
        assert_eq!(by_id_ev.cursor(), expected_seq);
        assert_eq!(by_id_ev.identity().expect("identity"), identity);
    }
}

#[test]
fn corrupt_legacy_record_failure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let raw_bytes = fs::read(legacy_dir("events_v7/events.log")).expect("read events_v7");
    let mut records = parse_legacy_log(&raw_bytes);
    assert!(records.len() >= 2);
    let target_seq = records[1].seq;
    records[1].payload = b"{not-valid-legacy-json".to_vec();
    let corrupted = encode_legacy_log(&records);

    fs::create_dir_all(dir.path().join("events")).expect("create events dir");
    fs::write(dir.path().join("events/events.log"), corrupted).expect("write corrupted log");
    prepare_redb_meta_version(dir.path(), 7, None);

    let err = match PdsStoreAdapter::open(dir.path()) {
        Ok(_) => panic!("corrupt legacy record must reject startup"),
        Err(err) => err,
    };
    let msg = err.to_string();
    let source_msg = err.source().map(|s| s.to_string()).unwrap_or_default();
    let combined = format!("{msg} | {source_msg}");
    assert!(
        combined.contains(&format!("seq={target_seq}")),
        "{combined}"
    );
    assert!(combined.contains("offset="), "{combined}");
    assert!(
        find_storage_error_in_chain(&err).is_some(),
        "CorruptRecord must preserve StorageError in Error::source() chain"
    );
}

#[test]
fn trailing_legacy_bytes_failure() {
    let raw_bytes = fs::read(legacy_dir("events_v7/events.log")).expect("read events_v7");
    let records = parse_legacy_log(&raw_bytes);
    let valid_prefix = encode_legacy_log(&records);

    let mut short_tail = valid_prefix.clone();
    short_tail.extend_from_slice(&[0xAA, 0xBB, 0xCC]);

    let mut truncated_record = valid_prefix.clone();
    truncated_record.extend_from_slice(&999u64.to_le_bytes());
    truncated_record.extend_from_slice(&4u32.to_le_bytes());
    truncated_record.extend_from_slice(&64u32.to_le_bytes());
    truncated_record.extend_from_slice(b"evt9");
    truncated_record.extend_from_slice(b"{cut");

    for (bytes, expected_remaining) in [(short_tail, 3usize), (truncated_record, 16 + 4 + 4)] {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("events")).expect("create events dir");
        fs::write(dir.path().join("events/events.log"), &bytes).expect("write log");
        prepare_redb_meta_version(dir.path(), 7, None);

        let err = match PdsStoreAdapter::open(dir.path()) {
            Ok(_) => panic!("trailing bytes must reject startup"),
            Err(err) => err,
        };
        let source_msg = err.source().map(|s| s.to_string()).unwrap_or_default();
        assert!(
            source_msg.contains(&format!("offset={}", valid_prefix.len())),
            "{source_msg}"
        );
        assert!(
            source_msg.contains(&format!("{expected_remaining} unreadable trailing bytes")),
            "{source_msg}"
        );
    }
}

#[test]
fn legacy_journal_completes_at_each_stage() {
    for name in [
        "journal_repo_prepared",
        "journal_repo_published",
        "journal_repo_published_event_present",
        "journal_repo_event_appended",
    ] {
        let dir = tempfile::tempdir().expect("repo journal dir");
        copy_dir_recursive(&legacy_dir(name), dir.path());

        let adapter = PdsStoreAdapter::open(dir.path()).expect(name);
        drop(adapter);
        let persistent = open_persistent_after_adapter(dir.path());
        let meta = persistent.metadata();
        assert!(meta
            .get_kv(TABLE_JOURNALS, "repo")
            .expect("journal")
            .is_none());
        assert!(meta
            .get_kv(TABLE_REPO_HEADS, "did:plc:alice")
            .expect("head")
            .is_some());
        assert!(meta
            .get_kv(TABLE_REPO_RETENTION, "did:plc:alice")
            .expect("ret")
            .is_some());
        assert!(meta
            .get_kv(TABLE_NOTIFICATIONS, "did:plc:bob")
            .expect("notif")
            .is_some());
        let events = meta.all_events().expect("events");
        assert_eq!(events.len(), 2, "no duplicate events for {name}");
        for ev in &events {
            let id = ev.identity().expect("id");
            assert_eq!(
                meta.lookup_event_seq_by_identity(&id).expect("idx"),
                Some(ev.cursor())
            );
            assert!(meta.get_event_by_seq(ev.cursor()).expect("ev").is_some());
        }
        assert!(meta
            .lookup_event_seq_by_identity("missing")
            .expect("miss")
            .is_none());
        assert_eq!(meta.schema_version().expect("version"), 8);
    }

    for name in [
        "journal_account_prepared",
        "journal_account_published",
        "journal_account_published_event_present",
    ] {
        let dir = tempfile::tempdir().expect("account journal dir");
        copy_dir_recursive(&legacy_dir(name), dir.path());

        let adapter = PdsStoreAdapter::open(dir.path()).expect(name);
        drop(adapter);
        let persistent = open_persistent_after_adapter(dir.path());
        let meta = persistent.metadata();
        assert!(meta
            .get_kv(TABLE_JOURNALS, "account")
            .expect("journal")
            .is_none());
        assert!(meta
            .get_kv(TABLE_ACCOUNTS, "did:plc:alice")
            .expect("acct")
            .is_some());
        assert_eq!(
            meta.resolve_handle("alice.test")
                .expect("handle")
                .as_deref(),
            Some("did:plc:alice")
        );
        assert!(meta
            .get_kv(TABLE_DID_DOC_RECEIPTS, "did:plc:alice")
            .expect("doc")
            .is_some());
        assert!(!meta
            .list_kv(TABLE_ACCOUNT_TRANSITION_RECEIPTS)
            .expect("transition receipts")
            .is_empty());
        assert!(meta.list_kv(TABLE_ACTIVATION_EVENT_RECEIPTS).is_ok());
        assert!(meta.list_session_hashes_for_did("did:plc:alice").is_ok());
        assert!(meta.list_kv(TABLE_SESSIONS).is_ok());
        assert!(meta
            .get_kv(TABLE_OAUTH_TOKENS, "tok-revoked-1")
            .expect("oauth tok")
            .is_none());
        assert!(meta
            .get_kv(TABLE_OAUTH_AUTH_CODES, "code-revoked-1")
            .expect("oauth code")
            .is_none());
        assert!(meta
            .get_kv(TABLE_OAUTH_PAR_REQUESTS, "par-revoked-1")
            .expect("par")
            .is_none());
        assert!(meta
            .get_kv(TABLE_OAUTH_PAR_REQUESTS, "par-keep-other")
            .expect("other par")
            .is_some());
        assert!(meta.list_kv(TABLE_ACCOUNT_DELETION_TOKENS).is_ok());
        let events = meta.all_events().expect("events");
        assert!(!events.is_empty(), "events present for {name}");
        let mut seqs = std::collections::BTreeSet::new();
        for ev in &events {
            assert!(seqs.insert(ev.cursor()), "no duplicate seq for {name}");
        }
    }

    for (name, journal_key) in [
        ("journal_repo_inconsistent", "repo"),
        ("journal_account_inconsistent", "account"),
    ] {
        let dir = tempfile::tempdir().expect("inconsistent journal dir");
        copy_dir_recursive(&legacy_dir(name), dir.path());
        let snap = |path: &Path| {
            use redb::ReadableTable;
            let db = Database::open(path.join("pds-meta.redb")).expect("open redb");
            let rtxn = db.begin_read().expect("begin read");
            let mut tables = Vec::new();
            for tname in [
                TABLE_JOURNALS,
                TABLE_ACCOUNTS,
                TABLE_REPO_HEADS,
                TABLE_REPO_RETENTION,
                TABLE_NOTIFICATIONS,
            ] {
                let def: TableDefinition<'_, &str, &[u8]> = TableDefinition::new(tname);
                let mut rows = Vec::new();
                if let Ok(table) = rtxn.open_table(def) {
                    for item in table.iter().expect("iter") {
                        let (k, v) = item.expect("row");
                        rows.push((k.value().to_owned(), v.value().to_vec()));
                    }
                }
                tables.push((tname, rows));
            }
            tables
        };
        let before_snap = snap(dir.path());
        let err = match PdsStoreAdapter::open(dir.path()) {
            Ok(_) => panic!("{name} must fail"),
            Err(err) => err,
        };
        assert!(
            matches!(err, PersistenceFailure::InconsistentJournal { .. }),
            "{err}"
        );
        let after_snap = snap(dir.path());
        assert_eq!(
            before_snap, after_snap,
            "{name} must not apply journal writes"
        );
        assert!(
            after_snap[0].1.iter().any(|(k, _)| k == journal_key),
            "{name} must keep journal key {journal_key}"
        );
    }

    let dir = tempfile::tempdir().expect("current8 before journal");
    copy_dir_recursive(&legacy_dir("journal_repo_prepared"), dir.path());
    {
        let db = Database::open(dir.path().join("pds-meta.redb")).expect("open redb");
        let meta_table: TableDefinition<'_, &str, &[u8]> = TableDefinition::new(TABLE_META);
        let txn = db.begin_write().expect("begin write");
        {
            let mut table = txn.open_table(meta_table).expect("open meta");
            let state = serde_json::to_vec(&StorageState::Current8 {
                migrated: Some(MigrationReport { imported: 1 }),
            })
            .expect("encode Current8");
            table
                .insert(META_KEY_STORAGE_STATE, state.as_slice())
                .expect("set Current8");
            table
                .remove(META_KEY_SCHEMA_VERSION)
                .expect("remove v7 key");
        }
        txn.commit().expect("commit Current8");
    }
    let persistent = open_persistent_after_adapter(dir.path());
    let meta = persistent.metadata();
    assert!(meta
        .get_kv(TABLE_JOURNALS, "repo")
        .expect("journal")
        .is_none());
    assert!(meta
        .get_kv(TABLE_REPO_HEADS, "did:plc:alice")
        .expect("head")
        .is_some());
    assert!(meta
        .get_kv(TABLE_REPO_RETENTION, "did:plc:alice")
        .expect("ret")
        .is_some());
    assert!(meta
        .get_kv(TABLE_NOTIFICATIONS, "did:plc:bob")
        .expect("notif")
        .is_some());
    assert_eq!(meta.all_events().expect("events").len(), 1);
}

#[test]
fn schema_admission() {
    {
        let dir = tempfile::tempdir().expect("v8 dir");
        let persistent = open_persistent_after_adapter(dir.path());
        assert_eq!(persistent.metadata().schema_version().expect("v"), 8);
        drop(persistent);
        let reopened = open_persistent_after_adapter(dir.path());
        assert_eq!(reopened.metadata().schema_version().expect("v"), 8);
    }

    {
        let dir = tempfile::tempdir().expect("v7 partial dir");
        let raw_bytes = fs::read(legacy_dir("events_v7/events.log")).expect("read events_v7");
        let raw_records = parse_legacy_log(&raw_bytes);
        let first_seq = raw_records[0].seq;
        fs::create_dir_all(dir.path().join("events")).expect("events dir");
        fs::write(dir.path().join("events/events.log"), &raw_bytes).expect("write log");
        prepare_redb_meta_version(
            dir.path(),
            7,
            Some(&StorageState::Legacy7 {
                after_seq: Some(first_seq),
                report: MigrationReport { imported: 1 },
            }),
        );
        let persistent = open_persistent_after_adapter(dir.path());
        let meta = persistent.metadata();
        assert_eq!(meta.schema_version().expect("v"), 8);
        assert_eq!(
            meta.all_events().expect("events").len(),
            raw_records.len() - 1
        );
    }

    {
        let dir = tempfile::tempdir().expect("v6 dir");
        prepare_redb_meta_version(dir.path(), 6, None);
        let err = match PdsStoreAdapter::open(dir.path()) {
            Ok(_) => panic!("v6 DB must be rejected"),
            Err(err) => err,
        };
        assert!(
            matches!(err, PersistenceFailure::UnsupportedSchemaVersion(6)),
            "{err}"
        );
    }

    {
        let dir = tempfile::tempdir().expect("legacy json dir");
        fs::write(dir.path().join("pds-state.json"), b"{}").expect("write pds-state.json");
        let err = match PdsStoreAdapter::open(dir.path()) {
            Ok(_) => panic!("pds-state.json dir must be rejected"),
            Err(err) => err,
        };
        assert!(
            matches!(err, PersistenceFailure::UnsupportedSchemaVersion(_)),
            "{err}"
        );
    }
}

#[cfg(feature = "test-fixtures")]
mod test_fixtures_integration {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Duration;

    use neco_atproto_core::{Did, Handle};
    use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
    use neco_atproto_identity::plc::{SignedPlcOperation, VerifiedPlcState};
    use neco_atproto_identity::resolver::{
        IdentityResolver, IdentityTransport, ResolutionEnvironment, ResolutionObservation,
        ResolvingIdentity,
    };
    use neco_atproto_identity::types::SourceKind;
    use neco_atproto_pds::api::PdsSigningKey;
    use neco_atproto_pds::oauth::dpop::{
        issue_dpop_nonce, verify_dpop_proof, DpopNonceNamespace, DpopVerificationRequest,
    };
    use neco_atproto_pds::oauth::service::{
        advance_authorize_to_consent, approve_authorize, create_par, exchange_code,
        prepare_authorize, refresh_token, AuthenticatedAuthorizeSubject, ExchangeCodeInput,
        ParInput, PrepareAuthorizeOutcome, RefreshTokenInput, StoredParRequest,
    };
    use neco_atproto_pds::persistent_state::DurableEvent;
    use neco_atproto_pds::plc_directory::PlcDirectoryPort;
    use neco_atproto_pds::signing::FileRepositoryKeyPort;
    use neco_atproto_pds::storage_ports::{
        TABLE_EVENT_IDENTITY_INDEX, TABLE_HANDLE_INDEX, TABLE_PENDING_PLC_GENESES,
        TABLE_SIGNING_KEY_REFS,
    };
    use neco_atproto_pds::{install_pause_hook, PausePoint, PdsBuilder};
    use serde_json::{json, Value};

    #[derive(Clone)]
    struct FileBackedPlcDirectory {
        root: PathBuf,
    }

    impl FileBackedPlcDirectory {
        fn new(root: PathBuf) -> Self {
            Self { root }
        }

        fn state_path(&self) -> PathBuf {
            self.root.join("plc-directory-state.json")
        }

        fn count_path(&self) -> PathBuf {
            self.root.join("plc-submit-count.txt")
        }

        fn load_ops(&self) -> BTreeMap<String, Vec<SignedPlcOperation>> {
            let raw_map: BTreeMap<String, Vec<Value>> = match fs::read(self.state_path()) {
                Ok(bytes) => serde_json::from_slice(&bytes).expect("decode plc ops"),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
                Err(err) => panic!("read plc ops: {err}"),
            };
            let mut decoded = BTreeMap::new();
            for (did, ops) in raw_map {
                let mut chain = Vec::new();
                let mut prev: Option<VerifiedPlcState> = None;
                for raw in ops {
                    let op = match &prev {
                        None => SignedPlcOperation::decode_genesis(
                            necoherence::exact_json::parse_json_text(&raw.to_string())
                                .expect("exact genesis"),
                            "file-plc",
                        )
                        .expect("decode genesis"),
                        Some(state) => SignedPlcOperation::decode_update(
                            necoherence::exact_json::parse_json_text(&raw.to_string())
                                .expect("exact update"),
                            state,
                            "file-plc",
                        )
                        .expect("decode update"),
                    };
                    prev = Some(match prev {
                        None => VerifiedPlcState::from_genesis(&op).expect("genesis"),
                        Some(state) => state.apply(&op).expect("update"),
                    });
                    chain.push(op);
                }
                decoded.insert(did, chain);
            }
            decoded
        }

        fn save_ops(&self, map: &BTreeMap<String, Vec<SignedPlcOperation>>) {
            let raw_map: BTreeMap<&String, Vec<Value>> = map
                .iter()
                .map(|(k, v)| {
                    (
                        k,
                        v.iter()
                            .map(|op| {
                                let encoded =
                                    necoherence::semantic_codegen_runtime::encode_json(op.raw())
                                        .expect("encode op");
                                serde_json::from_str(&encoded).expect("serde op")
                            })
                            .collect(),
                    )
                })
                .collect();
            let bytes = serde_json::to_vec(&raw_map).expect("encode plc ops");
            fs::write(self.state_path(), bytes).expect("write plc ops");
        }

        fn submission_count(&self) -> usize {
            match fs::read_to_string(self.count_path()) {
                Ok(text) => text.trim().parse::<usize>().expect("parse plc count"),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => 0,
                Err(err) => panic!("read plc count: {err}"),
            }
        }
    }

    impl PlcDirectoryPort for FileBackedPlcDirectory {
        fn submit_operation(
            &self,
            did: &Did,
            operation: &SignedPlcOperation,
        ) -> Result<String, IdentityFailure> {
            let next_count = self.submission_count() + 1;
            fs::write(self.count_path(), next_count.to_string()).expect("write plc count");
            let mut all = self.load_ops();
            let list = all.entry(did.as_str().to_owned()).or_default();
            let mut state: Option<VerifiedPlcState> = None;
            for op in list.iter() {
                state = Some(match state {
                    None => VerifiedPlcState::from_genesis(op)?,
                    Some(prev) => prev.apply(op)?,
                });
            }
            let updated = match state {
                None => VerifiedPlcState::from_genesis(operation)?,
                Some(prev) => prev.apply(operation)?,
            };
            list.push(operation.clone());
            self.save_ops(&all);
            Ok(updated.cid().as_str().to_owned())
        }

        fn current_state(&self, did: &Did) -> Result<VerifiedPlcState, IdentityFailure> {
            let all = self.load_ops();
            let list = all.get(did.as_str()).ok_or_else(|| {
                IdentityFailure::new(
                    IdentityFailureKind::DidNotFound,
                    "current_state",
                    did.as_str(),
                    "file-plc",
                    "DID not found",
                )
            })?;
            let mut state: Option<VerifiedPlcState> = None;
            for op in list {
                state = Some(match state {
                    None => VerifiedPlcState::from_genesis(op)?,
                    Some(prev) => prev.apply(op)?,
                });
            }
            state.ok_or_else(|| {
                IdentityFailure::new(
                    IdentityFailureKind::DidNotFound,
                    "current_state",
                    did.as_str(),
                    "file-plc",
                    "DID empty",
                )
            })
        }

        fn audit_cids(&self, did: &Did) -> Result<Vec<String>, IdentityFailure> {
            let all = self.load_ops();
            Ok(all
                .get(did.as_str())
                .map(|ops| ops.iter().map(|op| op.cid().as_str().to_owned()).collect())
                .unwrap_or_default())
        }
    }

    impl IdentityTransport for FileBackedPlcDirectory {
        fn resolve_handle(
            &mut self,
            handle: &Handle,
        ) -> Result<ResolutionObservation, IdentityFailure> {
            Err(IdentityFailure::new(
                IdentityFailureKind::HandleNotFound,
                "resolve_handle",
                handle.as_str(),
                "file-plc",
                "handle unused",
            ))
        }

        fn resolve_did(&mut self, did: &Did) -> Result<ResolutionObservation, IdentityFailure> {
            let state = self.current_state(did)?;
            let doc = state.document()?;
            let bytes = necoherence::semantic_codegen_runtime::encode_json(doc.raw())
                .expect("encode doc")
                .into_bytes();
            Ok(ResolutionObservation::new(
                "resolve_did",
                "file-plc",
                bytes,
                SourceKind::Plc,
            ))
        }
    }

    #[derive(Clone, Default)]
    struct MemPlcDirectory {
        states: Arc<Mutex<BTreeMap<String, VerifiedPlcState>>>,
        submissions: Arc<AtomicUsize>,
    }

    impl PlcDirectoryPort for MemPlcDirectory {
        fn submit_operation(
            &self,
            did: &Did,
            operation: &SignedPlcOperation,
        ) -> Result<String, IdentityFailure> {
            self.submissions.fetch_add(1, Ordering::SeqCst);
            let mut guard = self.states.lock().expect("plc lock");
            let next = match guard.get(did.as_str()) {
                None => VerifiedPlcState::from_genesis(operation)?,
                Some(prev) => prev.apply(operation)?,
            };
            let cid = next.cid().as_str().to_owned();
            guard.insert(did.as_str().to_owned(), next);
            Ok(cid)
        }

        fn current_state(&self, did: &Did) -> Result<VerifiedPlcState, IdentityFailure> {
            self.states
                .lock()
                .expect("plc lock")
                .get(did.as_str())
                .cloned()
                .ok_or_else(|| {
                    IdentityFailure::new(
                        IdentityFailureKind::DidNotFound,
                        "current_state",
                        did.as_str(),
                        "mem-plc",
                        "DID not found",
                    )
                })
        }

        fn audit_cids(&self, did: &Did) -> Result<Vec<String>, IdentityFailure> {
            Ok(self
                .states
                .lock()
                .expect("plc lock")
                .get(did.as_str())
                .map(|state| {
                    let order = state.directory_assumption().operation_order();
                    if order.is_empty() {
                        vec![state.cid().as_str().to_owned()]
                    } else {
                        order.iter().map(|cid| cid.as_str().to_owned()).collect()
                    }
                })
                .unwrap_or_default())
        }
    }

    impl IdentityTransport for MemPlcDirectory {
        fn resolve_handle(
            &mut self,
            handle: &Handle,
        ) -> Result<ResolutionObservation, IdentityFailure> {
            Err(IdentityFailure::new(
                IdentityFailureKind::HandleNotFound,
                "resolve_handle",
                handle.as_str(),
                "mem-plc",
                "handle unused",
            ))
        }

        fn resolve_did(&mut self, did: &Did) -> Result<ResolutionObservation, IdentityFailure> {
            let doc = self.current_state(did)?.document()?;
            let bytes = necoherence::semantic_codegen_runtime::encode_json(doc.raw())
                .expect("encode doc")
                .into_bytes();
            Ok(ResolutionObservation::new(
                "resolve_did",
                "mem-plc",
                bytes,
                SourceKind::Plc,
            ))
        }
    }

    struct HttpServer {
        addr: std::net::SocketAddr,
        stop: Arc<AtomicBool>,
        join: Option<std::thread::JoinHandle<()>>,
        _key_dir: Option<tempfile::TempDir>,
    }

    impl Drop for HttpServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = TcpStream::connect(self.addr);
            if let Some(handle) = self.join.take() {
                let _ = handle.join();
            }
        }
    }

    fn start_file_server(
        data_dir: &Path,
        endpoint: &str,
        admin_password: Option<&str>,
        invite_required: bool,
        plc: Arc<dyn PlcDirectoryPort>,
        resolver: Arc<Mutex<dyn IdentityResolver + Send>>,
    ) -> HttpServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut builder = PdsBuilder::new(Did::new("did:web:pds.test").expect("server did"))
            .data_dir(data_dir)
            .jwt_secret([0x41; 32])
            .pds_endpoint(endpoint)
            .plc_signer(Arc::new(
                PdsSigningKey::from_bytes([0x42; 32]).expect("plc key"),
            ))
            .repository_key_port(Arc::new(
                FileRepositoryKeyPort::open(data_dir.join("repository-keys")).expect("key port"),
            ))
            .plc_directory(plc)
            .identity_resolver(resolver)
            .invite_code_required(invite_required);
        if let Some(pw) = admin_password {
            builder = builder.admin_password(pw);
        }
        let app = builder.build_file().expect("build file pds");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let join = std::thread::spawn(move || {
            let _ = app.serve_listener_until_stopped(
                listener,
                stop_c,
                neco_atproto_pds::stderr_connection_failure_sink(),
            );
        });
        wait_http_ready(addr);
        HttpServer {
            addr,
            stop,
            join: Some(join),
            _key_dir: None,
        }
    }

    fn start_memory_server(
        admin_password: Option<&str>,
        invite_required: bool,
        plc: Arc<dyn PlcDirectoryPort>,
        resolver: Arc<Mutex<dyn IdentityResolver + Send>>,
    ) -> HttpServer {
        let key_dir = tempfile::tempdir().expect("key dir");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let endpoint = format!("http://{addr}");
        let mut builder = PdsBuilder::new(Did::new("did:web:pds.test").expect("server did"))
            .jwt_secret([0x41; 32])
            .pds_endpoint(&endpoint)
            .plc_signer(Arc::new(
                PdsSigningKey::from_bytes([0x42; 32]).expect("plc key"),
            ))
            .repository_key_port(Arc::new(
                FileRepositoryKeyPort::open(key_dir.path().join("repository-keys"))
                    .expect("key port"),
            ))
            .plc_directory(plc)
            .identity_resolver(resolver)
            .invite_code_required(invite_required);
        if let Some(pw) = admin_password {
            builder = builder.admin_password(pw);
        }
        let app = builder.build_memory().expect("build memory pds");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let join = std::thread::spawn(move || {
            let _ = app.serve_listener_until_stopped(
                listener,
                stop_c,
                neco_atproto_pds::stderr_connection_failure_sink(),
            );
        });
        wait_http_ready(addr);
        HttpServer {
            addr,
            stop,
            join: Some(join),
            _key_dir: Some(key_dir),
        }
    }

    fn wait_http_ready(addr: std::net::SocketAddr) {
        for _ in 0..80 {
            let (status, _) = http_call(
                addr,
                "GET",
                "/xrpc/com.atproto.server.describeServer",
                None,
                &[],
            );
            if status == 200 {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("server did not become ready at {addr}");
    }

    fn http_call(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: &[u8],
    ) -> (u16, Value) {
        let Ok(mut stream) = TcpStream::connect(addr) else {
            return (0, Value::Null);
        };
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
        if let Some(auth_hdr) = auth {
            req.push_str(&format!("Authorization: {auth_hdr}\r\n"));
        }
        req.push_str("\r\n");
        let _ = stream.write_all(req.as_bytes());
        let _ = stream.write_all(body);
        let _ = stream.flush();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return (0, Value::Null);
        };
        let hdr = std::str::from_utf8(&raw[..pos]).unwrap_or_default();
        let status = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let json_body = serde_json::from_slice(&raw[pos + 4..]).unwrap_or(Value::Null);
        (status, json_body)
    }

    fn basic_auth_header(password: &str) -> String {
        format!(
            "Basic {}",
            neco_base64::encode(format!("admin:{password}").as_bytes())
        )
    }

    #[test]
    fn serialized_confirmation() {
        let adapter = PdsStoreAdapter::new().expect("adapter");

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let hit = Arc::new(AtomicBool::new(false));
        let hit_c = Arc::clone(&hit);
        let target_tid = Arc::new(OnceLock::new());
        let target_tid_hook = Arc::clone(&target_tid);
        let _hook = install_pause_hook(move |point| {
            let matches = target_tid_hook
                .get()
                .is_some_and(|id| *id == std::thread::current().id());
            if matches
                && point == PausePoint::ConfirmationDecided
                && !hit_c.swap(true, Ordering::SeqCst)
            {
                let _ = entered_tx.send(());
                let rx = release_rx.lock().expect("release rx lock");
                let _ = rx.recv();
            }
        });

        let a1 = adapter.clone();
        let tid_1 = Arc::clone(&target_tid);
        let t1 = std::thread::spawn(move || {
            let _ = tid_1.set(std::thread::current().id());
            issue_dpop_nonce(&a1, DpopNonceNamespace::AuthorizationServer, 1_700_000_000)
                .expect("issue nonce 1")
        });

        entered_rx.recv().expect("t1 reached ConfirmationDecided");
        let a2 = adapter.clone();
        let t2_done = Arc::new(AtomicBool::new(false));
        let t2_done_c = Arc::clone(&t2_done);
        let t2 = std::thread::spawn(move || {
            let n = issue_dpop_nonce(&a2, DpopNonceNamespace::ResourceServer, 1_700_000_000)
                .expect("issue nonce 2");
            t2_done_c.store(true, Ordering::SeqCst);
            n
        });

        std::thread::sleep(Duration::from_millis(50));
        assert!(
            !t2_done.load(Ordering::SeqCst),
            "second confirmation must block until first releases store guard"
        );
        release_tx.send(()).expect("release");
        let n1 = t1.join().expect("join t1");
        let n2 = t2.join().expect("join t2");
        assert_ne!(n1, n2);

        drop(_hook);
        let dir = tempfile::tempdir().expect("seq dir");
        let plc = Arc::new(MemPlcDirectory::default());
        let resolver: Arc<Mutex<dyn IdentityResolver + Send>> = Arc::new(Mutex::new(
            ResolvingIdentity::new(plc.as_ref().clone(), ResolutionEnvironment::Development),
        ));
        let server = start_file_server(
            dir.path(),
            "https://pds.example",
            None,
            false,
            plc,
            resolver,
        );
        for handle in ["ser1.test", "ser2.test"] {
            let (st, out) = http_call(
                server.addr,
                "POST",
                "/xrpc/com.atproto.server.createAccount",
                None,
                &serde_json::to_vec(&json!({
                    "handle": handle,
                    "password": "correct horse battery staple"
                }))
                .expect("json"),
            );
            assert_eq!(st, 200, "{out}");
        }
        drop(server);

        let persistent = open_persistent_after_adapter(dir.path());
        let meta = persistent.metadata();
        assert_eq!(meta.list_kv(TABLE_ACCOUNTS).expect("accts").len(), 2);
        let cursors: Vec<u64> = meta
            .all_events()
            .expect("events")
            .iter()
            .map(DurableEvent::cursor)
            .collect();
        assert_eq!(cursors, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn resume_crash_child() {
        let Some(dir_os) = std::env::var_os("PDS_WRITE_TX_RESUME_DIR") else {
            return;
        };
        let dir = PathBuf::from(dir_os);
        let plc = Arc::new(FileBackedPlcDirectory::new(dir.clone()));
        let resolver: Arc<Mutex<dyn IdentityResolver + Send>> = Arc::new(Mutex::new(
            ResolvingIdentity::new(plc.as_ref().clone(), ResolutionEnvironment::Development),
        ));
        let server = start_file_server(&dir, "https://pds.example", None, false, plc, resolver);
        let body = serde_json::to_vec(&json!({
            "handle": "resume.test",
            "password": "correct horse battery staple"
        }))
        .expect("json");
        let _ = http_call(
            server.addr,
            "POST",
            "/xrpc/com.atproto.server.createAccount",
            None,
            &body,
        );
        panic!("child crash point was not triggered");
    }

    fn spawn_crash_child(dir: &Path, crash_point: &str) {
        let status = std::process::Command::new(std::env::current_exe().expect("exe"))
            .args([
                "--exact",
                "test_fixtures_integration::resume_crash_child",
                "--nocapture",
            ])
            .env("PDS_WRITE_TX_RESUME_DIR", dir)
            .env("PDS_ACCOUNT_CRASH_POINT", crash_point)
            .status()
            .expect("spawn child");
        assert!(!status.success(), "child must abort at {crash_point}");
    }

    #[test]
    fn resume_points() {
        {
            let dir = tempfile::tempdir().expect("p1 dir");
            spawn_crash_child(dir.path(), "before_commit");
            let plc = FileBackedPlcDirectory::new(dir.path().to_path_buf());
            assert_eq!(plc.submission_count(), 1);
            let persistent_p1 = open_persistent_after_adapter(dir.path());
            let meta = persistent_p1.metadata();
            assert!(meta.all_events().expect("events").is_empty());
            assert!(meta
                .resolve_handle("resume.test")
                .expect("handle")
                .is_none());
            drop(persistent_p1);

            let plc_arc = Arc::new(plc.clone());
            let resolver: Arc<Mutex<dyn IdentityResolver + Send>> = Arc::new(Mutex::new(
                ResolvingIdentity::new(plc.clone(), ResolutionEnvironment::Development),
            ));
            let server = start_file_server(
                dir.path(),
                "https://pds.example",
                None,
                false,
                plc_arc,
                resolver,
            );
            let body = serde_json::to_vec(&json!({
                "identifier": "resume.test",
                "password": "correct horse battery staple"
            }))
            .expect("json");
            let (status, out) = http_call(
                server.addr,
                "POST",
                "/xrpc/com.atproto.server.createSession",
                None,
                &body,
            );
            assert_eq!(status, 200, "{out}");
            drop(server);
            assert_eq!(plc.submission_count(), 1);
            let final_persistent = open_persistent_after_adapter(dir.path());
            let final_meta = final_persistent.metadata();
            assert!(final_meta
                .resolve_handle("resume.test")
                .expect("handle")
                .is_some());
            assert_eq!(final_meta.all_events().expect("events").len(), 4);
        }

        {
            let dir = tempfile::tempdir().expect("p2 dir");
            spawn_crash_child(dir.path(), "after_commit");
            let plc = FileBackedPlcDirectory::new(dir.path().to_path_buf());
            assert_eq!(plc.submission_count(), 1);
            let persistent_p2 = open_persistent_after_adapter(dir.path());
            let meta = persistent_p2.metadata();
            assert_eq!(meta.all_events().expect("events").len(), 4);
            assert!(meta
                .resolve_handle("resume.test")
                .expect("handle")
                .is_some());
            drop(persistent_p2);

            let plc_arc = Arc::new(plc.clone());
            let resolver: Arc<Mutex<dyn IdentityResolver + Send>> = Arc::new(Mutex::new(
                ResolvingIdentity::new(plc.clone(), ResolutionEnvironment::Development),
            ));
            let server = start_file_server(
                dir.path(),
                "https://pds.example",
                None,
                false,
                plc_arc,
                resolver,
            );
            let body = serde_json::to_vec(&json!({
                "handle": "resume.test",
                "password": "correct horse battery staple"
            }))
            .expect("json");
            let (status, _) = http_call(
                server.addr,
                "POST",
                "/xrpc/com.atproto.server.createAccount",
                None,
                &body,
            );
            assert_eq!(status, 400);
            drop(server);
            assert_eq!(plc.submission_count(), 1);
            assert_eq!(
                open_persistent_after_adapter(dir.path())
                    .metadata()
                    .all_events()
                    .expect("events")
                    .len(),
                4
            );
        }

        {
            let dir = tempfile::tempdir().expect("plc dir");
            spawn_crash_child(dir.path(), "SubmittedStored");
            let plc = FileBackedPlcDirectory::new(dir.path().to_path_buf());
            assert_eq!(plc.submission_count(), 1);
            let plc_arc = Arc::new(plc.clone());
            let resolver: Arc<Mutex<dyn IdentityResolver + Send>> = Arc::new(Mutex::new(
                ResolvingIdentity::new(plc.clone(), ResolutionEnvironment::Development),
            ));
            let server = start_file_server(
                dir.path(),
                "https://pds.example",
                None,
                false,
                plc_arc,
                resolver,
            );
            let body = serde_json::to_vec(&json!({
                "identifier": "resume.test",
                "password": "correct horse battery staple"
            }))
            .expect("json");
            let (status, out) = http_call(
                server.addr,
                "POST",
                "/xrpc/com.atproto.server.createSession",
                None,
                &body,
            );
            assert_eq!(status, 200, "{out}");
            drop(server);
            assert_eq!(plc.submission_count(), 1);
        }
    }

    #[test]
    fn account_reread() {
        let dir = tempfile::tempdir().expect("dir");
        let plc = Arc::new(MemPlcDirectory::default());
        let resolver: Arc<Mutex<dyn IdentityResolver + Send>> = Arc::new(Mutex::new(
            ResolvingIdentity::new(plc.as_ref().clone(), ResolutionEnvironment::Development),
        ));
        let admitted_hits = Arc::new(AtomicUsize::new(0));
        let admitted_c = Arc::clone(&admitted_hits);
        let target_tid = Arc::new(std::sync::Mutex::new(std::thread::current().id()));
        let hook_tid = Arc::clone(&target_tid);
        let _hook = install_pause_hook(move |point| {
            let _ = &hook_tid;
            if point == PausePoint::AccountAdmitted {
                admitted_c.fetch_add(1, Ordering::SeqCst);
            }
        });

        let server = start_file_server(
            dir.path(),
            "https://pds.example",
            None,
            false,
            plc,
            resolver,
        );
        let (st, created) = http_call(
            server.addr,
            "POST",
            "/xrpc/com.atproto.server.createAccount",
            None,
            &serde_json::to_vec(&json!({
                "handle": "taken.test",
                "password": "correct horse battery staple"
            }))
            .expect("json"),
        );
        assert_eq!(st, 200, "{created}");
        let existing_did = created["did"].as_str().expect("did").to_owned();
        assert!(admitted_hits.load(Ordering::SeqCst) >= 1);

        let (st_handle, err_handle) = http_call(
            server.addr,
            "POST",
            "/xrpc/com.atproto.server.createAccount",
            None,
            &serde_json::to_vec(&json!({
                "handle": "taken.test",
                "password": "correct horse battery staple"
            }))
            .expect("json"),
        );
        assert_eq!(st_handle, 400, "{err_handle}");

        let (st_did, err_did) = http_call(
            server.addr,
            "POST",
            "/xrpc/com.atproto.server.createAccount",
            None,
            &serde_json::to_vec(&json!({
                "handle": "other-handle.test",
                "did": existing_did,
                "password": "correct horse battery staple"
            }))
            .expect("json"),
        );
        assert_eq!(st_did, 400, "{err_did}");
        drop(server);

        let persistent = open_persistent_after_adapter(dir.path());
        let meta = persistent.metadata();
        assert_eq!(meta.list_kv(TABLE_ACCOUNTS).expect("accts").len(), 1);
        assert_eq!(meta.all_events().expect("events").len(), 4);
    }

    #[test]
    fn invite_single_use_concurrency() {
        let dir = tempfile::tempdir().expect("dir");
        let plc = Arc::new(MemPlcDirectory::default());
        let resolver: Arc<Mutex<dyn IdentityResolver + Send>> = Arc::new(Mutex::new(
            ResolvingIdentity::new(plc.as_ref().clone(), ResolutionEnvironment::Development),
        ));
        let server = start_file_server(
            dir.path(),
            "https://pds.example",
            Some("admin-pass"),
            true,
            plc,
            resolver,
        );
        let admin_auth = basic_auth_header("admin-pass");

        for code in [None, Some("nonexistent-code")] {
            let mut payload = json!({
                "handle": "badinvite.test",
                "password": "correct horse battery staple"
            });
            if let Some(c) = code {
                payload["inviteCode"] = json!(c);
            }
            let (st, out) = http_call(
                server.addr,
                "POST",
                "/xrpc/com.atproto.server.createAccount",
                None,
                &serde_json::to_vec(&payload).expect("json"),
            );
            assert_eq!(st, 400, "{out}");
            assert_eq!(out["error"], "InvalidInviteCode");
        }

        let (st, disabled_code_out) = http_call(
            server.addr,
            "POST",
            "/xrpc/com.atproto.server.createInviteCode",
            Some(&admin_auth),
            &serde_json::to_vec(&json!({"useCount": 1})).expect("json"),
        );
        assert_eq!(st, 200);
        let disabled_code = disabled_code_out["code"].as_str().expect("code").to_owned();
        let (st, _) = http_call(
            server.addr,
            "POST",
            "/xrpc/com.atproto.admin.disableInviteCodes",
            Some(&admin_auth),
            &serde_json::to_vec(&json!({"codes": [disabled_code]})).expect("json"),
        );
        assert_eq!(st, 200);
        let (st, out) = http_call(
            server.addr,
            "POST",
            "/xrpc/com.atproto.server.createAccount",
            None,
            &serde_json::to_vec(&json!({
                "handle": "disabledinv.test",
                "inviteCode": disabled_code,
                "password": "correct horse battery staple"
            }))
            .expect("json"),
        );
        assert_eq!(st, 400);
        assert_eq!(out["error"], "InvalidInviteCode");

        let (st, code_out) = http_call(
            server.addr,
            "POST",
            "/xrpc/com.atproto.server.createInviteCode",
            Some(&admin_auth),
            &serde_json::to_vec(&json!({"useCount": 1})).expect("json"),
        );
        assert_eq!(st, 200);
        let code = code_out["code"].as_str().expect("code").to_owned();

        let hook_hits = Arc::new(AtomicUsize::new(0));
        let hook_hits_c = Arc::clone(&hook_hits);
        let _hook = install_pause_hook(move |point| {
            if point == PausePoint::AccountAdmitted {
                hook_hits_c.fetch_add(1, Ordering::SeqCst);
            }
        });

        let addr = server.addr;
        let c1 = code.clone();
        let h1 = std::thread::spawn(move || {
            http_call(
                addr,
                "POST",
                "/xrpc/com.atproto.server.createAccount",
                None,
                &serde_json::to_vec(&json!({
                    "handle": "u1.test",
                    "inviteCode": c1,
                    "password": "correct horse battery staple"
                }))
                .expect("json"),
            )
        });
        let c2 = code.clone();
        let h2 = std::thread::spawn(move || {
            http_call(
                addr,
                "POST",
                "/xrpc/com.atproto.server.createAccount",
                None,
                &serde_json::to_vec(&json!({
                    "handle": "u2.test",
                    "inviteCode": c2,
                    "password": "correct horse battery staple"
                }))
                .expect("json"),
            )
        });
        let r1 = h1.join().expect("h1");
        let r2 = h2.join().expect("h2");
        let statuses = [r1.0, r2.0];
        assert_eq!(statuses.iter().filter(|s| **s == 200).count(), 1);
        assert_eq!(statuses.iter().filter(|s| **s == 400).count(), 1);
        assert!(hook_hits.load(Ordering::SeqCst) >= 1);
        drop(server);

        let persistent = open_persistent_after_adapter(dir.path());
        let meta = persistent.metadata();
        assert_eq!(meta.list_kv(TABLE_ACCOUNTS).expect("accts").len(), 1);
        assert_eq!(meta.all_events().expect("events").len(), 4);
    }

    #[test]
    fn invite_disable_interleaving() {
        for disable_first in [false, true] {
            let plc = Arc::new(MemPlcDirectory::default());
            let resolver: Arc<Mutex<dyn IdentityResolver + Send>> = Arc::new(Mutex::new(
                ResolvingIdentity::new(plc.as_ref().clone(), ResolutionEnvironment::Development),
            ));
            let hook_hits = Arc::new(AtomicUsize::new(0));
            let hook_hits_c = Arc::clone(&hook_hits);
            let _hook = install_pause_hook(move |point| {
                if point == PausePoint::InviteDecided {
                    hook_hits_c.fetch_add(1, Ordering::SeqCst);
                }
            });

            let server = start_memory_server(Some("admin-pass"), true, plc, resolver);
            let admin_auth = basic_auth_header("admin-pass");
            let (st, created) = http_call(
                server.addr,
                "POST",
                "/xrpc/com.atproto.server.createInviteCode",
                Some(&admin_auth),
                &serde_json::to_vec(&json!({"useCount": 3})).expect("json"),
            );
            assert_eq!(st, 200);
            let code = created["code"].as_str().expect("code").to_owned();

            if disable_first {
                let (st, _) = http_call(
                    server.addr,
                    "POST",
                    "/xrpc/com.atproto.admin.disableInviteCodes",
                    Some(&admin_auth),
                    &serde_json::to_vec(&json!({"codes": [code]})).expect("json"),
                );
                assert_eq!(st, 200);
                let (st_c, out_c) = http_call(
                    server.addr,
                    "POST",
                    "/xrpc/com.atproto.server.createAccount",
                    None,
                    &serde_json::to_vec(&json!({
                        "handle": "disfirst.test",
                        "inviteCode": code,
                        "password": "correct horse battery staple"
                    }))
                    .expect("json"),
                );
                assert_eq!(st_c, 400);
                assert_eq!(out_c["error"], "InvalidInviteCode");
            } else {
                let (st_c, _) = http_call(
                    server.addr,
                    "POST",
                    "/xrpc/com.atproto.server.createAccount",
                    None,
                    &serde_json::to_vec(&json!({
                        "handle": "consfirst.test",
                        "inviteCode": code,
                        "password": "correct horse battery staple"
                    }))
                    .expect("json"),
                );
                assert_eq!(st_c, 200);
                let (st_d, _) = http_call(
                    server.addr,
                    "POST",
                    "/xrpc/com.atproto.admin.disableInviteCodes",
                    Some(&admin_auth),
                    &serde_json::to_vec(&json!({"codes": [code]})).expect("json"),
                );
                assert_eq!(st_d, 200);
                let (st_after, out_after) = http_call(
                    server.addr,
                    "POST",
                    "/xrpc/com.atproto.server.createAccount",
                    None,
                    &serde_json::to_vec(&json!({
                        "handle": "afterdis.test",
                        "inviteCode": code,
                        "password": "correct horse battery staple"
                    }))
                    .expect("json"),
                );
                assert_eq!(st_after, 400);
                assert_eq!(out_after["error"], "InvalidInviteCode");
            }

            let (_, listed) = http_call(
                server.addr,
                "GET",
                "/xrpc/neco.pds.admin.listInviteCodes",
                Some(&admin_auth),
                &[],
            );
            let rec = &listed["codes"][0];
            assert!(rec["disabled"].as_bool().expect("disabled"));
            assert_eq!(
                rec["available"].as_u64().expect("avail")
                    + rec["uses"].as_array().expect("uses").len() as u64,
                3
            );
            if !disable_first {
                assert!(hook_hits.load(Ordering::SeqCst) >= 1);
            }
        }
    }

    #[test]
    fn io_outside_guard() {
        let plc = Arc::new(MemPlcDirectory::default());
        let resolver: Arc<Mutex<dyn IdentityResolver + Send>> = Arc::new(Mutex::new(
            ResolvingIdentity::new(plc.as_ref().clone(), ResolutionEnvironment::Development),
        ));

        let resolver_in_hook = Arc::clone(&resolver);
        let checked_resolver_free = Arc::new(AtomicBool::new(false));
        let checked_c = Arc::clone(&checked_resolver_free);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let target_tid = Arc::new(OnceLock::new());
        let target_tid_c = Arc::clone(&target_tid);
        let hit = Arc::new(AtomicBool::new(false));
        let hit_c = Arc::clone(&hit);

        let _hook = install_pause_hook(move |point| {
            let matches = target_tid_c
                .get()
                .is_some_and(|id| *id == std::thread::current().id());
            if matches && point == PausePoint::PlcSubmitting && !hit_c.swap(true, Ordering::SeqCst)
            {
                let _ = entered_tx.send(());
                let rx = release_rx.lock().expect("release rx");
                let _ = rx.recv();
            }
        });

        let server = start_memory_server(
            None,
            false,
            Arc::clone(&plc) as Arc<dyn PlcDirectoryPort>,
            resolver,
        );
        let addr = server.addr;
        let tid_worker = Arc::clone(&target_tid);
        let worker = std::thread::spawn(move || {
            let _ = tid_worker.set(std::thread::current().id());
            http_call(
                addr,
                "POST",
                "/xrpc/com.atproto.server.createAccount",
                None,
                &serde_json::to_vec(&json!({
                    "handle": "io-guard.test",
                    "password": "correct horse battery staple"
                }))
                .expect("json"),
            )
        });

        let check_thread = std::thread::spawn(move || {
            let _ = entered_rx.recv_timeout(Duration::from_millis(200));
            if let Ok(guard) = resolver_in_hook.try_lock() {
                drop(guard);
                checked_c.store(true, Ordering::SeqCst);
            }
            let _ = release_tx.send(());
        });
        check_thread.join().expect("check thread");

        let (status, out) = worker.join().expect("worker");
        assert_eq!(status, 200, "{out}");
        assert!(checked_resolver_free.load(Ordering::SeqCst));
        assert_eq!(plc.submissions.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn commit_all_or_nothing() {
        {
            let dir = tempfile::tempdir().expect("p1 dir");
            spawn_crash_child(dir.path(), "before_commit");
            let persistent = open_persistent_after_adapter(dir.path());
            let meta = persistent.metadata();
            assert!(meta.list_kv(TABLE_ACCOUNTS).expect("accts").is_empty());
            assert!(meta
                .list_kv(TABLE_HANDLE_INDEX)
                .expect("handles")
                .is_empty());
            assert!(meta.list_kv(TABLE_REPO_HEADS).expect("heads").is_empty());
            assert!(meta
                .list_kv(TABLE_REPO_RETENTION)
                .expect("retention")
                .is_empty());
            assert!(meta
                .list_kv(TABLE_SIGNING_KEY_REFS)
                .expect("keys")
                .is_empty());
            assert!(meta
                .list_kv(TABLE_DID_DOC_RECEIPTS)
                .expect("docs")
                .is_empty());
            assert!(meta.all_events().expect("events").is_empty());
            assert!(meta
                .list_kv(TABLE_EVENT_IDENTITY_INDEX)
                .expect("ev idx")
                .is_empty());
        }

        {
            let dir = tempfile::tempdir().expect("p2 dir");
            spawn_crash_child(dir.path(), "after_commit");
            let persistent = open_persistent_after_adapter(dir.path());
            let meta = persistent.metadata();
            let did = meta
                .resolve_handle("resume.test")
                .expect("handle")
                .expect("did present");
            assert!(meta.get_kv(TABLE_ACCOUNTS, &did).expect("acct").is_some());
            assert!(meta.get_kv(TABLE_REPO_HEADS, &did).expect("head").is_some());
            assert!(meta
                .get_kv(TABLE_REPO_RETENTION, &did)
                .expect("ret")
                .is_some());
            assert!(meta
                .get_kv(TABLE_SIGNING_KEY_REFS, &did)
                .expect("key")
                .is_some());
            assert!(meta
                .get_kv(TABLE_DID_DOC_RECEIPTS, &did)
                .expect("doc")
                .is_some());
            assert!(meta
                .list_kv(TABLE_PENDING_PLC_GENESES)
                .expect("pending plc")
                .is_empty());
            let events = meta.all_events().expect("events");
            assert_eq!(events.len(), 4);
            for ev in &events {
                let id = ev.identity().expect("id");
                assert_eq!(
                    meta.lookup_event_seq_by_identity(&id).expect("idx"),
                    Some(ev.cursor())
                );
            }
        }
    }

    fn sign_es256_dpop(
        secret: &neco_p256::SecretKey,
        htm: &str,
        htu: &str,
        iat: u64,
        jti: &str,
        nonce: Option<&str>,
    ) -> String {
        let compressed = secret.public_key().expect("pk").to_sec1_bytes();
        let (x, y) = decompress_p256(&compressed);
        let header = json!({
            "typ": "dpop+jwt",
            "alg": "ES256",
            "jwk": {
                "kty": "EC",
                "crv": "P-256",
                "x": neco_base64::encode_url(&x),
                "y": neco_base64::encode_url(&y),
            }
        });
        let mut claims = json!({
            "htm": htm,
            "htu": htu,
            "iat": iat,
            "jti": jti,
        });
        if let Some(n) = nonce {
            claims["nonce"] = json!(n);
        }
        let h_b64 = neco_base64::encode_url(&serde_json::to_vec(&header).expect("hdr"));
        let c_b64 = neco_base64::encode_url(&serde_json::to_vec(&claims).expect("claims"));
        let input = format!("{h_b64}.{c_b64}");
        let digest = neco_sha2::Sha256::digest(input.as_bytes()).expect("sha256");
        let sig = secret.sign_ecdsa_prehash(digest).expect("sign").to_bytes();
        format!("{input}.{}", neco_base64::encode_url(&sig))
    }

    fn decompress_p256(compressed: &[u8; 33]) -> ([u8; 32], [u8; 32]) {
        const P: [u64; 4] = [
            0xffff_ffff_ffff_ffff,
            0x0000_0000_ffff_ffff,
            0x0000_0000_0000_0000,
            0xffff_ffff_0000_0001,
        ];
        const B: [u64; 4] = [
            0x3bce_3c3e_27d2_604b,
            0x651d_06b0_cc53_b0f6,
            0xb3eb_bd55_7698_86bc,
            0x5ac6_35d8_aa3a_93e7,
        ];
        fn cmp(a: &[u64; 4], b: &[u64; 4]) -> std::cmp::Ordering {
            for i in (0..4).rev() {
                if a[i] != b[i] {
                    return a[i].cmp(&b[i]);
                }
            }
            std::cmp::Ordering::Equal
        }
        fn sub_raw(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
            let mut out = [0u64; 4];
            let mut borrow = 0u128;
            for i in 0..4 {
                let ai = u128::from(a[i]);
                let bi = u128::from(b[i]) + borrow;
                if ai >= bi {
                    out[i] = (ai - bi) as u64;
                    borrow = 0;
                } else {
                    out[i] = ((1u128 << 64) + ai - bi) as u64;
                    borrow = 1;
                }
            }
            out
        }
        fn add(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
            let mut out = [0u64; 4];
            let mut carry = 0u128;
            for i in 0..4 {
                let s = u128::from(a[i]) + u128::from(b[i]) + carry;
                out[i] = s as u64;
                carry = s >> 64;
            }
            if carry != 0 || cmp(&out, &P) != std::cmp::Ordering::Less {
                sub_raw(out, P)
            } else {
                out
            }
        }
        fn sub(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
            if cmp(&a, &b) != std::cmp::Ordering::Less {
                sub_raw(a, b)
            } else {
                add(a, sub_raw(P, b))
            }
        }
        fn mul(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
            let mut acc = [0u64; 4];
            for &limb in b.iter().rev() {
                for bit in (0..64).rev() {
                    acc = add(acc, acc);
                    if ((limb >> bit) & 1) == 1 {
                        acc = add(acc, a);
                    }
                }
            }
            acc
        }
        let mut x_bytes = [0u8; 32];
        x_bytes.copy_from_slice(&compressed[1..33]);
        let mut x = [0u64; 4];
        for (i, limb) in x.iter_mut().rev().enumerate() {
            let start = i * 8;
            *limb = u64::from_be_bytes(x_bytes[start..start + 8].try_into().expect("limb"));
        }
        let x2 = mul(x, x);
        let x3 = mul(x2, x);
        let three_x = add(add(x, x), x);
        let rhs = add(sub(x3, three_x), B);
        const SQRT_EXP: [u64; 4] = [
            0x0000_0000_0000_0000,
            0x0000_0000_4000_0000,
            0x4000_0000_0000_0000,
            0x3fff_ffff_c000_0000,
        ];
        let mut y = [1u64, 0, 0, 0];
        let mut base = rhs;
        for limb in SQRT_EXP {
            for bit in 0..64 {
                if ((limb >> bit) & 1) == 1 {
                    y = mul(y, base);
                }
                base = mul(base, base);
            }
        }
        if ((compressed[0] & 1) == 1) != ((y[0] & 1) == 1) {
            y = sub(P, y);
        }
        let mut y_bytes = [0u8; 32];
        for (i, limb) in y.iter().rev().enumerate() {
            let start = i * 8;
            y_bytes[start..start + 8].copy_from_slice(&limb.to_be_bytes());
        }
        (x_bytes, y_bytes)
    }

    #[test]
    fn single_use_admits_one_request() {
        let dir = tempfile::tempdir().expect("oauth dir");
        let plc = Arc::new(MemPlcDirectory::default());
        let resolver: Arc<Mutex<dyn IdentityResolver + Send>> = Arc::new(Mutex::new(
            ResolvingIdentity::new(plc.as_ref().clone(), ResolutionEnvironment::Development),
        ));
        let server = start_file_server(
            dir.path(),
            "https://pds.example",
            None,
            false,
            plc,
            resolver,
        );
        let (st, created) = http_call(
            server.addr,
            "POST",
            "/xrpc/com.atproto.server.createAccount",
            None,
            &serde_json::to_vec(&json!({
                "handle": "oauth-single.test",
                "password": "correct horse battery staple"
            }))
            .expect("json"),
        );
        assert_eq!(st, 200, "{created}");
        let did = created["did"].as_str().expect("did").to_owned();
        drop(server);

        let adapter = PdsStoreAdapter::open(dir.path()).expect("open adapter");
        let secret = neco_p256::SecretKey::generate().expect("dpop key");
        let now = 1_700_000_000u64;
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = neco_base64::encode_url(
            &neco_sha2::Sha256::digest(verifier.as_bytes()).expect("pkce hash"),
        );
        let client_id = "http://localhost";
        let redirect_uri = "http://127.0.0.1:4000/cb";
        let admin = neco_atproto_pds::AdminSettings::new();

        let first_par_err = create_par(
            &adapter,
            &ParInput {
                pds_endpoint: "https://pds.example",
                dpop_header: Some(&sign_es256_dpop(
                    &secret,
                    "POST",
                    "https://pds.example/oauth/par",
                    now,
                    "jti-init",
                    None,
                )),
                response_type: "code",
                client_id,
                redirect_uri,
                scope: "atproto",
                state: None,
                code_challenge: &challenge,
                code_challenge_method: "S256",
                login_hint: None,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .expect_err("initial PAR without nonce returns use_dpop_nonce");
        assert_eq!(first_par_err.code, "use_dpop_nonce");
        let nonce_1 = first_par_err.dpop_nonce.expect("dpop nonce issued");

        let par = create_par(
            &adapter,
            &ParInput {
                pds_endpoint: "https://pds.example",
                dpop_header: Some(&sign_es256_dpop(
                    &secret,
                    "POST",
                    "https://pds.example/oauth/par",
                    now,
                    "jti-par-1",
                    Some(&nonce_1),
                )),
                response_type: "code",
                client_id,
                redirect_uri,
                scope: "atproto",
                state: None,
                code_challenge: &challenge,
                code_challenge_method: "S256",
                login_hint: None,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .expect("create PAR");

        let PrepareAuthorizeOutcome::Ready(view) =
            prepare_authorize(&adapter, &admin, client_id, &par.request_uri, None, now)
                .expect("prepare authorize")
        else {
            panic!("expected SignIn stage");
        };
        assert_eq!(view.request_uri, par.request_uri);
        drop(adapter);
        let initial_par_bytes = PersistentStateStore::open(dir.path())
            .expect("persistent")
            .metadata()
            .get_kv(TABLE_OAUTH_PAR_REQUESTS, &par.request_uri)
            .expect("get initial par")
            .expect("initial par present");
        let initial_par: StoredParRequest =
            serde_json::from_slice(&initial_par_bytes).expect("decode initial par");
        let adapter = PdsStoreAdapter::open(dir.path()).expect("reopen adapter");
        let consent = advance_authorize_to_consent(
            &adapter,
            initial_par,
            AuthenticatedAuthorizeSubject {
                did: did.clone(),
                handle: "oauth-single.test".to_owned(),
            },
            now,
        )
        .expect("advance to consent");

        drop(adapter);
        let stored_par_bytes = PersistentStateStore::open(dir.path())
            .expect("persistent")
            .metadata()
            .get_kv(TABLE_OAUTH_PAR_REQUESTS, &par.request_uri)
            .expect("get par")
            .expect("par present");
        let stored_par: StoredParRequest =
            serde_json::from_slice(&stored_par_bytes).expect("decode stored par");
        let adapter = PdsStoreAdapter::open(dir.path()).expect("reopen adapter");

        fn run_interleaved_single_use<T: Send + 'static>(
            f1: impl FnOnce() -> Result<T, Box<neco_atproto_pds::oauth::OAuthAsError>> + Send + 'static,
            f2: impl FnOnce() -> Result<T, Box<neco_atproto_pds::oauth::OAuthAsError>> + Send + 'static,
        ) -> (T, neco_atproto_pds::oauth::OAuthAsError) {
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let release_rx = Arc::new(Mutex::new(release_rx));
            let hit = Arc::new(AtomicBool::new(false));
            let hit_c = Arc::clone(&hit);
            let target_tid = Arc::new(OnceLock::new());
            let target_tid_c = Arc::clone(&target_tid);
            let _hook = install_pause_hook(move |point| {
                let matches = target_tid_c
                    .get()
                    .is_some_and(|id| *id == std::thread::current().id());
                if matches
                    && point == PausePoint::SingleUseAdmitted
                    && !hit_c.swap(true, Ordering::SeqCst)
                {
                    let _ = entered_tx.send(());
                    let rx = release_rx.lock().expect("release rx");
                    let _ = rx.recv();
                }
            });
            let tid_1 = Arc::clone(&target_tid);
            let t1 = std::thread::spawn(move || {
                let _ = tid_1.set(std::thread::current().id());
                f1()
            });
            entered_rx.recv().expect("reached SingleUseAdmitted");
            let t2_done = Arc::new(AtomicBool::new(false));
            let t2_done_c = Arc::clone(&t2_done);
            let t2 = std::thread::spawn(move || {
                let res = f2();
                t2_done_c.store(true, Ordering::SeqCst);
                res
            });
            std::thread::sleep(Duration::from_millis(40));
            assert!(!t2_done.load(Ordering::SeqCst));
            release_tx.send(()).expect("release");
            let r1 = t1.join().expect("t1");
            let r2 = t2.join().expect("t2");
            match (r1, r2) {
                (Ok(ok), Err(err)) | (Err(err), Ok(ok)) => (ok, *err),
                (Ok(_), Ok(_)) => panic!("both single-use requests must not succeed"),
                (Err(e1), Err(e2)) => panic!("one single-use request must succeed: {e1} / {e2}"),
            }
        }

        let a1 = adapter.clone();
        let a2 = adapter.clone();
        let adm1 = admin.clone();
        let adm2 = admin.clone();
        let par1 = stored_par.clone();
        let par2 = stored_par;
        let ck1 = consent.consent_cookie_token.clone();
        let ck2 = consent.consent_cookie_token;
        let (redirect_url, err_par) = run_interleaved_single_use(
            move || {
                approve_authorize(&a1, &adm1, "https://pds.example", &par1, Some(&ck1), now)
                    .map_err(Box::new)
            },
            move || {
                approve_authorize(&a2, &adm2, "https://pds.example", &par2, Some(&ck2), now)
                    .map_err(Box::new)
            },
        );
        assert_eq!(err_par.code, "invalid_request");
        let parsed_redirect = url::Url::parse(&redirect_url).expect("redirect url");
        let auth_code = parsed_redirect
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .expect("auth code");

        let a1 = adapter.clone();
        let a2 = adapter.clone();
        let adm1 = admin.clone();
        let adm2 = admin.clone();
        let d1 = sign_es256_dpop(
            &secret,
            "POST",
            "https://pds.example/oauth/token",
            now,
            "jti-code-1",
            Some(&par.dpop_nonce),
        );
        let d2 = sign_es256_dpop(
            &secret,
            "POST",
            "https://pds.example/oauth/token",
            now,
            "jti-code-2",
            Some(&par.dpop_nonce),
        );
        let code1 = auth_code.clone();
        let code2 = auth_code;
        let (tok_out, err_code) = run_interleaved_single_use(
            move || {
                exchange_code(
                    &a1,
                    &adm1,
                    &ExchangeCodeInput {
                        pds_endpoint: "https://pds.example",
                        dpop_header: Some(&d1),
                        client_id,
                        redirect_uri,
                        code: &code1,
                        code_verifier: verifier,
                        client_assertion_type: None,
                        client_assertion: None,
                        now,
                    },
                )
                .map_err(Box::new)
            },
            move || {
                exchange_code(
                    &a2,
                    &adm2,
                    &ExchangeCodeInput {
                        pds_endpoint: "https://pds.example",
                        dpop_header: Some(&d2),
                        client_id,
                        redirect_uri,
                        code: &code2,
                        code_verifier: verifier,
                        client_assertion_type: None,
                        client_assertion: None,
                        now,
                    },
                )
                .map_err(Box::new)
            },
        );
        assert_eq!(err_code.code, "invalid_grant");

        let a1 = adapter.clone();
        let a2 = adapter.clone();
        let adm1 = admin.clone();
        let adm2 = admin.clone();
        let d1 = sign_es256_dpop(
            &secret,
            "POST",
            "https://pds.example/oauth/token",
            now,
            "jti-ref-1",
            Some(&tok_out.dpop_nonce),
        );
        let d2 = sign_es256_dpop(
            &secret,
            "POST",
            "https://pds.example/oauth/token",
            now,
            "jti-ref-2",
            Some(&tok_out.dpop_nonce),
        );
        let rt1 = tok_out.refresh_token.clone();
        let rt2 = tok_out.refresh_token;
        let (refreshed, err_ref) = run_interleaved_single_use(
            move || {
                refresh_token(
                    &a1,
                    &adm1,
                    &RefreshTokenInput {
                        pds_endpoint: "https://pds.example",
                        dpop_header: Some(&d1),
                        client_id,
                        refresh_token: &rt1,
                        client_assertion_type: None,
                        client_assertion: None,
                        now,
                    },
                )
                .map_err(Box::new)
            },
            move || {
                refresh_token(
                    &a2,
                    &adm2,
                    &RefreshTokenInput {
                        pds_endpoint: "https://pds.example",
                        dpop_header: Some(&d2),
                        client_id,
                        refresh_token: &rt2,
                        client_assertion_type: None,
                        client_assertion: None,
                        now,
                    },
                )
                .map_err(Box::new)
            },
        );
        assert_eq!(err_ref.code, "invalid_grant");

        let same_proof = sign_es256_dpop(
            &secret,
            "POST",
            "https://pds.example/oauth/par",
            now,
            "jti-shared-single",
            Some(&refreshed.dpop_nonce),
        );
        let a1 = adapter.clone();
        let a2 = adapter.clone();
        let p1 = same_proof.clone();
        let p2 = same_proof;
        let (_ok_jti, err_jti) = run_interleaved_single_use(
            move || {
                verify_dpop_proof(
                    &a1,
                    &DpopVerificationRequest {
                        proof_jwt: &p1,
                        expected_method: "POST",
                        expected_url: "https://pds.example/oauth/par",
                        namespace: DpopNonceNamespace::AuthorizationServer,
                        expected_access_token: None,
                        now,
                    },
                )
                .map_err(Box::new)
            },
            move || {
                verify_dpop_proof(
                    &a2,
                    &DpopVerificationRequest {
                        proof_jwt: &p2,
                        expected_method: "POST",
                        expected_url: "https://pds.example/oauth/par",
                        namespace: DpopNonceNamespace::AuthorizationServer,
                        expected_access_token: None,
                        now,
                    },
                )
                .map_err(Box::new)
            },
        );
        assert_eq!(err_jti.code, "invalid_dpop_proof");

        let expired_rt_err = refresh_token(
            &adapter,
            &admin,
            &RefreshTokenInput {
                pds_endpoint: "https://pds.example",
                dpop_header: Some(&sign_es256_dpop(
                    &secret,
                    "POST",
                    "https://pds.example/oauth/token",
                    now + 30 * 24 * 3600 + 10,
                    "jti-exp-rt",
                    Some(&refreshed.dpop_nonce),
                )),
                client_id,
                refresh_token: &refreshed.refresh_token,
                client_assertion_type: None,
                client_assertion: None,
                now: now + 30 * 24 * 3600 + 10,
            },
        )
        .expect_err("expired refresh refused");
        assert_eq!(expired_rt_err.status, 400);
        assert!(expired_rt_err.dpop_nonce.is_some());
    }
}
